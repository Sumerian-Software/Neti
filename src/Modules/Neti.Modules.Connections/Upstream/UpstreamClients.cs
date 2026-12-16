using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;
using Npgsql;

namespace Neti.Modules.Connections;

/// <summary>
/// Neti's client identity at a backend's authorization server: the one the admin configured, else Neti's client
/// metadata document, else a dynamic registration kept per server and issuer.
/// </summary>
internal sealed class UpstreamClients(
    UpstreamHttp http, ConnectionsStore store, IMcpServerSecrets serverSecrets, ISecretProtector protector, ConnectionUrls urls,
    IAuditWriter audit, TimeProvider time) {
    public async Task<UpstreamClient> ResolveAsync(McpServerInfo server, UpstreamAuthorization auth, CancellationToken cancellationToken) {
        if (server.Auth.ClientId is { } configuredId) {
            if (server.Auth.Issuer is null) {
                throw new UpstreamException("The server has a client id but no authorization server; an administrator has to set it.");
            }
            var secret = server.Auth.HasClientSecret
                ? await serverSecrets.GetClientSecretAsync(server.Id, cancellationToken).ConfigureAwait(false)
                : null;
            return new UpstreamClient(ClientKinds.Configured, configuredId, secret,
                secret is null ? AuthMethods.None : AuthMethods.ForSecret(auth.TokenAuthMethods));
        }
        if (auth.ClientMetadataDocuments && auth.IssParameter && urls.CanServeClientMetadata) {
            return new UpstreamClient(ClientKinds.MetadataDocument, urls.ClientMetadata(server.Name), null, AuthMethods.None);
        }
        if (auth.RegistrationEndpoint is { } endpoint) {
            return await RegisteredAsync(server, auth, endpoint, cancellationToken).ConfigureAwait(false);
        }
        throw new UpstreamException(
            "The server's authorization server supports neither client metadata documents (with the iss response parameter, for a public https Neti) nor dynamic registration; an administrator has to set a client id.");
    }

    /// <summary>The client a stored grant was made with, for refreshing or revoking it.</summary>
    public async Task<UpstreamClient> ForGrantAsync(UserTokenRecord grant, CancellationToken cancellationToken) {
        string? secret = null;
        if (grant.AuthMethod != AuthMethods.None) {
            secret = grant.ClientKind switch {
                ClientKinds.Configured => await serverSecrets.GetClientSecretAsync(grant.ServerId, cancellationToken).ConfigureAwait(false),
                ClientKinds.Registered => await RegisteredSecretAsync(grant.ServerId, grant.Issuer, grant.ClientId, cancellationToken).ConfigureAwait(false),
                _ => null,
            };
        }
        return new UpstreamClient(grant.ClientKind, grant.ClientId, secret, secret is null ? AuthMethods.None : grant.AuthMethod);
    }

    public static string SecretContext(Guid serverId, string issuer) => $"connections.registration:{serverId:N}:{issuer}";

    private async Task<UpstreamClient> RegisteredAsync(
        McpServerInfo server, UpstreamAuthorization auth, Uri endpoint, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var existing = await db.Registrations.AsNoTracking()
                .FirstOrDefaultAsync(r => r.ServerId == server.Id && r.Issuer == auth.Issuer, cancellationToken).ConfigureAwait(false);
            if (existing is not null && existing.RedirectUri == urls.Callback(server.Name)) {
                return ToClient(existing);
            }

            var authMethod = auth.TokenAuthMethods.Contains(AuthMethods.Basic, StringComparer.Ordinal)
                || auth.TokenAuthMethods.Contains(AuthMethods.Post, StringComparer.Ordinal)
                ? AuthMethods.ForSecret(auth.TokenAuthMethods)
                : AuthMethods.None;
            var request = new JsonObject {
                ["client_name"] = "Neti",
                ["redirect_uris"] = new JsonArray(urls.Callback(server.Name)),
                ["grant_types"] = new JsonArray("authorization_code", "refresh_token"),
                ["response_types"] = new JsonArray("code"),
                ["token_endpoint_auth_method"] = authMethod,
            };
            using var content = new StringContent(request.ToJsonString(), Encoding.UTF8, "application/json");
            using var response = await http.Client.PostAsync(endpoint, content, cancellationToken).ConfigureAwait(false);
            var body = await http.ReadJsonAsync(response, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode || body is not { } json || UpstreamHttp.String(json, "client_id") is not { Length: > 0 } clientId) {
                var error = body is { } b ? UpstreamHttp.String(b, "error_description") ?? UpstreamHttp.String(b, "error") : null;
                throw new UpstreamException($"Dynamic registration at the authorization server failed ({(int)response.StatusCode}{(error is null ? "" : $": {error}")}).");
            }
            var secret = UpstreamHttp.String(json, "client_secret");
            var granted = UpstreamHttp.String(json, "token_endpoint_auth_method") ?? authMethod;
            if (secret is not null && !protector.IsAvailable) {
                throw new UpstreamException("The registration returned a client secret, and Neti:Secrets:Keys is not configured to store it.");
            }
            var record = new RegistrationRecord {
                ServerId = server.Id,
                Issuer = auth.Issuer,
                ClientId = clientId,
                ClientSecret = secret is null ? null : protector.Protect(secret, SecretContext(server.Id, auth.Issuer)),
                AuthMethod = secret is null ? AuthMethods.None : granted,
                RedirectUri = urls.Callback(server.Name),
                RegisteredAt = time.GetUtcNow(),
            };
            if (existing is null) {
                db.Registrations.Add(record);
            } else {
                db.Registrations.Update(record);
            }
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation }) {
                db.ChangeTracker.Clear();
                var winner = await db.Registrations.AsNoTracking()
                    .FirstAsync(r => r.ServerId == server.Id && r.Issuer == auth.Issuer, cancellationToken).ConfigureAwait(false);
                return ToClient(winner);
            }
            await audit.WriteAsync(new AuditEvent {
                Action = "connections.client.registered",
                Outcome = AuditOutcome.Success,
                Target = server.Name,
                Reason = $"issuer={auth.Issuer} client_id={clientId}",
            }, cancellationToken).ConfigureAwait(false);
            return new UpstreamClient(ClientKinds.Registered, clientId, secret, record.AuthMethod);
        }
    }

    private UpstreamClient ToClient(RegistrationRecord record) => new(
        ClientKinds.Registered,
        record.ClientId,
        record.ClientSecret is null ? null : protector.Unprotect(record.ClientSecret, SecretContext(record.ServerId, record.Issuer)),
        record.AuthMethod);

    private async Task<string?> RegisteredSecretAsync(Guid serverId, string issuer, string clientId, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Registrations.AsNoTracking()
                .FirstOrDefaultAsync(r => r.ServerId == serverId && r.Issuer == issuer && r.ClientId == clientId, cancellationToken)
                .ConfigureAwait(false);
            return record?.ClientSecret is null ? null : protector.Unprotect(record.ClientSecret, SecretContext(serverId, issuer));
        }
    }
}

/// <summary>Neti's client metadata document, served at its client id URL.</summary>
internal static class ClientMetadataDocument {
    public static JsonObject For(ConnectionUrls urls, string server) => new() {
        ["client_id"] = urls.ClientMetadata(server),
        ["client_name"] = "Neti",
        ["client_uri"] = urls.Base.GetLeftPart(UriPartial.Authority),
        ["redirect_uris"] = new JsonArray(urls.Callback(server)),
        ["grant_types"] = new JsonArray("authorization_code", "refresh_token"),
        ["response_types"] = new JsonArray("code"),
        ["token_endpoint_auth_method"] = AuthMethods.None,
    };

    public static JsonSerializerOptions Json { get; } = new(JsonSerializerDefaults.Web);
}
