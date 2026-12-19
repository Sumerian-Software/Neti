using Neti.Web;
using Wolverine.EntityFrameworkCore;
using Neti.Persistence;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Connections.Pages;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>The authorization server's response: checks it belongs to this person, server and flow, then stores the grant.</summary>
internal static class CompleteConnect {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(ConnectionUrls.Path("{server}", "callback"), HandleAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(ConnectionsModule.RateLimitPolicy);

    public static async Task<IResult> HandleAsync(
        string server, HttpContext http, RegistryServers directory, UpstreamDiscovery discovery, UpstreamClients clients, UpstreamTokens tokens,
        UserConnections connections, ConnectionsStore store, IDataProtectionProvider dataProtection, ConnectionUrls urls,
        UserTokenCache cache, IDbContextOutbox outbox, IAuditWriter audit, TimeProvider time) {
        var ct = http.RequestAborted;
        var query = http.Request.Query;
        string? state = query["state"];
        if (string.IsNullOrEmpty(state) || state.Length > 64 || ConnectFlow.ReadFlow(http, dataProtection) is not { } flow
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(flow.State), Encoding.ASCII.GetBytes(state))
            || flow.ExpiresAt < time.GetUtcNow()) {
            return ServerPages.Message(http, "Connection did not complete", "It took too long or was started elsewhere. Start again.",
                StatusCodes.Status400BadRequest);
        }
        http.Response.Cookies.Delete(ConnectFlow.FlowCookie, new CookieOptions { Path = ConnectionUrls.Path(server, "callback"), Secure = true });

        var subject = ConnectFlow.Subject(http);
        var info = (await directory.ListAsync(ct).ConfigureAwait(false))
            .FirstOrDefault(s => s.Id == flow.ServerId && s.Name == server && s.Enabled && s.Auth.Mode == McpAuthMode.OAuth);
        if (info is null) {
            return ServerPages.Message(http, "Unknown server", "The server was removed or changed while you were signing in.", StatusCodes.Status404NotFound);
        }
        if (flow.Subject != subject) {
            return await ConnectFlow.FailedAsync(http, audit, info, "signed-in user changed during the connection", AuditOutcome.Denied).ConfigureAwait(false);
        }
        if (query["error"].ToString() is { Length: > 0 } error) {
            return await ConnectFlow.FailedAsync(http, audit, info, $"authorization server: {ConnectFlow.Trim(error)} {ConnectFlow.Trim(query["error_description"])}".TrimEnd(),
                AuditOutcome.Denied).ConfigureAwait(false);
        }

        try {
            var auth = await discovery.DiscoverAsync(info, ct).ConfigureAwait(false);
            if (auth.Issuer != flow.Issuer) {
                throw new UpstreamException("The server's authorization server changed while you were signing in.");
            }
            var client = await clients.ResolveAsync(info, auth, ct).ConfigureAwait(false);
            if (client.ClientId != flow.ClientId) {
                throw new UpstreamException("Neti's client at the authorization server changed while you were signing in.");
            }
            string? iss = query["iss"];
            if (iss is not null ? iss != auth.Issuer : auth.IssParameter || client.Kind == ClientKinds.MetadataDocument) {
                throw new UpstreamException("The response did not come from the server's authorization server (iss mismatch).");
            }
            string? code = query["code"];
            if (string.IsNullOrEmpty(code)) {
                throw new UpstreamException("The authorization server returned no code.");
            }
            var response = await tokens.RequestAsync(auth.TokenEndpoint, client, new Dictionary<string, string> {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = urls.Callback(info.Name),
                ["code_verifier"] = flow.Verifier,
                ["resource"] = auth.Resource,
            }, ct).ConfigureAwait(false);
            await StoreAsync(store, outbox, connections, info, auth, client, response, subject, http.User.FindFirst(NetiClaims.Name)?.Value, time, ct)
                .ConfigureAwait(false);
        } catch (Exception ex) when (ex is UpstreamException or UpstreamTokenException or HttpRequestException
                                         or TaskCanceledException && !ct.IsCancellationRequested) {
            return await ConnectFlow.FailedAsync(http, audit, info, ex is HttpRequestException or TaskCanceledException ? ConnectFlow.Unreachable(ex) : ex.Message)
                .ConfigureAwait(false);
        }

        cache.Forget(subject, info.Id);
        return ServerPages.Render<ConnectResultPage>(http, new Dictionary<string, object?> {
            [nameof(ConnectResultPage.Title)] = "Connected",
            [nameof(ConnectResultPage.Heading)] = $"Connected to {info.DisplayName ?? info.Name}",
            [nameof(ConnectResultPage.Message)] = "Go back to your app and try again. Some apps only pick up new tools in a new conversation.",
        });
    }

    internal static async Task StoreAsync(
        ConnectionsStore store, IDbContextOutbox outbox, UserConnections connections, McpServerInfo server, UpstreamAuthorization auth,
        UpstreamClient client, UpstreamTokenResponse response, string subject, string? userName, TimeProvider time, CancellationToken ct) {
        var db = await store.OpenAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.UserTokens.RemoveRange(await db.UserTokens.Where(t => t.Subject == subject && t.ServerId == server.Id).ToListAsync(ct).ConfigureAwait(false));
            var grant = new UserTokenRecord {
                Subject = subject,
                ServerId = server.Id,
                ServerUrl = server.Url.ToString(),
                Issuer = auth.Issuer,
                Resource = auth.Resource,
                TokenEndpoint = auth.TokenEndpoint.ToString(),
                RevocationEndpoint = auth.RevocationEndpoint?.ToString(),
                ClientKind = client.Kind,
                ClientId = client.ClientId,
                AuthMethod = client.AuthMethod,
                UserName = userName is { Length: > 256 } ? userName[..256] : userName,
                ConnectedAt = time.GetUtcNow(),
            };
            connections.Apply(grant, response, time.GetUtcNow());
            db.UserTokens.Add(grant);
            await ModuleOutbox.SaveAsync(outbox, db, ct, new UserConnectionChanged(subject, server.Id), new AuditRecorded(new AuditEvent {
                Action = "connections.connected",
                Outcome = AuditOutcome.Success,
                Actor = subject,
                ActorName = userName,
                Target = server.Name,
            })).ConfigureAwait(false);
        }
    }
}
