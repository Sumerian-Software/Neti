using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>What every registry command shares: validating and applying authentication settings, and announcing a change.</summary>
internal static class ServerRules {
    public static async Task ChangedAsync(
        IAuditWriter audit, IMessageContext messaging, string action, Actor actor, McpServerRecord record, CancellationToken ct) {
        await audit.WriteAsync(new AuditEvent {
            Action = action,
            Outcome = AuditOutcome.Success,
            Actor = actor.Subject,
            ActorName = actor.Name,
            Target = record.Name,
            Reason = $"url={record.Url} enabled={record.Enabled} auth={record.AuthMode}",
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
    }

    internal static string SecretContext(Guid serverId) => $"registry.oauth_client_secret:{serverId:N}";

    internal static string ApiKeyContext(Guid serverId) => $"registry.api_key:{serverId:N}";

    public static string? Invalid(McpServerAuthSettings auth, ISecretProtector protector) {
        if (auth.Mode == McpAuthMode.ApiKey) {
            if (!McpServerNames.IsAllowedApiKeyHeader(Blank(auth.ApiKeyHeader) ?? "Authorization")) {
                return "The header name is not allowed: letters, digits and - only, and not one the transport sets (Host, Content-Type, Cookie, Mcp-Session-Id, ...).";
            }
            if (auth.ApiKey is not null && !McpServerNames.IsAllowedApiKey(auth.ApiKey)) {
                return "The API key must be 1-4096 printable characters on one line.";
            }
            if (auth.ApiKey is not null && !protector.IsAvailable) {
                return "Storing an API key needs Neti:Secrets:Keys to be configured.";
            }
            return null;
        }
        if (auth.Mode != McpAuthMode.OAuth) {
            return null;
        }
        if (auth.ClientId?.Trim() is { Length: > 2048 } || auth.Scopes?.Trim() is { Length: > 1024 } || auth.Issuer?.Trim() is { Length: > 2048 }) {
            return "Authorization server, client id or scopes are too long.";
        }
        if (Blank(auth.Issuer) is { } issuer && !McpServerNames.IsAllowedIssuer(issuer)) {
            return "The authorization server must be an https URL (http only on loopback), without a query.";
        }
        if (Blank(auth.ClientId) is not null && Blank(auth.Issuer) is null) {
            return "A client id needs the authorization server it was issued by, so its secret and users' sign-ins go nowhere else.";
        }
        if (!string.IsNullOrEmpty(auth.ClientSecret)) {
            if (string.IsNullOrWhiteSpace(auth.ClientId)) {
                return "A client secret needs a client id.";
            }
            if (!protector.IsAvailable) {
                return "Storing a client secret needs Neti:Secrets:Keys to be configured.";
            }
        }
        return null;
    }

    /// <summary>Applies the settings, or says why not. A stored key never follows the server to another origin.</summary>
    public static string? ApplyAuth(McpServerRecord record, McpServerAuthSettings auth, ISecretProtector protector, bool urlChanged) {
        if (auth.Mode == McpAuthMode.ApiKey) {
            if (auth.ApiKey is null && (record.ApiKey is null || urlChanged)) {
                return record.ApiKey is null ? "Enter the API key." : "The server's address changed: enter the API key again.";
            }
            record.ApiKeyHeader = Blank(auth.ApiKeyHeader) ?? "Authorization";
            if (auth.ApiKey is not null) {
                record.ApiKey = protector.Protect(auth.ApiKey, ApiKeyContext(record.Id));
            }
        } else {
            record.ApiKeyHeader = null;
            record.ApiKey = null;
        }
        record.AuthMode = AuthModes.From(auth.Mode);
        if (auth.Mode != McpAuthMode.OAuth) {
            record.OAuthIssuer = null;
            record.OAuthClientId = null;
            record.OAuthClientSecret = null;
            record.OAuthScopes = null;
            return null;
        }
        var clientChanged = record.OAuthClientId != Blank(auth.ClientId) || record.OAuthIssuer != Blank(auth.Issuer);
        record.OAuthIssuer = Blank(auth.Issuer);
        record.OAuthClientId = Blank(auth.ClientId);
        record.OAuthScopes = Blank(auth.Scopes);
        if (!string.IsNullOrEmpty(auth.ClientSecret) && record.OAuthClientId is not null) {
            record.OAuthClientSecret = protector.Protect(auth.ClientSecret, SecretContext(record.Id));
        } else if (record.OAuthClientId is null || auth.ClientSecret is { Length: 0 } || clientChanged) {
            record.OAuthClientSecret = null;
        }
        return null;
    }

    public static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    public static string? Clean(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim()[..Math.Min(value.Trim().Length, 100)];
}
