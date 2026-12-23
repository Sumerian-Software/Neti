using Neti.Abstractions.Security;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;

namespace Neti.Modules.Registry.Contracts;

/// <summary>
/// A backend MCP server the gateway fronts. Its name prefixes its tool names (<c>&lt;name&gt;__&lt;tool&gt;</c>);
/// an update must carry the <c>Version</c> it read.
/// </summary>
public sealed record McpServerInfo(
    Guid Id,
    string Name,
    string? DisplayName,
    Uri Url,
    bool Enabled,
    McpServerAuth Auth,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    string? UpdatedBy,
    uint Version);

/// <summary>How the gateway authenticates to a server.</summary>
public enum McpAuthMode {
    /// <summary>No credentials: one connection shared by every user.</summary>
    None,

    /// <summary>Each user signs in to the server's own authorization server; calls carry that user's token.</summary>
    OAuth,

    /// <summary>One key, sent in a header on every call; one connection shared by every user.</summary>
    ApiKey,

    /// <summary>Neti signs in as an application with a client id and secret; one connection shared by every user.</summary>
    ClientCredentials,
}

/// <summary>
/// A server's authentication. For <see cref="McpAuthMode.OAuth"/>, ClientId is needed only when the server's
/// authorization server supports neither client metadata documents nor dynamic registration. Issuer pins the
/// authorization server the server may send users to; it is required with a ClientId. For
/// <see cref="McpAuthMode.ApiKey"/>, ApiKeyHeader names the header the stored key is sent in.
/// </summary>
public sealed record McpServerAuth(
    McpAuthMode Mode, string? Issuer, string? ClientId, bool HasClientSecret, string? Scopes, string? ApiKeyHeader, bool HasApiKey,
    string? TokenEndpoint = null, string? Audience = null) {
    /// <summary>No credentials.</summary>
    public static McpServerAuth None { get; } = new(McpAuthMode.None, null, null, false, null, null, false);
}

/// <summary>
/// Authentication settings in a create or update. ClientSecret null keeps the stored one and empty removes it; a
/// changed ClientId or Issuer removes it too unless a new one is given. ApiKey is the full header value; null keeps
/// the stored key, which a changed server address does not allow.
/// </summary>
public sealed record McpServerAuthSettings(
    McpAuthMode Mode, string? Issuer, string? ClientId, string? ClientSecret, string? Scopes, string? ApiKeyHeader = null, string? ApiKey = null,
    string? TokenEndpoint = null, string? Audience = null) {
    /// <summary>No credentials.</summary>
    public static McpServerAuthSettings None { get; } = new(McpAuthMode.None, null, null, null, null);

    /// <summary>The current settings, keeping the stored secrets.</summary>
    public static McpServerAuthSettings Keep(McpServerAuth auth) =>
        new(auth.Mode, auth.Issuer, auth.ClientId, null, auth.Scopes, auth.ApiKeyHeader, null, auth.TokenEndpoint, auth.Audience);
}

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record Actor(string Subject, string? Name) : IAuditActor;

/// <summary>Register a server. Answers with a <see cref="RegistryResult"/>.</summary>
public sealed record CreateMcpServer(string Name, string? DisplayName, Uri Url, McpServerAuthSettings Auth, Actor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "registry.server.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ServersManage;
}

/// <summary>Change a server. Fails if it changed since <c>Version</c> was read.</summary>
public sealed record UpdateMcpServer(
    Guid Id, string? DisplayName, Uri Url, bool Enabled, McpServerAuthSettings Auth, uint Version, Actor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "registry.server.updated";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ServersManage;
}

/// <summary>Remove a server.</summary>
public sealed record DeleteMcpServer(Guid Id, Actor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "registry.server.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ServersManage;
}

/// <summary>Outcome of a registry command.</summary>
public sealed record RegistryResult(bool Succeeded, string? Error, McpServerInfo? Server) {
    /// <summary>A successful result.</summary>
    public static RegistryResult Ok(McpServerInfo? server = null) => new(true, null, server);

    /// <summary>A refused command, with a message for people.</summary>
    public static RegistryResult Fail(string error) => new(false, error, null);
}

/// <summary>The set of servers changed; every node reloads its backends.</summary>
public sealed record McpServersChanged : IBroadcastMessage;

/// <summary>Rules every server name follows.</summary>
public static class McpServerNames {
    /// <summary>Separator between a server's name and its tool names.</summary>
    public const string ToolSeparator = "__";

    /// <summary>Maximum name length.</summary>
    public const int MaxLength = 32;

    /// <summary>Taken by Neti's own tools.</summary>
    public const string Reserved = "neti";

    /// <summary>Lowercase letters, digits and single dashes, not containing the tool separator, and not Neti's own name.</summary>
    public static bool IsValid(string? name) =>
        name is { Length: > 0 and <= MaxLength } && name != Reserved
        && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
        && !name.StartsWith('-') && !name.EndsWith('-')
        && !name.Contains(ToolSeparator, StringComparison.Ordinal);

    /// <summary>An absolute http(s) URL without credentials or a fragment.</summary>
    public static bool IsAllowedUrl(Uri? uri) =>
        uri is { IsAbsoluteUri: true }
        && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
        && string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Fragment);

    /// <summary>Headers an API key may not be sent in: the transport sets them.</summary>
    private static readonly string[] ReservedHeaders = [
        "host", "content-type", "content-length", "accept", "connection", "transfer-encoding", "te", "upgrade",
        "mcp-session-id", "mcp-protocol-version", "last-event-id", "cookie", "proxy-authorization",
    ];

    /// <summary>A header name an API key can be sent in.</summary>
    public static bool IsAllowedApiKeyHeader(string? name) =>
        name is { Length: > 0 and <= 64 }
        && name.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c, StringComparison.Ordinal))
        && !ReservedHeaders.Contains(name.ToLowerInvariant());

    /// <summary>A header value: printable, no line breaks.</summary>
    public static bool IsAllowedApiKey(string? value) =>
        value is { Length: > 0 and <= 4096 } && value.All(c => c >= ' ' && c != '\u007f') && value.Trim().Length > 0;

    /// <summary>An authorization server issuer: https, or http on loopback, without a query or fragment.</summary>
    public static bool IsAllowedIssuer(string? issuer) =>
        Uri.TryCreate(issuer, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment) && string.IsNullOrEmpty(uri.UserInfo);

    /// <summary>A token endpoint: https, or http on loopback, without credentials or a fragment.</summary>
    public static bool IsAllowedTokenEndpoint(string? endpoint) =>
        Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        && string.IsNullOrEmpty(uri.Fragment) && string.IsNullOrEmpty(uri.UserInfo);

    /// <summary>Parses text a person typed into an allowed server URL.</summary>
    public static bool TryParseUrl(string? text, out Uri? uri) =>
        Uri.TryCreate(text?.Trim(), UriKind.Absolute, out uri) && IsAllowedUrl(uri);
}

/// <summary>Every registered server. Replies <see cref="McpServerList"/>.</summary>
public sealed record ListServers;

/// <summary>The registered servers.</summary>
public sealed record McpServerList(IReadOnlyList<McpServerInfo> Items);

/// <summary>Which secret stored with a server.</summary>
public enum ServerSecretKind {
    /// <summary>The configured OAuth client's secret.</summary>
    ClientSecret,

    /// <summary>The server's API key.</summary>
    ApiKey,
}

/// <summary>A secret stored with a server, decrypted. Replies <see cref="ServerSecret"/>. Only the gateway and connections ask.</summary>
public sealed record GetServerSecret(Guid ServerId, ServerSecretKind Kind);

/// <summary>A server's secret, or null when none is stored.</summary>
public sealed record ServerSecret(string? Value);
