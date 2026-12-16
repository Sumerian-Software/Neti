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
}

/// <summary>
/// A server's authentication. For <see cref="McpAuthMode.OAuth"/>, ClientId is needed only when the server's
/// authorization server supports neither client metadata documents nor dynamic registration. Issuer pins the
/// authorization server the server may send users to; it is required with a ClientId.
/// </summary>
public sealed record McpServerAuth(McpAuthMode Mode, string? Issuer, string? ClientId, bool HasClientSecret, string? Scopes) {
    /// <summary>No credentials.</summary>
    public static McpServerAuth None { get; } = new(McpAuthMode.None, null, null, false, null);
}

/// <summary>
/// Authentication settings in a create or update. ClientSecret null keeps the stored one and empty removes it; a
/// changed ClientId or Issuer removes it too unless a new one is given.
/// </summary>
public sealed record McpServerAuthSettings(McpAuthMode Mode, string? Issuer, string? ClientId, string? ClientSecret, string? Scopes) {
    /// <summary>No credentials.</summary>
    public static McpServerAuthSettings None { get; } = new(McpAuthMode.None, null, null, null, null);

    /// <summary>The current settings, keeping the stored secret.</summary>
    public static McpServerAuthSettings Keep(McpServerAuth auth) => new(auth.Mode, auth.Issuer, auth.ClientId, null, auth.Scopes);
}

/// <summary>Reads the registered servers. Cheap enough to call on every gateway refresh, not on every request.</summary>
public interface IMcpServerDirectory {
    /// <summary>All registered servers, by name.</summary>
    ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken);
}

/// <summary>The stored client secret of a server's configured OAuth client.</summary>
public interface IMcpServerSecrets {
    /// <summary>The secret, or null when none is stored.</summary>
    ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken);
}

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record Actor(string Subject, string? Name);

/// <summary>Register a server. Answers with a <see cref="RegistryResult"/>.</summary>
public sealed record CreateMcpServer(string Name, string? DisplayName, Uri Url, McpServerAuthSettings Auth, Actor Actor);

/// <summary>Change a server. Fails if it changed since <c>Version</c> was read.</summary>
public sealed record UpdateMcpServer(
    Guid Id, string? DisplayName, Uri Url, bool Enabled, McpServerAuthSettings Auth, uint Version, Actor Actor);

/// <summary>Remove a server.</summary>
public sealed record DeleteMcpServer(Guid Id, Actor Actor);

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

    /// <summary>Lowercase letters, digits and single dashes, not containing the tool separator.</summary>
    public static bool IsValid(string? name) =>
        name is { Length: > 0 and <= MaxLength }
        && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
        && !name.StartsWith('-') && !name.EndsWith('-')
        && !name.Contains(ToolSeparator, StringComparison.Ordinal);

    /// <summary>An absolute http(s) URL without credentials or a fragment.</summary>
    public static bool IsAllowedUrl(Uri? uri) =>
        uri is { IsAbsoluteUri: true }
        && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
        && string.IsNullOrEmpty(uri.UserInfo) && string.IsNullOrEmpty(uri.Fragment);

    /// <summary>An authorization server issuer: https, or http on loopback, without a query or fragment.</summary>
    public static bool IsAllowedIssuer(string? issuer) =>
        Uri.TryCreate(issuer, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        && string.IsNullOrEmpty(uri.Query) && string.IsNullOrEmpty(uri.Fragment) && string.IsNullOrEmpty(uri.UserInfo);

    /// <summary>Parses text a person typed into an allowed server URL.</summary>
    public static bool TryParseUrl(string? text, out Uri? uri) =>
        Uri.TryCreate(text?.Trim(), UriKind.Absolute, out uri) && IsAllowedUrl(uri);
}
