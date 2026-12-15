namespace Neti.Modules.Auth;

/// <summary>Dynamic Client Registration (RFC 7591) at /register.</summary>
internal sealed class RegistrationOptions {
    public bool Enabled { get; set; }

    /// <summary>When set, /register requires it as a bearer token (RFC 7591 section 3).</summary>
    public string? InitialAccessToken { get; set; }

    /// <summary>Exact redirect URIs a registration may use, e.g. https://claude.ai/api/mcp/auth_callback.</summary>
    public IList<string> AllowedRedirectUris { get; } = [];

    /// <summary>Also allow http://localhost, 127.0.0.1 and [::1] redirect URIs on any port, for desktop tools (RFC 8252).</summary>
    public bool AllowLoopbackRedirects { get; set; }

    /// <summary>A registration not used for this long expires; each use extends it.</summary>
    public TimeSpan UnusedClientLifetime { get; set; } = TimeSpan.FromDays(30);

    public bool IsGuarded => !string.IsNullOrEmpty(InitialAccessToken) || AllowedRedirectUris.Count > 0 || AllowLoopbackRedirects;

    public bool IsAllowedRedirect(Uri uri) =>
        AllowedRedirectUris.Contains(uri.OriginalString, StringComparer.Ordinal)
        || (AllowLoopbackRedirects && uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);
}
