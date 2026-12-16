namespace Neti.Modules.Auth;

internal sealed class AuthOptions {
    public const string Section = "Neti:Auth";
    public const string McpScope = "mcp";

    /// <summary>Public base URL of this server; the OAuth issuer and the base of the MCP resource URL.</summary>
    public string Issuer { get; set; } = "";

    /// <summary>How long a validated token is served from cache. Bounds how late a revocation takes effect.</summary>
    public TimeSpan TokenCacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Idle limit: a refresh token unused this long expires.</summary>
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(30);

    /// <summary>Absolute limit: after this long since sign-in, refreshing stops and the user signs in again.</summary>
    public TimeSpan SessionMaxLifetime { get; set; } = TimeSpan.FromDays(90);

    public IList<OAuthClientOptions> Clients { get; } = [];

    public IList<ProviderOptions> Providers { get; } = [];

    public RegistrationOptions Registration { get; } = new();

    public ClientMetadataOptions ClientMetadataDocuments { get; } = new();

    /// <summary>Who may sign in to the admin interface.</summary>
    public AdministratorOptions Administrators { get; } = new();

    /// <summary>How long a person's approval of a client is remembered before they are asked again.</summary>
    public TimeSpan ConsentLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>How long a browser stays signed in to the account pages (e.g. backend connections).</summary>
    public TimeSpan AccountSessionLifetime { get; set; } = TimeSpan.FromHours(8);

    public string IssuerId => Issuer.TrimEnd('/');

    public Uri IssuerUri => new(IssuerId + "/");

    public Uri McpResource => new(IssuerUri, "mcp");

    public Uri ResourceMetadataUri => new(IssuerUri, ProtectedResourceMetadata.Path.TrimStart('/'));

    public static bool IsValidIssuer(string? issuer) =>
        Uri.TryCreate(issuer, UriKind.Absolute, out var uri)
        && string.IsNullOrEmpty(uri.Query)
        && string.IsNullOrEmpty(uri.Fragment)
        && IsSecureOrLoopback(uri);

    public static bool IsSecureOrLoopback(Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback);

    /// <summary>True when <paramref name="resource"/> names this server's MCP endpoint (RFC 8707).</summary>
    public bool IsMcpResource(string resource) =>
        Uri.TryCreate(resource, UriKind.Absolute, out var uri)
        && string.IsNullOrEmpty(uri.Fragment)
        && Uri.Compare(uri, McpResource, UriComponents.SchemeAndServer | UriComponents.Path,
            UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;
}

internal sealed class OAuthClientOptions {
    public string ClientId { get; set; } = "";

    /// <summary>Base64url SHA-256 of the client secret. Empty for a public client, which must use PKCE.</summary>
    public string? SecretHash { get; set; }

    /// <summary>Shown to people on the consent screen.</summary>
    public string? Name { get; set; }

    /// <summary>Ask people to approve this client before it gets a code. Registered and metadata clients always do.</summary>
    public bool RequireConsent { get; set; }

    /// <summary>For client_credentials: the identity tokens act as. Defaults to <c>client:&lt;ClientId&gt;</c>.</summary>
    public string? Subject { get; set; }

    /// <summary>authorization_code, refresh_token and/or client_credentials.</summary>
    public IList<string> GrantTypes { get; } = [];

    /// <summary>Scopes the client may request. Defaults to <c>mcp</c>.</summary>
    public IList<string> Scopes { get; } = [];

    /// <summary>Exact redirect URIs for authorization_code.</summary>
    public IList<string> RedirectUris { get; } = [];
}

/// <summary>Administrators: a listed subject (<c>&lt;provider&gt;:&lt;id&gt;</c>), or anyone matching one of the claim rules.</summary>
internal sealed class AdministratorOptions {
    public IList<string> Subjects { get; } = [];

    /// <summary>Any one matching rule makes an administrator, e.g. an Entra group or app role.</summary>
    public IList<ClaimRule> Claims { get; } = [];

    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);

    public bool IsAdministrator(string subject, System.Security.Claims.ClaimsPrincipal principal) =>
        Subjects.Contains(subject, StringComparer.Ordinal)
        || Claims.Any(rule => principal.FindAll(rule.Claim).Any(c => rule.Values.Contains(c.Value, StringComparer.Ordinal)));
}
