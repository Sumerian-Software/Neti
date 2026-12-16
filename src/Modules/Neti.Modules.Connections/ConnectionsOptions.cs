namespace Neti.Modules.Connections;

internal sealed class ConnectionsOptions {
    public const string Section = "Neti:Connections";

    /// <summary>Timeout of each call to a backend's authorization server.</summary>
    public TimeSpan HttpTimeout { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>How long a backend's discovered authorization server is reused.</summary>
    public TimeSpan DiscoveryCacheDuration { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a person has to finish signing in at the backend's authorization server.</summary>
    public TimeSpan FlowLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>An access token this close to expiry is refreshed before use.</summary>
    public TimeSpan RefreshAhead { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Largest metadata or token response read from an authorization server.</summary>
    public int MaxResponseBytes { get; set; } = 256 * 1024;

    /// <summary>
    /// Authorization servers are named by the backend, so by default Neti reaches them only at public addresses.
    /// Allow loopback and private ones for an internal identity provider or local testing.
    /// </summary>
    public bool AllowPrivateAuthorizationServers { get; set; }

    /// <summary>
    /// When not empty, the only authorization servers (issuers) a backend may send users to. Neti then reads their
    /// metadata from the trusted issuer itself, so a backend cannot redirect a sign-in or its code elsewhere.
    /// </summary>
    public IList<string> AllowedAuthorizationServers { get; } = [];

    public bool IsAllowedAuthorizationServer(string issuer) =>
        AllowedAuthorizationServers.Count == 0
        || AllowedAuthorizationServers.Any(a => string.Equals(a.TrimEnd('/'), issuer.TrimEnd('/'), StringComparison.Ordinal));
}

/// <summary>
/// Neti's own URLs in the connect flow, under the OAuth issuer. Each server gets its own redirect URI and client
/// metadata document, so a response for one server's authorization server cannot be taken for another's.
/// </summary>
internal sealed class ConnectionUrls(Uri issuer) {
    public const string Area = "/account/connections";

    public Uri Base { get; } = issuer;

    public static string Path(string server, string leaf) => $"{Area}/{server}/{leaf}";

    public string Callback(string server) => Absolute(Path(server, "callback"));

    public string ClientMetadata(string server) => Absolute(Path(server, "client.json"));

    /// <summary>A client metadata document has to be fetched by the authorization server, so only a public https Neti offers one.</summary>
    public bool CanServeClientMetadata => Base.Scheme == Uri.UriSchemeHttps && !Base.IsLoopback;

    public Uri Connect(string server) => new(Absolute(Path(server, "connect")));

    private string Absolute(string path) => Base.GetLeftPart(UriPartial.Authority) + Base.AbsolutePath.TrimEnd('/') + path;
}
