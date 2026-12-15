namespace Neti.Modules.Auth;

/// <summary>Client ID Metadata Documents: a client_id that is an https URL Neti fetches to learn the client.</summary>
internal sealed class ClientMetadataOptions {
    public bool Enabled { get; set; }

    /// <summary>Hosts allowed to serve documents: exact (<c>claude.ai</c>) or a subdomain wildcard (<c>*.example.com</c>).</summary>
    public IList<string> AllowedHosts { get; } = [];

    /// <summary>How long a fetched document, or a failure to fetch one, is reused.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromMinutes(10);

    public TimeSpan FetchTimeout { get; set; } = TimeSpan.FromSeconds(5);

    public int MaxDocumentBytes { get; set; } = 5 * 1024;

    public bool IsAllowedHost(string host) =>
        AllowedHosts.Any(allowed => allowed.StartsWith("*.", StringComparison.Ordinal)
            ? host.EndsWith(allowed[1..], StringComparison.OrdinalIgnoreCase) && host.Length > allowed.Length - 1
            : string.Equals(host, allowed, StringComparison.OrdinalIgnoreCase));
}
