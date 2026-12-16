namespace Neti.Modules.Gateway;

internal sealed class GatewayOptions {
    public const string Section = "Neti:Gateway";

    /// <summary>How long a backend's tool list is reused before it is listed again.</summary>
    public TimeSpan ToolListCacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Fallback for a missed change broadcast: the backend list is reloaded at least this often.</summary>
    public TimeSpan BackendRefreshInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>A user's own session with a per-user OAuth server is closed after this long unused.</summary>
    public TimeSpan UserSessionIdleTimeout { get; set; } = TimeSpan.FromMinutes(10);
}
