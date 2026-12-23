namespace Neti.Modules.Gateway;

internal sealed class GatewayOptions {
    public const string Section = "Neti:Gateway";

    /// <summary>How long a backend's tool list is reused before it is listed again.</summary>
    public TimeSpan ToolListCacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Fallback for a missed change broadcast: the backend list is reloaded at least this often.</summary>
    public TimeSpan BackendRefreshInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>A user's own session with a per-user OAuth server is closed after this long unused.</summary>
    public TimeSpan UserSessionIdleTimeout { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>A tool call with no answer by then is abandoned and the caller is told its outcome is unknown.</summary>
    public TimeSpan ToolCallTimeout { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How often a quiet tool change stream gets a keep-alive and its sign-in is checked; keep it below the idle timeout of any proxy in front.
    /// </summary>
    public TimeSpan StreamKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Requests to /mcp each user may make a minute, in bursts up to the same number; 0 turns the limit off.</summary>
    public int RequestsPerMinute { get; set; } = 600;

    /// <summary>Largest request to /mcp, in bytes; a larger one is refused before it is read.</summary>
    public int MaxRequestBytes { get; set; } = 1024 * 1024;

    /// <summary>Largest answer Neti reads from a server, in bytes; reading stops there and the caller is told the tool ran.</summary>
    public int MaxResultBytes { get; set; } = 2 * 1024 * 1024;

    /// <summary>Display title clients show for the gateway, sent at initialize.</summary>
    public string? Title { get; set; }

    /// <summary>Guidance every client receives at initialize, up to 1500 characters. Models read it: no secrets or client data.</summary>
    public string? Instructions { get; set; }
}
