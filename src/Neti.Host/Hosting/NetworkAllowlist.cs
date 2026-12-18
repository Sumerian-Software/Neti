using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Web;

namespace Neti.Host.Hosting;

/// <summary>Address ranges allowed to reach each part of Neti. An empty list lets everyone in.</summary>
internal sealed class NetworkOptions {
    public const string Section = "Neti:Network";

    /// <summary>What AI clients call: <c>/mcp</c>, the OAuth token, revocation and registration endpoints, and discovery.</summary>
    public SurfaceOptions Clients { get; } = new();

    /// <summary>What people's browsers open: sign-in and consent, account pages, approval links and identity provider callbacks.</summary>
    public SurfaceOptions Browser { get; } = new();

    /// <summary>The admin interface.</summary>
    public SurfaceOptions Admin { get; } = new();

    internal IEnumerable<string> All => Clients.AllowedNetworks.Concat(Browser.AllowedNetworks).Concat(Admin.AllowedNetworks);
}

internal sealed class SurfaceOptions {
    /// <summary>Address ranges in CIDR form, e.g. <c>203.0.113.0/24</c>.</summary>
    public IList<string> AllowedNetworks { get; } = [];

    internal IReadOnlyList<IPNetwork> Parsed => _parsed ??= [.. AllowedNetworks.Select(IPNetwork.Parse)];

    private IReadOnlyList<IPNetwork>? _parsed;
}

/// <summary>Refuses requests from outside a surface's allowed networks, before anything else runs.</summary>
internal sealed class NetworkAllowlist(IOptions<NetworkOptions> options, IAuditWriter audit, TimeProvider time) {
    private static readonly TimeSpan AuditEvery = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _audited = new(StringComparer.Ordinal);

    public async Task InvokeAsync(HttpContext context, RequestDelegate next) {
        var (name, surface) = SurfaceOf(context.Request.Path);
        if (surface is null || surface.AllowedNetworks.Count == 0 || Allowed(surface, context.Connection.RemoteIpAddress)) {
            await next(context).ConfigureAwait(false);
            return;
        }
        var address = RateLimitKeys.ClientIp(context);
        await AuditAsync(name, address, context.Request.Path, context.RequestAborted).ConfigureAwait(false);
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "text/plain; charset=utf-8";
        await context.Response.WriteAsync("Neti isn't available from this network.", context.RequestAborted).ConfigureAwait(false);
    }

    private (string Name, SurfaceOptions? Surface) SurfaceOf(PathString path) {
        var value = options.Value;
        if (path.StartsWithSegments("/health") || path.StartsWithSegments("/ready")) {
            return ("health", null);
        }
        if (path.StartsWithSegments("/admin")) {
            return ("admin", value.Admin);
        }
        if (path.StartsWithSegments("/mcp") || path.StartsWithSegments("/token") || path.StartsWithSegments("/revoke")
            || path.StartsWithSegments("/register") || path.StartsWithSegments("/.well-known")) {
            return ("clients", value.Clients);
        }
        return ("browser", value.Browser);
    }

    private static bool Allowed(SurfaceOptions surface, IPAddress? address) {
        if (address is null) {
            return false;
        }
        address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return surface.Parsed.Any(n => n.Contains(address));
    }

    private async Task AuditAsync(string surface, string address, PathString path, CancellationToken cancellationToken) {
        var key = surface + "|" + address;
        var now = time.GetUtcNow();
        if (_audited.TryGetValue(key, out var last) && now - last < AuditEvery) {
            return;
        }
        _audited[key] = now;
        foreach (var stale in _audited.Where(p => now - p.Value > AuditEvery).Select(p => p.Key).ToList()) {
            _audited.TryRemove(stale, out _);
        }
        await audit.WriteAsync(new AuditEvent {
            Action = "network.refused",
            Outcome = AuditOutcome.Denied,
            Target = path.Value,
            Reason = $"{surface} surface; further refusals from this address in the next minute aren't recorded",
        }, cancellationToken).ConfigureAwait(false);
    }
}
