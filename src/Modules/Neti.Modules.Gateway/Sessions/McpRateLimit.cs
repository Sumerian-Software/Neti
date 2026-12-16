using System.Collections.Concurrent;
using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

/// <summary>
/// A token bucket per signed-in user on /mcp, so one runaway client can't flood the servers behind it. A refusal is a
/// 429 with Retry-After, audited at most once a minute per user.
/// </summary>
internal sealed class McpRateLimit(IOptions<GatewayOptions> options, TimeProvider time) : IRateLimiterPolicy<string> {
    public const string Policy = "neti.mcp";
    private static readonly TimeSpan AuditEvery = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _audited = new(StringComparer.Ordinal);

    public Func<OnRejectedContext, CancellationToken, ValueTask>? OnRejected => RejectedAsync;

    public RateLimitPartition<string> GetPartition(HttpContext httpContext) {
        var perMinute = options.Value.RequestsPerMinute;
        var key = httpContext.User.FindFirst(NetiClaims.Subject)?.Value ?? "ip:" + httpContext.Connection.RemoteIpAddress;
        return RateLimitPartition.GetTokenBucketLimiter(key, _ => new TokenBucketRateLimiterOptions {
            TokenLimit = perMinute,
            TokensPerPeriod = Math.Max(1, perMinute / 6),
            ReplenishmentPeriod = TimeSpan.FromSeconds(10),
            QueueLimit = 0,
        });
    }

    private async ValueTask RejectedAsync(OnRejectedContext context, CancellationToken cancellationToken) {
        var http = context.HttpContext;
        var retry = context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var after) ? after : TimeSpan.FromSeconds(10);
        http.Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(retry.TotalSeconds)).ToString(CultureInfo.InvariantCulture);

        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var key = subject ?? "ip:" + http.Connection.RemoteIpAddress;
        var now = time.GetUtcNow();
        if (_audited.TryGetValue(key, out var last) && now - last < AuditEvery) {
            return;
        }
        _audited[key] = now;
        foreach (var stale in _audited.Where(p => now - p.Value > AuditEvery).Select(p => p.Key).ToList()) {
            _audited.TryRemove(stale, out _);
        }
        await http.RequestServices.GetRequiredService<IAuditWriter>().WriteAsync(new AuditEvent {
            Action = "mcp.rate_limited",
            Outcome = AuditOutcome.Denied,
            Actor = subject,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            ClientId = http.User.FindFirst(NetiClaims.ClientId)?.Value,
            Reason = $"over {options.Value.RequestsPerMinute} requests a minute; further refusals in the next minute aren't recorded",
        }, cancellationToken).ConfigureAwait(false);
    }
}
