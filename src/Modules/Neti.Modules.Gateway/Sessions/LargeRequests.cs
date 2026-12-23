using System.Buffers;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Web;

namespace Neti.Modules.Gateway;

/// <summary>
/// Limits request size, and how much large-request data this node handles at once: handling a request takes many times
/// its size in memory. Large requests over the budget wait, and one person can use half of it.
/// </summary>
internal sealed class LargeRequests : IAsyncDisposable {
    private const int Unit = 1024;
    private const int SmallBytes = 256 * Unit;
    private const int BudgetInMaxRequests = 4;
    private const int WaitingInMaxRequests = 25;
    private readonly int _maxBytes;
    private readonly PartitionedRateLimiter<HttpContext> _budget;

    public LargeRequests(IOptions<GatewayOptions> options) {
        _maxBytes = options.Value.MaxRequestBytes;
        var max = Units(_maxBytes);
        _budget = PartitionedRateLimiter.CreateChained(
            PartitionedRateLimiter.Create<HttpContext, string>(http => RateLimitPartition.GetConcurrencyLimiter(RateLimitKeys.For(http), _ => Budget(max, BudgetInMaxRequests / 2))),
            PartitionedRateLimiter.Create<HttpContext, string>(_ => RateLimitPartition.GetConcurrencyLimiter("node", _ => Budget(max, BudgetInMaxRequests))));
    }

    public int MaxBytes => _maxBytes;

    public async Task InvokeAsync(HttpContext http, RequestDelegate next) {
        var size = http.Request.ContentLength ?? await UndeclaredSizeAsync(http).ConfigureAwait(false);
        if (size > _maxBytes) {
            await RefuseAsync(http, StatusCodes.Status413PayloadTooLarge, $"Neti accepts MCP requests of up to {_maxBytes / 1024} KB. Send less at a time.").ConfigureAwait(false);
            return;
        }
        if (size <= SmallBytes) {
            await next(http).ConfigureAwait(false);
            return;
        }
        using var lease = await _budget.AcquireAsync(http, Units(size), http.RequestAborted).ConfigureAwait(false);
        if (!lease.IsAcquired) {
            http.Response.Headers.RetryAfter = "10";
            await RefuseAsync(http, StatusCodes.Status503ServiceUnavailable, "Neti is busy with other large requests. Try again shortly.").ConfigureAwait(false);
            return;
        }
        await next(http).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => _budget.DisposeAsync();

    /// <summary>Reads just enough of a body sent without a length to tell a small request from one that counts as full size.</summary>
    private async Task<long> UndeclaredSizeAsync(HttpContext http) {
        if (!HttpMethods.IsPost(http.Request.Method)) {
            return 0;
        }
        http.Request.EnableBuffering(SmallBytes);
        var buffer = ArrayPool<byte>.Shared.Rent(SmallBytes + 1);
        try {
            var read = await http.Request.Body.ReadAtLeastAsync(buffer.AsMemory(0, SmallBytes + 1), SmallBytes + 1, throwOnEndOfStream: false, http.RequestAborted)
                .ConfigureAwait(false);
            http.Request.Body.Position = 0;
            return read > SmallBytes ? _maxBytes : read;
        } finally {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static ConcurrencyLimiterOptions Budget(int max, int requests) => new() {
        PermitLimit = max * requests, QueueLimit = max * WaitingInMaxRequests, QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
    };

    private static int Units(long bytes) => (int)((bytes + Unit - 1) / Unit);

    private static Task RefuseAsync(HttpContext http, int status, string detail) => Results.Problem(detail, statusCode: status).ExecuteAsync(http);
}
