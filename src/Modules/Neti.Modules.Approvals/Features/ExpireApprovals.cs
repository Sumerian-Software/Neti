using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>Every minute, expires requests nobody decided and approvals nobody used in time, and wakes calls waiting on them.</summary>
internal sealed partial class ExpireApprovals(ApprovalsStore store, Wolverine.Runtime.IWolverineRuntime runtime, ILogger<ExpireApprovals> logger) : BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do {
            try {
                var now = store.Time.GetUtcNow();
                var db = await store.OpenAsync(stoppingToken).ConfigureAwait(false);
                await using (db.ConfigureAwait(false)) {
                    var expired = await db.Approvals.Where(a => (a.State == ApprovalState.Pending || a.State == ApprovalState.Approved) && a.ExpiresAt <= now)
                        .Select(a => a.Id).Take(500).ToListAsync(stoppingToken).ConfigureAwait(false);
                    if (expired.Count > 0) {
                        await db.Approvals.Where(a => expired.Contains(a.Id) && (a.State == ApprovalState.Pending || a.State == ApprovalState.Approved))
                            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Expired), stoppingToken).ConfigureAwait(false);
                        await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new Neti.Abstractions.Audit.AuditRecorded(new Neti.Abstractions.Audit.AuditEvent {
                            Action = "approval.expired",
                            Outcome = Neti.Abstractions.Audit.AuditOutcome.Success,
                            Reason = $"{expired.Count} {(expired.Count == 1 ? "request" : "requests")}: {string.Join(", ", expired.Take(20))}{(expired.Count > 20 ? ", …" : "")}",
                        })).ConfigureAwait(false);
                        foreach (var id in expired) {
                            await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new ApprovalDecided(id, ApprovalState.Expired)).ConfigureAwait(false);
                        }
                        await new Wolverine.Runtime.MessageBus(runtime).PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
                    }
                }
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                LogExpiryFailed(logger, ex);
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not expire approval requests; retrying in a minute")]
    private static partial void LogExpiryFailed(ILogger logger, Exception ex);
}
