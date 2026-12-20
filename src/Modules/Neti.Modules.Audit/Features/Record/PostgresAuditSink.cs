using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Audit;

internal sealed class PostgresAuditSink(IDbContextFactory<AuditDbContext> databases) : IAuditSink {
    public async ValueTask WriteBatchAsync(IReadOnlyList<AuditEvent> batch, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.Events.AddRange(batch.Select(e => new AuditRecord {
                OccurredAt = e.OccurredAt,
                Action = Trim(e.Action, 64)!,
                Outcome = e.Outcome.ToString(),
                Actor = Trim(e.Actor, 256),
                ActorName = Trim(e.ActorName, 256),
                ClientId = Trim(e.ClientId, 512),
                Target = Trim(e.Target, 512),
                Reason = Trim(e.Reason, 1024),
                DurationMs = e.Duration?.TotalMilliseconds,
                TraceId = Trim(e.TraceId, 32),
                ClientIp = Trim(e.ClientIp, 64),
            }));
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static string? Trim(string? value, int max) => value is null || value.Length <= max ? value : value[..max];
}
