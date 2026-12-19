using Microsoft.EntityFrameworkCore;

namespace Neti.Modules.Audit;

/// <summary>
/// Export checkpoints and leases. One node at a time holds an exporter's lease and is the only one that may advance its
/// checkpoint; a lease left by a stopped node expires and another node takes over.
/// </summary>
internal sealed class AuditExportStore(IDbContextFactory<AuditDbContext> databases, TimeProvider time) {
    public static readonly TimeSpan Lease = TimeSpan.FromSeconds(30);
    public const string RetentionLease = "lease:retention";

    /// <summary>
    /// Takes or renews the exporter's lease for this node, creating its checkpoint at the start of the log or at its end
    /// (a new exporter that doesn't export existing events). Returns the last exported event id, or null when another
    /// node holds the lease.
    /// </summary>
    public async Task<long?> TryLeadAsync(string exporter, string node, string destination, bool fromStart, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = time.GetUtcNow();
            if (!await db.Checkpoints.AnyAsync(c => c.Exporter == exporter, ct).ConfigureAwait(false)) {
                var start = fromStart ? 0 : await db.Events.MaxAsync(e => (long?)e.Id, ct).ConfigureAwait(false) ?? 0;
                db.Checkpoints.Add(new ExportCheckpointRecord {
                    Exporter = exporter, EventId = start, Node = node, NodeSince = now, Destination = destination, LeaseUntil = now + Lease,
                });
                try {
                    await db.SaveChangesAsync(ct).ConfigureAwait(false);
                    return start;
                } catch (DbUpdateException) {
                    db.ChangeTracker.Clear();
                }
            }
            var until = now + Lease;
            var claimed = await db.Checkpoints
                .Where(c => c.Exporter == exporter && (c.Node == node || c.LeaseUntil == null || c.LeaseUntil < now))
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.NodeSince, c => c.Node == node ? c.NodeSince : now)
                    .SetProperty(c => c.Node, node).SetProperty(c => c.LeaseUntil, until).SetProperty(c => c.Destination, destination), ct)
                .ConfigureAwait(false);
            if (claimed != 1) {
                return null;
            }
            return await db.Checkpoints.Where(c => c.Exporter == exporter).Select(c => c.EventId).SingleAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>Events after the given id, in id order.</summary>
    public async Task<List<ExportedAuditEvent>> ReadAfterAsync(long after, int limit, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var rows = await db.Events.AsNoTracking().Where(e => e.Id > after).OrderBy(e => e.Id).Take(limit).ToListAsync(ct).ConfigureAwait(false);
            return [.. rows.Select(e => new ExportedAuditEvent(ExportedAuditEvent.Type, e.Id, e.OccurredAt, e.Action, e.Outcome, e.Actor, e.ActorName,
                e.ClientId, e.Target, e.Reason, e.DurationMs, e.TraceId, e.ClientIp))];
        }
    }

    /// <summary>Moves the checkpoint past a delivered batch while this node still holds the lease; false when it lost it.</summary>
    public async Task<bool> AdvanceAsync(string exporter, string node, long to, int count, string? warning, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = time.GetUtcNow();
            var until = now + Lease;
            var message = Truncate(warning);
            var updated = warning is null
                ? await db.Checkpoints.Where(c => c.Exporter == exporter && c.Node == node)
                    .ExecuteUpdateAsync(u => u.SetProperty(c => c.EventId, to).SetProperty(c => c.Exported, c => c.Exported + count)
                        .SetProperty(c => c.LastSuccessAt, now).SetProperty(c => c.ConsecutiveFailures, 0).SetProperty(c => c.LeaseUntil, until), ct)
                    .ConfigureAwait(false)
                : await db.Checkpoints.Where(c => c.Exporter == exporter && c.Node == node)
                    .ExecuteUpdateAsync(u => u.SetProperty(c => c.EventId, to).SetProperty(c => c.Exported, c => c.Exported + count)
                        .SetProperty(c => c.LastSuccessAt, now).SetProperty(c => c.ConsecutiveFailures, 0).SetProperty(c => c.LeaseUntil, until)
                        .SetProperty(c => c.LastError, message).SetProperty(c => c.LastErrorAt, now), ct)
                    .ConfigureAwait(false);
            return updated == 1;
        }
    }

    /// <summary>Renews the lease while waiting for events; false when another node took it.</summary>
    public async Task<bool> RenewAsync(string exporter, string node, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var until = time.GetUtcNow() + Lease;
            return await db.Checkpoints.Where(c => c.Exporter == exporter && c.Node == node)
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.LeaseUntil, until), ct).ConfigureAwait(false) == 1;
        }
    }

    public async Task RecordFailureAsync(string exporter, string node, string error, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var now = time.GetUtcNow();
            var message = Truncate(error);
            await db.Checkpoints.Where(c => c.Exporter == exporter && c.Node == node)
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.LastError, message).SetProperty(c => c.LastErrorAt, now)
                    .SetProperty(c => c.ConsecutiveFailures, c => c.ConsecutiveFailures + 1), ct)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Gives the lease up when this node stops, so another node can take over at once.</summary>
    public async Task ReleaseAsync(string exporter, string node, CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.Checkpoints.Where(c => c.Exporter == exporter && c.Node == node)
                .ExecuteUpdateAsync(u => u.SetProperty(c => c.LeaseUntil, (DateTimeOffset?)null), ct).ConfigureAwait(false);
        }
    }

    private static string? Truncate(string? value) => value is { Length: > 500 } ? value[..500] : value;
}
