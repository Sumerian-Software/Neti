using Neti.Persistence;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal sealed class PostgresAuditLog(IDbContextFactory<AuditDbContext> databases, IOptions<AuditOptions> options) : IAuditLog {
    private const int MaxPage = 200;

    public async ValueTask<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var events = Filter(db.Events.AsNoTracking(), query);

            var total = await events.CountAsync(cancellationToken).ConfigureAwait(false);
            var page = await events
                .OrderByDescending(e => e.OccurredAt).ThenByDescending(e => e.Id)
                .Skip(Math.Max(0, query.Skip))
                .Take(Math.Clamp(query.Take, 1, MaxPage))
                .ToListAsync(cancellationToken).ConfigureAwait(false);
            return new AuditPage(page.Select(ToEntry).ToList(), total);
        }
    }

    public async IAsyncEnumerable<AuditEntry> StreamAsync(AuditQuery query, [EnumeratorCancellation] CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var events = Filter(db.Events.AsNoTracking(), query).OrderBy(e => e.OccurredAt).ThenBy(e => e.Id).AsAsyncEnumerable();
            await foreach (var record in events.WithCancellation(cancellationToken).ConfigureAwait(false)) {
                yield return ToEntry(record);
            }
        }
    }

    public async ValueTask<AuditStorage> StorageAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var bytes = NetiStorage.IsMemory(db)
                ? await db.Database.SqlQuery<long>($"SELECT page_count * page_size AS \"Value\" FROM pragma_page_count(), pragma_page_size()")
                    .SingleAsync(cancellationToken).ConfigureAwait(false)
                : await db.Database.SqlQuery<long>($"SELECT pg_total_relation_size('audit.events') AS \"Value\"")
                    .SingleAsync(cancellationToken).ConfigureAwait(false);
            var count = await db.Events.LongCountAsync(cancellationToken).ConfigureAwait(false);
            var oldest = await db.Events.OrderBy(e => e.Id).Select(e => (DateTimeOffset?)e.OccurredAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return new AuditStorage(count, bytes, oldest, options.Value.RetentionDays);
        }
    }

    private static IQueryable<AuditRecord> Filter(IQueryable<AuditRecord> events, AuditQuery query) {
        if (!string.IsNullOrWhiteSpace(query.Action)) {
            events = events.Where(e => EF.Functions.ILike(e.Action, $"%{Escape(query.Action)}%", "\\"));
        }
        if (!string.IsNullOrWhiteSpace(query.Actor)) {
            var actor = $"%{Escape(query.Actor)}%";
            events = events.Where(e => EF.Functions.ILike(e.Actor!, actor, "\\") || EF.Functions.ILike(e.ActorName!, actor, "\\"));
        }
        if (!string.IsNullOrWhiteSpace(query.Target)) {
            var target = $"%{Escape(query.Target)}%";
            events = events.Where(e => EF.Functions.ILike(e.Target!, target, "\\") || EF.Functions.ILike(e.ClientId!, target, "\\")
                || EF.Functions.ILike(e.Reason!, target, "\\") || EF.Functions.ILike(e.ClientIp!, target, "\\"));
        }
        if (query.Outcome is { } outcome) {
            var value = outcome.ToString();
            events = events.Where(e => e.Outcome == value);
        }
        if (query.ExcludeReasons is { Count: > 0 } excluded) {
            var reasons = excluded.ToList();
            events = events.Where(e => e.Reason == null || !reasons.Contains(e.Reason));
        }
        if (query.From?.ToUniversalTime() is { } from) {
            events = events.Where(e => e.OccurredAt >= from);
        }
        if (query.To?.ToUniversalTime() is { } to) {
            events = events.Where(e => e.OccurredAt < to);
        }
        return events;
    }

    private static AuditEntry ToEntry(AuditRecord r) => new(
        r.Id, r.OccurredAt, r.Action, Enum.TryParse<AuditOutcome>(r.Outcome, out var o) ? o : AuditOutcome.Failure,
        r.Actor, r.ActorName, r.ClientId, r.Target, r.Reason, r.DurationMs, r.TraceId, r.ClientIp);

    private static string Escape(string value) =>
        value.Trim().Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);
}
