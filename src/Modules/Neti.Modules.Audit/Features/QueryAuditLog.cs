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
            var size = await db.Database.SqlQuery<StorageRow>($"""
                SELECT GREATEST(c.reltuples, 0)::bigint AS "Rows", pg_total_relation_size(c.oid) AS "Bytes"
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'audit' AND c.relname = 'events'
                """).SingleAsync(cancellationToken).ConfigureAwait(false);
            var oldest = await db.Events.OrderBy(e => e.Id).Select(e => (DateTimeOffset?)e.OccurredAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            return new AuditStorage(size.Rows, size.Bytes, oldest, options.Value.RetentionDays);
        }
    }

    private sealed record StorageRow(long Rows, long Bytes);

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
            events = events.Where(e => EF.Functions.ILike(e.Target!, target, "\\") || EF.Functions.ILike(e.ClientId!, target, "\\"));
        }
        if (query.Outcome is { } outcome) {
            var value = outcome.ToString();
            events = events.Where(e => e.Outcome == value);
        }
        if (query.From is { } from) {
            events = events.Where(e => e.OccurredAt >= from);
        }
        if (query.To is { } to) {
            events = events.Where(e => e.OccurredAt < to);
        }
        return events;
    }

    private static AuditEntry ToEntry(AuditRecord r) => new(
        r.Id, r.OccurredAt, r.Action, Enum.TryParse<AuditOutcome>(r.Outcome, out var o) ? o : AuditOutcome.Failure,
        r.Actor, r.ActorName, r.ClientId, r.Target, r.Reason, r.DurationMs, r.TraceId);

    private static string Escape(string value) =>
        value.Trim().Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal);
}
