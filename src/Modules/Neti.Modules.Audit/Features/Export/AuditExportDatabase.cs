using Npgsql;
using NpgsqlTypes;

namespace Neti.Modules.Audit;

internal readonly record struct ExportPosition(ulong TxId, long EventId);

/// <summary>
/// The export cursor, in SQL. Events are read in commit order: by the inserting transaction's id, and only below the
/// oldest transaction still running, so an event committed late by a slower node is never skipped.
/// </summary>
internal sealed class AuditExportDatabase : IAsyncDisposable {
    private const string Columns =
        "id, occurred_at, action, outcome, actor, actor_name, client_id, target, reason, duration_ms, trace_id, tx_id, client_ip";

    // Leaders hold a session-level advisory lock, which a pooled connection would keep after being "closed".
    private readonly NpgsqlDataSource _leaderConnections;

    public AuditExportDatabase(string connectionString) {
        var builder = new NpgsqlConnectionStringBuilder(connectionString) { Pooling = false, KeepAlive = 30 };
        _leaderConnections = NpgsqlDataSource.Create(builder.ConnectionString);
        Shared = NpgsqlDataSource.Create(connectionString);
    }

    public NpgsqlDataSource Shared { get; }

    public ValueTask<NpgsqlConnection> OpenLeaderConnectionAsync(CancellationToken ct) => _leaderConnections.OpenConnectionAsync(ct);

    public static async Task<bool> TryBecomeLeaderAsync(NpgsqlConnection connection, string exporter, CancellationToken ct) {
        var command = new NpgsqlCommand(
            "SELECT pg_try_advisory_lock(hashtextextended('neti.audit.export:' || @name, 0))", connection);
        await using (command.ConfigureAwait(false)) {
            command.Parameters.AddWithValue("name", exporter);
            return (bool)(await command.ExecuteScalarAsync(ct).ConfigureAwait(false))!;
        }
    }

    /// <summary>The saved position, created at the start of time or at "now" for a new exporter.</summary>
    public static async Task<ExportPosition> ClaimAsync(
        NpgsqlConnection connection, string exporter, bool fromStart, string node, string destination, CancellationToken ct) {
        var command = new NpgsqlCommand("""
            INSERT INTO audit.export_checkpoints (exporter, tx_id, event_id, node, node_since, destination)
            VALUES (@name, CASE WHEN @fromStart THEN '0'::xid8 ELSE pg_snapshot_xmin(pg_current_snapshot()) END, 0, @node, now(), @destination)
            ON CONFLICT (exporter) DO UPDATE SET node = @node, node_since = now(), destination = @destination
            RETURNING tx_id, event_id
            """, connection);
        command.Parameters.AddWithValue("name", exporter);
        command.Parameters.AddWithValue("fromStart", fromStart);
        command.Parameters.AddWithValue("node", node);
        command.Parameters.AddWithValue("destination", destination);
        await using (command.ConfigureAwait(false)) {
            var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await using (reader.ConfigureAwait(false)) {
                await reader.ReadAsync(ct).ConfigureAwait(false);
                return new ExportPosition(
                    await reader.GetFieldValueAsync<ulong>(0, ct).ConfigureAwait(false),
                    await reader.GetFieldValueAsync<long>(1, ct).ConfigureAwait(false));
            }
        }
    }

    public static async Task<List<(ExportedAuditEvent Event, ExportPosition Position)>> ReadAfterAsync(
        NpgsqlConnection connection, ExportPosition after, int limit, CancellationToken ct) {
        var command = new NpgsqlCommand($"""
            SELECT {Columns} FROM audit.events
            WHERE (tx_id, id) > (@tx, @id) AND tx_id < pg_snapshot_xmin(pg_current_snapshot())
            ORDER BY tx_id, id
            LIMIT @limit
            """, connection);
        command.Parameters.Add(new NpgsqlParameter("tx", NpgsqlDbType.Xid8) { Value = after.TxId });
        command.Parameters.AddWithValue("id", after.EventId);
        command.Parameters.AddWithValue("limit", limit);
        var batch = new List<(ExportedAuditEvent, ExportPosition)>(limit);
        await using (command.ConfigureAwait(false)) {
            var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await using (reader.ConfigureAwait(false)) {
                while (await reader.ReadAsync(ct).ConfigureAwait(false)) {
                    var e = new ExportedAuditEvent(
                        ExportedAuditEvent.Type,
                        await reader.GetFieldValueAsync<long>(0, ct).ConfigureAwait(false),
                        await reader.GetFieldValueAsync<DateTimeOffset>(1, ct).ConfigureAwait(false),
                        await reader.GetFieldValueAsync<string>(2, ct).ConfigureAwait(false),
                        await reader.GetFieldValueAsync<string>(3, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 4, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 5, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 6, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 7, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 8, ct).ConfigureAwait(false),
                        await reader.IsDBNullAsync(9, ct).ConfigureAwait(false)
                            ? null
                            : await reader.GetFieldValueAsync<double>(9, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 10, ct).ConfigureAwait(false),
                        await OrNullAsync<string>(reader, 12, ct).ConfigureAwait(false));
                    batch.Add((e, new ExportPosition(await reader.GetFieldValueAsync<ulong>(11, ct).ConfigureAwait(false), e.Id)));
                }
            }
        }
        return batch;
    }

    /// <summary>Moves the checkpoint past a delivered batch; a warning is kept as the last error without counting as a failure.</summary>
    public static async Task AdvanceAsync(
        NpgsqlConnection connection, string exporter, ExportPosition to, int count, string? warning, CancellationToken ct) {
        var command = new NpgsqlCommand("""
            UPDATE audit.export_checkpoints
            SET tx_id = @tx, event_id = @id, exported = exported + @count, last_success_at = now(), consecutive_failures = 0,
                last_error = COALESCE(@warning, last_error), last_error_at = CASE WHEN @warning IS NULL THEN last_error_at ELSE now() END
            WHERE exporter = @name
            """, connection);
        command.Parameters.Add(new NpgsqlParameter("warning", NpgsqlDbType.Varchar) { Value = (object?)Truncate(warning) ?? DBNull.Value });
        command.Parameters.Add(new NpgsqlParameter("tx", NpgsqlDbType.Xid8) { Value = to.TxId });
        command.Parameters.AddWithValue("id", to.EventId);
        command.Parameters.AddWithValue("count", (long)count);
        command.Parameters.AddWithValue("name", exporter);
        await using (command.ConfigureAwait(false)) {
            await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    public static async Task RecordFailureAsync(NpgsqlConnection connection, string exporter, string error, CancellationToken ct) {
        var command = new NpgsqlCommand("""
            UPDATE audit.export_checkpoints
            SET last_error = @error, last_error_at = now(), consecutive_failures = consecutive_failures + 1
            WHERE exporter = @name
            """, connection);
        command.Parameters.AddWithValue("error", Truncate(error)!);
        command.Parameters.AddWithValue("name", exporter);
        await using (command.ConfigureAwait(false)) {
            await command.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    private static string? Truncate(string? value) => value is { Length: > 500 } ? value[..500] : value;

    public async ValueTask DisposeAsync() {
        await _leaderConnections.DisposeAsync().ConfigureAwait(false);
        await Shared.DisposeAsync().ConfigureAwait(false);
    }

    internal static async Task<T?> OrNullAsync<T>(NpgsqlDataReader reader, int ordinal, CancellationToken ct) where T : class =>
        await reader.IsDBNullAsync(ordinal, ct).ConfigureAwait(false) ? null : await reader.GetFieldValueAsync<T>(ordinal, ct).ConfigureAwait(false);

    internal static async Task<T?> OrNullValueAsync<T>(NpgsqlDataReader reader, int ordinal, CancellationToken ct) where T : struct =>
        await reader.IsDBNullAsync(ordinal, ct).ConfigureAwait(false) ? null : await reader.GetFieldValueAsync<T>(ordinal, ct).ConfigureAwait(false);
}
