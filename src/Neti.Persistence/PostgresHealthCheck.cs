using Microsoft.Extensions.Diagnostics.HealthChecks;
using Npgsql;

namespace Neti.Persistence;

internal sealed class PostgresHealthCheck(string connectionString) : IHealthCheck {
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) {
        try {
            var connection = new NpgsqlConnection(connectionString);
            await using (connection.ConfigureAwait(false)) {
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
                var command = new NpgsqlCommand("SELECT 1", connection);
                await using (command.ConfigureAwait(false)) {
                    await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            return HealthCheckResult.Healthy();
        } catch (NpgsqlException) {
            return HealthCheckResult.Unhealthy("postgres unreachable");
        }
    }
}
