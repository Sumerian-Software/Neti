using Microsoft.Extensions.Diagnostics.HealthChecks;
using Npgsql;

namespace Neti.Persistence;

internal sealed class PostgresHealthCheck(string connectionString) : IHealthCheck {
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) {
        try {
            var connection = new NpgsqlConnection(connectionString);
            await using (connection.ConfigureAwait(false)) {
                await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            }
            return HealthCheckResult.Healthy();
        } catch (Exception ex) when (ex is NpgsqlException or TimeoutException) {
            return HealthCheckResult.Unhealthy("postgres unreachable", ex);
        }
    }
}
