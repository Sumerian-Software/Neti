using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Neti.Persistence;

/// <summary>Applies every module's pending migrations, in registration order.</summary>
public static partial class ModuleMigrations {
    /// <summary>
    /// Waits until Postgres answers, so a database that is still starting or briefly unreachable doesn't stop Neti.
    /// Gives up after <c>Neti:Database:StartupTimeout</c> (five minutes by default).
    /// </summary>
    public static async Task WaitForDatabaseAsync(IServiceProvider services, CancellationToken cancellationToken) {
        var configuration = services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>();
        if (NetiStorage.IsMemory(configuration)) {
            return;
        }
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ModuleMigrations));
        var timeout = TimeSpan.TryParse(configuration["Neti:Database:StartupTimeout"], System.Globalization.CultureInfo.InvariantCulture, out var configured)
            ? configured
            : TimeSpan.FromMinutes(5);
        var check = new PostgresHealthCheck(ModuleDatabases.ConnectionString(configuration));
        var started = DateTimeOffset.UtcNow;
        var delay = TimeSpan.FromSeconds(1);
        while (true) {
            var result = await check.CheckHealthAsync(new Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckContext(), cancellationToken).ConfigureAwait(false);
            if (result.Status == Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus.Healthy) {
                return;
            }
            if (DateTimeOffset.UtcNow - started + delay > timeout) {
                throw new InvalidOperationException($"Postgres didn't answer within {timeout}: {result.Description}", result.Exception);
            }
            LogWaiting(logger, delay, result.Description);
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 30));
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Postgres isn't answering yet ({Reason}); retrying in {Delay}")]
    private static partial void LogWaiting(ILogger logger, TimeSpan delay, string? reason);

    /// <summary>Migrates every registered module context.</summary>
    public static async Task ApplyAsync(IServiceProvider services, CancellationToken cancellationToken) {
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ModuleMigrations));
        foreach (var type in services.GetRequiredService<ModuleDbContexts>().All) {
            var factoryType = typeof(IDbContextFactory<>).MakeGenericType(type);
            var factory = services.GetRequiredService(factoryType);
            var create = factoryType.GetMethod(nameof(IDbContextFactory<DbContext>.CreateDbContext))!;
            var db = (DbContext)create.Invoke(factory, null)!;
            await using (db.ConfigureAwait(false)) {
                if (NetiStorage.IsMemory(db)) {
                    await db.GetService<Microsoft.EntityFrameworkCore.Storage.IRelationalDatabaseCreator>().CreateTablesAsync(cancellationToken)
                        .ConfigureAwait(false);
                    continue;
                }
                var pending = (await db.Database.GetPendingMigrationsAsync(cancellationToken).ConfigureAwait(false)).ToList();
                if (pending.Count > 0) {
                    LogMigrating(logger, type.Name, pending.Count);
                    await db.Database.MigrateAsync(cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Applying {Count} migration(s) to {Context}")]
    private static partial void LogMigrating(ILogger logger, string context, int count);
}

/// <summary>
/// Waits for the database at startup, then migrates in Development and creates memory mode's tables, before the server takes requests.
/// </summary>
public sealed class MigrateOnStartup(IServiceProvider services, IHostEnvironment environment) : IHostedService {
    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken) {
        await ModuleMigrations.WaitForDatabaseAsync(services, cancellationToken).ConfigureAwait(false);
        if (environment.IsDevelopment() || NetiStorage.IsMemory(services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>())) {
            await ModuleMigrations.ApplyAsync(services, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
