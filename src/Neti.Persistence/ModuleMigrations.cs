using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Neti.Persistence;

/// <summary>Applies every module's pending migrations, in registration order.</summary>
public static partial class ModuleMigrations {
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
                    await CreateMemoryTablesAsync(db, cancellationToken).ConfigureAwait(false);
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

    // Every context maps Wolverine's envelope tables, which Wolverine creates itself, and SQLite has no migrations here.
    private static async Task CreateMemoryTablesAsync(DbContext db, CancellationToken cancellationToken) {
        foreach (var statement in db.Database.GenerateCreateScript().Split(";" + Environment.NewLine, StringSplitOptions.RemoveEmptyEntries)) {
            var sql = statement.Trim();
            if (sql.Length == 0 || sql.Contains("wolverine_", StringComparison.Ordinal)) {
                continue;
            }
            sql = sql.Replace("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", StringComparison.Ordinal)
                .Replace("CREATE UNIQUE INDEX ", "CREATE UNIQUE INDEX IF NOT EXISTS ", StringComparison.Ordinal)
                .Replace("CREATE INDEX ", "CREATE INDEX IF NOT EXISTS ", StringComparison.Ordinal);
#pragma warning disable EF1002
            await db.Database.ExecuteSqlRawAsync(sql, cancellationToken).ConfigureAwait(false);
#pragma warning restore EF1002
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Applying {Count} migration(s) to {Context}")]
    private static partial void LogMigrating(ILogger logger, string context, int count);
}

/// <summary>Migrates at startup in Development, and creates memory mode's tables, before the server takes requests.</summary>
public sealed class MigrateOnStartup(IServiceProvider services, IHostEnvironment environment) : IHostedService {
    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken) =>
        environment.IsDevelopment() || NetiStorage.IsMemory(services.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>())
            ? ModuleMigrations.ApplyAsync(services, cancellationToken)
            : Task.CompletedTask;

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
