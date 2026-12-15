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

/// <summary>Development only: migrates at startup, before the server takes requests.</summary>
public sealed class MigrateOnStartup(IServiceProvider services, IHostEnvironment environment) : IHostedService {
    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken) =>
        environment.IsDevelopment() ? ModuleMigrations.ApplyAsync(services, cancellationToken) : Task.CompletedTask;

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
