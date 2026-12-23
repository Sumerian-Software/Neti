using Neti.Abstractions.Audit;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Neti.Persistence;

/// <summary>Every module DbContext, in registration order: what <see cref="ModuleMigrations"/> migrates.</summary>
public sealed class ModuleDbContexts {
    internal List<Type> Types { get; } = [];

    /// <summary>The registered DbContext types.</summary>
    public IReadOnlyList<Type> All => Types;
}

/// <summary>
/// Each module owns a DbContext and a Postgres schema. Schemas change only through EF Core migrations kept in the
/// module's assembly, with the history table in the module's own schema.
/// </summary>
public static class ModuleDatabases {
    /// <summary>Name of each module's migrations history table.</summary>
    public const string HistoryTable = "__ef_migrations_history";

    /// <summary>Connection string name for the database.</summary>
    public const string ConnectionStringName = "Postgres";

    private const int PoolSize = 20;

    private static readonly string[] PoolSizeKeys = ["Maximum Pool Size", "Max Pool Size", "MaxPoolSize"];

    /// <summary>
    /// The Postgres connection string; startup fails without one. Unless it sets a pool size, each pool is kept small:
    /// the modules and the message store have one each, and Postgres allows 100 connections by default.
    /// </summary>
    public static string ConnectionString(IConfiguration configuration) =>
        configuration.GetConnectionString(ConnectionStringName) is { Length: > 0 } value
            ? WithPoolSize(value)
            : throw new InvalidOperationException($"ConnectionStrings:{ConnectionStringName} is required.");

    private static string WithPoolSize(string value) {
        var given = new System.Data.Common.DbConnectionStringBuilder { ConnectionString = value };
        return PoolSizeKeys.Any(given.ContainsKey) ? value : new Npgsql.NpgsqlConnectionStringBuilder(value) { MaxPoolSize = PoolSize }.ConnectionString;
    }

    /// <summary>Registers a pooled DbContext factory for a module, bound to its schema.</summary>
    public static IServiceCollection AddModuleDbContext<TContext>(
        this IServiceCollection services, IConfiguration configuration, string schema)
        where TContext : DbContext {
        var memory = NetiStorage.IsMemory(configuration);
        var connectionString = memory ? NetiStorage.MemoryConnectionString : ConnectionString(configuration);
        services.AddPooledDbContextFactory<TContext>(options => {
            if (memory) {
                options.UseSqlite(connectionString);
                ((Microsoft.EntityFrameworkCore.Infrastructure.IDbContextOptionsBuilderInfrastructure)options).AddOrUpdateExtension(new MemoryModelExtension());
            } else {
                Configure(options, connectionString, schema);
            }
        });
        services.AddScoped(sp => {
            var db = sp.GetRequiredService<IDbContextFactory<TContext>>().CreateDbContext();
            sp.GetService<AuditScope>()?.OnRefused(db.ChangeTracker.Clear);
            return db;
        });

        if (services.FirstOrDefault(d => d.ServiceType == typeof(ModuleDbContexts))?.ImplementationInstance
            is not ModuleDbContexts contexts) {
            contexts = new ModuleDbContexts();
            services.AddSingleton(contexts);
            if (!memory) {
                services.AddHealthChecks().AddCheck("postgres", new PostgresHealthCheck(connectionString), timeout: TimeSpan.FromSeconds(3));
            }
        }
        if (!contexts.Types.Contains(typeof(TContext))) {
            contexts.Types.Add(typeof(TContext));
        }
        return services;
    }

    /// <summary>The options a module context uses at runtime and at design time.</summary>
    public static DbContextOptionsBuilder Configure(DbContextOptionsBuilder options, string connectionString, string schema) =>
        options.UseNpgsql(connectionString, npgsql => npgsql.MigrationsHistoryTable(HistoryTable, schema));
}
