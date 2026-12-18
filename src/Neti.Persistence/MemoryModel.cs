using System.Reflection;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;
using Microsoft.EntityFrameworkCore.Query;
using Microsoft.EntityFrameworkCore.Query.SqlExpressions;
using Microsoft.Extensions.DependencyInjection;

namespace Neti.Persistence;

/// <summary>Marks a context as running on memory mode's SQLite database and adds what Postgres queries need there.</summary>
internal sealed class MemoryModelExtension : IDbContextOptionsExtension {
    private DbContextOptionsExtensionInfo? _info;

    public DbContextOptionsExtensionInfo Info => _info ??= new ExtensionInfo(this);

    public void ApplyServices(IServiceCollection services) => services.AddScoped<IMethodCallTranslatorPlugin, ILikePlugin>();

    public void Validate(IDbContextOptions options) {
    }

    private sealed class ExtensionInfo(IDbContextOptionsExtension extension) : DbContextOptionsExtensionInfo(extension) {
        public override bool IsDatabaseProvider => false;

        public override string LogFragment => "using Neti memory mode ";

        public override int GetServiceProviderHashCode() => 0;

        public override bool ShouldUseSameServiceProvider(DbContextOptionsExtensionInfo other) => other is ExtensionInfo;

        public override void PopulateDebugInfo(IDictionary<string, string> debugInfo) => debugInfo["Neti:MemoryMode"] = "1";
    }
}

/// <summary>SQLite has one namespace for tables and indexes, so each module's are prefixed with its schema.</summary>
internal sealed class MemoryTablesConvention : IModelFinalizingConvention {
    public void ProcessModelFinalizing(IConventionModelBuilder modelBuilder, IConventionContext<IConventionModelBuilder> context) {
        foreach (var entity in modelBuilder.Metadata.GetEntityTypes()) {
            foreach (var property in entity.GetDeclaredProperties().Where(p => p.IsConcurrencyToken && p.ValueGenerated == ValueGenerated.OnAddOrUpdate)) {
                property.SetValueGenerated(ValueGenerated.Never);
            }
            if (entity.GetSchema() is not { } schema || entity.GetTableName() is not { } table) {
                continue;
            }
            entity.SetSchema(null);
            if (schema == ModuleDbContext.MessagingSchema) {
                continue;
            }
            entity.SetTableName($"{schema}_{table}");
            foreach (var index in entity.GetDeclaredIndexes()) {
                if (index.GetDatabaseName() is { } name) {
                    index.SetDatabaseName($"{schema}_{name}");
                }
            }
        }
        modelBuilder.Metadata.SetDefaultSchema(null);
    }
}

/// <summary>Translates Npgsql's case-insensitive ILike to SQLite's LIKE, which ignores ASCII case.</summary>
internal sealed class ILikePlugin(ISqlExpressionFactory sql) : IMethodCallTranslatorPlugin {
    public IEnumerable<IMethodCallTranslator> Translators { get; } = [new ILikeTranslator(sql)];

    private sealed class ILikeTranslator(ISqlExpressionFactory sql) : IMethodCallTranslator {
        public SqlExpression? Translate(SqlExpression? instance, MethodInfo method, IReadOnlyList<SqlExpression> arguments,
            IDiagnosticsLogger<DbLoggerCategory.Query> logger) =>
            method.Name == "ILike" && method.DeclaringType?.Name == "NpgsqlDbFunctionsExtensions"
                ? sql.Like(arguments[1], arguments[2], arguments.Count > 3 ? arguments[3] : null)
                : null;
    }
}

/// <summary>Conventions for memory mode's SQLite database.</summary>
internal static class MemoryConventions {
    public static void Apply(ModelConfigurationBuilder builder) {
        builder.Properties<DateTimeOffset>().HaveConversion<Microsoft.EntityFrameworkCore.Storage.ValueConversion.DateTimeOffsetToBinaryConverter>();
        builder.Conventions.Add(_ => new MemoryTablesConvention());
    }
}
