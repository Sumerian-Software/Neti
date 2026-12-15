using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Modules;
using Neti.Modules.Audit.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Audit;

/// <summary>
/// Audit trail: every module writes through <see cref="IAuditWriter"/>; events are kept in Postgres and shipped from
/// there to the configured exporters (syslog, file, stdout).
/// </summary>
public sealed class AuditModule : INetiModule {
    /// <inheritdoc />
    public string Name => "audit";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddOptions<AuditOptions>()
            .Bind(configuration.GetSection(AuditOptions.Section))
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<AuditOptions>, AuditOptionsValidator>();

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<AuditMetrics>();
        services.AddSingleton<AuditQueue>();
        services.AddSingleton<IAuditWriter>(sp => sp.GetRequiredService<AuditQueue>());
        services.AddModuleDbContext<AuditDbContext>(configuration, AuditDbContext.Schema);
        services.TryAddSingleton<IAuditSink, PostgresAuditSink>();
        services.AddSingleton<IAuditLog, PostgresAuditLog>();
        services.AddHostedService<AuditPump>();

        var connectionString = ModuleDatabases.ConnectionString(configuration);
        services.AddSingleton(_ => new AuditExportDatabase(connectionString));
        services.AddSingleton<IAuditExportStatus, AuditExportStatus>();
        var exports = configuration.GetSection(AuditOptions.Section).Get<AuditOptions>()?.Exports ?? [];
        foreach (var export in exports.Where(e => e.Enabled)) {
            services.AddSingleton<IHostedService>(sp => new AuditExportWorker(
                export,
                () => CreateExporter(export, sp.GetRequiredService<TimeProvider>()),
                sp.GetRequiredService<AuditExportDatabase>(),
                sp.GetRequiredService<AuditMetrics>(),
                sp.GetRequiredService<ILogger<AuditExportWorker>>()));
        }
    }

    private static IAuditExporter CreateExporter(AuditExportOptions export, TimeProvider time) => export.Type switch {
        ExportTypes.Syslog => new SyslogExporter(export.Syslog),
        ExportTypes.File => new FileExporter(export.File, time),
        _ => new StdoutExporter(export.Stdout),
    };

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
    }
}
