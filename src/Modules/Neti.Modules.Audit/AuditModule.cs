using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using Neti.Persistence;

namespace Neti.Modules.Audit;

/// <summary>
/// Audit trail: every module writes through <see cref="IAuditWriter"/>; events are kept in Postgres and shipped from
/// there to the configured exporters (OTLP, file, stdout) and to webhook or OTLP destinations added in the admin UI.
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
        services.AddModuleDbContext<AuditDbContext>(configuration, AuditDbContext.Schema);
        services.TryAddSingleton<IAuditSink, PostgresAuditSink>();
        services.AddSingleton(sp => new AuditBatchWriter(sp.GetRequiredService<IAuditSink>(), sp.GetRequiredService<AuditMetrics>()));
        services.AddSingleton<IAuditLog, PostgresAuditLog>();

        var memory = NetiStorage.IsMemory(configuration);
        if (memory) {
            services.AddSingleton<IAuditExportStatus, NoAuditExports>();
        } else {
            var connectionString = ModuleDatabases.ConnectionString(configuration);
            services.AddSingleton(_ => new AuditExportDatabase(connectionString));
            services.AddSingleton<IAuditExportStatus, AuditExportStatus>();
            services.AddHostedService<AuditRetention>();
        }
        services.AddSingleton<IAuditDestinations, AuditDestinations>();
        services.AddSingleton(sp => new AuditDestinationStore(
            sp.GetRequiredService<IDbContextFactory<AuditDbContext>>(), sp.GetRequiredService<ISecretProtector>(), sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(sp => new AuditDestinationSupervisor(
            sp.GetRequiredService<IDbContextFactory<AuditDbContext>>(), sp.GetService<AuditExportDatabase>(),
            sp.GetRequiredService<AuditMetrics>(), sp.GetRequiredService<ISecretProtector>(), sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ILogger<AuditExportWorker>>(), sp.GetRequiredService<ILogger<AuditDestinationSupervisor>>()));
        services.AddHostedService(sp => sp.GetRequiredService<AuditDestinationSupervisor>());
        var exports = memory ? [] : configuration.GetSection(AuditOptions.Section).Get<AuditOptions>()?.Exports ?? [];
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
        ExportTypes.Otlp => new OtlpExporter(export.Otlp),
        ExportTypes.File => new FileExporter(export.File, time),
        _ => new StdoutExporter(export.Stdout),
    };

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        AuditDownload.Map(endpoints);
    }
}
