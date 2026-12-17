using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Modules;
using Neti.Persistence;

namespace Neti.Modules.PromptSecurity;

/// <summary>
/// Scans gateway traffic for prompt injection: tool arguments, tool results and tool descriptions. The policy lives in
/// memory on every node; detections are written to Postgres in the background.
/// </summary>
public sealed class PromptSecurityModule : INetiModule {
    /// <inheritdoc />
    public string Name => "promptsecurity";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddOptions<PromptSecurityOptions>()
            .Bind(configuration.GetSection(PromptSecurityOptions.Section))
            .Validate(o => o.DetectionRetention > TimeSpan.Zero && o.PolicyRefreshInterval > TimeSpan.Zero
                && o.QueueCapacity is >= 100 and <= 1_000_000 && o.ExcerptRadius is >= 0 and <= 1000,
                $"{PromptSecurityOptions.Section}: durations must be positive, QueueCapacity 100-1000000, ExcerptRadius 0-1000")
            .ValidateOnStart();
        services.AddModuleDbContext<PromptSecurityDbContext>(configuration, PromptSecurityDbContext.Schema);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<RegistryServers>();
        services.AddSingleton(sp => new PromptSecurityStore(sp.GetRequiredService<IDbContextFactory<PromptSecurityDbContext>>()));
        services.AddSingleton(sp => new PolicyCache(
            sp.GetRequiredService<PromptSecurityStore>(), sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<IOptions<PromptSecurityOptions>>()));
        services.AddSingleton<ScanStats>();
        services.AddSingleton<DetectionQueue>();
        services.AddSingleton<IPromptScanner, PromptScanner>();
        services.AddSingleton<IPromptSecurityQueries, PromptSecurityQueries>();
        services.AddHostedService<DetectionWriter>();
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
    }
}
