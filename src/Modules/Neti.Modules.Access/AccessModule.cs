using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Neti.Abstractions.Modules;
using Neti.Modules.Access.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Access;

/// <summary>Who may use what: people who signed in, access groups, which groups may use each server, and which tools are offered.</summary>
public sealed class AccessModule : INetiModule {
    /// <inheritdoc />
    public string Name => "access";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddModuleDbContext<AccessDbContext>(configuration, AccessDbContext.Schema);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(sp => new AccessStore(sp.GetRequiredService<IDbContextFactory<AccessDbContext>>(), sp.GetRequiredService<TimeProvider>()));
        var owners = configuration.GetSection(OwnerOptions.Section).Get<OwnerOptions>() ?? new OwnerOptions();
        services.AddSingleton(sp => new AccessPolicy(sp.GetRequiredService<IDbContextFactory<AccessDbContext>>(), sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<AccessPolicy>>(), owners));
        services.AddSingleton<IPermissions>(sp => sp.GetRequiredService<AccessPolicy>());
        services.AddSingleton<IOwnership>(sp => new Ownership(
            sp.GetRequiredService<IDbContextFactory<AccessDbContext>>(), sp.GetRequiredService<AccessPolicy>(), sp.GetRequiredService<TimeProvider>()));
        services.AddHostedService(sp => new SetupCodeIssuer(
            sp.GetRequiredService<IDbContextFactory<AccessDbContext>>(), sp.GetRequiredService<AccessPolicy>(), configuration,
            sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<SetupCodeIssuer>>()));
        services.AddSingleton<IAccessPolicy>(sp => sp.GetRequiredService<AccessPolicy>());
        services.AddSingleton<IAccessDirectory>(sp => new AccessDirectory(
            sp.GetRequiredService<IDbContextFactory<AccessDbContext>>(), sp.GetRequiredService<AccessPolicy>()));
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
    }
}
