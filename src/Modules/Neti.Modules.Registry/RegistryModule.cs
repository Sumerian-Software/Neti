using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Neti.Abstractions.Modules;
using Neti.Modules.Registry.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Registry;

/// <summary>What the gateway fronts: MCP servers now, namespaces and endpoints next. Stored in Postgres.</summary>
public sealed class RegistryModule : INetiModule {
    /// <inheritdoc />
    public string Name => "registry";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddModuleDbContext<RegistryDbContext>(configuration, RegistryDbContext.Schema);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IMcpServerDirectory, McpServerDirectory>();
        services.AddSingleton<IMcpServerSecrets, McpServerSecrets>();
        services.AddSingleton(sp => new RegistryStore(sp.GetRequiredService<Microsoft.EntityFrameworkCore.IDbContextFactory<RegistryDbContext>>()));
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
    }
}
