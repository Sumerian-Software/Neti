using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Neti.Abstractions.Modules;

/// <summary>
/// A module of the monolith. Modules depend only on Neti.Abstractions, never on each other.
/// </summary>
public interface INetiModule {
    /// <summary>Short, stable module name used in logs and diagnostics.</summary>
    string Name { get; }

    /// <summary>Registers the module's services.</summary>
    void AddServices(IServiceCollection services, IConfiguration configuration);

    /// <summary>Maps the module's HTTP endpoints.</summary>
    void MapEndpoints(IEndpointRouteBuilder endpoints);
}
