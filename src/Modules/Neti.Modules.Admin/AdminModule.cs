using Neti.Modules.Admin.Features.Dashboard;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using MudBlazor;
using MudBlazor.Services;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using Neti.Modules.Admin.Components;

namespace Neti.Modules.Admin;

/// <summary>
/// The admin interface: Blazor Interactive Server with MudBlazor at /admin. Every page and the circuit itself
/// require an administrator. Set Neti:Admin:Enabled=false to leave it out of a deployment (e.g. public gateway nodes).
/// </summary>
public sealed class AdminModule : INetiModule {
    private bool _enabled = true;

    /// <inheritdoc />
    public string Name => "admin";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        _enabled = configuration.GetValue("Neti:Admin:Enabled", true);
        if (!_enabled) {
            return;
        }
        services.AddRazorComponents().AddInteractiveServerComponents();
        services.AddCascadingAuthenticationState();
        services.AddScoped<Microsoft.AspNetCore.Components.Authorization.AuthenticationStateProvider, AdminAuthenticationState>();
        services.AddScoped<FreshSignIn>();
        services.AddScoped<FormDrafts>();
        services.AddScoped<PostureChecks>();
        services.AddScoped<AdminSession>();
        services.AddSingleton<AccessDirectoryClient>();
        services.AddSingleton<PeopleImportClient>();
        services.AddSingleton<GroupNames>();
        services.AddSingleton<DirectoryHealth>();
        services.AddSingleton<PermissionsClient>();
        services.AddSingleton<OwnershipClient>();
        services.AddSingleton<ServerDirectoryClient>();
        services.AddSingleton<AuditLogClient>();
        services.AddSingleton<AuditExportsClient>();
        services.AddSingleton<AuditDestinationsClient>();
        services.AddSingleton<PromptSecurityClient>();
        services.AddSingleton<ApprovalsClient>();
        services.AddSingleton<LiveUpdates>();
        services.AddSingleton<SignInProvidersClient>();
        services.AddSingleton<SignInStoreClient>();
        services.AddMudServices(o => o.SnackbarConfiguration.PositionClass = Defaults.Classes.Position.BottomCenter);
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        if (!_enabled) {
            return;
        }
        endpoints.MapRazorComponents<App>()
            .AddInteractiveServerRenderMode()
            .RequireAuthorization(NetiAuthorization.AdminPolicy);
    }
}
