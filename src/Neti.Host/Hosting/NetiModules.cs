using Neti.Modules.Approvals;
using Neti.Abstractions.Modules;
using Neti.Modules.Access;
using Neti.Modules.Admin;
using Neti.Modules.Audit;
using Neti.Modules.Auth;
using Neti.Modules.Connections;
using Neti.Modules.Gateway;
using Neti.Modules.PromptSecurity;
using Neti.Modules.Registry;

namespace Neti.Host.Hosting;

internal static class NetiModules {
    public static IReadOnlyList<INetiModule> All { get; } = [
        new AuditModule(),
        new AuthModule(),
        new RegistryModule(),
        new AccessModule(),
        new ConnectionsModule(),
        new PromptSecurityModule(),
        new ApprovalsModule(),
        new GatewayModule(),
        new AdminModule(),
    ];
}
