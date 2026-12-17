using Neti.Modules.Registry.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.PromptSecurity;

/// <summary>The Registry module's servers, asked for by message.</summary>
public sealed class RegistryServers(IWolverineRuntime runtime) {
    /// <summary>Every registered server.</summary>
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<McpServerList>(new ListServers(), cancellationToken).ConfigureAwait(false)).Items;
}
