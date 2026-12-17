using Neti.Modules.Registry.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Connections;

/// <summary>The Registry module's servers and their secrets, asked for by message.</summary>
public sealed class RegistryServers(IWolverineRuntime runtime) {
    /// <summary>Every registered server.</summary>
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await new MessageBus(runtime).InvokeAsync<McpServerList>(new ListServers(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>The server's configured OAuth client secret, if any.</summary>
    public async ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken) =>
        (await new MessageBus(runtime).InvokeAsync<ServerSecret>(new GetServerSecret(serverId, ServerSecretKind.ClientSecret), cancellationToken)
            .ConfigureAwait(false)).Value;
}
