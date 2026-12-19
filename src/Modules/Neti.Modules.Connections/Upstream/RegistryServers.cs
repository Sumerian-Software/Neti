using Neti.Modules.Registry.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Connections;

/// <summary>The Registry module's servers and their secrets, asked for by message.</summary>
public sealed class RegistryServers(IWolverineRuntime runtime) {
    private volatile IReadOnlyList<McpServerInfo>? _cached;

    /// <summary>Every registered server, kept until the Registry says they changed.</summary>
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) =>
        _cached ??= (await new MessageBus(runtime).InvokeAsync<McpServerList>(new ListServers(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>One server by id.</summary>
    public async ValueTask<McpServerInfo> GetAsync(Guid serverId, CancellationToken cancellationToken) =>
        (await ListAsync(cancellationToken).ConfigureAwait(false)).FirstOrDefault(s => s.Id == serverId)
            ?? throw new InvalidOperationException("That server isn't registered.");

    /// <summary>Forgets the cached servers; called when the Registry says they changed.</summary>
    public void Invalidate() => _cached = null;

    /// <summary>The server's configured OAuth client secret, if any.</summary>
    public async ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken) =>
        (await new MessageBus(runtime).InvokeAsync<ServerSecret>(new GetServerSecret(serverId, ServerSecretKind.ClientSecret), cancellationToken)
            .ConfigureAwait(false)).Value;
}
