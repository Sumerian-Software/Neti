using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Registry;

/// <summary>Reads the registered servers. Cheap enough to call on every gateway refresh, not on every request.</summary>
public interface IMcpServerDirectory {
    /// <summary>All registered servers, by name.</summary>
    ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken);
}

/// <summary>Secrets stored with a server: its configured OAuth client's secret, or its API key.</summary>
public interface IMcpServerSecrets {
    /// <summary>The secret, or null when none is stored.</summary>
    ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken);

    /// <summary>The header value of an API key server, or null when none is stored.</summary>
    ValueTask<string?> GetApiKeyAsync(Guid serverId, CancellationToken cancellationToken);
}
