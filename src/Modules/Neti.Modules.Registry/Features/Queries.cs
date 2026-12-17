using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Registry;

/// <summary>Answers other modules' questions about registered servers.</summary>
public static class RegistryQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<McpServerList> Handle(ListServers query, IMcpServerDirectory directory, CancellationToken cancellationToken) =>
        new(await directory.ListAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<ServerSecret> Handle(GetServerSecret query, IMcpServerSecrets secrets, CancellationToken cancellationToken) =>
        new(query.Kind == ServerSecretKind.ApiKey
            ? await secrets.GetApiKeyAsync(query.ServerId, cancellationToken).ConfigureAwait(false)
            : await secrets.GetClientSecretAsync(query.ServerId, cancellationToken).ConfigureAwait(false));
}
