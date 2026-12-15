using System.Collections.Frozen;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

internal sealed class ClientRegistry(IOptions<AuthOptions> options) {
    private readonly FrozenDictionary<string, OAuthClient> _clients = options.Value.Clients
        .Select(OAuthClient.From)
        .ToFrozenDictionary(c => c.ClientId, StringComparer.Ordinal);

    public OAuthClient? Find(string clientId) => _clients.GetValueOrDefault(clientId);
}
