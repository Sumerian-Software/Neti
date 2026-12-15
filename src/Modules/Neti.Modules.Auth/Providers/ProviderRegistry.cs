using System.Collections.Frozen;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

internal sealed class ProviderRegistry {
    private readonly FrozenDictionary<string, IdentityProvider> _providers;

    public ProviderRegistry(IOptions<AuthOptions> auth, IOptions<DevSignInOptions> dev) {
        var all = auth.Value.Providers.Select(IdentityProvider.From).ToList();
        if (dev.Value.Enabled) {
            all.Add(IdentityProvider.Dev());
        }
        All = all;
        _providers = all.ToFrozenDictionary(p => p.Name, StringComparer.Ordinal);
    }

    public IReadOnlyList<IdentityProvider> All { get; }

    public IdentityProvider? Find(string? name) => name is null ? null : _providers.GetValueOrDefault(name);
}
