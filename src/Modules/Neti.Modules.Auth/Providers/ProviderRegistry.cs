using System.Collections.Frozen;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

/// <summary>Every identity provider: those in configuration, then those set up in the admin interface.</summary>
internal sealed class ProviderRegistry {
    private readonly IReadOnlyList<IdentityProvider> _configured;
    private readonly FrozenDictionary<string, IdentityProvider> _byName;
    private readonly DynamicProviders _dynamic;

    public ProviderRegistry(IOptions<AuthOptions> auth, IOptions<DevSignInOptions> dev, DynamicProviders dynamic) {
        var all = auth.Value.Providers.Select(IdentityProvider.From).ToList();
        if (dev.Value.Enabled) {
            all.Add(IdentityProvider.Dev());
        }
        _configured = all;
        _byName = all.ToFrozenDictionary(p => p.Name, StringComparer.Ordinal);
        _dynamic = dynamic;
    }

    public IReadOnlyList<IdentityProvider> All => [.. _configured, .. _dynamic.All.Select(IdentityProvider.From)];

    public IReadOnlyList<IdentityProvider> Configured => _configured;

    public IdentityProvider? Find(string? name) {
        if (name is null) {
            return null;
        }
        if (_byName.TryGetValue(name, out var provider)) {
            return provider;
        }
        return _dynamic.All.FirstOrDefault(p => p.Name == name) is { } added ? IdentityProvider.From(added) : null;
    }
}
