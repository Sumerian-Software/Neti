using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Reads the configured identity providers, for setup and status pages.</summary>
public interface ISignInProviders {
    IReadOnlyList<SignInProviderInfo> All { get; }
}

/// <summary>Reads and checks providers set up in the admin interface.</summary>
public interface ISignInProviderStore {
    /// <summary>Providers set up in the admin interface, by name.</summary>
    ValueTask<IReadOnlyList<SignInProviderRecordInfo>> ListAsync(CancellationToken cancellationToken);

    /// <summary>The redirect URI to register at the provider for a provider name.</summary>
    Uri RedirectUri(string name);

    /// <summary>Fetches the provider's discovery document, returning a problem for people or null when it answers.</summary>
    ValueTask<string?> CheckDiscoveryAsync(SignInPreset preset, string tenant, CancellationToken cancellationToken);
}
