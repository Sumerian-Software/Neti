using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Answers the admin interface's questions about identity providers.</summary>
public static class AuthQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static SignInProviderList Handle(ListSignInProviders query, ISignInProviders providers) => new(providers.All);

    /// <summary>Wolverine handler.</summary>
    public static SignInPosture Handle(GetSignInPosture query, SignInPostureSource source) => source.Current();

    /// <summary>Wolverine handler.</summary>
    public static async Task<SignInProviderRecords> Handle(ListSignInProviderRecords query, ISignInProviderStore store, CancellationToken cancellationToken) =>
        new(await store.ListAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static SignInRedirect Handle(GetSignInRedirect query, ISignInProviderStore store) => new(store.RedirectUri(query.Name));

    /// <summary>Wolverine handler.</summary>
    public static async Task<DiscoveryCheck> Handle(CheckSignInDiscovery query, ISignInProviderStore store, CancellationToken cancellationToken) =>
        new(await store.CheckDiscoveryAsync(query.Preset, query.Tenant, cancellationToken).ConfigureAwait(false));
}
