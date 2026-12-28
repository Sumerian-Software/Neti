namespace Neti.Modules.Auth.Contracts;

/// <summary>
/// An identity provider and the human-readable rules that limit who may sign in with it, e.g. "email ends in
/// @example.com". No restrictions means anyone with an account there. Configured is true for providers from
/// configuration, false for those set up in the admin interface. HasDirectory is true when Neti can ask it for group names.
/// </summary>
public sealed record SignInProviderInfo(string Name, string DisplayName, bool IsDev, IReadOnlyList<string> Restrictions, bool Configured = true,
    bool HasDirectory = false);

/// <summary>Every identity provider people can sign in with. Replies <see cref="SignInProviderList"/>.</summary>
public sealed record ListSignInProviders;

/// <summary>The identity providers.</summary>
public sealed record SignInProviderList(IReadOnlyList<SignInProviderInfo> Items);

/// <summary>Providers set up in the admin interface, without secrets. Replies <see cref="SignInProviderRecords"/>.</summary>
public sealed record ListSignInProviderRecords;

/// <summary>Providers set up in the admin interface.</summary>
public sealed record SignInProviderRecords(IReadOnlyList<SignInProviderRecordInfo> Items);

/// <summary>The redirect URI to register at the identity provider for a provider name. Replies <see cref="SignInRedirect"/>.</summary>
public sealed record GetSignInRedirect(string Name);

/// <summary>The redirect URI to register at the identity provider.</summary>
public sealed record SignInRedirect(Uri Uri);

/// <summary>Checks that a provider's sign-in settings can be found. Replies <see cref="DiscoveryCheck"/>.</summary>
public sealed record CheckSignInDiscovery(SignInPreset Preset, string Tenant);

/// <summary>A problem finding the provider's settings, or null when they were found.</summary>
public sealed record DiscoveryCheck(string? Problem);
