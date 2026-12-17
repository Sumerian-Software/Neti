using Neti.Abstractions.Messaging;

namespace Neti.Abstractions.Security;

/// <summary>The kinds of identity provider the admin interface can set up.</summary>
public enum SignInPreset {
    /// <summary>Microsoft Entra ID, by tenant id.</summary>
    Entra,

    /// <summary>Google Workspace.</summary>
    Google,

    /// <summary>Any other OpenID Connect provider, by issuer URL.</summary>
    Oidc,
}

/// <summary>A claim and the values that satisfy it, e.g. groups and an Entra group id.</summary>
public sealed record SignInClaimRule(string Claim, IReadOnlyList<string> Values);

/// <summary>
/// An identity provider set up in the admin interface. Tenant is the Entra tenant id, or for other presets the issuer URL.
/// A null ClientSecret keeps the stored one.
/// </summary>
public sealed record SignInProviderDraft(
    string Name,
    string DisplayName,
    SignInPreset Preset,
    string Tenant,
    string ClientId,
    string? ClientSecret,
    IReadOnlyList<string> AllowedEmailDomains,
    IReadOnlyList<SignInClaimRule> RequiredClaims,
    bool Enabled = true);

/// <summary>A provider set up in the admin interface, without its secret.</summary>
public sealed record SignInProviderRecordInfo(
    string Name,
    string DisplayName,
    SignInPreset Preset,
    string Tenant,
    string ClientId,
    bool HasSecret,
    IReadOnlyList<string> AllowedEmailDomains,
    IReadOnlyList<SignInClaimRule> RequiredClaims,
    bool Enabled,
    DateTimeOffset UpdatedAt,
    string UpdatedBy);

/// <summary>Create or change a provider set up in the admin interface. Actor is null only during first-time setup.</summary>
public sealed record SaveSignInProvider(SignInProviderDraft Draft, bool IsNew, string? ActorSubject, string? ActorName);

/// <summary>Remove a provider set up in the admin interface.</summary>
public sealed record DeleteSignInProvider(string Name, string ActorSubject, string? ActorName);

/// <summary>Outcome of a provider change, with a message for people when refused.</summary>
public sealed record SignInProviderResult(bool Succeeded, string? Error);

/// <summary>Providers set up in the admin interface changed; every node registers them again.</summary>
public sealed record SignInProvidersChanged : IBroadcastMessage;

/// <summary>Reads and checks providers set up in the admin interface.</summary>
public interface ISignInProviderStore {
    /// <summary>Providers set up in the admin interface, by name.</summary>
    ValueTask<IReadOnlyList<SignInProviderRecordInfo>> ListAsync(CancellationToken cancellationToken);

    /// <summary>The redirect URI to register at the provider for a provider name.</summary>
    Uri RedirectUri(string name);

    /// <summary>Fetches the provider's discovery document, returning a problem for people or null when it answers.</summary>
    ValueTask<string?> CheckDiscoveryAsync(SignInPreset preset, string tenant, CancellationToken cancellationToken);
}
