namespace Neti.Abstractions.Security;

/// <summary>
/// An identity provider and the human-readable rules that limit who may sign in with it, e.g. "email ends in
/// @example.com". No restrictions means anyone with an account there. Configured is true for providers from
/// configuration, false for those set up in the admin interface.
/// </summary>
public sealed record SignInProviderInfo(string Name, string DisplayName, bool IsDev, IReadOnlyList<string> Restrictions, bool Configured = true);

/// <summary>Reads the configured identity providers, for setup and status pages.</summary>
public interface ISignInProviders {
    IReadOnlyList<SignInProviderInfo> All { get; }
}
