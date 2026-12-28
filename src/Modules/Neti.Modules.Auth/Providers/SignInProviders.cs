using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

internal sealed class SignInProviders(ProviderRegistry registry) : ISignInProviders {
    public IReadOnlyList<SignInProviderInfo> All => [.. registry.All.Select(p => new SignInProviderInfo(
        p.Name, p.DisplayName, p.IsDev,
        p.Options is null ? [] : [
            .. p.Options.AllowedEmailDomains.Select(d => $"email ends in @{d}"),
            .. p.Options.RequiredClaims.Select(r => $"{r.Claim} is {string.Join(" or ", r.Values)}"),
        ],
        registry.Configured.Any(c => c.Name == p.Name), EntraGroupNames.Supports(p)))];
}
