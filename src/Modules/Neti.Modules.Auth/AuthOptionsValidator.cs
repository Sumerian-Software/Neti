using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

internal sealed class AuthOptionsValidator(IConfiguration configuration) : IValidateOptions<AuthOptions> {
    private static readonly HashSet<string> KnownGrants = new(StringComparer.Ordinal) {
        GrantTypes.AuthorizationCode, GrantTypes.RefreshToken,
    };

    private static readonly string[] MachineClientSettings = ["SecretHash", "Subject"];

    private const string ClientSubjectPrefix = "client";

    public ValidateOptionsResult Validate(string? name, AuthOptions options) {
        var errors = new List<string>();
        var s = AuthOptions.Section;
        if (!AuthOptions.IsValidIssuer(options.Issuer)) {
            errors.Add($"{s}:Issuer must be an absolute https URL (http is allowed only for localhost)");
        }
        if (options.TokenCacheDuration <= TimeSpan.Zero) {
            errors.Add($"{s}:TokenCacheDuration must be positive");
        }
        if (options.AccessTokenLifetime <= TimeSpan.Zero
            || options.RefreshTokenLifetime <= TimeSpan.Zero
            || options.SessionMaxLifetime < options.RefreshTokenLifetime) {
            errors.Add($"{s}: token lifetimes must be positive and SessionMaxLifetime >= RefreshTokenLifetime");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < options.Clients.Count; i++) {
            var c = options.Clients[i];
            var at = $"{s}:Clients:{i}";
            if (string.IsNullOrWhiteSpace(c.ClientId) || !ids.Add(c.ClientId)) {
                errors.Add($"{at}:ClientId must be set and unique");
            }
            if (c.GrantTypes.Contains(GrantTypes.ClientCredentials)) {
                continue;
            }
            if (c.GrantTypes.Count == 0 || c.GrantTypes.Any(g => !KnownGrants.Contains(g))) {
                errors.Add($"{at}:GrantTypes must list one or more of {string.Join(", ", KnownGrants)}");
            } else if (!c.GrantTypes.Contains(GrantTypes.AuthorizationCode)) {
                errors.Add($"{at}:GrantTypes must include {GrantTypes.AuthorizationCode}");
            }
            if (c.GrantTypes.Contains(GrantTypes.AuthorizationCode)) {
                if (c.RedirectUris.Count == 0) {
                    errors.Add($"{at}: authorization_code needs at least one RedirectUris entry");
                }
                foreach (var uri in c.RedirectUris) {
                    if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed)
                        || !string.IsNullOrEmpty(parsed.Fragment)
                        || !AuthOptions.IsSecureOrLoopback(parsed)) {
                        errors.Add($"{at}:RedirectUris '{uri}' must be an absolute https URL without a fragment (http only for localhost)");
                    }
                }
            }
        }
        foreach (var client in configuration.GetSection($"{s}:Clients").GetChildren()) {
            if (MachineClientSettings.Any(k => !string.IsNullOrEmpty(client[k]))
                || client.GetSection("GrantTypes").GetChildren().Any(g => g.Value == GrantTypes.ClientCredentials)) {
                errors.Add($"{client.Path}: machine clients aren't supported; every caller is a person who signs in. Remove "
                    + $"{GrantTypes.ClientCredentials}, SecretHash and Subject: a pinned client is public and uses {GrantTypes.AuthorizationCode} with PKCE.");
            }
        }
        ValidateProviders(options, errors);
        ValidateClientIntake(options, errors);
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static void ValidateProviders(AuthOptions options, List<string> errors) {
        var names = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < options.Providers.Count; i++) {
            var p = options.Providers[i];
            var at = $"{AuthOptions.Section}:Providers:{i}";
            if (!IsName(p.Name) || p.Name is IdentityProvider.DevName or ClientSubjectPrefix || !names.Add(p.Name)) {
                errors.Add($"{at}:Name must be unique, 1-32 lowercase letters, digits or dashes, and not '{IdentityProvider.DevName}' or '{ClientSubjectPrefix}'");
            }
            if (string.IsNullOrWhiteSpace(p.ClientId)) {
                errors.Add($"{at}:ClientId is required");
            }
            switch (p.Type) {
                case ProviderTypes.Oidc:
                    if (!IsEndpoint(p.Authority)) {
                        errors.Add($"{at}:Authority must be the provider's https issuer URL (http only for localhost)");
                    }
                    break;
                case ProviderTypes.OAuth2:
                    if (!IsEndpoint(p.AuthorizationEndpoint) || !IsEndpoint(p.TokenEndpoint) || !IsEndpoint(p.UserInfoEndpoint)) {
                        errors.Add($"{at}: oauth2 needs AuthorizationEndpoint, TokenEndpoint and UserInfoEndpoint (https, or http for localhost)");
                    }
                    break;
                default:
                    errors.Add($"{at}:Type must be {ProviderTypes.Oidc} or {ProviderTypes.OAuth2}");
                    break;
            }
            foreach (var rule in p.RequiredClaims) {
                if (string.IsNullOrWhiteSpace(rule.Claim) || rule.Values.Count == 0) {
                    errors.Add($"{at}:RequiredClaims entries need a Claim and at least one value");
                }
            }
        }
    }

    private static void ValidateClientIntake(AuthOptions options, List<string> errors) {
        var registration = options.Registration;
        foreach (var uri in registration.AllowedRedirectUris) {
            if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || !string.IsNullOrEmpty(parsed.Fragment)) {
                errors.Add($"{AuthOptions.Section}:Registration:AllowedRedirectUris entry '{uri}' must be an absolute URI without a fragment");
            }
        }
        if (registration.Enabled && !registration.IsGuarded) {
            errors.Add($"{AuthOptions.Section}:Registration: open registration is refused; set InitialAccessToken, "
                + "AllowedRedirectUris or AllowLoopbackRedirects");
        }
        if (registration.UnusedClientLifetime <= TimeSpan.Zero) {
            errors.Add($"{AuthOptions.Section}:Registration:UnusedClientLifetime must be positive");
        }
        var metadata = options.ClientMetadataDocuments;
        if (metadata.Enabled && metadata.AllowedHosts.Count == 0) {
            errors.Add($"{AuthOptions.Section}:ClientMetadataDocuments: list AllowedHosts that may serve client metadata");
        }
        if (metadata.AllowedHosts.Any(h => string.IsNullOrWhiteSpace(h) || h == "*" || h == "*."
                || h.Contains('/', StringComparison.Ordinal) || h.Contains(':', StringComparison.Ordinal))) {
            errors.Add($"{AuthOptions.Section}:ClientMetadataDocuments:AllowedHosts entries are host names or *.domain wildcards");
        }
        if (metadata.CacheDuration <= TimeSpan.Zero || metadata.FetchTimeout <= TimeSpan.Zero || metadata.MaxDocumentBytes is < 256 or > 65536) {
            errors.Add($"{AuthOptions.Section}:ClientMetadataDocuments: CacheDuration and FetchTimeout must be positive, MaxDocumentBytes 256-65536");
        }
        if (options.ConsentLifetime <= TimeSpan.Zero || options.AccountSessionLifetime <= TimeSpan.Zero) {
            errors.Add($"{AuthOptions.Section}: ConsentLifetime and AccountSessionLifetime must be positive");
        }
    }

    private static bool IsName(string name) =>
        name.Length is > 0 and <= 32 && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-');

    private static bool IsEndpoint(string? value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && AuthOptions.IsSecureOrLoopback(uri);
}
