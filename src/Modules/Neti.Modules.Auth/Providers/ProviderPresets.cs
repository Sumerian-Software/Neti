using System.Text.Json;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Turns a provider set up in the admin interface into the same options a configured provider has.</summary>
internal static class ProviderPresets {
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] SharedEntraTenants = ["common", "organizations", "consumers"];

    public static string Authority(SignInPreset preset, string tenant) => preset switch {
        SignInPreset.Entra => $"https://login.microsoftonline.com/{tenant.Trim()}/v2.0",
        SignInPreset.Google => "https://accounts.google.com",
        _ => tenant.Trim().TrimEnd('/'),
    };

    public static ProviderOptions ToOptions(ProviderRecord record, string? secret) {
        var preset = Enum.Parse<SignInPreset>(record.Preset);
        var options = new ProviderOptions {
            Name = record.Name,
            DisplayName = record.DisplayName,
            Type = ProviderTypes.Oidc,
            ClientId = record.ClientId,
            ClientSecret = secret,
            Authority = Authority(preset, record.Tenant),
            SubjectClaim = preset == SignInPreset.Entra ? "oid" : "sub",
            NameClaim = preset switch { SignInPreset.Entra => "preferred_username", SignInPreset.Google => "email", _ => null },
            EmailClaim = preset == SignInPreset.Entra ? "preferred_username" : "email",
        };
        foreach (var domain in record.AllowedEmailDomains) {
            options.AllowedEmailDomains.Add(domain);
        }
        foreach (var rule in Rules(record.RequiredClaims)) {
            var claim = new ClaimRule { Claim = rule.Claim };
            foreach (var value in rule.Values) {
                claim.Values.Add(value);
            }
            options.RequiredClaims.Add(claim);
        }
        return options;
    }

    public static IReadOnlyList<SignInClaimRule> Rules(string json) => JsonSerializer.Deserialize<List<SignInClaimRule>>(json, Json) ?? [];

    public static string RulesJson(IEnumerable<SignInClaimRule> rules) => JsonSerializer.Serialize(rules.ToList(), Json);

    /// <summary>A problem with the provider's identity settings, for people, or null.</summary>
    public static string? Invalid(SignInPreset preset, string tenant) {
        switch (preset) {
            case SignInPreset.Entra:
                var t = tenant.Trim();
                if (SharedEntraTenants.Contains(t, StringComparer.OrdinalIgnoreCase)) {
                    return "Use your own tenant id, not common or organizations, so only your tenant's accounts can sign in.";
                }
                return Guid.TryParse(t, out _) || (t.Contains('.', StringComparison.Ordinal) && Uri.CheckHostName(t) == UriHostNameType.Dns)
                    ? null : "Enter the tenant id (a GUID) or the tenant's primary domain, e.g. contoso.onmicrosoft.com.";
            case SignInPreset.Google:
                return null;
            default:
                if (!Uri.TryCreate(tenant.Trim(), UriKind.Absolute, out var issuer)
                    || (issuer.Scheme != Uri.UriSchemeHttps && !(issuer.Scheme == Uri.UriSchemeHttp && issuer.IsLoopback))) {
                    return "Enter the issuer URL, starting with https:// (http only for a provider on this machine).";
                }
                return null;
        }
    }
}
