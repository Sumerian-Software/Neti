using System.Security.Claims;

namespace Neti.Modules.Auth;

internal sealed record SignedInUser(string Subject, string? Name);

/// <summary>A configured provider, resolved to the claims it uses and the rules for who may sign in.</summary>
internal sealed class IdentityProvider {
    public const string DevName = "dev";
    private static readonly string[] DefaultNameClaims = ["preferred_username", "email", "name"];

    private IdentityProvider(string name, string displayName, string type, string subjectClaim, string? nameClaim,
        string emailClaim, ProviderOptions? options) {
        Name = name;
        DisplayName = displayName;
        Type = type;
        SubjectClaim = subjectClaim;
        NameClaim = nameClaim;
        EmailClaim = emailClaim;
        Options = options;
    }

    public string Name { get; }

    public string DisplayName { get; }

    public string Type { get; }

    public string SubjectClaim { get; }

    public string? NameClaim { get; }

    public string EmailClaim { get; }

    public ProviderOptions? Options { get; }

    public string Scheme => $"neti.idp.{Name}";

    public string CallbackPath => $"/signin/{Name}";

    public bool IsDev => Options is null;

    public static IdentityProvider From(ProviderOptions o) => new(
        o.Name,
        string.IsNullOrWhiteSpace(o.DisplayName) ? DefaultDisplayName(o) : o.DisplayName,
        o.Type,
        o.SubjectClaim ?? o.Type switch {
            ProviderTypes.Entra => "oid",
            ProviderTypes.OAuth2 => "id",
            _ => "sub",
        },
        o.NameClaim,
        o.EmailClaim ?? "email",
        o);

    public static IdentityProvider Dev() => new(DevName, "Dev sign-in", DevName, "sub", "name", "email", null);

    /// <summary>The signed-in user, or why they may not sign in.</summary>
    public (SignedInUser? User, string? Refusal) Admit(ClaimsPrincipal principal) {
        if (Value(principal, SubjectClaim) is not { Length: > 0 } id) {
            return (null, $"no {SubjectClaim} claim");
        }
        var name = NameClaim is not null ? Value(principal, NameClaim)
            : DefaultNameClaims.Select(c => Value(principal, c)).FirstOrDefault(v => !string.IsNullOrEmpty(v));
        var user = new SignedInUser($"{Name}:{id}", name);
        if (Options is null) {
            return (user, null);
        }

        if (Options.AllowedTenants.Count > 0
            && !Options.AllowedTenants.Contains(Value(principal, "tid") ?? "", StringComparer.OrdinalIgnoreCase)) {
            return (null, "tenant_not_allowed");
        }
        if (Options.AllowedEmailDomains.Count > 0) {
            var email = Value(principal, EmailClaim);
            var domain = email is null ? null : email[(email.LastIndexOf('@') + 1)..];
            if (email is null || !email.Contains('@', StringComparison.Ordinal)
                || !Options.AllowedEmailDomains.Contains(domain!, StringComparer.OrdinalIgnoreCase)
                || string.Equals(Value(principal, "email_verified"), "false", StringComparison.OrdinalIgnoreCase)) {
                return (null, "email_domain_not_allowed");
            }
        }
        foreach (var rule in Options.RequiredClaims) {
            if (!principal.FindAll(rule.Claim).Any(c => rule.Values.Contains(c.Value, StringComparer.Ordinal))) {
                return (null, $"missing_claim:{rule.Claim}");
            }
        }
        return (user, null);
    }

    private static string? Value(ClaimsPrincipal principal, string type) => principal.FindFirst(type)?.Value;

    private static string DefaultDisplayName(ProviderOptions o) => o.Type switch {
        ProviderTypes.Entra => "Microsoft",
        _ => o.Name,
    };
}
