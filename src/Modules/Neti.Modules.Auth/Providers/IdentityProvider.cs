using System.Security.Claims;

namespace Neti.Modules.Auth;

internal sealed record SignedInUser(string Subject, string? Name);

/// <summary>A configured provider, resolved to the claims it uses and the rules for who may sign in.</summary>
internal sealed class IdentityProvider {
    public const string DevName = "dev";
    private static readonly string[] DefaultNameClaims = ["preferred_username", "email", "name"];
    private static readonly string[] DefaultGroupClaims = ["groups", "roles"];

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

    /// <summary>The claims group, role and owner rules can match, as the provider sent them.</summary>
    public IReadOnlyList<(string Type, string Value)> GroupClaimsOf(ClaimsPrincipal principal, IEnumerable<string> alsoKeep) {
        IEnumerable<string> types = Options is { GroupClaims.Count: > 0 } o ? o.GroupClaims : DefaultGroupClaims;
        return [.. types.Concat(alsoKeep).Distinct(StringComparer.Ordinal).SelectMany(t => principal.FindAll(t).Select(c => (t, c.Value)))];
    }

    public string CallbackPath => $"/signin/{Name}";

    public bool IsDev => Options is null;

    public static IdentityProvider From(ProviderOptions o) => new(
        o.Name,
        string.IsNullOrWhiteSpace(o.DisplayName) ? o.Name : o.DisplayName,
        o.Type,
        o.SubjectClaim ?? (o.Type == ProviderTypes.OAuth2 ? "id" : "sub"),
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

        if (Options.AllowedEmailDomains.Count > 0) {
            var email = Value(principal, EmailClaim);
            var domain = email is null ? null : email[(email.LastIndexOf('@') + 1)..];
            if (email is null || !email.Contains('@', StringComparison.Ordinal)
                || !Options.AllowedEmailDomains.Contains(domain!, StringComparer.OrdinalIgnoreCase)
                || !EmailVerified(principal)) {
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

    /// <summary>
    /// Whether the provider vouches for the email: a standard <c>email</c> claim counts only with <c>email_verified</c> true,
    /// since self-service providers let anyone claim any address. Other claims, such as Entra's <c>preferred_username</c>,
    /// are issued by the directory itself.
    /// </summary>
    public bool EmailVerified(ClaimsPrincipal principal) =>
        EmailClaim != "email" || string.Equals(Value(principal, "email_verified"), "true", StringComparison.OrdinalIgnoreCase);
}
