namespace Neti.Modules.Auth;

internal static class ProviderTypes {
    /// <summary>Any OpenID Connect provider, configured by its issuer (discovery).</summary>
    public const string Oidc = "oidc";

    /// <summary>Microsoft Entra ID: OIDC with Entra's endpoints, object-id subjects and tenant checks.</summary>
    public const string Entra = "entra";

    /// <summary>A plain OAuth2 provider with no ID token; identity comes from its userinfo endpoint.</summary>
    public const string OAuth2 = "oauth2";
}

/// <summary>An upstream identity provider people sign in with at /authorize.</summary>
internal sealed class ProviderOptions {
    /// <summary>Lowercase id: prefixes subjects (<c>&lt;name&gt;:&lt;id&gt;</c>) and names the callback (<c>/signin/&lt;name&gt;</c>).</summary>
    public string Name { get; set; } = "";

    public string? DisplayName { get; set; }

    public string Type { get; set; } = "";

    public string ClientId { get; set; } = "";

    public string? ClientSecret { get; set; }

    /// <summary>oidc: the issuer URL.</summary>
    public string? Authority { get; set; }

    /// <summary>entra: a tenant id, or <c>organizations</c> for any work account (then AllowedTenants is required).</summary>
    public string? TenantId { get; set; }

    /// <summary>oauth2: the provider's endpoints.</summary>
    public string? AuthorizationEndpoint { get; set; }

    public string? TokenEndpoint { get; set; }

    public string? UserInfoEndpoint { get; set; }

    public bool UsePkce { get; set; } = true;

    /// <summary>Requested scopes. Default: openid profile email for oidc and entra, none for oauth2.</summary>
    public IList<string> Scopes { get; } = [];

    /// <summary>Claim holding the stable user id. Default: sub (oidc), oid (entra), id (oauth2).</summary>
    public string? SubjectClaim { get; set; }

    /// <summary>Claim shown as the user's name in audit and consent. Default: preferred_username, then email, then name.</summary>
    public string? NameClaim { get; set; }

    /// <summary>Claim checked by AllowedEmailDomains. Default: email.</summary>
    public string? EmailClaim { get; set; }

    /// <summary>entra: tenant ids (tid) allowed to sign in.</summary>
    public IList<string> AllowedTenants { get; } = [];

    /// <summary>Email domains allowed to sign in; a present email_verified claim must be true.</summary>
    public IList<string> AllowedEmailDomains { get; } = [];

    /// <summary>Every rule must match: the user has the claim with one of the listed values (e.g. a group or role).</summary>
    public IList<ClaimRule> RequiredClaims { get; } = [];
}

internal sealed class ClaimRule {
    public string Claim { get; set; } = "";

    public IList<string> Values { get; } = [];
}
