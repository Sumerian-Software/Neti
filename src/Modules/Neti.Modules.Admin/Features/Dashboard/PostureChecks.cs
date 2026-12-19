using Microsoft.Extensions.Configuration;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.Admin.Features.Dashboard;

internal sealed record PostureCheck(SecurityLevel Level, string Title, bool Met, string Detail, string? Href = null);

/// <summary>The items from docs/security.md that Neti can see for itself.</summary>
internal sealed class PostureChecks(
    IConfiguration configuration,
    SignInProvidersClient providers,
    ApprovalsClient approvals,
    PromptSecurityClient security,
    AccessDirectoryClient access,
    AuditExportsClient exports) {

    public async Task<IReadOnlyList<PostureCheck>> RunAsync(CancellationToken cancellationToken) {
        var signIn = await providers.PostureAsync(cancellationToken).ConfigureAwait(false);
        var allProviders = await providers.AllAsync(cancellationToken).ConfigureAwait(false);
        var approval = await approvals.SettingsAsync(cancellationToken).ConfigureAwait(false);
        var scan = await security.GetSettingsAsync(cancellationToken).ConfigureAwait(false);
        var servers = await access.ListServersAsync(cancellationToken).ConfigureAwait(false);
        var destinations = await exports.ListAsync(cancellationToken).ConfigureAwait(false);

        var postgres = !string.IsNullOrWhiteSpace(configuration["ConnectionStrings:Postgres"]);
        var redis = !string.IsNullOrWhiteSpace(configuration["ConnectionStrings:Redis"]);
        var devSignIn = allProviders.Any(p => p.IsDev && p.Configured);
        var unrestricted = allProviders.Where(p => !p.IsDev && p.Configured && p.Restrictions.Count == 0).Select(p => p.DisplayName).ToList();
        var everyone = servers.Count(s => s.Audience == ServerAudience.Everyone);
        var longer = Longer(signIn);

        return [
            new(SecurityLevel.Open, "Durable storage", postgres,
                postgres ? (redis ? "Postgres and Redis." : "Postgres. Add Redis when you run more than one node.")
                    : "Memory mode: the audit trail, approvals and every setting are lost when Neti stops. Set ConnectionStrings:Postgres."),
            new(SecurityLevel.Open, "Served over HTTPS", signIn.HttpsIssuer,
                signIn.HttpsIssuer ? "Neti:Auth:Issuer is an https address." : "Neti:Auth:Issuer isn't https. That's fine on your own machine, not anywhere else."),
            new(SecurityLevel.Open, "Secrets encryption key", !string.IsNullOrWhiteSpace(configuration["Neti:Secrets:Keys:0:Key"]),
                "Neti:Secrets:Keys encrypts stored API keys and client secrets. Keep it out of the database and its backups."),
            new(SecurityLevel.Open, "Dev sign-in off", !devSignIn,
                devSignIn ? "Anyone with the shared passphrase can sign in as any email address." : "Only real identity providers sign people in.", "/admin/identity"),
            new(SecurityLevel.Open, "Sign-in restricted at the identity provider", unrestricted.Count == 0,
                unrestricted.Count == 0 ? "Every sign-in provider requires a tenant, group or email domain."
                    : $"Anyone who can sign in to {string.Join(", ", unrestricted)} can sign in to Neti.", "/admin/identity"),
            new(SecurityLevel.Standard, "Admin interface only from your networks", Networks("Admin"),
                "Neti:Network:Admin:AllowedNetworks, or a path rule at your reverse proxy, which Neti can't see."),
            new(SecurityLevel.Standard, "Approvals enforced, a second person for high risk",
                approval.Mode == ApprovalMode.Enforce && approval.HighTier == ApprovalTier.SecondPerson,
                $"Approvals are in {approval.Mode}; high-risk calls need {Tier(approval.HighTier)}.", "/admin/approvals"),
            new(SecurityLevel.Standard, "Prompt security enforced", scan.Mode == ScanMode.Enforce,
                scan.Mode == ScanMode.Monitor ? "In Monitor: it records what it would block or redact. Fine while you tune it."
                    : $"In {scan.Mode}.", "/admin/prompt-security"),
            new(SecurityLevel.Standard, "Each server open only to the groups that need it", everyone == 0,
                everyone == 0 ? "No server is open to everyone who can sign in."
                    : $"{everyone} {(everyone == 1 ? "server is" : "servers are")} open to everyone who can sign in.", "/admin/servers"),
            new(SecurityLevel.Standard, "Audit events also kept outside Neti", destinations.Count > 0,
                destinations.Count > 0 ? $"{destinations.Count} {(destinations.Count == 1 ? "destination" : "destinations")}."
                    : "No destination: the only record is Neti's own database.", "/admin/audit"),
            new(SecurityLevel.Hardened, "AI client and browser endpoints only from known networks", Networks("Clients") && Networks("Browser"),
                "Neti:Network:Clients and Neti:Network:Browser: your AI vendors' published ranges plus your networks."),
            new(SecurityLevel.Hardened, "Short tokens and sessions", longer.Count == 0,
                longer.Count == 0 ? "Every token and session lifetime is at or under the Hardened values."
                    : $"Longer than Hardened: {string.Join(", ", longer)}."),
            new(SecurityLevel.Hardened, "Client registration limited", signIn.Registration != RegistrationPosture.Open,
                signIn.Registration switch {
                    RegistrationPosture.Off => "Dynamic registration is off.",
                    RegistrationPosture.Limited => "Dynamic registration is limited to listed redirect addresses or an access token.",
                    _ => "Any client can register itself. Limit Neti:Auth:Registration:AllowedRedirectUris or set an InitialAccessToken.",
                }),
        ];
    }

    private bool Networks(string surface) => !string.IsNullOrWhiteSpace(configuration[$"Neti:Network:{surface}:AllowedNetworks:0"]);

    private static string Tier(ApprovalTier tier) => tier switch {
        ApprovalTier.None => "nothing",
        ApprovalTier.Requester => "the requester's confirmation",
        _ => "a second person",
    };

    private static List<string> Longer(SignInPosture p) {
        var longer = new List<string>();
        void Check(string name, TimeSpan value, TimeSpan limit) {
            if (value > limit) {
                longer.Add(name);
            }
        }
        Check("access tokens", p.AccessTokenLifetime, SecurityLevels.HardenedAccessToken);
        Check("refresh tokens", p.RefreshTokenLifetime, SecurityLevels.HardenedRefreshToken);
        Check("sessions", p.SessionMaxLifetime, SecurityLevels.HardenedSessionMax);
        Check("admin sessions", p.AdminSessionLifetime, SecurityLevels.HardenedAdminSession);
        Check("account sessions", p.AccountSessionLifetime, SecurityLevels.HardenedAccountSession);
        Check("consent", p.ConsentLifetime, SecurityLevels.HardenedConsent);
        return longer;
    }
}
