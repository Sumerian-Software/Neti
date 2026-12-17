using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Opens the auth database and its secrets for provider changes. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AuthProviderStore {
    private readonly IDbContextFactory<AuthDbContext> _databases;

    internal AuthProviderStore(IDbContextFactory<AuthDbContext> databases, ISecretProtector protector, TimeProvider time) {
        _databases = databases;
        Protector = protector;
        Time = time;
    }

    internal ISecretProtector Protector { get; }

    internal TimeProvider Time { get; }

    internal Task<AuthDbContext> OpenAsync(CancellationToken cancellationToken) => _databases.CreateDbContextAsync(cancellationToken);
}

internal static partial class ProviderRules {
    /// <summary>
    /// Whether the person making a change would still be let in by this provider afterwards, judged from the claims Neti
    /// recorded at their last sign-in. People who sign in with another provider, or owners named in configuration, are fine.
    /// </summary>
    public static async Task<string?> LocksOutAsync(string name, ProviderRecord? after, string? actor, IAccessDirectory people, IPermissions permissions,
        CancellationToken ct) {
        if (actor is null || !actor.StartsWith(name + ":", StringComparison.Ordinal)
) {
            return null;
        }
        if (after is null || !after.Enabled) {
            return "You sign in with this provider, so turning it off or removing it would lock you out. Do it signed in with another provider.";
        }
        var person = (await people.ListPeopleAsync(ct).ConfigureAwait(false)).FirstOrDefault(p => p.Subject == actor);
        var options = ProviderPresets.ToOptions(after, null);
        var provider = IdentityProvider.From(options);
        List<System.Security.Claims.Claim> claims = [new(provider.SubjectClaim, actor[(name.Length + 1)..])];
        claims.AddRange((person?.Claims ?? []).Select(c => new System.Security.Claims.Claim(c.Type, c.Value)));
        if (!claims.Any(c => c.Type == provider.EmailClaim) && person?.Name is { } shown && shown.Contains('@', StringComparison.Ordinal)) {
            claims.Add(new(provider.EmailClaim, shown));
        }
        var (user, refusal) = provider.Admit(new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(claims, name)));
        var why = refusal switch {
            "email_domain_not_allowed" => "your email's domain isn't on the list",
            { } r when r.StartsWith("missing_claim:", StringComparison.Ordinal) => $"your sign-in doesn't carry the {r["missing_claim:".Length..]} it requires",
            _ => "your account doesn't meet them",
        };
        return user is null ? $"These rules would turn your own account away: {why}. Change them so your account still meets them." : null;
    }

    [GeneratedRegex("^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")]
    private static partial Regex NamePattern();

    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")]
    private static partial Regex DomainPattern();

    public static string? Invalid(SignInProviderDraft d, bool isNew, bool hasStoredSecret, bool protectorAvailable) {
        if (!NamePattern().IsMatch(d.Name)) {
            return "The name must be 1-32 lowercase letters, digits or dashes; it becomes part of people's ids and the redirect URI.";
        }
        if (string.IsNullOrWhiteSpace(d.DisplayName) || d.DisplayName.Trim().Length > 100) {
            return "Give the provider a display name of up to 100 characters; people see it on the sign-in page.";
        }
        if (ProviderPresets.Invalid(d.Preset, d.Tenant) is { } tenant) {
            return tenant;
        }
        if (string.IsNullOrWhiteSpace(d.ClientId) || d.ClientId.Length > 512) {
            return "Enter the client id (application id) the provider gave Neti.";
        }
        if (isNew || !hasStoredSecret) {
            if (string.IsNullOrWhiteSpace(d.ClientSecret)) {
                return "Enter the client secret the provider gave Neti.";
            }
        }
        if (d.ClientSecret is { Length: > 0 } && !protectorAvailable) {
            return "Storing a client secret needs Neti:Secrets:Keys to be configured first.";
        }
        if (d.AllowedEmailDomains.Count > 20 || d.AllowedEmailDomains.Any(x => !DomainPattern().IsMatch(x.Trim().ToLowerInvariant()))) {
            return "Email domains must look like example.com; use at most 20.";
        }
        if (d.RequiredClaims.Count > 20 || d.RequiredClaims.Any(r => string.IsNullOrWhiteSpace(r.Claim) || r.Values.Count == 0 || r.Values.Count > 50)) {
            return "Each required claim needs a claim type and at least one value.";
        }
        return null;
    }

    public static string Describe(ProviderRecord r) =>
        $"{r.Preset} {ProviderPresets.Authority(Enum.Parse<SignInPreset>(r.Preset), r.Tenant)} enabled={r.Enabled}"
        + (r.AllowedEmailDomains.Count > 0 ? $" domains={string.Join(',', r.AllowedEmailDomains)}" : "")
        + (ProviderPresets.Rules(r.RequiredClaims) is { Count: > 0 } rules ? $" claims={string.Join(';', rules.Select(x => $"{x.Claim}={string.Join('|', x.Values)}"))}" : "");

    public static async Task ChangedAsync(IAuditWriter audit, IMessageContext messaging, string action, string? subject, string? name, string target,
        string? reason, CancellationToken ct) {
        await audit.WriteAsync(new AuditEvent {
            Action = action, Outcome = AuditOutcome.Success, Actor = subject, ActorName = name ?? "first-time setup", Target = target, Reason = reason,
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new SignInProvidersChanged()).ConfigureAwait(false);
    }
}

/// <summary>Creates or changes an identity provider set up in the admin interface; every node registers it within seconds.</summary>
public static class SaveSignInProviderHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<SignInProviderResult> Handle(SaveSignInProvider command, AuthProviderStore store, DynamicProviders providers,
        IAccessDirectory people, IPermissions permissions, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var d = command.Draft with { Name = command.Draft.Name.Trim().ToLowerInvariant() };
        if (providers.IsConfigured(d.Name)) {
            return new(false, $"A provider named {d.Name} comes from Neti's configuration; choose another name.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        ProviderRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Providers.FirstOrDefaultAsync(p => p.Name == d.Name, cancellationToken).ConfigureAwait(false);
            if (command.IsNew && record is not null) {
                return new(false, "Another provider already has that name.");
            }
            if (!command.IsNew && record is null) {
                return new(false, "That provider no longer exists.");
            }
            if (ProviderRules.Invalid(d, command.IsNew, record?.ClientSecret is not null, store.Protector.IsAvailable) is { } error) {
                return new(false, error);
            }
            var now = store.Time.GetUtcNow();
            var who = command.ActorName ?? command.ActorSubject ?? "first-time setup";
            if (record is null) {
                record = new ProviderRecord { Name = d.Name, CreatedAt = now, CreatedBy = who };
                db.Providers.Add(record);
            }
            record.DisplayName = d.DisplayName.Trim();
            record.Preset = d.Preset.ToString();
            record.Tenant = d.Preset == SignInPreset.Google ? "google" : d.Tenant.Trim();
            record.ClientId = d.ClientId.Trim();
            if (d.ClientSecret is { Length: > 0 } secret) {
                record.ClientSecret = store.Protector.Protect(secret.Trim(), DynamicProviders.SecretContext(d.Name));
            }
            record.AllowedEmailDomains = [.. d.AllowedEmailDomains.Select(x => x.Trim().ToLowerInvariant()).Distinct()];
            record.RequiredClaims = ProviderPresets.RulesJson(d.RequiredClaims.Select(r => new SignInClaimRule(r.Claim.Trim(), [.. r.Values.Select(v => v.Trim())])));
            record.Enabled = d.Enabled;
            record.UpdatedAt = now;
            record.UpdatedBy = who;
            if (await ProviderRules.LocksOutAsync(d.Name, record, command.ActorSubject, people, permissions, cancellationToken).ConfigureAwait(false) is { } lockout) {
                return new(false, lockout);
            }
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return new(false, "Someone else changed this provider; reload and try again.");
            }
        }
        await providers.ReloadAsync(cancellationToken).ConfigureAwait(false);
        await ProviderRules.ChangedAsync(audit, messaging, command.IsNew ? "auth.provider.created" : "auth.provider.changed",
            command.ActorSubject, command.ActorName, d.Name, ProviderRules.Describe(record), cancellationToken).ConfigureAwait(false);
        return new(true, null);
    }
}

/// <summary>Removes an identity provider set up in the admin interface, unless an owner needs it to sign in.</summary>
public static class DeleteSignInProviderHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<SignInProviderResult> Handle(DeleteSignInProvider command, AuthProviderStore store, DynamicProviders providers,
        IPermissions permissions, IAccessDirectory people, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        if (await ProviderRules.LocksOutAsync(command.Name, null, command.ActorSubject, people, permissions, cancellationToken).ConfigureAwait(false) is { } lockout) {
            return new(false, lockout);
        }
        var owners = permissions.Owners.Subjects;
        if (owners.Any(s => s.StartsWith(command.Name + ":", StringComparison.Ordinal))
            && !owners.Any(s => !s.StartsWith(command.Name + ":", StringComparison.Ordinal))
            && permissions.Owners.Claims.Count == 0) {
            return new(false, "Neti's owners sign in with this provider; removing it would lock them out. Add another owner or provider first.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var record = await db.Providers.FirstOrDefaultAsync(p => p.Name == command.Name, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return new(true, null);
            }
            db.Providers.Remove(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await providers.ReloadAsync(cancellationToken).ConfigureAwait(false);
        await ProviderRules.ChangedAsync(audit, messaging, "auth.provider.deleted", command.ActorSubject, command.ActorName, command.Name, null,
            cancellationToken).ConfigureAwait(false);
        return new(true, null);
    }
}

/// <summary>Registers the providers again after a change on any node.</summary>
public static class SignInProvidersChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static Task Handle(SignInProvidersChanged message, DynamicProviders providers, CancellationToken cancellationToken) =>
        providers.ReloadAsync(cancellationToken);
}

internal sealed class SignInProviderStore(IDbContextFactory<AuthDbContext> databases, IOptions<AuthOptions> auth, IHttpClientFactory http)
    : ISignInProviderStore {
    public async ValueTask<IReadOnlyList<SignInProviderRecordInfo>> ListAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var records = await db.Providers.AsNoTracking().OrderBy(p => p.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return records.Select(r => new SignInProviderRecordInfo(r.Name, r.DisplayName, Enum.Parse<SignInPreset>(r.Preset), r.Tenant, r.ClientId,
                r.ClientSecret is not null, r.AllowedEmailDomains, ProviderPresets.Rules(r.RequiredClaims), r.Enabled, r.UpdatedAt, r.UpdatedBy)).ToList();
        }
    }

    public Uri RedirectUri(string name) => new(auth.Value.IssuerUri, $"signin/{name}");

    public async ValueTask<string?> CheckDiscoveryAsync(SignInPreset preset, string tenant, CancellationToken cancellationToken) {
        if (ProviderPresets.Invalid(preset, tenant) is { } invalid) {
            return invalid;
        }
        var url = ProviderPresets.Authority(preset, tenant) + "/.well-known/openid-configuration";
        try {
            using var client = http.CreateClient("neti.discovery");
            client.Timeout = TimeSpan.FromSeconds(10);
            using var response = await client.GetAsync(new Uri(url), cancellationToken).ConfigureAwait(false);
            return response.IsSuccessStatusCode ? null
                : preset == SignInPreset.Entra ? $"Microsoft didn't recognise that tenant ({(int)response.StatusCode}). Check the tenant id in Entra → Overview."
                : $"The provider answered {(int)response.StatusCode} at {url}. Check the issuer URL.";
        } catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) {
            return $"Neti couldn't reach {url}: {ex.Message}";
        }
    }
}
