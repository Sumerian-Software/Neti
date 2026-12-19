using Neti.Web;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Auth.Pages;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>
/// The first-time setup wizard, served while Neti has no owner. The setup code from Neti's log opens it; the person then
/// connects an identity provider, proves it works by signing in with it, decides who may sign in, and becomes the owner
/// as the account they just tested. Progress lives in a short-lived encrypted cookie, so the wizard resumes where it was.
/// </summary>
internal static class FirstTimeSetup {
    public const string Path = "/admin/setup";
    private const string Cookie = "neti.setup";
    private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] KeptClaims = ["sub", "oid", "email", "preferred_username", "name", "groups", "roles", "hd", "tid", "email_verified", "_claim_names", "hasgroups"];

    private static readonly string[] ConsumerDomains = [
        "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "icloud.com", "me.com", "aol.com",
        "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.com", "zoho.com",
    ];

    private sealed record Tested(string Subject, string? Name, string? Email, List<string[]> Claims);

    private sealed record State(string Code, string? Provider = null, Tested? Tested = null, bool Restricted = false, bool JustSaved = false);

    /// <summary>Whether this browser is part-way through setup, so a failed provider sign-in can come back to it.</summary>
    public static bool InProgress(HttpContext http) => http.Request.Cookies.ContainsKey(Cookie);

    /// <summary>The setup-aware page for a test sign-in the provider refused, in words people can act on.</summary>
    public static IResult TestFailed(HttpContext http, IdentityProvider provider, string? error) =>
        ServerPages.Render<SignInTestFailedPage>(http, new Dictionary<string, object?> {
            [nameof(SignInTestFailedPage.DisplayName)] = provider.DisplayName,
            [nameof(SignInTestFailedPage.Reason)] = Explain(error),
            [nameof(SignInTestFailedPage.Error)] = error,
            [nameof(SignInTestFailedPage.InSetup)] = true,
            [nameof(SignInTestFailedPage.Retry)] = new PageLink(Path, "Back to setup"),
            [nameof(SignInTestFailedPage.Back)] = new PageLink(Path + "/test", "Try the sign-in again"),
        }, StatusCodes.Status400BadRequest);

    internal static string Explain(string? error) => error switch {
        null => "Check the provider's settings and try again.",
        _ when error.Contains("AADSTS7000215", StringComparison.Ordinal) =>
            "The client secret is wrong: in Entra, copy the secret's Value, not its Secret ID, and enter it again.",
        _ when error.Contains("AADSTS7000222", StringComparison.Ordinal) => "The client secret has expired: create a new one in Entra and enter it here.",
        _ when error.Contains("AADSTS50011", StringComparison.Ordinal) =>
            "The redirect URI registered in Entra doesn't match Neti's: copy it exactly from the provider page.",
        _ when error.Contains("AADSTS700016", StringComparison.Ordinal) => "Entra doesn't know that client ID in this tenant: check both IDs on the app's Overview.",
        _ when error.Contains("AADSTS50105", StringComparison.Ordinal) =>
            "Your account isn't assigned to the Neti app: in Enterprise applications → Neti → Users and groups, add yourself or your group.",
        _ when error.Contains("AADSTS65001", StringComparison.Ordinal) => "Consent wasn't given: an Entra admin must grant consent for the app.",
        _ when error.Contains("invalid_client", StringComparison.OrdinalIgnoreCase) => "The provider rejected the client ID or secret: check both and enter the secret again.",
        _ when error.Contains("access_denied", StringComparison.OrdinalIgnoreCase) => "The sign-in was cancelled or refused at the provider.",
        _ when error.Contains("redirect_uri", StringComparison.OrdinalIgnoreCase) => "The provider doesn't accept Neti's redirect URI: register it exactly as shown.",
        _ => "Check the provider's settings and try again.",
    };

    public static void Map(IEndpointRouteBuilder endpoints, string rateLimitPolicy, string codeRateLimitPolicy) {
        endpoints.MapGet(Path, PageAsync).AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/code", CodeAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(codeRateLimitPolicy);
        endpoints.MapGet(Path + "/provider", ProviderPageAsync).AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/provider", ProviderAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/use", UseConfiguredAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapGet(Path + "/test", TestAsync).AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/dev", DevTestAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapGet(Path + "/tested", TestedAsync).AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/restrict", RestrictAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/owner", OwnerAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/rules", (Delegate)ChangeRulesAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/change", (Delegate)ChangeProviderAsync).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(Path + "/restart", (HttpContext http) => { Forget(http); return Results.Redirect(Path); })
            .AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
    }

    // ---- state ----

    private static ITimeLimitedDataProtector Protector(HttpContext http) =>
        http.RequestServices.GetRequiredService<IDataProtectionProvider>().CreateProtector("neti.setup.state").ToTimeLimitedDataProtector();

    private static State? Read(HttpContext http) {
        if (!http.Request.Cookies.TryGetValue(Cookie, out var value)) {
            return null;
        }
        try {
            return JsonSerializer.Deserialize<State>(Protector(http).Unprotect(value), Json);
        } catch (Exception ex) when (ex is CryptographicException or JsonException) {
            return null;
        }
    }

    private static void Save(HttpContext http, State state) =>
        http.Response.Cookies.Append(Cookie, Protector(http).Protect(JsonSerializer.Serialize(state, Json), Lifetime), new CookieOptions {
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/", MaxAge = Lifetime,
        });

    private static void Forget(HttpContext http) {
        http.Response.Cookies.Delete(Cookie, new CookieOptions { Path = "/" });
        http.Response.Cookies.Delete(Cookie, new CookieOptions { Path = "/admin" });
    }

    /// <summary>The wizard's state if it is still valid: Neti has no owner and the code still checks out.</summary>
    private static async Task<(State? State, IResult? Stop)> GuardAsync(HttpContext http, bool post) {
        var ownership = http.RequestServices.GetRequiredService<AccessQueries>();
        if (await ownership.HasOwnerAsync(http.RequestAborted).ConfigureAwait(false)) {
            Forget(http);
            return (null, Results.Redirect("/admin"));
        }
        if (post && !await AntiforgeryCheck.IsValidAsync(http, http.RequestServices.GetRequiredService<IAntiforgery>()).ConfigureAwait(false)) {
            return (null, ServerPages.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest));
        }
        var hadCookie = InProgress(http);
        var state = Read(http);
        if (state is not null && (await ownership.CheckSetupCodeAsync(state.Code, http.RequestAborted).ConfigureAwait(false)).Result != SetupCodeCheck.Valid) {
            Forget(http);
            state = null;
        }
        if (state is null && hadCookie) {
            Forget(http);
            return (null, CodeForm(http, "Your setup session ended. Enter the setup code again to carry on; providers you saved are kept."));
        }
        if (state is not null) {
            Save(http, state);
        }
        return (state, null);
    }

    // ---- pages ----

    private static async Task<IResult> PageAsync(HttpContext http, ProviderRegistry providers, ISignInProviderStore store) {
        var (state, stop) = await GuardAsync(http, post: false).ConfigureAwait(false);
        if (stop is not null) {
            return stop;
        }
        if (state is null) {
            return CodeForm(http, null);
        }
        if (state.Provider is null || providers.Find(state.Provider) is not { } provider) {
            return ProviderChooser(http, providers);
        }
        var added = (await store.ListAsync(http.RequestAborted).ConfigureAwait(false)).FirstOrDefault(p => p.Name == provider.Name);
        if (state.Tested is null) {
            if (state.JustSaved) {
                Save(http, state with { JustSaved = false });
            }
            return TestPage(http, provider, added?.Preset, state.JustSaved);
        }
        if (!state.Restricted) {
            return await RestrictPageAsync(http, provider, state.Tested, added, null).ConfigureAwait(false);
        }
        return OwnerPage(http, provider, state.Tested);
    }

    private static IResult CodeForm(HttpContext http, string? error) => ServerPages.Render<SetupCodePage>(http, new Dictionary<string, object?> {
        [nameof(SetupCodePage.Error)] = error,
        [nameof(SetupCodePage.MemoryMode)] = MemoryMode(http),
    });

    private static bool MemoryMode(HttpContext http) =>
        Neti.Persistence.NetiStorage.IsMemory(http.RequestServices.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>());

    private static IResult ProviderChooser(HttpContext http, ProviderRegistry providers) =>
        ServerPages.Render<SetupProviderChooserPage>(http, new Dictionary<string, object?> {
            [nameof(SetupProviderChooserPage.Choices)] = providers.All.Select(p => new ProviderChoice(p.Name, p.DisplayName,
                p.IsDev ? "Development sign-in. Never use it in production."
                : providers.Configured.Any(c => c.Name == p.Name) ? "Set up in Neti's configuration."
                : $"Added earlier in setup ({p.Name}).")).ToList(),
        });

    private static string NameFor(SignInPreset preset, ProviderRegistry providers) {
        var stem = preset switch { SignInPreset.Entra => "entra", SignInPreset.Google => "google", _ => "sso" };
        var name = stem;
        for (var i = 2; providers.Find(name) is not null; i++) {
            name = $"{stem}{i}";
        }
        return name;
    }

    private static async Task<IResult> ProviderPageAsync(HttpContext http, ProviderRegistry providers, ISignInProviderStore store) {
        var (state, stop) = await GuardAsync(http, post: false).ConfigureAwait(false);
        if (stop is not null || state is null) {
            return stop ?? Results.Redirect(Path);
        }
        if (!Enum.TryParse<SignInPreset>(http.Request.Query["preset"], ignoreCase: true, out var preset)) {
            return Results.Redirect(Path);
        }
        var name = state.Provider is { } current && !providers.Configured.Any(p => p.Name == current) ? current : NameFor(preset, providers);
        var draft = (await store.ListAsync(http.RequestAborted).ConfigureAwait(false)).FirstOrDefault(p => p.Name == name);
        return ProviderForm(http, preset, name, draft?.DisplayName, draft?.Tenant, draft?.ClientId, draft is not null, store, null);
    }

    private static IResult ProviderForm(HttpContext http, SignInPreset preset, string name, string? display, string? tenant, string? clientId,
        bool exists, ISignInProviderStore store, string? error) {
        var redirect = store.RedirectUri(name);
        return ServerPages.Render<SetupProviderFormPage>(http, new Dictionary<string, object?> {
            [nameof(SetupProviderFormPage.Preset)] = preset,
            [nameof(SetupProviderFormPage.Name)] = name,
            [nameof(SetupProviderFormPage.RedirectUri)] = redirect.ToString(),
            [nameof(SetupProviderFormPage.RedirectNotHttps)] = redirect.Scheme == Uri.UriSchemeHttp && !redirect.IsLoopback,
            [nameof(SetupProviderFormPage.DisplayName)] = display,
            [nameof(SetupProviderFormPage.Tenant)] = tenant,
            [nameof(SetupProviderFormPage.ClientId)] = clientId,
            [nameof(SetupProviderFormPage.Exists)] = exists,
            [nameof(SetupProviderFormPage.Error)] = error,
        });
    }

    private static IResult TestPage(HttpContext http, IdentityProvider provider, SignInPreset? preset, bool justSaved) =>
        ServerPages.Render<SetupTestPage>(http, new Dictionary<string, object?> {
            [nameof(SetupTestPage.DisplayName)] = provider.DisplayName,
            [nameof(SetupTestPage.IsDev)] = provider.IsDev,
            [nameof(SetupTestPage.Preset)] = preset,
            [nameof(SetupTestPage.JustSaved)] = justSaved,
        });

    private static List<string> Rules(IdentityProvider provider) => provider.Options is null ? [] : provider.Options.AllowedEmailDomains.Select(d => $"email ends in @{d}")
        .Concat(provider.Options.RequiredClaims.Select(r => $"{r.Claim} is {string.Join(" or ", r.Values)}")).ToList();

    private static async Task<IResult> RestrictPageAsync(HttpContext http, IdentityProvider provider, Tested tested, SignInProviderRecordInfo? added, string? error) {
        var groupIds = tested.Claims.Where(c => c[0] == "groups").Select(c => c[1]).Distinct().ToList();
        var lookup = groupIds.Count > 0 && EntraGroupNames.Supports(provider)
            ? await http.RequestServices.GetRequiredService<EntraGroupNames>().LookupAsync(provider, groupIds, http.RequestAborted).ConfigureAwait(false)
            : null;
        var names = lookup?.Names ?? new Dictionary<string, string>();
        var choosable = added is not null && tested.Claims.Any(c => c[0] is "groups" or "roles");
        var claims = tested.Claims.Where(c => c[0] is not ("_claim_names" or "hasgroups" or "sub" or "oid") && !(choosable && c[0] is "groups" or "roles"))
            .Select(c => new ClaimRow(c[0], c[1], c[0] == "groups" && names.TryGetValue(c[1], out var name) ? name : null)).ToList();
        if (choosable) {
            foreach (var kind in new[] { "groups", "roles" }) {
                var count = tested.Claims.Where(c => c[0] == kind).Select(c => c[1]).Distinct().Count();
                if (count > 0) {
                    claims.Add(new ClaimRow(kind, $"{count} (choose below)"));
                }
            }
        }
        if (added is null) {
            return ServerPages.Render<SetupRulesFromConfigPage>(http, new Dictionary<string, object?> {
                [nameof(SetupRulesFromConfigPage.DisplayName)] = provider.DisplayName,
                [nameof(SetupRulesFromConfigPage.AccountName)] = tested.Name ?? tested.Subject,
                [nameof(SetupRulesFromConfigPage.Subject)] = tested.Subject,
                [nameof(SetupRulesFromConfigPage.Claims)] = claims,
                [nameof(SetupRulesFromConfigPage.Rules)] = Rules(provider),
            });
        }
        var preset = added.Preset;
        var email = tested.Email;
        var domain = email is not null && email.Contains('@', StringComparison.Ordinal) ? email[(email.LastIndexOf('@') + 1)..].ToLowerInvariant() : null;
        var roleIds = tested.Claims.Where(c => c[0] == "roles").Select(c => c[1]).ToHashSet(StringComparer.Ordinal);
        var savedGroups = added.RequiredClaims.SelectMany(r => r.Values).ToHashSet();
        var groups = tested.Claims.Where(c => c[0] is "groups" or "roles").Select(c => c[1]).Distinct()
            .OrderBy(g => names.TryGetValue(g, out var n) ? n : "\uffff" + g, StringComparer.OrdinalIgnoreCase)
            .Select(g => new GroupChoice(g, names.GetValueOrDefault(g), roleIds.Contains(g), savedGroups.Contains(g))).ToList();
        return ServerPages.Render<SetupRulesPage>(http, new Dictionary<string, object?> {
            [nameof(SetupRulesPage.Preset)] = preset,
            [nameof(SetupRulesPage.DisplayName)] = provider.DisplayName,
            [nameof(SetupRulesPage.AccountName)] = tested.Name ?? tested.Subject,
            [nameof(SetupRulesPage.Subject)] = tested.Subject,
            [nameof(SetupRulesPage.Claims)] = claims,
            [nameof(SetupRulesPage.Error)] = error,
            [nameof(SetupRulesPage.Workspace)] = tested.Claims.FirstOrDefault(c => c[0] == "hd")?[1],
            [nameof(SetupRulesPage.Domain)] = domain,
            [nameof(SetupRulesPage.ConsumerDomain)] = domain is not null && ConsumerDomains.Contains(domain),
            [nameof(SetupRulesPage.EmailVerified)] = preset == SignInPreset.Entra
                || tested.Claims.Any(c => c[0] == "email_verified" && string.Equals(c[1], "true", StringComparison.OrdinalIgnoreCase)),
            [nameof(SetupRulesPage.Groups)] = groups,
            [nameof(SetupRulesPage.GroupOverage)] = tested.Claims.Any(c => c[0] is "_claim_names" or "hasgroups"),
            [nameof(SetupRulesPage.NamesLookedUp)] = lookup is { Problem: null },
            [nameof(SetupRulesPage.LookupProblem)] = lookup?.Problem,
        });
    }

    private static IResult OwnerPage(HttpContext http, IdentityProvider provider, Tested tested) =>
        ServerPages.Render<SetupOwnerPage>(http, new Dictionary<string, object?> {
            [nameof(SetupOwnerPage.OwnerName)] = tested.Name ?? tested.Subject,
            [nameof(SetupOwnerPage.Subject)] = tested.Subject,
            [nameof(SetupOwnerPage.DisplayName)] = provider.DisplayName,
            [nameof(SetupOwnerPage.Rules)] = Rules(provider),
            [nameof(SetupOwnerPage.MemoryMode)] = MemoryMode(http),
        });

    // ---- actions ----

    private static async Task<IResult> CodeAsync(HttpContext http, AccessQueries ownership, IAuditWriter audit) {
        var (_, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null) {
            return stop;
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var code = form["setup_code"].ToString().Trim();
        var (result, left) = code.Length is 0 or > 64 ? (SetupCodeCheck.Wrong, -1) : await ownership.CheckSetupCodeAsync(code, http.RequestAborted).ConfigureAwait(false);
        switch (result) {
            case SetupCodeCheck.Valid:
                Save(http, new State(code));
                return Results.Redirect(Path);
            case SetupCodeCheck.Owned:
                return Results.Redirect("/admin");
            case SetupCodeCheck.Unavailable:
                await audit.WriteAsync(new AuditEvent { Action = "access.setup.code", Outcome = AuditOutcome.Denied, Reason = "no code available" },
                    http.RequestAborted).ConfigureAwait(false);
                return ServerPages.Message(http, "No setup code is waiting",
                    "The code expired or was used. Restart every Neti instance and one of them prints a new code in its log.", StatusCodes.Status410Gone);
            case SetupCodeCheck.Locked:
                await audit.WriteAsync(new AuditEvent { Action = "access.setup.code", Outcome = AuditOutcome.Denied, Reason = "too many wrong codes" },
                    http.RequestAborted).ConfigureAwait(false);
                return CodeForm(http, "Too many wrong codes were tried. Wait 15 minutes, then enter the code from Neti's log.");
            default:
                await audit.WriteAsync(new AuditEvent { Action = "access.setup.code", Outcome = AuditOutcome.Denied, Reason = "wrong code" },
                    http.RequestAborted).ConfigureAwait(false);
                return CodeForm(http, left > 0
                    ? $"That isn't the setup code. {left} {(left == 1 ? "attempt" : "attempts")} left before setup pauses for 15 minutes."
                    : "Enter the setup code from Neti's log.");
        }
    }

    private static async Task<IResult> ChangeRulesAsync(HttpContext http) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is null) {
            return stop ?? Results.Redirect(Path);
        }
        Save(http, state with { Restricted = false });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> ChangeProviderAsync(HttpContext http) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is null) {
            return stop ?? Results.Redirect(Path);
        }
        Save(http, state with { Provider = null, Tested = null, Restricted = false });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> UseConfiguredAsync(HttpContext http, ProviderRegistry providers) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is null) {
            return stop ?? Results.Redirect(Path);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        if (providers.Find(form["provider"]) is not { } provider) {
            return Results.Redirect(Path);
        }
        Save(http, state with { Provider = provider.Name, Tested = null, Restricted = false });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> ProviderAsync(HttpContext http, ProviderRegistry providers, ISignInProviderStore store, IMessageBus bus) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is null) {
            return stop ?? Results.Redirect(Path);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        if (!Enum.TryParse<SignInPreset>(form["preset"], out var preset)) {
            return Results.Redirect(Path);
        }
        var name = form["name"].ToString();
        var display = form["display"].ToString();
        var tenant = preset == SignInPreset.Google ? "google" : form["tenant"].ToString();
        var clientId = form["client_id"].ToString();
        var secret = form["client_secret"].ToString();
        var exists = (await store.ListAsync(http.RequestAborted).ConfigureAwait(false)).Any(p => p.Name == name);
        if (await store.CheckDiscoveryAsync(preset, tenant, http.RequestAborted).ConfigureAwait(false) is { } problem) {
            return ProviderForm(http, preset, name, display, tenant, clientId, exists, store, problem);
        }
        var result = await bus.InvokeAsync<SignInProviderResult>(new SaveSignInProvider(
            new SignInProviderDraft(name, display, preset, tenant, clientId, string.IsNullOrEmpty(secret) ? null : secret, [], []),
            IsNew: !exists, ActorSubject: null, ActorName: null), http.RequestAborted).ConfigureAwait(false);
        if (!result.Succeeded) {
            return ProviderForm(http, preset, name, display, tenant, clientId, exists, store, result.Error);
        }
        await http.RequestServices.GetRequiredService<DynamicProviders>().ReloadAsync(http.RequestAborted).ConfigureAwait(false);
        Save(http, state with { Provider = name, Tested = null, Restricted = false, JustSaved = true });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> TestAsync(HttpContext http, ProviderRegistry providers) {
        var (state, stop) = await GuardAsync(http, post: false).ConfigureAwait(false);
        if (stop is not null || state?.Provider is null || providers.Find(state.Provider) is not { IsDev: false } provider) {
            return stop ?? Results.Redirect(Path);
        }
        if (provider.Options?.Authority is { } authority) {
            var store = http.RequestServices.GetRequiredService<ISignInProviderStore>();
            if (await store.CheckDiscoveryAsync(SignInPreset.Oidc, authority, http.RequestAborted).ConfigureAwait(false) is { } problem) {
                return TestFailed(http, provider, problem);
            }
        }
        var properties = new AuthenticationProperties { RedirectUri = Path + "/tested" };
        return Results.Challenge(properties, [provider.Scheme]);
    }

    private static async Task<IResult> TestedAsync(HttpContext http, ProviderRegistry providers) {
        var (state, stop) = await GuardAsync(http, post: false).ConfigureAwait(false);
        var external = await http.AuthenticateAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        if (stop is not null || state?.Provider is null || providers.Find(state.Provider) is not { } provider) {
            return stop ?? Results.Redirect(Path);
        }
        if (!external.Succeeded) {
            return ServerPages.Message(http, "The test sign-in didn't finish", "Go back and try again; if it keeps failing, check the provider's settings.",
                StatusCodes.Status400BadRequest, new PageLink(Path, "Back to setup"));
        }
        return Remember(http, state, provider, external.Principal!);
    }

    private static async Task<IResult> DevTestAsync(HttpContext http, ProviderRegistry providers, IOptions<DevSignInOptions> dev) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state?.Provider is null || providers.Find(state.Provider) is not { IsDev: true } provider) {
            return stop ?? Results.Redirect(Path);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var email = form["dev_email"].ToString().Trim().ToLowerInvariant();
        if (!email.Contains('@', StringComparison.Ordinal) || !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(form["dev_password"].ToString())), SHA256.HashData(Encoding.UTF8.GetBytes(dev.Value.Password)))) {
            return ServerPages.Message(http, "Test sign-in refused", "Check the email and the dev passphrase.", StatusCodes.Status400BadRequest, new PageLink(Path, "Back to setup"));
        }
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", email), new Claim("name", email), new Claim("email", email)], IdentityProvider.DevName));
        return Remember(http, state, provider, principal);
    }

    private static IResult Remember(HttpContext http, State state, IdentityProvider provider, ClaimsPrincipal principal) {
        var (user, refusal) = provider.Admit(principal);
        if (user is null) {
            return ServerPages.Message(http, "That account can't sign in",
                $"{provider.DisplayName} signed you in, but its rules in Neti turn this account away ({refusal}). Use an account they allow.",
                StatusCodes.Status403Forbidden, new PageLink(Path, "Back to setup"));
        }
        var email = principal.FindFirst("email")?.Value ?? principal.FindFirst("preferred_username")?.Value;
        var claims = principal.Claims.Where(c => KeptClaims.Contains(c.Type)).Select(c => new[] { c.Type, c.Value }).Take(60).ToList();
        Save(http, state with { Tested = new Tested(user.Subject, user.Name, email, claims), Restricted = false });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> RestrictAsync(HttpContext http, ProviderRegistry providers, ISignInProviderStore store, IMessageBus bus) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is not { Provider: { } name, Tested: { } tested } || providers.Find(name) is not { } provider) {
            return stop ?? Results.Redirect(Path);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var mode = form["mode"].ToString();
        var record = (await store.ListAsync(http.RequestAborted).ConfigureAwait(false)).FirstOrDefault(p => p.Name == name);
        if (record is { Preset: SignInPreset.Google } && mode is not ("workspace" or "domain")) {
            return await RestrictPageAsync(http, provider, tested, record, "Limit Google sign-in to your Workspace or its email domain; any Google account could sign in otherwise.").ConfigureAwait(false);
        }
        if (record is not null && mode != "keep") {
            var groups = form["group"].Where(g => tested.Claims.Any(c => c[0] is "groups" or "roles" && c[1] == g)).Select(g => g!).ToList();
            var ticked = tested.Claims.Where(c => c[0] is "groups" or "roles" && groups.Contains(c[1])).Select(c => c[0]).Distinct().ToList();
            if (ticked.Count > 1) {
                return await RestrictPageAsync(http, provider, tested, record,
                    "Tick groups or roles, not both: someone would have to match one of each.").ConfigureAwait(false);
            }
            var groupClaim = ticked.FirstOrDefault() ?? "groups";
            IReadOnlyList<string> domains = mode == "domain" && form["domain"].ToString() is { Length: > 0 } d ? [d] : [];
            var rules = new List<SignInClaimRule>();
            if (groups.Count > 0) {
                rules.Add(new SignInClaimRule(groupClaim, groups));
            }
            if (mode == "workspace" && form["hd"].ToString() is { Length: > 0 } hd && tested.Claims.Any(c => c[0] == "hd" && c[1] == hd)) {
                rules.Add(new SignInClaimRule("hd", [hd]));
            }
            var result = await bus.InvokeAsync<SignInProviderResult>(new SaveSignInProvider(
                new SignInProviderDraft(record.Name, record.DisplayName, record.Preset, record.Tenant, record.ClientId, null, domains, rules),
                IsNew: false, ActorSubject: null, ActorName: null), http.RequestAborted).ConfigureAwait(false);
            if (!result.Succeeded) {
                return await RestrictPageAsync(http, provider, tested, record, result.Error).ConfigureAwait(false);
            }
            await http.RequestServices.GetRequiredService<DynamicProviders>().ReloadAsync(http.RequestAborted).ConfigureAwait(false);
            var updated = providers.Find(name)!;
            var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim(updated.SubjectClaim, tested.Subject[(name.Length + 1)..]),
                .. tested.Claims.Select(c => new Claim(c[0], c[1]))], name));
            if (updated.Admit(principal).User is null) {
                return await RestrictPageAsync(http, updated, tested, record, "Those rules would turn your own account away. Choose rules your account meets.").ConfigureAwait(false);
            }
        }
        Save(http, state with { Restricted = true });
        return Results.Redirect(Path);
    }

    private static async Task<IResult> OwnerAsync(HttpContext http, ProviderRegistry providers, IMessageBus bus, IAuditWriter audit, TimeProvider time,
        IOptions<AuthOptions> options) {
        var (state, stop) = await GuardAsync(http, post: true).ConfigureAwait(false);
        if (stop is not null || state is not { Provider: { } name, Tested: { } tested, Restricted: true } || providers.Find(name) is not { } provider) {
            return stop ?? Results.Redirect(Path);
        }
        if (!await bus.InvokeAsync<bool>(new ClaimOwnership(tested.Subject, tested.Name, state.Code), http.RequestAborted).ConfigureAwait(false)) {
            Forget(http);
            return ServerPages.Message(http, "Setup is already finished", "Someone else completed setup, or the code is no longer valid.",
                StatusCodes.Status409Conflict, new PageLink("/admin", "Go to Neti"));
        }
        await RetireAbandonedAsync(http, name).ConfigureAwait(false);
        var user = new SignedInUser(tested.Subject, tested.Name);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(tested.Claims.Select(c => new Claim(c[0], c[1])), name));
        await SignIns.RecordAsync(http, provider, user, principal).ConfigureAwait(false);
        await WebSignIn.Admin.IssueAsync(http, user, provider.Name, audit, time, options.Value).ConfigureAwait(false);
        Forget(http);
        return Results.Redirect("/admin/welcome");
    }

    /// <summary>Providers started during setup and then left without rules would let anyone in once Neti has an owner; they're turned off.</summary>
    private static async Task RetireAbandonedAsync(HttpContext http, string chosen) {
        var databases = http.RequestServices.GetRequiredService<Microsoft.EntityFrameworkCore.IDbContextFactory<AuthDbContext>>();
        var db = await databases.CreateDbContextAsync(http.RequestAborted).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var abandoned = (await db.Providers.Where(p => p.Name != chosen && p.Enabled && p.CreatedBy == "first-time setup")
                    .ToListAsync(http.RequestAborted).ConfigureAwait(false))
                .Where(p => p.AllowedEmailDomains.Count == 0 && ProviderPresets.Rules(p.RequiredClaims).Count == 0).ToList();
            foreach (var provider in abandoned) {
                provider.Enabled = false;
            }
            if (abandoned.Count > 0) {
                await db.SaveChangesAsync(http.RequestAborted).ConfigureAwait(false);
                await http.RequestServices.GetRequiredService<DynamicProviders>().ReloadAsync(http.RequestAborted).ConfigureAwait(false);
            }
        }
    }
}
