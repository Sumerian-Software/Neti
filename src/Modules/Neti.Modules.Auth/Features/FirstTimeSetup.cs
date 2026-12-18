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
    public static IResult TestFailed(HttpContext http, IdentityProvider provider, string? error) {
        var e = HtmlPage.Encoder;
        var reason = Explain(error);
        return HtmlPage.Render(http, "The test sign-in failed", $$"""
            {{Steps(3)}}
            <h1>The test sign-in failed</h1>
            <p>{{e.Encode(provider.DisplayName)}} didn't complete the sign-in. {{e.Encode(reason)}}</p>
            {{(error is null ? "" : $"<details><summary class=\"hint\">What the provider said</summary><code class=\"copy\">{e.Encode(error)}</code></details>")}}
            <a class="button" href="{{Path}}">Back to setup</a>
            <div class="links"><a href="{{Path}}/test">Try the sign-in again</a></div>
            """, StatusCodes.Status400BadRequest, wide: true);
    }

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
            HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/admin", MaxAge = Lifetime,
        });

    private static void Forget(HttpContext http) => http.Response.Cookies.Delete(Cookie, new CookieOptions { Path = "/admin" });

    /// <summary>The wizard's state if it is still valid: Neti has no owner and the code still checks out.</summary>
    private static async Task<(State? State, IResult? Stop)> GuardAsync(HttpContext http, bool post) {
        var ownership = http.RequestServices.GetRequiredService<AccessQueries>();
        if (await ownership.HasOwnerAsync(http.RequestAborted).ConfigureAwait(false)) {
            Forget(http);
            return (null, Results.Redirect("/admin"));
        }
        if (post && !await AntiforgeryCheck.IsValidAsync(http, http.RequestServices.GetRequiredService<IAntiforgery>()).ConfigureAwait(false)) {
            return (null, HtmlPage.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest));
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

    private static string Steps(int now) {
        string[] names = ["Setup code", "Identity provider", "Test sign-in", "Who can sign in", "Owner", "First server", "Prompt security"];
        return "<ol class=\"steps\" role=\"list\" aria-label=\"Setup progress\">" + string.Concat(names.Select((n, i) =>
            $"<li class=\"{(i + 1 < now ? "done" : i + 1 == now ? "now" : "")}\"{(i + 1 == now ? " aria-current=\"step\"" : "")}>{(i + 1 < now ? "✓ " : "")}{n}</li>")) + "</ol>";
    }

    private static string Token(HttpContext http) {
        var e = HtmlPage.Encoder;
        var tokens = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        return $"<input type=\"hidden\" name=\"{e.Encode(tokens.FormFieldName)}\" value=\"{e.Encode(tokens.RequestToken ?? "")}\">";
    }

    private static string Error(string? error) => error is null ? "" : $"<p class=\"error\">{HtmlPage.Encoder.Encode(error)}</p>";

    private static string StartOver(HttpContext http) =>
        $"<form method=\"post\" action=\"{Path}/restart\" class=\"links\">{Token(http)}<button type=\"submit\" class=\"link\">Start over</button></form>";

    private static IResult CodeForm(HttpContext http, string? error) => HtmlPage.Render(http, "Set up Neti", $$"""
        {{Steps(1)}}
        <form method="post" action="{{Path}}/code">
          <h1>Set up Neti</h1>
          {{MemoryNote(http)}}
          <p>Neti has no owner yet. These steps connect your identity provider, decide who can sign in, and make you the owner. They take about five minutes.</p>
          <p>When Neti started it printed a one-time setup code in its log, like <code>K7QM-2XRA-9DPE</code>. It proves you run this server, and lasts 24 hours.</p>
          <p class="hint">Find it with <code>docker logs &lt;container&gt; | grep "setup code"</code> or <code>kubectl logs deploy/neti | grep "setup code"</code>. With several instances, only one prints it; check each.</p>
          {{Error(error)}}
          {{Token(http)}}
          <label for="setup_code">Setup code</label>
          <input id="setup_code" name="setup_code" type="text" required autocomplete="off" spellcheck="false" autocapitalize="characters" maxlength="64" autofocus>
          <button class="button" type="submit">Continue</button>
        </form>
        """, wide: true);

    private static string MemoryNote(HttpContext http) =>
        Neti.Persistence.NetiStorage.IsMemory(http.RequestServices.GetRequiredService<Microsoft.Extensions.Configuration.IConfiguration>())
            ? "<p class=\"warn\">⚠ Memory mode: Neti has no database, so this setup, the owner, sign-in, servers and audit last only until Neti stops. "
                + "Set <code>ConnectionStrings:Postgres</code> first to keep them.</p>"
            : "";

    private static IResult ProviderChooser(HttpContext http, ProviderRegistry providers) {
        var e = HtmlPage.Encoder;
        var all = providers.All;
        var choices = string.Concat(all.Select(p => $$"""
            <label class="choice"><input type="radio" name="provider" value="{{e.Encode(p.Name)}}" required>
              <span>{{e.Encode(p.DisplayName)}}<small>{{(p.IsDev ? "Development sign-in. Never use it in production." : providers.Configured.Any(c => c.Name == p.Name) ? "Set up in Neti's configuration." : $"Added earlier in setup ({p.Name}).")}}</small></span></label>
            """));
        var existing = all.Count == 0 ? "" : $$"""
            <form method="post" action="{{Path}}/use">
              {{Token(http)}}
              <fieldset><legend>Use a provider that's already set up</legend>{{choices}}</fieldset>
              <button class="button secondary" type="submit">Use this provider</button>
            </form>
            <p class="hint" style="margin:1.25rem 0 .5rem">Or connect a new one:</p>
            """;
        return HtmlPage.Render(http, "Connect your identity provider", $$"""
            {{Steps(2)}}
            <h1>Connect your identity provider</h1>
            <p>People sign in to Neti with the accounts your organisation already has. Neti never sees their passwords.</p>
            {{existing}}
            <a class="button{{(all.Count == 0 ? "" : " secondary")}}" href="{{Path}}/provider?preset=entra">Microsoft Entra ID</a>
            <a class="button secondary" href="{{Path}}/provider?preset=google">Google Workspace</a>
            <a class="button secondary" href="{{Path}}/provider?preset=oidc">Other OpenID Connect provider (Okta, Auth0, Keycloak, JumpCloud…)</a>
            {{StartOver(http)}}
            """, wide: true);
    }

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
        var e = HtmlPage.Encoder;
        var redirect = store.RedirectUri(name).ToString();
        var (title, guide, tenantField) = preset switch {
            SignInPreset.Entra => ("Microsoft Entra ID",
                $"""
                <ol class="guide">
                  <li>In the Entra admin centre, open <a href="https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/CreateApplicationBlade" target="_blank" rel="noopener">App registrations → New registration</a>. Name it Neti and choose <b>Accounts in this organizational directory only</b>.</li>
                  <li>Under <b>Redirect URI</b> pick <b>Web</b> and paste the address below.</li>
                  <li>From <b>Overview</b>, copy the <b>Application (client) ID</b> and the <b>Directory (tenant) ID</b>.</li>
                  <li>Under <b>Certificates &amp; secrets</b>, add a client secret and copy its <b>Value</b> (not the Secret ID). Note when it expires: sign-in stops working that day until you enter a new one.</li>
                  <li>Under <b>Token configuration → Add groups claim</b>, choose <b>Groups assigned to the application</b>.</li>
                  <li>In <b>Enterprise applications → Neti → Properties</b>, set <b>Assignment required</b> to Yes, then under <b>Users and groups</b> assign the group of people who should use Neti. Entra then turns everyone else away before Neti sees them.</li>
                </ol>
                """,
                $"""<label for="tenant">Directory (tenant) ID</label><input id="tenant" name="tenant" type="text" required aria-describedby="tenant-hint" value="{e.Encode(tenant ?? "")}" placeholder="0b6f2d6c-…"><span class="hint" id="tenant-hint">The GUID from Overview, or your tenant's domain such as contoso.onmicrosoft.com.</span>"""),
            SignInPreset.Google => ("Google Workspace",
                """
                <ol class="guide">
                  <li>In the Google Cloud console, open <a href="https://console.cloud.google.com/apis/credentials/consent" target="_blank" rel="noopener">OAuth consent screen</a> and choose <b>Internal</b>, so only accounts in your Workspace can sign in. External would let any Google account try.</li>
                  <li>Open <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener">Credentials → Create credentials → OAuth client ID</a>, choose <b>Web application</b>, and add the address below under <b>Authorized redirect URIs</b>.</li>
                  <li>Copy the <b>Client ID</b> and <b>Client secret</b>.</li>
                </ol>
                """, ""),
            _ => ("OpenID Connect provider",
                """
                <ol class="guide">
                  <li>Register Neti as a <b>web application</b> (a confidential client using the authorization code flow).</li>
                  <li>Allow the redirect URI below, and the scopes <code>openid profile email</code>.</li>
                  <li>Copy the issuer URL, client ID and client secret.</li>
                </ol>
                """,
                $"""<label for="tenant">Issuer URL</label><input id="tenant" name="tenant" type="url" required value="{e.Encode(tenant ?? "")}" placeholder="https://login.example.com">"""),
        };
        return HtmlPage.Render(http, $"Connect {title}", $$"""
            {{Steps(2)}}
            <form method="post" action="{{Path}}/provider">
              <h1>Connect {{e.Encode(title)}}</h1>
              {{guide}}
              <label for="redirect">Redirect URI</label>
              <input id="redirect" class="copy" type="text" readonly value="{{e.Encode(redirect)}}">
              {{(redirect.StartsWith("http://", StringComparison.Ordinal) && !new Uri(redirect).IsLoopback
                  ? "<p class=\"warn\">This address isn't https, and Entra and Google only accept https here. Set Neti:Auth:Issuer to Neti's public https address and restart Neti.</p>" : "")}}
              {{Error(error)}}
              {{Token(http)}}
              <input type="hidden" name="preset" value="{{preset}}">
              <input type="hidden" name="name" value="{{e.Encode(name)}}">
              <label for="display">Name on the sign-in button</label>
              <input id="display" name="display" type="text" required maxlength="100" value="{{e.Encode(display ?? title.Replace(" provider", "", StringComparison.Ordinal))}}">
              {{tenantField}}
              <label for="client_id">Client ID</label>
              <input id="client_id" name="client_id" type="text" required value="{{e.Encode(clientId ?? "")}}">
              <label for="client_secret">Client secret</label>
              <input id="client_secret" name="client_secret" type="password" autocomplete="off" {{(exists ? "placeholder=\"Leave blank to keep the stored secret\"" : "required")}}>
              <button class="button" type="submit">Save and continue</button>
            </form>
            <div class="links"><a href="{{Path}}">Choose a different provider</a></div>
            """, wide: true);
    }

    private static IResult TestPage(HttpContext http, IdentityProvider provider, SignInPreset? preset, bool justSaved) {
        var e = HtmlPage.Encoder;
        var action = provider.IsDev
            ? $$"""
                <form method="post" action="{{Path}}/dev">
                  {{Token(http)}}
                  <label for="email">Email</label><input id="email" name="dev_email" type="email" required autocomplete="username">
                  <label for="password">Dev passphrase</label><input id="password" name="dev_password" type="password" required>
                  <button class="button" type="submit">Test sign-in</button>
                </form>
                """
            : $"<a class=\"button\" href=\"{Path}/test\">Sign in with {e.Encode(provider.DisplayName)}</a>";
        return HtmlPage.Render(http, "Test sign-in", $$"""
            {{Steps(3)}}
            <h1>Test sign-in with {{e.Encode(provider.DisplayName)}}</h1>
            {{(justSaved ? "<p class=\"ok\">Saved. Neti found the provider's sign-in settings. Nobody can sign in with it until setup is finished.</p>" : "")}}
            <p>Sign in with your own account. Neti shows you what your provider sends back before anything depends on it, and this account becomes Neti's owner at the end.</p>
            {{action}}
            <form method="post" action="{{Path}}/change" class="links">
              {{Token(http)}}
              {{(preset is { } p ? $"<a href=\"{Path}/provider?preset={p}\">Change its settings</a>" : "")}}
              <button type="submit" class="link">Choose a different provider</button>
            </form>
            """, wide: true);
    }

    private static async Task<IResult> RestrictPageAsync(HttpContext http, IdentityProvider provider, Tested tested, SignInProviderRecordInfo? added, string? error) {
        var e = HtmlPage.Encoder;
        var groupIds = tested.Claims.Where(c => c[0] == "groups").Select(c => c[1]).Distinct().ToList();
        var lookup = groupIds.Count > 0 && EntraGroupNames.Supports(provider)
            ? await http.RequestServices.GetRequiredService<EntraGroupNames>().LookupAsync(provider, groupIds, http.RequestAborted).ConfigureAwait(false)
            : null;
        var names = lookup?.Names ?? new Dictionary<string, string>();
        string Value(string type, string value) => type == "groups" && names.TryGetValue(value, out var name)
            ? $"<b>{e.Encode(name)}</b> <code>{e.Encode(value)}</code>"
            : e.Encode(value);
        var choosable = added is not null && tested.Claims.Any(c => c[0] is "groups" or "roles");
        var claims = string.Concat(tested.Claims.Where(c => c[0] is not ("_claim_names" or "hasgroups" or "sub" or "oid") && !(choosable && c[0] is "groups" or "roles"))
            .Select(c => $"<tr><td>{e.Encode(c[0])}</td><td>{Value(c[0], c[1])}</td></tr>"));
        if (choosable) {
            foreach (var kind in new[] { "groups", "roles" }) {
                var count = tested.Claims.Where(c => c[0] == kind).Select(c => c[1]).Distinct().Count();
                if (count > 0) {
                    claims += $"<tr><td>{kind}</td><td>{count} (choose below)</td></tr>";
                }
            }
        }
        var shown = $"""
            <p>{e.Encode(provider.DisplayName)} signed you in as <b>{e.Encode(tested.Name ?? tested.Subject)}</b>. What it sent about you:</p>
            <table class="claims"><tr><td>account id</td><td><code>{e.Encode(tested.Subject)}</code> (what Neti records your actions against)</td></tr>{claims}</table>
            """;
        if (added is null) {
            var rules = provider.Options is null ? [] : provider.Options.AllowedEmailDomains.Select(d => $"email ends in @{d}")
                .Concat(provider.Options.RequiredClaims.Select(r => $"{r.Claim} is {string.Join(" or ", r.Values)}")).ToList();
            return HtmlPage.Render(http, "Who can sign in", $$"""
                {{Steps(4)}}
                <form method="post" action="{{Path}}/restrict">
                  <h1>Who can sign in</h1>
                  {{shown}}
                  <p>This provider comes from Neti's configuration, so its rules are set there:
                    {{(rules.Count == 0 ? "<span class=\"warn\">anyone with an account at this provider can sign in.</span>" : e.Encode(string.Join("; ", rules)) + ".")}}</p>
                  {{Token(http)}}
                  <input type="hidden" name="mode" value="keep">
                  <button class="button" type="submit">Continue</button>
                </form>
                """, wide: true);
        }
        var preset = added.Preset;
        var email = tested.Email;
        var domain = email is not null && email.Contains('@', StringComparison.Ordinal) ? email[(email.LastIndexOf('@') + 1)..].ToLowerInvariant() : null;
        var consumer = domain is not null && ConsumerDomains.Contains(domain);
        var verified = preset == SignInPreset.Entra
            || tested.Claims.Any(c => c[0] == "email_verified" && string.Equals(c[1], "true", StringComparison.OrdinalIgnoreCase));
        var hd = tested.Claims.FirstOrDefault(c => c[0] == "hd")?[1];
        var groups = tested.Claims.Where(c => c[0] is "groups" or "roles").Select(c => c[1]).Distinct().ToList();
        var overage = tested.Claims.Any(c => c[0] is "_claim_names" or "hasgroups");
        var savedGroups = added.RequiredClaims.SelectMany(r => r.Values).ToHashSet();

        var scope = new System.Text.StringBuilder();
        if (preset == SignInPreset.Google && hd is not null) {
            scope.Append($$"""
                <label class="choice"><input type="radio" name="mode" value="workspace" checked>
                  <span>Accounts in the <b>{{e.Encode(hd)}}</b> Workspace<small>Recommended. Google vouches for this, so outside accounts can't get in even with a lookalike email.</small></span></label>
                <input type="hidden" name="hd" value="{{e.Encode(hd)}}">
                """);
        }
        if (domain is not null && !consumer && verified) {
            var recommended = preset != SignInPreset.Entra && !(preset == SignInPreset.Google && hd is not null);
            scope.Append($$"""
                <label class="choice"><input type="radio" name="mode" value="domain" {{(recommended ? "checked" : "")}}>
                  <span>People with an <b>@{{e.Encode(domain)}}</b> email<small>{{(recommended ? "Recommended. " : "")}}Anyone else is turned away by Neti, and so is anyone whose address the provider hasn't verified.</small></span></label>
                <input type="hidden" name="domain" value="{{e.Encode(domain)}}">
                """);
        }
        var anyoneChecked = scope.Length == 0 || preset == SignInPreset.Entra;
        if (preset != SignInPreset.Google) {
            scope.Append($$"""
            <label class="choice"><input type="radio" name="mode" value="anyone" {{(anyoneChecked ? "checked" : "")}}>
              <span>{{(preset == SignInPreset.Entra ? "Whoever Entra lets in" : $"Anyone who can sign in to {e.Encode(provider.DisplayName)}")}}<small class="{{(preset == SignInPreset.Entra ? "" : "warn")}}">{{(preset == SignInPreset.Entra
                ? "With Assignment required set in Entra, that's only the people you assigned. Tick their group below so Neti checks it too."
                : "⚠ Including guests and contractors, and anyone at all if the provider lets people sign themselves up, unless you tick a group below. They can use every server you add later.")}}</small></span></label>
            """);
        }
        var consumerNote = consumer
            ? $"<p class=\"warn\">⚠ {e.Encode(domain!)} is a public email service, so limiting sign-in to it would let anyone with a {e.Encode(domain!)} address in. Use a group instead.</p>"
            : domain is not null && !verified
                ? "<p class=\"warn\">⚠ Your provider didn't say this email address is verified, so Neti can't limit sign-in by email domain. Use a group, or have the provider send <code>email_verified</code>.</p>"
                : "";
        if (preset == SignInPreset.Google && scope.Length == 0) {
            consumerNote += "<p class=\"warn\">⚠ That's a personal Google account. Google sign-in has to be limited to your Workspace: test again with an account in your Google Workspace.</p>";
        }
        var roleIds = tested.Claims.Where(c => c[0] == "roles").Select(c => c[1]).ToHashSet(StringComparer.Ordinal);
        var unnamed = groups.Count(g => !roleIds.Contains(g) && !names.ContainsKey(g));
        var groupHint = preset != SignInPreset.Entra ? ""
            : lookup is null
                ? "<p class=\"hint\">Entra sends group object IDs. Neti shows their names when the provider has a client secret and the app registration has the Microsoft Graph application permission GroupMember.Read.All with admin consent. Until then, find each group's ID under Groups → the group → Overview.</p>"
                : lookup.Problem is { } problem
                    ? $"<p class=\"hint\">Entra sends group object IDs. {e.Encode(problem)} Until then, find each group's ID under Groups → the group → Overview. <a href=\"{Path}\">Look up names again</a></p>"
                    : unnamed > 0
                        ? "<p class=\"hint\">IDs without a name aren't groups Neti can name: usually directory roles such as Global Administrator, which Entra lists alongside groups.</p>"
                        : "";
        var assignedTip = preset == SignInPreset.Entra && groups.Count > 5
            ? "<p class=\"hint\">That's a lot of groups. In the app registration's Token configuration, set the groups claim to <b>Groups assigned to the application</b>, assign the group that should use Neti, and test again: only that group will be listed.</p>"
            : "";
        string Label(string g) => names.TryGetValue(g, out var label)
            ? $"<b>{e.Encode(label)}</b> <code>{e.Encode(g)}</code>"
            : roleIds.Contains(g) ? $"<code>{e.Encode(g)}</code> <span class=\"hint\">(role)</span>"
            : $"<code>{e.Encode(g)}</code>{(preset == SignInPreset.Entra && lookup is { Problem: null } ? " <span class=\"hint\">(not a group: probably a directory role)</span>" : "")}";
        var groupChoices = groups.Count > 0
            ? $"<fieldset><legend>{(preset == SignInPreset.Entra ? "And only members of any ticked group (recommended: the group you assigned)" : "And only members of any ticked group (optional)")}</legend>"
                + groupHint + assignedTip
                + string.Concat(groups.OrderBy(g => names.TryGetValue(g, out var n) ? n : "\uffff" + g, StringComparer.OrdinalIgnoreCase).Select(g =>
                    $"<label class=\"choice\"><input type=\"checkbox\" name=\"group\" value=\"{e.Encode(g)}\" {(savedGroups.Contains(g) ? "checked" : "")}><span>{Label(g)}</span></label>"))
                + "</fieldset>"
            : overage
                ? "<p class=\"warn\">Your account is in too many groups for Entra to list them in the sign-in. In Token configuration, set the groups claim to <b>Groups assigned to the application</b>, then test again.</p>"
                : "<p class=\"hint\">Your sign-in carried no groups. To limit sign-in to a group, add a groups claim at your provider (in Entra: Token configuration → Add groups claim → Groups assigned to the application) and test again.</p>";
        return HtmlPage.Render(http, "Who can sign in", $$"""
            {{Steps(4)}}
            <form method="post" action="{{Path}}/restrict">
              <h1>Who can sign in</h1>
              {{shown}}
              {{Error(error)}}
              {{Token(http)}}
              {{consumerNote}}
              <fieldset><legend>Who may sign in to Neti</legend>{{scope}}</fieldset>
              {{groupChoices}}
              <button class="button" type="submit">Save and continue</button>
            </form>
            """, wide: true);
    }

    private static IResult OwnerPage(HttpContext http, IdentityProvider provider, Tested tested) {
        var e = HtmlPage.Encoder;
        var rules = provider.Options is null ? [] : provider.Options.AllowedEmailDomains.Select(d => $"email ends in @{d}")
            .Concat(provider.Options.RequiredClaims.Select(r => $"{r.Claim} is {string.Join(" or ", r.Values)}")).ToList();
        return HtmlPage.Render(http, "Become the owner", $$"""
            {{Steps(5)}}
            <h1>Become Neti's owner</h1>
            {{MemoryNote(http)}}
            <dl>
              <dt>Owner</dt><dd>{{e.Encode(tested.Name ?? tested.Subject)}} <span class="hint">({{e.Encode(tested.Subject)}})</span></dd>
              <dt>Signs in with</dt><dd>{{e.Encode(provider.DisplayName)}}</dd>
              <dt>Who can sign in</dt><dd>{{(rules.Count == 0 ? "<span class=\"warn\">anyone with an account there</span>" : e.Encode(string.Join(" and ", rules)))}}</dd>
            </dl>
            <form method="post" action="{{Path}}/rules" class="links">
              {{Token(http)}}<button type="submit" class="link">Change who can sign in</button>
              <button type="submit" class="link" formaction="{{Path}}/change">Change the provider</button>
            </form>
            <p style="margin-top:1rem">The owner holds every permission and can make other people owners later, on the Roles page. If this account is ever lost, naming an owner in Neti's configuration (<code>Neti:Auth:Administrators</code>) and restarting always restores access.</p>
            <form method="post" action="{{Path}}/owner">
              {{Token(http)}}
              <button class="button" type="submit">Become the owner and open Neti</button>
            </form>
            """, wide: true);
    }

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
                return HtmlPage.Message(http, "No setup code is waiting",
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
            return HtmlPage.Message(http, "The test sign-in didn't finish", "Go back and try again; if it keeps failing, check the provider's settings.",
                StatusCodes.Status400BadRequest, (Path, "Back to setup"));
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
            return HtmlPage.Message(http, "Test sign-in refused", "Check the email and the dev passphrase.", StatusCodes.Status400BadRequest, (Path, "Back to setup"));
        }
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", email), new Claim("name", email), new Claim("email", email)], IdentityProvider.DevName));
        return Remember(http, state, provider, principal);
    }

    private static IResult Remember(HttpContext http, State state, IdentityProvider provider, ClaimsPrincipal principal) {
        var (user, refusal) = provider.Admit(principal);
        if (user is null) {
            return HtmlPage.Message(http, "That account can't sign in",
                $"{provider.DisplayName} signed you in, but its rules in Neti turn this account away ({refusal}). Use an account they allow.",
                StatusCodes.Status403Forbidden, (Path, "Back to setup"));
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
            return HtmlPage.Message(http, "Setup is already finished", "Someone else completed setup, or the code is no longer valid.",
                StatusCodes.Status409Conflict, ("/admin", "Go to Neti"));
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
