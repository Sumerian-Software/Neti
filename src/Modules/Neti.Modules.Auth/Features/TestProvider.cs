using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>
/// An administrator signs in at a provider, switched on or off, and sees what it sent and whether Neti's rules let that
/// account in. Nobody is signed in to Neti by it.
/// </summary>
internal static class TestProvider {
    public const string Path = "/admin/identity/test";
    private const string TestItem = "neti.provider.test";

    public static void Map(IEndpointRouteBuilder endpoints) {
        var policy = NetiPermissions.Policy(NetiPermissions.SignInManage);
        endpoints.MapGet(Path + "/{name}", StartAsync).RequireAuthorization(policy).ExcludeFromDescription();
        endpoints.MapGet(Path + "/{name}/result", ResultAsync).RequireAuthorization(policy).ExcludeFromDescription();
    }

    /// <summary>Whether a failed provider round trip was a test started here.</summary>
    public static bool IsTest(AuthenticationProperties? properties) => properties?.Items.ContainsKey(TestItem) == true;

    public static IResult Failed(HttpContext http, IdentityProvider provider, string? error) {
        var e = HtmlPage.Encoder;
        return HtmlPage.Render(http, "The test sign-in failed", $$"""
            <h1>The test sign-in failed</h1>
            <p>{{e.Encode(provider.DisplayName)}} didn't complete the sign-in. {{e.Encode(FirstTimeSetup.Explain(error))}}</p>
            {{(error is null ? "" : $"<details><summary class=\"hint\">What the provider said</summary><code class=\"copy\">{e.Encode(error)}</code></details>")}}
            <a class="button" href="{{Path}}/{{e.Encode(provider.Name)}}">Try again</a>
            <div class="links"><a href="/admin/identity">Back to sign-in settings</a></div>
            """, StatusCodes.Status400BadRequest, wide: true);
    }

    /// <summary>Why the rules turned an account away, in words people can act on.</summary>
    public static string Refusal(string? refusal) => refusal switch {
        "email_domain_not_allowed" => "its email isn't verified or its domain isn't on the list",
        { } r when r.StartsWith("missing_claim:", StringComparison.Ordinal) => $"the sign-in doesn't carry the {r["missing_claim:".Length..]} it requires",
        _ => "it doesn't meet them",
    };

    private static async Task<IResult> StartAsync(string name, HttpContext http, ProviderRegistry providers) {
        if (providers.FindForTest(name) is not { } provider) {
            return HtmlPage.Message(http, "Unknown provider", "There's no provider with that name to test.", StatusCodes.Status404NotFound);
        }
        if (provider.Options?.Authority is { } authority
            && await http.RequestServices.GetRequiredService<ISignInProviderStore>().CheckDiscoveryAsync(SignInPreset.Oidc, authority, http.RequestAborted)
                .ConfigureAwait(false) is { } problem) {
            return Failed(http, provider, problem);
        }
        var properties = new AuthenticationProperties { RedirectUri = $"{Path}/{Uri.EscapeDataString(name)}/result" };
        properties.Items[TestItem] = name;
        return Results.Challenge(properties, [provider.Scheme]);
    }

    private static async Task<IResult> ResultAsync(string name, HttpContext http, ProviderRegistry providers, IAuditWriter audit) {
        var external = await http.AuthenticateAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        if (providers.FindForTest(name) is not { } provider) {
            return HtmlPage.Message(http, "Unknown provider", "There's no provider with that name to test.", StatusCodes.Status404NotFound);
        }
        if (!external.Succeeded || external.Properties?.Items.TryGetValue(TestItem, out var tested) != true || tested != name) {
            return Failed(http, provider, null);
        }
        var principal = external.Principal!;
        var (user, refusal) = provider.Admit(principal);
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.provider.tested",
            Outcome = AuditOutcome.Success,
            Actor = http.User.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Target = name,
            Reason = user is null ? $"turned away: {refusal}" : "let in",
        }, http.RequestAborted).ConfigureAwait(false);

        var e = HtmlPage.Encoder;
        var claims = string.Concat(principal.Claims.Where(c => c.Type is not ("nonce" or "at_hash" or "c_hash" or "aud" or "iss" or "iat" or "nbf" or "exp" or "auth_time"))
            .Take(60).Select(c => $"<tr><td>{e.Encode(c.Type)}</td><td>{e.Encode(c.Value)}</td></tr>"));
        var verdict = user is not null
            ? $"<p class=\"ok\">Neti's rules let this account in, as <code>{e.Encode(user.Subject)}</code>.</p>"
            : $"<p class=\"warn\">⚠ Neti's rules turn this account away: {e.Encode(Refusal(refusal))}.</p>";
        return HtmlPage.Render(http, "Test sign-in", $$"""
            <h1>Test sign-in with {{e.Encode(provider.DisplayName)}}</h1>
            {{verdict}}
            <p>What {{e.Encode(provider.DisplayName)}} sent about this account:</p>
            <table class="claims">{{claims}}</table>
            <p class="hint">Nobody was signed in to Neti. Try another account to check who the rules let in.</p>
            <a class="button" href="{{Path}}/{{e.Encode(name)}}">Test with another account</a>
            <div class="links"><a href="/admin/identity">Back to sign-in settings</a></div>
            """, wide: true);
    }
}
