using Neti.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.Auth.Pages;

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

    public static IResult Failed(HttpContext http, IdentityProvider provider, string? error) =>
        ServerPages.Render<SignInTestFailedPage>(http, new Dictionary<string, object?> {
            [nameof(SignInTestFailedPage.DisplayName)] = provider.DisplayName,
            [nameof(SignInTestFailedPage.Reason)] = FirstTimeSetup.Explain(error),
            [nameof(SignInTestFailedPage.Error)] = error,
            [nameof(SignInTestFailedPage.Retry)] = new PageLink($"{Path}/{provider.Name}", "Try again"),
            [nameof(SignInTestFailedPage.Back)] = new PageLink("/admin/identity", "Back to sign-in settings"),
        }, StatusCodes.Status400BadRequest);

    /// <summary>Why the rules turned an account away, in words people can act on.</summary>
    public static string Refusal(string? refusal) => refusal switch {
        "email_domain_not_allowed" => "its email isn't verified or its domain isn't on the list",
        { } r when r.StartsWith("missing_claim:", StringComparison.Ordinal) => $"the sign-in doesn't carry the {r["missing_claim:".Length..]} it requires",
        _ => "it doesn't meet them",
    };

    private static async Task<IResult> StartAsync(string name, HttpContext http, ProviderRegistry providers) {
        if (providers.FindForTest(name) is not { } provider) {
            return ServerPages.Message(http, "Unknown provider", "There's no provider with that name to test.", StatusCodes.Status404NotFound);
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
            return ServerPages.Message(http, "Unknown provider", "There's no provider with that name to test.", StatusCodes.Status404NotFound);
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

        return ServerPages.Render<ProviderTestResultPage>(http, new Dictionary<string, object?> {
            [nameof(ProviderTestResultPage.DisplayName)] = provider.DisplayName,
            [nameof(ProviderTestResultPage.Subject)] = user?.Subject,
            [nameof(ProviderTestResultPage.Refusal)] = Refusal(refusal),
            [nameof(ProviderTestResultPage.Claims)] = principal.Claims
                .Where(c => c.Type is not ("nonce" or "at_hash" or "c_hash" or "aud" or "iss" or "iat" or "nbf" or "exp" or "auth_time"))
                .Take(60).Select(c => new ClaimRow(c.Type, c.Value)).ToList(),
            [nameof(ProviderTestResultPage.RetryHref)] = $"{Path}/{name}",
        });
    }
}
