using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Neti.Modules.Auth.Pages;
using Neti.Web;

namespace Neti.Modules.Auth;

internal static class SignInPages {
    public static IResult Chooser(HttpContext http, IEnumerable<IdentityProvider> providers, string path, string heading = "Sign in") {
        var links = new List<PageLink>();
        foreach (var provider in providers) {
            var query = http.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString(), StringComparer.Ordinal);
            query["idp"] = provider.Name;
            links.Add(new PageLink(QueryHelpers.AddQueryString(path, query), provider.DisplayName));
        }
        return ServerPages.Render<SignInChooserPage>(http, new Dictionary<string, object?> {
            [nameof(SignInChooserPage.Heading)] = heading,
            [nameof(SignInChooserPage.Links)] = links,
        });
    }

    public static IResult Consent(HttpContext http, OAuthClient client, SignedInUser user, Uri redirectUri,
        IReadOnlyList<string> scopes, string flowId) =>
        ServerPages.Render<ConsentPage>(http, new Dictionary<string, object?> {
            [nameof(ConsentPage.ClientName)] = client.DisplayName,
            [nameof(ConsentPage.Origin)] = client.Source switch {
                ClientSource.Metadata => $"published by {new Uri(client.ClientId).Host}",
                ClientSource.Dynamic => "registered itself with Neti",
                _ => "configured by your administrator",
            },
            [nameof(ConsentPage.UserName)] = user.Name ?? user.Subject,
            [nameof(ConsentPage.Scopes)] = scopes,
            [nameof(ConsentPage.RedirectTo)] = redirectUri.GetLeftPart(UriPartial.Path),
            [nameof(ConsentPage.FlowId)] = flowId,
        }, formTargets: [redirectUri]);

    public static IResult DevSignIn(HttpContext http, IReadOnlyDictionary<string, string?> request, string? email, string? error,
        string action = Authorize.DevPath) =>
        ServerPages.Render<DevSignInPage>(http, new Dictionary<string, object?> {
            [nameof(DevSignInPage.Action)] = action,
            [nameof(DevSignInPage.Fields)] = request,
            [nameof(DevSignInPage.Email)] = email,
            [nameof(DevSignInPage.Error)] = error,
        }, formTargets: request.TryGetValue("redirect_uri", out var redirect) && Uri.TryCreate(redirect, UriKind.Absolute, out var target) ? [target] : null);
}
