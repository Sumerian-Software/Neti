using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Neti.Modules.Auth;

internal static class SignInPages {
    public static IResult Chooser(HttpContext http, IEnumerable<IdentityProvider> providers, string path, string heading = "Sign in") {
        var e = HtmlPage.Encoder;
        var body = new StringBuilder($"<h1>{e.Encode(heading)}</h1><p>Choose how to sign in to Neti.</p>");
        foreach (var provider in providers) {
            var query = http.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString(), StringComparer.Ordinal);
            query["idp"] = provider.Name;
            var href = QueryHelpers.AddQueryString(path, query);
            body.Append("<a class=\"button\" href=\"").Append(e.Encode(href)).Append("\">")
                .Append(e.Encode(provider.DisplayName)).Append("</a>");
        }
        return HtmlPage.Render(http, "Sign in to Neti", body.ToString());
    }

    public static IResult Consent(HttpContext http, OAuthClient client, SignedInUser user, Uri redirectUri,
        IReadOnlyList<string> scopes, string flowId) {
        var e = HtmlPage.Encoder;
        var origin = client.Source switch {
            ClientSource.Metadata => $"published by {new Uri(client.ClientId).Host}",
            ClientSource.Dynamic => "registered itself with Neti",
            _ => "configured by your administrator",
        };
        var body = $$"""
            <h1>Allow {{e.Encode(client.DisplayName)}}?</h1>
            <p>This app ({{e.Encode(origin)}}) wants to use Neti's tools as you.</p>
            <dl>
              <dt>Signed in as</dt><dd>{{e.Encode(user.Name ?? user.Subject)}}</dd>
              <dt>Access</dt><dd>{{e.Encode(string.Join(", ", scopes))}}</dd>
              <dt>Sends you back to</dt><dd>{{e.Encode(redirectUri.GetLeftPart(UriPartial.Path))}}</dd>
            </dl>
            <p>Only allow apps you started connecting yourself.</p>
            <form method="post" action="{{AuthorizeEndpoint.ConsentPath}}">
              <input type="hidden" name="flow" value="{{e.Encode(flowId)}}">
              <div class="row">
                <button class="button secondary" type="submit" name="decision" value="deny">Deny</button>
                <button class="button" type="submit" name="decision" value="allow">Allow</button>
              </div>
            </form>
            """;
        return HtmlPage.Render(http, "Allow access", body);
    }

    public static IResult DevSignIn(HttpContext http, IReadOnlyDictionary<string, string?> request, string? email, string? error,
        string action = AuthorizeEndpoint.DevPath) {
        var e = HtmlPage.Encoder;
        var hidden = new StringBuilder();
        foreach (var (name, value) in request) {
            if (value is not null) {
                hidden.Append("<input type=\"hidden\" name=\"").Append(e.Encode(name))
                    .Append("\" value=\"").Append(e.Encode(value)).Append("\">");
            }
        }
        var tokens = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        hidden.Append("<input type=\"hidden\" name=\"").Append(e.Encode(tokens.FormFieldName))
            .Append("\" value=\"").Append(e.Encode(tokens.RequestToken ?? "")).Append("\">");
        var message = error is null ? "" : $"<p class=\"error\">{e.Encode(error)}</p>";
        var body = $$"""
            <form method="post" action="{{e.Encode(action)}}">
              <h1>Dev sign-in</h1>
              <p>Development only. Not a real identity provider.</p>
              {{message}}
              {{hidden}}
              <label for="email">Email</label>
              <input id="email" name="dev_email" type="email" required autocomplete="username" value="{{e.Encode(email ?? "")}}">
              <label for="password">Dev passphrase</label>
              <input id="password" name="dev_password" type="password" required autocomplete="current-password">
              <button class="button" type="submit">Sign in</button>
            </form>
            """;
        return HtmlPage.Render(http, "Neti dev sign-in", body);
    }
}
