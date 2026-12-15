using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Neti.Modules.Auth;

/// <summary>Registers one ASP.NET authentication scheme per upstream provider; each signs in to the external cookie.</summary>
internal static class ProviderSchemes {
    /// <summary>Holds an upstream sign-in only between the callback and the end of /authorize.</summary>
    public const string ExternalScheme = "neti.external";

    private static readonly string[] MultiTenantEntra = ["organizations", "common"];

    public static void Add(AuthenticationBuilder authentication, AuthOptions auth) {
        authentication.AddCookie(ExternalScheme, o => {
            o.Cookie.Name = "neti.external";
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            o.Cookie.SameSite = SameSiteMode.Lax;
            o.ExpireTimeSpan = TimeSpan.FromMinutes(10);
            o.SlidingExpiration = false;
        });

        foreach (var options in auth.Providers) {
            var provider = IdentityProvider.From(options);
            if (options.Type == ProviderTypes.OAuth2) {
                AddOAuth2(authentication, provider, options);
            } else {
                AddOidc(authentication, provider, options, auth);
            }
        }
    }

    public static bool IsMultiTenantEntra(ProviderOptions o) =>
        o.Type == ProviderTypes.Entra && MultiTenantEntra.Contains(o.TenantId, StringComparer.OrdinalIgnoreCase);

    private static void AddOidc(AuthenticationBuilder authentication, IdentityProvider provider, ProviderOptions o, AuthOptions auth) {
        var authority = o.Type == ProviderTypes.Entra
            ? $"https://login.microsoftonline.com/{o.TenantId}/v2.0"
            : o.Authority!;
        var callback = new Uri(auth.IssuerUri, provider.CallbackPath.TrimStart('/')).ToString();

        authentication.AddOpenIdConnect(provider.Scheme, provider.DisplayName, oidc => {
            oidc.Authority = authority;
            oidc.RequireHttpsMetadata = new Uri(authority).Scheme == Uri.UriSchemeHttps;
            oidc.ClientId = o.ClientId;
            oidc.ClientSecret = o.ClientSecret;
            oidc.ResponseType = "code";
            // form_post needs the correlation cookie on a cross-site POST, which browsers increasingly block.
            oidc.ResponseMode = "query";
            oidc.UsePkce = o.UsePkce;
            oidc.SignInScheme = ExternalScheme;
            oidc.CallbackPath = provider.CallbackPath;
            oidc.MapInboundClaims = false;
            oidc.SaveTokens = false;
            oidc.GetClaimsFromUserInfoEndpoint = false;
            oidc.Scope.Clear();
            foreach (var scope in o.Scopes.Count > 0 ? o.Scopes : ["openid", "profile", "email"]) {
                oidc.Scope.Add(scope);
            }
            oidc.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
            oidc.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;
            if (IsMultiTenantEntra(o)) {
                oidc.TokenValidationParameters.IssuerValidator = EntraIssuer;
            }
            oidc.Events.OnRedirectToIdentityProvider = context => {
                context.ProtocolMessage.RedirectUri = callback;
                return Task.CompletedTask;
            };
            oidc.Events.OnAuthorizationCodeReceived = context => {
                context.TokenEndpointRequest!.RedirectUri = callback;
                return Task.CompletedTask;
            };
        });
    }

    private static void AddOAuth2(AuthenticationBuilder authentication, IdentityProvider provider, ProviderOptions o) {
        authentication.AddOAuth(provider.Scheme, provider.DisplayName, oauth => {
            oauth.ClientId = o.ClientId;
            oauth.ClientSecret = o.ClientSecret ?? "";
            oauth.AuthorizationEndpoint = o.AuthorizationEndpoint!;
            oauth.TokenEndpoint = o.TokenEndpoint!;
            oauth.UserInformationEndpoint = o.UserInfoEndpoint!;
            oauth.UsePkce = o.UsePkce;
            oauth.SignInScheme = ExternalScheme;
            oauth.CallbackPath = provider.CallbackPath;
            oauth.SaveTokens = false;
            oauth.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
            foreach (var scope in o.Scopes) {
                oauth.Scope.Add(scope);
            }
            oauth.Events.OnCreatingTicket = AddUserInfoClaimsAsync;
        });
    }

    /// <summary>Copies the userinfo document's top-level values into claims named after their JSON properties.</summary>
    private static async Task AddUserInfoClaimsAsync(Microsoft.AspNetCore.Authentication.OAuth.OAuthCreatingTicketContext context) {
        using var request = new HttpRequestMessage(HttpMethod.Get, context.Options.UserInformationEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("Neti", "1.0"));
        using var response = await context.Backchannel.SendAsync(request, context.HttpContext.RequestAborted).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        using var document = await JsonDocument.ParseAsync(
            await response.Content.ReadAsStreamAsync(context.HttpContext.RequestAborted).ConfigureAwait(false),
            cancellationToken: context.HttpContext.RequestAborted).ConfigureAwait(false);

        var issuer = context.Options.ClaimsIssuer ?? context.Scheme.Name;
        foreach (var property in document.RootElement.EnumerateObject()) {
            foreach (var value in Values(property.Value)) {
                context.Identity!.AddClaim(new Claim(property.Name, value, ClaimValueTypes.String, issuer));
            }
        }
    }

    private static IEnumerable<string> Values(JsonElement element) => element.ValueKind switch {
        JsonValueKind.String => [element.GetString()!],
        JsonValueKind.Number => [element.GetRawText()],
        JsonValueKind.True => ["true"],
        JsonValueKind.False => ["false"],
        JsonValueKind.Array => element.EnumerateArray()
            .Where(e => e.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            .Select(e => e.ValueKind == JsonValueKind.String ? e.GetString()! : e.GetRawText()),
        _ => [],
    };

    /// <summary>Multi-tenant Entra: the issuer must be the v2.0 issuer of the tenant the token itself names.</summary>
    private static string EntraIssuer(string issuer, SecurityToken token, TokenValidationParameters parameters) {
        var tid = (token as JsonWebToken)?.TryGetPayloadValue<string>("tid", out var value) == true ? value : null;
        if (tid is not null && Guid.TryParse(tid, out _)
            && string.Equals(issuer, $"https://login.microsoftonline.com/{tid}/v2.0", StringComparison.Ordinal)) {
            return issuer;
        }
        throw new SecurityTokenInvalidIssuerException($"Issuer {issuer} does not match the token's tenant.");
    }
}
