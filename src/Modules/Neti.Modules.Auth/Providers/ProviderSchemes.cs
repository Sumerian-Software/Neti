using Neti.Web;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Auth;

/// <summary>Registers one ASP.NET authentication scheme per upstream provider; each signs in to the external cookie.</summary>
internal static class ProviderSchemes {
    /// <summary>Holds an upstream sign-in only between the callback and the end of /authorize.</summary>
    public const string ExternalScheme = "neti.external";

    /// <summary>Placeholder multi-tenant issuers (Entra's organizations and common) put in their discovery issuer.</summary>
    private const string TenantPlaceholder = "{tenantid}";

    private const string TenantClaim = "tid";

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

    private static void AddOidc(AuthenticationBuilder authentication, IdentityProvider provider, ProviderOptions o, AuthOptions auth) =>
        authentication.AddOpenIdConnect(provider.Scheme, provider.DisplayName, oidc => ConfigureOidc(oidc, provider, o, auth));

    /// <summary>One OpenID Connect setup for providers from configuration and those added in the admin interface alike.</summary>
    /// <summary>Marks a sign-in that must ask the person again at the provider, even with a session there.</summary>
    public const string FreshItem = "neti:fresh";

    public static void ConfigureOidc(OpenIdConnectOptions oidc, IdentityProvider provider, ProviderOptions o, AuthOptions auth) {
        var authority = o.Authority!;
        var callback = new Uri(auth.IssuerUri, provider.CallbackPath.TrimStart('/')).ToString();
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
        oidc.TokenValidationParameters.IssuerValidatorUsingConfiguration = (issuer, token, parameters, configuration) =>
            ValidateIssuer(issuer, token, parameters, configuration, o);
        oidc.Events.OnMessageReceived = async context => {
            if (context.Request.Query["state"] == EntraPermissions.ConsentState) {
                context.HandleResponse();
                await ConsentReturn.HandleAsync(context.HttpContext, provider).ConfigureAwait(false);
            }
        };
        oidc.Events.OnRedirectToIdentityProvider = context => {
            context.ProtocolMessage.RedirectUri = callback;
            if (context.Properties.Items.ContainsKey(FreshItem)) {
                context.ProtocolMessage.Prompt = "login";
                context.ProtocolMessage.MaxAge = "0";
            }
            return Task.CompletedTask;
        };
        oidc.Events.OnAuthorizationCodeReceived = context => {
            context.TokenEndpointRequest!.RedirectUri = callback;
            return Task.CompletedTask;
        };
        oidc.Events.OnRemoteFailure = context => RemoteFailedAsync(context, provider);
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
            oauth.Events.OnRemoteFailure = context => RemoteFailedAsync(context, provider);
        });
    }

    private static async Task RemoteFailedAsync(RemoteFailureContext context, IdentityProvider provider) {
        context.HandleResponse();
        var audit = context.HttpContext.RequestServices.GetRequiredService<IAuditWriter>();
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.upstream.failed",
            Outcome = AuditOutcome.Failure,
            Target = provider.Name,
            Reason = context.Failure?.Message,
        }, context.HttpContext.RequestAborted).ConfigureAwait(false);
        if (TestProvider.IsTest(context.Properties)) {
            await TestProvider.Failed(context.HttpContext, provider, context.Failure?.Message).ExecuteAsync(context.HttpContext).ConfigureAwait(false);
            return;
        }
        if (FirstTimeSetup.InProgress(context.HttpContext)) {
            await FirstTimeSetup.TestFailed(context.HttpContext, provider, context.Failure?.Message).ExecuteAsync(context.HttpContext).ConfigureAwait(false);
            return;
        }
        await ServerPages.Message(context.HttpContext, "Sign-in failed",
            "The sign-in provider did not complete the sign-in. Start again from the application.",
            StatusCodes.Status400BadRequest).ExecuteAsync(context.HttpContext).ConfigureAwait(false);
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

    /// <summary>A templated issuer resolves with the token's own tenant, and only for a provider that restricts tenants.</summary>
    private static string ValidateIssuer(
        string issuer, SecurityToken token, TokenValidationParameters parameters, BaseConfiguration? configuration, ProviderOptions o) {
        var tenant = (token as JsonWebToken)?.TryGetPayloadValue<string>(TenantClaim, out var value) == true ? value : null;
        var published = new[] { configuration?.Issuer, parameters.ValidIssuer }
            .Concat(parameters.ValidIssuers ?? [])
            .Where(i => !string.IsNullOrEmpty(i));
        foreach (var candidate in published) {
            if (!candidate!.Contains(TenantPlaceholder, StringComparison.OrdinalIgnoreCase)) {
                if (string.Equals(issuer, candidate, StringComparison.Ordinal)) {
                    return issuer;
                }
                continue;
            }
            if (!RestrictsTenants(o)) {
                throw new SecurityTokenInvalidIssuerException(
                    $"Provider {o.Name} is multi-tenant ({candidate}); it needs a RequiredClaims rule on {TenantClaim}.");
            }
            if (!string.IsNullOrEmpty(tenant)
                && string.Equals(issuer, candidate.Replace(TenantPlaceholder, tenant, StringComparison.OrdinalIgnoreCase), StringComparison.Ordinal)) {
                return issuer;
            }
        }
        throw new SecurityTokenInvalidIssuerException($"Issuer {issuer} is not one provider {o.Name} publishes.");
    }

    private static bool RestrictsTenants(ProviderOptions o) =>
        o.RequiredClaims.Any(r => string.Equals(r.Claim, TenantClaim, StringComparison.Ordinal) && r.Values.Count > 0);
}
