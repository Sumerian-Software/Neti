using Neti.Web;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Auth;

/// <summary>
/// Browser sign-in through an upstream provider (or the dev sign-in) and its allow rules, ending in a cookie that is
/// separate from anything MCP clients use. The admin interface additionally requires the administrator rule.
/// </summary>
internal sealed class WebSignIn {
    private const string ProviderItem = "neti.provider";
    private const string ReturnItem = "neti.return";

    public static WebSignIn Admin { get; } = new(
        "neti.admin", "/admin", NetiAuthorization.AdminSignInPath, NetiAuthorization.AdminSignOutPath, "Neti admin", "admin", administratorsOnly: true);

    public static WebSignIn Account { get; } = new(
        "neti.account", "/account", NetiAuthorization.AccountSignInPath, NetiAuthorization.AccountSignOutPath, "Neti", "account", administratorsOnly: false);

    private WebSignIn(
        string scheme, string area, string signInPath, string signOutPath, string title, string auditPrefix, bool administratorsOnly) {
        Scheme = scheme;
        Area = area;
        SignInPath = signInPath;
        SignOutPath = signOutPath;
        Title = title;
        AuditPrefix = auditPrefix;
        AdministratorsOnly = administratorsOnly;
    }

    public string Scheme { get; }

    public string SignInPath { get; }

    private string Area { get; }

    private string SignOutPath { get; }

    private string CompletePath => SignInPath + "/complete";

    private string DevPath => SignInPath + "/dev";

    private string Title { get; }

    private string AuditPrefix { get; }

    private bool AdministratorsOnly { get; }

    public void Map(IEndpointRouteBuilder endpoints, string rateLimitPolicy, string policy, bool devSignIn) {
        endpoints.MapGet(SignInPath, (HttpContext http, ProviderRegistry providers) => StartAsync(http, providers))
            .AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapGet(CompletePath, (HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time, IOptions<AuthOptions> options) =>
                CompleteAsync(http, providers, audit, time, options.Value))
            .AllowAnonymous().RequireRateLimiting(rateLimitPolicy);
        endpoints.MapPost(SignOutPath, (HttpContext http, IAntiforgery antiforgery, IAuditWriter audit) => SignOutAsync(http, antiforgery, audit))
            .RequireAuthorization(policy)
            .WithMetadata(new RequireAntiforgeryTokenAttribute());
        if (devSignIn) {
            endpoints.MapPost(DevPath, (HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time,
                    IOptions<AuthOptions> options, IOptions<DevSignInOptions> dev, IAntiforgery antiforgery) =>
                    DevAsync(http, providers, audit, time, options.Value, dev.Value, antiforgery))
                .AllowAnonymous().DisableAntiforgery().RequireRateLimiting(rateLimitPolicy);
        }
    }

    private async Task<IResult> StartAsync(HttpContext http, ProviderRegistry providers) {
        if (!await http.RequestServices.GetRequiredService<AccessQueries>().HasOwnerAsync(http.RequestAborted).ConfigureAwait(false)) {
            return AdministratorsOnly
                ? Results.Redirect(FirstTimeSetup.Path)
                : ServerPages.Message(http, "Neti isn't set up yet", "Nobody can sign in until an administrator finishes first-time setup.",
                    StatusCodes.Status503ServiceUnavailable);
        }
        var signedOut = http.Request.Query["signedout"].ToString();
        if (signedOut is "sessions" or "access" or "1") {
            var revoked = signedOut == "access";
            return ServerPages.Message(http, revoked ? "Your access to Neti has been revoked" : "You've been signed out everywhere",
                (revoked
                    ? "You're signed out of every AI client and Neti page, your connected accounts are disconnected, and your approvals have ended. "
                    : "You're signed out of every AI client and Neti page. ")
                + "Your AI clients will ask you to sign in again the next time they use Neti.",
                StatusCodes.Status200OK, new PageLink(SignInPath, "Sign in again"));
        }
        var returnUrl = LocalReturn(http.Request.Query["ReturnUrl"]);
        string? idp = http.Request.Query["idp"];
        var provider = idp is not null ? providers.Find(idp) : providers.All.Count == 1 ? providers.All[0] : null;
        if (provider is null) {
            return providers.All.Count switch {
                0 => ServerPages.Message(http, "Sign-in unavailable", "No sign-in provider is configured.", StatusCodes.Status503ServiceUnavailable),
                _ when idp is not null => ServerPages.Message(http, "Unknown provider", "That sign-in provider does not exist.", StatusCodes.Status400BadRequest),
                _ => SignInPages.Chooser(http, providers.All, SignInPath, Title),
            };
        }
        if (provider.IsDev) {
            return SignInPages.DevSignIn(http, new Dictionary<string, string?> { ["ReturnUrl"] = returnUrl }, null, null, DevPath);
        }
        var properties = new AuthenticationProperties { RedirectUri = CompletePath };
        properties.Items[ProviderItem] = provider.Name;
        properties.Items[ReturnItem] = returnUrl;
        if (http.Request.Query["fresh"] == "1") {
            properties.Items[ProviderSchemes.FreshItem] = "1";
        }
        return Results.Challenge(properties, [provider.Scheme]);
    }

    private async Task<IResult> CompleteAsync(
        HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time, AuthOptions options) {
        var external = await http.AuthenticateAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        if (!external.Succeeded || external.Properties is not { } props
            || providers.Find(props.GetString(ProviderItem)) is not { } provider) {
            return ServerPages.Message(http, "Sign-in did not complete", "Start again.", StatusCodes.Status400BadRequest);
        }
        return await AdmitAsync(http, provider, external.Principal!, LocalReturn(props.GetString(ReturnItem)), audit, time, options)
            .ConfigureAwait(false);
    }

    private async Task<IResult> DevAsync(
        HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time, AuthOptions options, DevSignInOptions dev,
        IAntiforgery antiforgery) {
        if (providers.Find(IdentityProvider.DevName) is not { } provider || !http.Request.HasFormContentType) {
            return Results.NotFound();
        }
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return ServerPages.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var returnUrl = LocalReturn(form["ReturnUrl"]);
        string? email = form["dev_email"];
        string? password = form["dev_password"];
        var fields = new Dictionary<string, string?> { ["ReturnUrl"] = returnUrl };
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@', StringComparison.Ordinal) || email.Length > 254) {
            return SignInPages.DevSignIn(http, fields, email, "Enter an email address.", DevPath);
        }
        if (password is null || !CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(password)), SHA256.HashData(Encoding.UTF8.GetBytes(dev.Password)))) {
            await Denied(audit, null, email, "dev_password_mismatch", http.RequestAborted).ConfigureAwait(false);
            return SignInPages.DevSignIn(http, fields, email, "Wrong passphrase.", DevPath);
        }
        var normalized = email.Trim().ToLowerInvariant();
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", normalized), new Claim("name", normalized), new Claim("email", normalized)], IdentityProvider.DevName));
        return await AdmitAsync(http, provider, principal, returnUrl, audit, time, options).ConfigureAwait(false);
    }

    private async Task<IResult> SignOutAsync(HttpContext http, IAntiforgery antiforgery, IAuditWriter audit) {
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return ServerPages.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var user = http.User;
        await http.SignOutAsync(Scheme).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = $"{AuditPrefix}.signout",
            Outcome = AuditOutcome.Success,
            Actor = user.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = user.FindFirst(NetiClaims.Name)?.Value,
        }, http.RequestAborted).ConfigureAwait(false);
        return ServerPages.Message(http, "Signed out", $"You have signed out of {Title}.", StatusCodes.Status200OK);
    }

    private async Task<IResult> AdmitAsync(
        HttpContext http, IdentityProvider provider, ClaimsPrincipal principal, string returnUrl, IAuditWriter audit,
        TimeProvider time, AuthOptions options) {
        var ct = http.RequestAborted;
        var (user, refusal) = provider.Admit(principal);
        if (user is null) {
            await Denied(audit, null, null, refusal ?? "refused", ct).ConfigureAwait(false);
            return ServerPages.Message(http, "Sign-in refused", "This account may not sign in to Neti.", StatusCodes.Status403Forbidden);
        }
        await SignIns.RecordAsync(http, provider, user, principal).ConfigureAwait(false);
        var administrator = options.Administrators.IsAdministrator(user.Subject, principal)
            || (AdministratorsOnly && (await http.RequestServices.GetRequiredService<AccessQueries>().ForAsync(user.Subject, ct).ConfigureAwait(false)).Any)
;
        if (AdministratorsOnly && !administrator) {
            await Denied(audit, user.Subject, user.Name, "not_administrator", ct).ConfigureAwait(false);
            await Account.IssueAsync(http, user, provider.Name, audit, time, options).ConfigureAwait(false);
            return ServerPages.Message(http, "No admin role",
                $"{user.Name ?? user.Subject} signed in, but holds no role in Neti's admin interface. Ask an owner to give you one on the Roles page.",
                StatusCodes.Status403Forbidden, new PageLink(SignInPath, "Sign in with another account"), new PageLink("/account/connections", "Go to your connections"));
        }

        await IssueAsync(http, user, provider.Name, audit, time, options).ConfigureAwait(false);
        return Results.Redirect(returnUrl);
    }

    /// <summary>Signs the person in to this area and audits it; callers have already decided they may.</summary>
    internal async Task IssueAsync(HttpContext http, SignedInUser user, string provider, IAuditWriter audit, TimeProvider time, AuthOptions options) {
        List<Claim> claims = [
            new Claim(NetiClaims.Subject, user.Subject),
            new Claim(NetiClaims.Name, user.Name ?? user.Subject),
            new Claim(NetiClaims.AuthTime, time.GetUtcNow().ToUnixTimeSeconds().ToString(System.Globalization.CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
        ];
        if (AdministratorsOnly) {
            claims.Add(new Claim(NetiClaims.Role, NetiClaims.AdminRole));
        }
        await http.SignInAsync(Scheme, new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme, NetiClaims.Name, NetiClaims.Role)),
            new AuthenticationProperties {
                IsPersistent = false,
                AllowRefresh = false,
                ExpiresUtc = time.GetUtcNow() + (AdministratorsOnly ? options.Administrators.SessionLifetime : options.AccountSessionLifetime),
            }).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = $"{AuditPrefix}.signin",
            Outcome = AuditOutcome.Success,
            Actor = user.Subject,
            ActorName = user.Name,
            Target = provider,
        }, http.RequestAborted).ConfigureAwait(false);
    }

    /// <summary>Only a local path in this area, so the sign-in cannot be used as an open redirect.</summary>
    private string LocalReturn(string? value) =>
        value is not null && (value == Area || value.StartsWith(Area + "/", StringComparison.Ordinal))
            && !value.StartsWith("//", StringComparison.Ordinal) && !value.Contains('\\', StringComparison.Ordinal)
            && Uri.IsWellFormedUriString(value, UriKind.Relative)
            ? value
            : Area;

    private ValueTask Denied(IAuditWriter audit, string? subject, string? name, string reason, CancellationToken ct) =>
        audit.WriteAsync(new AuditEvent {
            Action = $"{AuditPrefix}.signin.denied",
            Outcome = AuditOutcome.Denied,
            Actor = subject,
            ActorName = name,
            Reason = reason,
        }, ct);
}
