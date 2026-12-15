using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Auth;

/// <summary>
/// Sign-in to the admin interface: an upstream provider (or the dev sign-in), its allow rules, then the
/// administrator rule. Ends in the admin cookie, separate from anything MCP clients use.
/// </summary>
internal static class AdminSignInEndpoint {
    public const string Scheme = "neti.admin";
    public const string CompletePath = "/admin/signin/complete";
    public const string DevPath = "/admin/signin/dev";
    private const string ProviderItem = "neti.provider";
    private const string ReturnItem = "neti.return";
    private const string DefaultReturn = "/admin";

    public static IResult Start(HttpContext http, ProviderRegistry providers) {
        var returnUrl = LocalReturn(http.Request.Query["ReturnUrl"]);
        string? idp = http.Request.Query["idp"];
        var provider = idp is not null ? providers.Find(idp) : providers.All.Count == 1 ? providers.All[0] : null;
        if (provider is null) {
            return providers.All.Count switch {
                0 => HtmlPage.Message(http, "Sign-in unavailable", "No sign-in provider is configured.", StatusCodes.Status503ServiceUnavailable),
                _ when idp is not null => HtmlPage.Message(http, "Unknown provider", "That sign-in provider does not exist.", StatusCodes.Status400BadRequest),
                _ => SignInPages.Chooser(http, providers.All, NetiAuthorization.AdminSignInPath, "Neti admin"),
            };
        }
        if (provider.IsDev) {
            return SignInPages.DevSignIn(http, new Dictionary<string, string?> { ["ReturnUrl"] = returnUrl }, null, null, DevPath);
        }
        var properties = new AuthenticationProperties { RedirectUri = CompletePath };
        properties.Items[ProviderItem] = provider.Name;
        properties.Items[ReturnItem] = returnUrl;
        return Results.Challenge(properties, [provider.Scheme]);
    }

    public static async Task<IResult> CompleteAsync(
        HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time, IOptions<AuthOptions> options) {
        var external = await http.AuthenticateAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        if (!external.Succeeded || external.Properties is not { } props
            || providers.Find(props.GetString(ProviderItem)) is not { } provider) {
            return HtmlPage.Message(http, "Sign-in did not complete", "Start again.", StatusCodes.Status400BadRequest);
        }
        return await AdmitAsync(http, provider, external.Principal!, LocalReturn(props.GetString(ReturnItem)), audit, time, options.Value)
            .ConfigureAwait(false);
    }

    public static async Task<IResult> DevAsync(
        HttpContext http, ProviderRegistry providers, IAuditWriter audit, TimeProvider time, IOptions<AuthOptions> options,
        IOptions<DevSignInOptions> dev) {
        if (providers.Find(IdentityProvider.DevName) is not { } provider || !http.Request.HasFormContentType) {
            return Results.NotFound();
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
                SHA256.HashData(Encoding.UTF8.GetBytes(password)), SHA256.HashData(Encoding.UTF8.GetBytes(dev.Value.Password)))) {
            await Denied(audit, null, email, "dev_password_mismatch", http.RequestAborted).ConfigureAwait(false);
            return SignInPages.DevSignIn(http, fields, email, "Wrong passphrase.", DevPath);
        }
        var normalized = email.Trim().ToLowerInvariant();
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", normalized), new Claim("name", normalized), new Claim("email", normalized)], IdentityProvider.DevName));
        return await AdmitAsync(http, provider, principal, returnUrl, audit, time, options.Value).ConfigureAwait(false);
    }

    public static async Task<IResult> SignOutAsync(HttpContext http, IAuditWriter audit) {
        var user = http.User;
        await http.SignOutAsync(Scheme).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = "admin.signout",
            Outcome = AuditOutcome.Success,
            Actor = user.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = user.FindFirst(NetiClaims.Name)?.Value,
        }, http.RequestAborted).ConfigureAwait(false);
        return HtmlPage.Message(http, "Signed out", "You have signed out of the Neti admin interface.", StatusCodes.Status200OK);
    }

    private static async Task<IResult> AdmitAsync(
        HttpContext http, IdentityProvider provider, ClaimsPrincipal principal, string returnUrl, IAuditWriter audit,
        TimeProvider time, AuthOptions options) {
        var ct = http.RequestAborted;
        var (user, refusal) = provider.Admit(principal);
        if (user is null || !options.Administrators.IsAdministrator(user.Subject, principal)) {
            await Denied(audit, user?.Subject, user?.Name, refusal ?? "not_administrator", ct).ConfigureAwait(false);
            return HtmlPage.Message(http, "Not an administrator",
                "Your account signed in, but it is not allowed to administer Neti.", StatusCodes.Status403Forbidden);
        }

        var identity = new ClaimsIdentity(
            [
                new Claim(NetiClaims.Subject, user.Subject),
                new Claim(NetiClaims.Name, user.Name ?? user.Subject),
                new Claim(NetiClaims.Role, NetiClaims.AdminRole),
            ],
            Scheme, NetiClaims.Name, NetiClaims.Role);
        await http.SignInAsync(Scheme, new ClaimsPrincipal(identity), new AuthenticationProperties {
            IsPersistent = false,
            AllowRefresh = false,
            ExpiresUtc = time.GetUtcNow() + options.Administrators.SessionLifetime,
        }).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = "admin.signin",
            Outcome = AuditOutcome.Success,
            Actor = user.Subject,
            ActorName = user.Name,
            Target = provider.Name,
        }, ct).ConfigureAwait(false);
        return Results.Redirect(returnUrl);
    }

    /// <summary>Only a local admin path, so the sign-in cannot be used as an open redirect.</summary>
    private static string LocalReturn(string? value) =>
        value is not null && value.StartsWith("/admin", StringComparison.Ordinal)
            && !value.StartsWith("//", StringComparison.Ordinal) && !value.Contains('\\', StringComparison.Ordinal)
            && Uri.IsWellFormedUriString(value, UriKind.Relative)
            ? value
            : DefaultReturn;

    private static ValueTask Denied(IAuditWriter audit, string? subject, string? name, string reason, CancellationToken ct) =>
        audit.WriteAsync(new AuditEvent {
            Action = "admin.signin.denied",
            Outcome = AuditOutcome.Denied,
            Actor = subject,
            ActorName = name,
            Reason = reason,
        }, ct);
}
