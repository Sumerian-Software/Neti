using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Neti.Abstractions.Security;
using Neti.Web;

namespace Neti.Modules.Auth;

/// <summary>
/// Microsoft sends an administrator back here after its consent page. Whoever approved may have no access to Neti, so only
/// people who can manage sign-in go on to the admin interface. The outcome is Microsoft's word, shown but never relied on.
/// </summary>
internal static class ConsentReturn {
    public static async Task HandleAsync(HttpContext http, IdentityProvider provider) {
        var query = http.Request.Query;
        var outcome = query["error"].ToString() switch {
            "" when string.Equals(query["admin_consent"], "true", StringComparison.OrdinalIgnoreCase) => "approved",
            "access_denied" => "declined",
            _ => "failed",
        };
        var admin = await http.AuthenticateAsync(WebSignIn.Admin.Scheme).ConfigureAwait(false);
        if (admin.Principal is { } person && (await http.RequestServices.GetRequiredService<IAuthorizationService>()
                .AuthorizeAsync(person, null, NetiPermissions.Policy(NetiPermissions.SignInManage)).ConfigureAwait(false)).Succeeded) {
            http.Response.Redirect($"{EntraPermissions.PagePath}/{Uri.EscapeDataString(provider.Name)}?consent={outcome}");
            return;
        }
        var (title, message) = outcome switch {
            "approved" => ("Consent approved", "Microsoft has recorded the approval. Tell the person who asked you; you can close this page."),
            "declined" => ("Consent not given", "Microsoft says consent was declined, so nothing changed. To approve it, open the link you were sent again. Otherwise you can close this page."),
            _ => ("Consent not completed", "Microsoft couldn't complete the consent. Open the link you were sent to try again, or tell the person who asked you."),
        };
        await ServerPages.Message(http, title, message, StatusCodes.Status200OK).ExecuteAsync(http).ConfigureAwait(false);
    }
}
