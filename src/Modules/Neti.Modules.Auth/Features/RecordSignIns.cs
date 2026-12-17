using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Tells the access module who signed in. A failure is logged and does not stop the sign-in.</summary>
internal static partial class SignIns {
    public static async Task RecordAsync(HttpContext http, IdentityProvider provider, SignedInUser user, ClaimsPrincipal principal) {
        var services = http.RequestServices;
        try {
            var ownerClaims = services.GetRequiredService<Microsoft.Extensions.Options.IOptions<AuthOptions>>().Value.Administrators.Claims.Select(r => r.Claim);
            await services.GetRequiredService<IMessageBus>().InvokeAsync(new RecordSignIn(
                user.Subject, user.Name, provider.Name, [.. provider.GroupClaimsOf(principal, ownerClaims.Concat([provider.EmailClaim, "email_verified", "hd"])).Select(c => new PersonClaim(c.Type, c.Value))]),
                http.RequestAborted).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogRecordFailed(services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(SignIns)), ex, user.Subject);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not record the sign-in of {Subject}; their group claims may be out of date")]
    private static partial void LogRecordFailed(ILogger logger, Exception ex, string subject);
}
