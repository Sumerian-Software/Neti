using System.Globalization;
using Neti.Abstractions.Audit;
using Neti.Modules.Auth.Contracts;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Signs out everyone whose sign-in provider was removed or turned off.</summary>
public static class RevokeRemovedProviderSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(SignInProvidersChanged message, SessionRevoker sessions, IAuditWriter audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        var revoked = await sessions.RevokeRemovedProvidersAsync(messaging, cancellationToken).ConfigureAwait(false);
        foreach (var (subject, count) in revoked) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.sessions.revoked",
                Outcome = AuditOutcome.Success,
                Target = subject,
                Reason = string.Create(CultureInfo.InvariantCulture, $"provider_removed: {count}"),
            }, cancellationToken).ConfigureAwait(false);
        }
    }
}
