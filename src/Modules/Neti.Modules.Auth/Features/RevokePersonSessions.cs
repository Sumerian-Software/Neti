using System.Globalization;
using Neti.Abstractions.Audit;
using Neti.Modules.Auth.Contracts;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Signs a person out of every MCP client.</summary>
public static class RevokePersonSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonSessionsRevoked> Handle(RevokePersonSessions command, SessionRevoker sessions, AuditScope audit,
        IMessageContext messaging, CancellationToken cancellationToken) {
        var count = await sessions.RevokeSubjectAsync(command.Subject, messaging, cancellationToken).ConfigureAwait(false);
        audit.Changed(command.Subject, count.ToString(CultureInfo.InvariantCulture));
        return new(count);
    }
}
