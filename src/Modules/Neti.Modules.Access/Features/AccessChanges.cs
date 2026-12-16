using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

internal static class AccessChanges {
    public static string Who(AccessActor actor) => actor.Name ?? actor.Subject;

    public static async Task ChangedAsync(IAuditWriter audit, IMessageContext messaging, string action, AccessActor actor, string target, string? reason,
        CancellationToken ct) {
        await audit.WriteAsync(new AuditEvent {
            Action = action,
            Outcome = AuditOutcome.Success,
            Actor = actor.Subject,
            ActorName = actor.Name,
            Target = target,
            Reason = reason,
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
    }
}
