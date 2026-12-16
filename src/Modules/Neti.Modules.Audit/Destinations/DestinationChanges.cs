using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;
using Wolverine;

namespace Neti.Modules.Audit;

internal static class DestinationChanges {
    public static string Who(AuditActor actor) => actor.Name ?? actor.Subject;

    public static async Task ChangedAsync(IAuditWriter audit, IMessageContext messaging, string action, AuditActor actor, AuditDestinationRecord record,
        CancellationToken ct) {
        await audit.WriteAsync(new AuditEvent {
            Action = action,
            Outcome = AuditOutcome.Success,
            Actor = actor.Subject,
            ActorName = actor.Name,
            Target = record.Name,
            Reason = $"{record.Type} {new Uri(record.Url).GetLeftPart(UriPartial.Path)} enabled={record.Enabled}"
                + (record.Actions.Count > 0 ? $" actions={string.Join(',', record.Actions)}" : ""),
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new AuditDestinationsChanged()).ConfigureAwait(false);
    }
}
