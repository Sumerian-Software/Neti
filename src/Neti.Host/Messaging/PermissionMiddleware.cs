using System.Diagnostics.CodeAnalysis;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Wolverine.Runtime;

namespace Neti.Host.Messaging;

/// <summary>
/// Checks the actor of every <see cref="IAuditedCommand"/> holds its <see cref="IAuditedCommand.RequiredPermission"/>
/// before the handler runs, whoever sent the message. A command with no actor is accepted only before Neti has an owner.
/// </summary>
[SuppressMessage("Maintainability", "CA1515:Consider making public types internal", Justification = "Wolverine only accepts public middleware.")]
public static class PermissionMiddleware {
    /// <summary>Wolverine middleware.</summary>
    public static async Task BeforeAsync(IAuditedCommand command, IWolverineRuntime runtime, IAuditWriter audit, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(audit);
        var bus = new MessageBus(runtime);
        var actor = command.AuditActor;
        string? refusal = null;
        if (actor is null) {
            if ((await bus.InvokeAsync<OwnershipState>(new GetOwnershipState(), cancellationToken).ConfigureAwait(false)).HasOwner) {
                refusal = "a change without a person is accepted only during first-time setup";
            }
        } else if (command.RequiredPermission is { } needed) {
            var held = await bus.InvokeAsync<PersonPermissions>(new GetPermissions(actor.Subject), cancellationToken).ConfigureAwait(false);
            if (!held.Owner && (needed == NetiPermissions.Owner || !held.Has(needed))) {
                refusal = needed == NetiPermissions.Owner ? "only owners can make this change" : $"missing permission {needed}";
            }
        }
        if (refusal is null) {
            return;
        }
        await audit.WriteAsync(new AuditEvent {
            Action = command.AuditAction, Outcome = AuditOutcome.Denied, Actor = actor?.Subject, ActorName = actor?.Name, Reason = refusal,
        }, cancellationToken).ConfigureAwait(false);
        throw new UnauthorizedAccessException($"Refused {command.AuditAction}: {refusal}.");
    }
}
