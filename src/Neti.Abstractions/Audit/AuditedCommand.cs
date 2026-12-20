namespace Neti.Abstractions.Audit;

/// <summary>Who asked for an audited change.</summary>
public interface IAuditActor {
    /// <summary>The person's subject.</summary>
    string Subject { get; }

    /// <summary>The person's display name, if known.</summary>
    string? Name { get; }
}

/// <summary>
/// A command whose handling is audited automatically: after the handler runs, an entry is written in the same transaction
/// as its changes. The handler describes the outcome on <see cref="AuditScope"/>.
/// </summary>
public interface IAuditedCommand {
    /// <summary>The audit action, e.g. <c>access.group.created</c>.</summary>
    string AuditAction { get; }

    /// <summary>Who asked; null only for changes made by first-time setup, before Neti has an owner.</summary>
    IAuditActor? AuditActor { get; }

    /// <summary>
    /// The permission the actor must hold, <see cref="Security.NetiPermissions.Owner"/> for owner-only changes, or null when
    /// the handler checks for itself.
    /// </summary>
    string? RequiredPermission { get; }
}

/// <summary>What an audited command did, for the entry written after its handler runs. One per handled message.</summary>
public sealed class AuditScope {
    private string? _action;
    private string? _target;
    private string? _reason;
    private AuditOutcome _outcome = AuditOutcome.Success;
    private bool _described;
    private bool _skip;
    private readonly List<Action> _onRefused = [];

    /// <summary>Runs when the command is refused or denied, e.g. to discard the database changes the handler had made.</summary>
    public void OnRefused(Action discard) => _onRefused.Add(discard);

    /// <summary>The change was made.</summary>
    public void Changed(string target, string? reason = null, string? action = null) {
        (_target, _reason, _action, _outcome, _described) = (target, reason, action, AuditOutcome.Success, true);
    }

    /// <summary>The change was refused as invalid or conflicting; the entry records why.</summary>
    public void Refused(string reason, string? target = null) {
        (_target, _reason, _outcome, _described) = (target, reason, AuditOutcome.Failure, true);
        Discard();
    }

    /// <summary>The person isn't allowed to make the change; the entry records why.</summary>
    public void Denied(string reason, string? target = null) {
        (_target, _reason, _outcome, _described) = (target, reason, AuditOutcome.Denied, true);
        Discard();
    }

    private void Discard() {
        foreach (var discard in _onRefused) {
            discard();
        }
    }

    /// <summary>Nothing changed, so no entry is written.</summary>
    public void Unchanged() => _skip = true;

    /// <summary>The entry to write for the command, or null when nothing changed.</summary>
    public AuditEvent? ToEvent(IAuditedCommand command) {
        ArgumentNullException.ThrowIfNull(command);
        if (_skip) {
            return null;
        }
        return new AuditEvent {
            Action = _action ?? command.AuditAction,
            Outcome = _outcome,
            Actor = command.AuditActor?.Subject,
            ActorName = command.AuditActor?.Name ?? (command.AuditActor is null ? "first-time setup" : null),
            Target = _target,
            Reason = _described ? _reason : "handled without a description",
        };
    }
}

/// <summary>An <see cref="IAuditActor"/> for commands that carry the actor as separate values.</summary>
public sealed record ChangeActor(string Subject, string? Name) : IAuditActor;
