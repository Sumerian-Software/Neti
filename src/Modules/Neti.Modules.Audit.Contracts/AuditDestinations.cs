using Neti.Abstractions.Security;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;

namespace Neti.Modules.Audit.Contracts;

/// <summary>How a destination added in the admin UI receives audit events.</summary>
public enum AuditDestinationType {
    /// <summary>JSON batches POSTed to a URL, optionally signed with HMAC-SHA256.</summary>
    Webhook,

    /// <summary>OpenTelemetry logs over OTLP/HTTP, to a collector or any OTLP endpoint.</summary>
    Otlp,
}

/// <summary>A destination added in the admin UI. Secrets are never returned, only whether one is stored.</summary>
public sealed record AuditDestinationInfo(
    Guid Id,
    string Name,
    AuditDestinationType Type,
    Uri Url,
    bool Enabled,
    bool HasSecret,
    IReadOnlyList<string> HeaderNames,
    IReadOnlyList<string> Actions,
    DateTimeOffset UpdatedAt,
    string UpdatedBy);

/// <summary>
/// A destination in a create or update. Secret is the webhook signing secret and Headers the extra request headers
/// (for example an Authorization header); null keeps what is stored, empty removes it. Actions limits the events sent
/// to those whose action starts with one of the prefixes; empty sends everything. SendHistory, on create, also sends
/// events recorded before the destination existed.
/// </summary>
public sealed record AuditDestinationSettings(
    string Name,
    AuditDestinationType Type,
    Uri Url,
    bool Enabled,
    string? Secret,
    IReadOnlyDictionary<string, string>? Headers,
    IReadOnlyList<string> Actions,
    bool SendHistory = false);

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record AuditActor(string Subject, string? Name) : IAuditActor;

/// <summary>Add a destination.</summary>
public sealed record CreateAuditDestination(AuditDestinationSettings Settings, AuditActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "audit.destination.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AuditDestinationsManage;
}

/// <summary>Change a destination; its position in the trail is kept.</summary>
public sealed record UpdateAuditDestination(Guid Id, AuditDestinationSettings Settings, AuditActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "audit.destination.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AuditDestinationsManage;
}

/// <summary>Remove a destination and its position in the trail.</summary>
public sealed record DeleteAuditDestination(Guid Id, AuditActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "audit.destination.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AuditDestinationsManage;
}

/// <summary>Send one test event to a saved destination, outside the trail.</summary>
public sealed record TestAuditDestination(Guid Id, AuditActor Actor);

/// <summary>Outcome of a destination command.</summary>
public sealed record AuditDestinationResult(bool Succeeded, string? Error) {
    /// <summary>A successful result.</summary>
    public static AuditDestinationResult Ok() => new(true, null);

    /// <summary>A refused or failed command, with a message for people.</summary>
    public static AuditDestinationResult Fail(string error) => new(false, error);
}

/// <summary>Destinations changed; every node restarts its senders.</summary>
public sealed record AuditDestinationsChanged : IBroadcastMessage;

/// <summary>A batch of audit events was stored; open admin pages refresh what they show.</summary>
public sealed record AuditAppended(int Count) : IBroadcastMessage;
