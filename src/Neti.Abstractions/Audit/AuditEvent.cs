using System.Diagnostics;

namespace Neti.Abstractions.Audit;

/// <summary>One audited action. Never carries secrets or raw tool arguments.</summary>
public sealed record AuditEvent {
    /// <summary>Dotted action name, e.g. <c>mcp.tool.call</c>.</summary>
    public required string Action { get; init; }

    /// <summary>How the action ended.</summary>
    public required AuditOutcome Outcome { get; init; }

    /// <summary>When the action happened.</summary>
    public DateTimeOffset OccurredAt { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>The authenticated subject, when there is one.</summary>
    public string? Actor { get; init; }

    /// <summary>Readable name of the actor, e.g. an email address.</summary>
    public string? ActorName { get; init; }

    /// <summary>The OAuth client that acted for the subject.</summary>
    public string? ClientId { get; init; }

    /// <summary>What was acted on, e.g. a tool name.</summary>
    public string? Target { get; init; }

    /// <summary>The client address of the request that caused the action, as Neti saw it after trusted proxy headers.</summary>
    public string? ClientIp { get; init; } = AuditContext.ClientIp;

    /// <summary>W3C trace id of the request.</summary>
    public string? TraceId { get; init; } = Activity.Current?.TraceId.ToString();

    /// <summary>How long the action took.</summary>
    public TimeSpan? Duration { get; init; }

    /// <summary>Short machine-readable reason, e.g. <c>expired</c>.</summary>
    public string? Reason { get; init; }
}
