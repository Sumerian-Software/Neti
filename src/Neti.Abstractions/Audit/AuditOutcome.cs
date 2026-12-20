namespace Neti.Abstractions.Audit;

/// <summary>How an audited action ended.</summary>
public enum AuditOutcome {
    /// <summary>The action completed.</summary>
    Success,

    /// <summary>The action ran and failed.</summary>
    Failure,

    /// <summary>The action was refused before it ran.</summary>
    Denied,
}
