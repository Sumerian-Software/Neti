namespace Neti.Abstractions.Audit;

/// <summary>Integration event: something worth auditing happened. The Audit module stores it.</summary>
public sealed record AuditRecorded(AuditEvent Event);
