namespace Neti.Abstractions.Audit;

/// <summary>The address of the request being handled, which audit events record unless they set their own.</summary>
public static class AuditContext {
    private static readonly AsyncLocal<string?> Current = new();

    /// <summary>The client address of the current request, after trusted proxy headers are applied.</summary>
    public static string? ClientIp {
        get => Current.Value;
        set => Current.Value = value;
    }
}
