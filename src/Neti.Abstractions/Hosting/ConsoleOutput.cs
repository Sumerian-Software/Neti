namespace Neti.Abstractions.Hosting;

/// <summary>
/// The lock every writer to the process's console takes, application logs included, so lines from different
/// writers never interleave mid-line.
/// </summary>
public static class ConsoleOutput {
    /// <summary>Lock object shared with the console log sink.</summary>
    public static object SyncRoot { get; } = new();
}
