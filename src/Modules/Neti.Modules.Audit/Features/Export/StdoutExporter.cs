using System.Text.Json;
using Neti.Abstractions.Hosting;

namespace Neti.Modules.Audit;

/// <summary>
/// JSON Lines on the container's stdout (or stderr) for Kubernetes log pipelines; each line carries
/// <c>"log_type":"neti.audit"</c> so collectors can route it apart from application logs.
/// </summary>
internal sealed class StdoutExporter(StdoutExportOptions options) : IAuditExporter {
    private readonly bool _stderr = string.Equals(options.Stream, "stderr", StringComparison.OrdinalIgnoreCase);

    public string Destination => _stderr ? "stderr" : "stdout";

    public Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        var lines = batch.Select(e => JsonSerializer.Serialize(e, AuditExportJsonContext.Default.ExportedAuditEvent)).ToList();
        var writer = _stderr ? Console.Error : Console.Out;
#pragma warning disable CA1849 // Writes happen under the shared console lock, which cannot be held across an await.
        lock (ConsoleOutput.SyncRoot) {
            foreach (var line in lines) {
                writer.WriteLine(line);
            }
            writer.Flush();
        }
#pragma warning restore CA1849
        return Task.FromResult<string?>(null);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
