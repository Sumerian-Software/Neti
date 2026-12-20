namespace Neti.Modules.Audit;

/// <summary>Passes on only events whose action starts with one of the prefixes; the rest count as delivered.</summary>
internal sealed class FilteringExporter(IAuditExporter inner, IReadOnlyList<string> prefixes) : IAuditExporter {
    public string Destination => inner.Destination;

    public Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        var wanted = batch.Where(e => prefixes.Any(p => e.Action.StartsWith(p, StringComparison.OrdinalIgnoreCase))).ToList();
        return wanted.Count == 0 ? Task.FromResult<string?>(null) : inner.SendAsync(wanted, cancellationToken);
    }

    public ValueTask DisposeAsync() => inner.DisposeAsync();
}
