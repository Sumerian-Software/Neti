using System.Diagnostics.Metrics;

namespace Neti.Modules.Audit;

internal sealed class AuditMetrics {
    public const string MeterName = "Neti.Audit";

    private readonly Counter<long> _queued;
    private readonly Counter<long> _written;
    private readonly Counter<long> _backpressured;
    private readonly Counter<long> _sinkFailures;
    private readonly Counter<long> _lost;
    private readonly Counter<long> _exported;
    private readonly Counter<long> _exportFailures;

    public AuditMetrics(IMeterFactory meterFactory) {
#pragma warning disable CA2000 // IMeterFactory owns and disposes the meters it creates.
        var meter = meterFactory.Create(MeterName);
#pragma warning restore CA2000
        _queued = meter.CreateCounter<long>("neti.audit.queued");
        _written = meter.CreateCounter<long>("neti.audit.written");
        _backpressured = meter.CreateCounter<long>("neti.audit.backpressured");
        _sinkFailures = meter.CreateCounter<long>("neti.audit.sink_failures");
        _lost = meter.CreateCounter<long>("neti.audit.lost");
        _exported = meter.CreateCounter<long>("neti.audit.exported");
        _exportFailures = meter.CreateCounter<long>("neti.audit.export_failures");
    }

    public void Queued() => _queued.Add(1);

    public void Written(int count) => _written.Add(count);

    public void Backpressured() => _backpressured.Add(1);

    public void SinkFailed() => _sinkFailures.Add(1);

    public void Lost(int count) => _lost.Add(count);

    public void Exported(string exporter, int count) => _exported.Add(count, new KeyValuePair<string, object?>("exporter", exporter));

    public void ExportFailed(string exporter) => _exportFailures.Add(1, new KeyValuePair<string, object?>("exporter", exporter));
}
