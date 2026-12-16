namespace Neti.Modules.Audit;

internal static class ExportTypes {
    /// <summary>OpenTelemetry logs over OTLP/HTTP, to a collector or any OTLP endpoint.</summary>
    public const string Otlp = "otlp";
    public const string File = "file";
    public const string Stdout = "stdout";
}

/// <summary>One destination the audit trail is shipped to, in commit order, at least once.</summary>
internal sealed class AuditExportOptions {
    /// <summary>Lowercase id; names the exporter's checkpoint, so renaming it starts over.</summary>
    public string Name { get; set; } = "";

    public string Type { get; set; } = "";

    public bool Enabled { get; set; } = true;

    /// <summary>On first start, also ship events recorded before the exporter existed.</summary>
    public bool ExportExisting { get; set; }

    public int BatchSize { get; set; } = 500;

    /// <summary>How often an idle exporter looks for new events.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    public OtlpExportOptions Otlp { get; } = new();

    public FileExportOptions File { get; } = new();

    public StdoutExportOptions Stdout { get; } = new();
}

internal sealed class OtlpExportOptions {
    /// <summary>
    /// Base URL of the OTLP/HTTP receiver, e.g. http://otel-collector:4318; logs go to /v1/logs under it. Defaults to
    /// OTEL_EXPORTER_OTLP_LOGS_ENDPOINT (a full URL) or OTEL_EXPORTER_OTLP_ENDPOINT (a base URL).
    /// </summary>
    public string? Endpoint { get; set; }

    /// <summary>Request headers, e.g. an Authorization header. Defaults to OTEL_EXPORTER_OTLP_HEADERS.</summary>
    public IDictionary<string, string> Headers { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>gzip request bodies.</summary>
    public bool Compression { get; set; } = true;

    /// <summary>PEM bundle of CA certificates to trust instead of the system store.</summary>
    public string? CaCertificatePath { get; set; }

    /// <summary>PEM client certificate and key for mutual TLS.</summary>
    public string? ClientCertificatePath { get; set; }

    public string? ClientKeyPath { get; set; }

    /// <summary>Fall back to the OTEL_EXPORTER_OTLP_* variables; off for destinations added in the admin UI.</summary>
    internal bool UseEnvironment { get; init; } = true;
}

internal sealed class FileExportOptions {
    public string Path { get; set; } = "";

    /// <summary>The file is rotated before it would grow past this.</summary>
    public long MaxFileBytes { get; set; } = 100L * 1024 * 1024;

    /// <summary>Rotated files kept; older ones are deleted.</summary>
    public int RetainedFiles { get; set; } = 30;

    /// <summary>fsync after every batch, so an acknowledged event survives a crash.</summary>
    public bool FlushToDisk { get; set; } = true;
}

internal sealed class StdoutExportOptions {
    /// <summary>stdout or stderr.</summary>
    public string Stream { get; set; } = "stdout";
}
