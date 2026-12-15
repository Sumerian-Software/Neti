namespace Neti.Modules.Audit;

internal static class ExportTypes {
    public const string Syslog = "syslog";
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

    public SyslogExportOptions Syslog { get; } = new();

    public FileExportOptions File { get; } = new();

    public StdoutExportOptions Stdout { get; } = new();
}

internal sealed class SyslogExportOptions {
    public string Host { get; set; } = "";

    /// <summary>Default 514 for udp and tcp, 6514 for tls.</summary>
    public int? Port { get; set; }

    /// <summary>udp, tcp or tls. UDP can lose and truncate messages; prefer tls.</summary>
    public string Protocol { get; set; } = "tls";

    /// <summary>octet-counting (RFC 6587, the default) or newline, for tcp and tls.</summary>
    public string Framing { get; set; } = "octet-counting";

    public string Facility { get; set; } = "authpriv";

    public string AppName { get; set; } = "neti";

    /// <summary>HOSTNAME field; defaults to the machine name.</summary>
    public string? Hostname { get; set; }

    /// <summary>SD-ID of Neti's structured data element. 32473 is the documentation enterprise number (RFC 5612).</summary>
    public string StructuredDataId { get; set; } = "neti@32473";

    /// <summary>Extra structured data sent verbatim, e.g. a cloud ingestion token: [logtail@11993 source_token="…"].</summary>
    public string? ExtraStructuredData { get; set; }

    /// <summary>PEM bundle of CA certificates to trust instead of the system store (tls).</summary>
    public string? CaCertificatePath { get; set; }

    /// <summary>PEM client certificate and key for mutual TLS.</summary>
    public string? ClientCertificatePath { get; set; }

    public string? ClientKeyPath { get; set; }

    /// <summary>Check the server certificate's revocation status online; private CAs often publish none.</summary>
    public bool CheckRevocation { get; set; }

    /// <summary>Longer messages are truncated. Default 2048 for udp, 65536 otherwise.</summary>
    public int? MaxMessageBytes { get; set; }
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
