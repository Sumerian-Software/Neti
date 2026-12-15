using Microsoft.Extensions.Options;

namespace Neti.Modules.Audit;

internal sealed class AuditOptionsValidator : IValidateOptions<AuditOptions> {
    private static readonly string[] Protocols = ["udp", "tcp", "tls"];
    private static readonly string[] Framings = ["octet-counting", "newline"];
    private static readonly string[] Streams = ["stdout", "stderr"];

    public ValidateOptionsResult Validate(string? name, AuditOptions options) {
        var errors = new List<string>();
        if (options.QueueCapacity <= 0 || options.BatchSize <= 0 || options.BatchSize > options.QueueCapacity) {
            errors.Add($"{AuditOptions.Section}: QueueCapacity and BatchSize must be positive and BatchSize <= QueueCapacity");
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < options.Exports.Count; i++) {
            var e = options.Exports[i];
            var at = $"{AuditOptions.Section}:Exports:{i}";
            if (e.Name.Length is 0 or > 32 || !e.Name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
                || !names.Add(e.Name)) {
                errors.Add($"{at}:Name must be unique, 1-32 lowercase letters, digits or dashes");
            }
            if (e.BatchSize is < 1 or > 5000 || e.PollInterval <= TimeSpan.Zero) {
                errors.Add($"{at}: BatchSize must be 1-5000 and PollInterval positive");
            }
            switch (e.Type) {
                case ExportTypes.Syslog:
                    Syslog(e.Syslog, at, errors);
                    break;
                case ExportTypes.File:
                    if (string.IsNullOrWhiteSpace(e.File.Path)) {
                        errors.Add($"{at}:File:Path is required");
                    }
                    if (e.File.MaxFileBytes < 1024 * 1024 || e.File.RetainedFiles < 1) {
                        errors.Add($"{at}:File: MaxFileBytes must be at least 1 MiB and RetainedFiles at least 1");
                    }
                    break;
                case ExportTypes.Stdout:
                    if (!Streams.Contains(e.Stdout.Stream, StringComparer.OrdinalIgnoreCase)) {
                        errors.Add($"{at}:Stdout:Stream must be stdout or stderr");
                    }
                    break;
                default:
                    errors.Add($"{at}:Type must be {ExportTypes.Syslog}, {ExportTypes.File} or {ExportTypes.Stdout}");
                    break;
            }
        }
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static void Syslog(SyslogExportOptions s, string at, List<string> errors) {
        at += ":Syslog";
        if (string.IsNullOrWhiteSpace(s.Host) || Uri.CheckHostName(s.Host) == UriHostNameType.Unknown) {
            errors.Add($"{at}:Host must be a host name or IP address");
        }
        if (s.Port is < 1 or > 65535) {
            errors.Add($"{at}:Port must be 1-65535");
        }
        if (!Protocols.Contains(s.Protocol, StringComparer.OrdinalIgnoreCase)) {
            errors.Add($"{at}:Protocol must be udp, tcp or tls");
        }
        if (!Framings.Contains(s.Framing, StringComparer.OrdinalIgnoreCase)) {
            errors.Add($"{at}:Framing must be octet-counting or newline");
        }
        if (!SyslogFormatter.IsFacility(s.Facility)) {
            errors.Add($"{at}:Facility '{s.Facility}' is not a syslog facility name (e.g. authpriv, local0)");
        }
        if (!SyslogFormatter.IsSdName(s.StructuredDataId) || !s.StructuredDataId.Contains('@', StringComparison.Ordinal)) {
            errors.Add($"{at}:StructuredDataId must look like name@enterprise-number");
        }
        if (s.ExtraStructuredData is { Length: > 0 } extra && !(extra.StartsWith('[') && extra.EndsWith(']'))) {
            errors.Add($"{at}:ExtraStructuredData must be one or more complete [SD-ID param=\"value\"] elements");
        }
        if (s.MaxMessageBytes is < 480 or > 1024 * 1024) {
            errors.Add($"{at}:MaxMessageBytes must be 480 to 1 MiB");
        }
        foreach (var (key, path) in new[] { ("CaCertificatePath", s.CaCertificatePath), ("ClientCertificatePath", s.ClientCertificatePath), ("ClientKeyPath", s.ClientKeyPath) }) {
            if (!string.IsNullOrEmpty(path) && !File.Exists(path)) {
                errors.Add($"{at}:{key} file not found: {path}");
            }
        }
        if (string.IsNullOrEmpty(s.ClientCertificatePath) != string.IsNullOrEmpty(s.ClientKeyPath)) {
            errors.Add($"{at}: ClientCertificatePath and ClientKeyPath go together");
        }
        if (!string.Equals(s.Protocol, "tls", StringComparison.OrdinalIgnoreCase)
            && (s.CaCertificatePath ?? s.ClientCertificatePath) is not null) {
            errors.Add($"{at}: certificates apply only to Protocol tls");
        }
    }
}
