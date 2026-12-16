using Microsoft.Extensions.Options;

namespace Neti.Modules.Audit;

internal sealed class AuditOptionsValidator : IValidateOptions<AuditOptions> {
    private static readonly string[] Streams = ["stdout", "stderr"];

    public ValidateOptionsResult Validate(string? name, AuditOptions options) {
        var errors = new List<string>();
        if (options.QueueCapacity <= 0 || options.BatchSize <= 0 || options.BatchSize > options.QueueCapacity) {
            errors.Add($"{AuditOptions.Section}: QueueCapacity and BatchSize must be positive and BatchSize <= QueueCapacity");
        }

        if (options.RetentionDays is < 0 or (> 0 and < 30)) {
            errors.Add($"{AuditOptions.Section}:RetentionDays must be 0 (keep forever) or at least 30");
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
                case ExportTypes.Otlp:
                    Otlp(e.Otlp, at, errors);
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
                    errors.Add($"{at}:Type must be {ExportTypes.Otlp}, {ExportTypes.File} or {ExportTypes.Stdout}");
                    break;
            }
        }
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    private static void Otlp(OtlpExportOptions o, string at, List<string> errors) {
        at += ":Otlp";
        var endpoint = OtlpEndpoint.Resolve(o);
        if (endpoint is null || (endpoint.Scheme != Uri.UriSchemeHttps && endpoint.Scheme != Uri.UriSchemeHttp)
            || !string.IsNullOrEmpty(endpoint.Fragment)) {
            errors.Add($"{at}:Endpoint must be an http(s) URL (or set OTEL_EXPORTER_OTLP_ENDPOINT)");
        }
        foreach (var name in o.Headers.Keys) {
            if (name.Length == 0 || !name.All(c => char.IsAsciiLetterOrDigit(c) || "!#$%&'*+-.^_`|~".Contains(c, StringComparison.Ordinal))) {
                errors.Add($"{at}:Headers name '{name}' is not a valid HTTP header name");
            }
        }
        foreach (var (key, path) in new[] { ("CaCertificatePath", o.CaCertificatePath), ("ClientCertificatePath", o.ClientCertificatePath), ("ClientKeyPath", o.ClientKeyPath) }) {
            if (!string.IsNullOrEmpty(path) && !File.Exists(path)) {
                errors.Add($"{at}:{key} file not found: {path}");
            }
        }
        if (string.IsNullOrEmpty(o.ClientCertificatePath) != string.IsNullOrEmpty(o.ClientKeyPath)) {
            errors.Add($"{at}: ClientCertificatePath and ClientKeyPath go together");
        }
    }
}
