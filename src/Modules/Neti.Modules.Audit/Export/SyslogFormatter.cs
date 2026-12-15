using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Neti.Modules.Audit;

/// <summary>RFC 5424 messages: the JSON event as MSG, the key fields as structured data, the action as MSGID.</summary>
internal sealed class SyslogFormatter {
    private static readonly Dictionary<string, int> Facilities = new(StringComparer.OrdinalIgnoreCase) {
        ["kern"] = 0, ["user"] = 1, ["mail"] = 2, ["daemon"] = 3, ["auth"] = 4, ["syslog"] = 5, ["lpr"] = 6, ["news"] = 7,
        ["uucp"] = 8, ["cron"] = 9, ["authpriv"] = 10, ["ftp"] = 11, ["local0"] = 16, ["local1"] = 17, ["local2"] = 18,
        ["local3"] = 19, ["local4"] = 20, ["local5"] = 21, ["local6"] = 22, ["local7"] = 23,
    };

    private readonly int _facility;
    private readonly string _header;
    private readonly string _sdId;
    private readonly string _extra;
    private readonly int _maxBytes;

    public SyslogFormatter(SyslogExportOptions options, int maxBytes) {
        _facility = Facilities[options.Facility];
        _header = $"{PrintUsAscii(options.Hostname ?? Environment.MachineName, 255)} {PrintUsAscii(options.AppName, 48)} " +
            $"{Environment.ProcessId.ToString(CultureInfo.InvariantCulture)}";
        _sdId = options.StructuredDataId;
        _extra = options.ExtraStructuredData ?? "";
        _maxBytes = maxBytes;
    }

    public static bool IsFacility(string name) => Facilities.ContainsKey(name);

    /// <summary>A valid SD-ID: printable US-ASCII without '=', ' ', ']' or '"', at most 32 characters.</summary>
    public static bool IsSdName(string value) =>
        value.Length is > 0 and <= 32 && value.All(c => c is > ' ' and < '\x7f' and not '=' and not ']' and not '"');

    public byte[] Format(ExportedAuditEvent e) {
        var severity = e.Outcome switch {
            "Success" => 6,
            "Denied" => 5,
            _ => 4,
        };
        var builder = new StringBuilder(512)
            .Append('<').Append((_facility * 8) + severity).Append(">1 ")
            .Append(e.Time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture)).Append(' ')
            .Append(_header).Append(' ')
            .Append(PrintUsAscii(e.Action, 32)).Append(' ')
            .Append('[').Append(_sdId);
        Param(builder, "id", e.Id.ToString(CultureInfo.InvariantCulture));
        Param(builder, "outcome", e.Outcome);
        Param(builder, "actor", e.Actor);
        Param(builder, "client", e.ClientId);
        Param(builder, "target", e.Target);
        builder.Append(']').Append(_extra).Append(' ')
            .Append(JsonSerializer.Serialize(e, AuditExportJsonContext.Default.ExportedAuditEvent));

        var bytes = Encoding.UTF8.GetBytes(builder.ToString());
        return bytes.Length <= _maxBytes ? bytes : bytes[.._maxBytes];
    }

    private static void Param(StringBuilder builder, string name, string? value) {
        if (value is null) {
            return;
        }
        builder.Append(' ').Append(name).Append("=\"");
        foreach (var c in value) {
            if (c is '"' or '\\' or ']') {
                builder.Append('\\');
            }
            builder.Append(c);
        }
        builder.Append('"');
    }

    /// <summary>Header fields allow printable US-ASCII only; anything else becomes '_', and empty becomes the NILVALUE.</summary>
    private static string PrintUsAscii(string value, int max) {
        if (string.IsNullOrEmpty(value)) {
            return "-";
        }
        var chars = value.Take(max).Select(c => c is > ' ' and < '\x7f' ? c : '_').ToArray();
        return new string(chars);
    }
}
