using System.Text.Json;

namespace Neti.Modules.Approvals;

/// <summary>
/// The operation a general-purpose tool runs, read from the arguments that name it. <c>Name</c> is null when they don't say
/// clearly, and <c>Problem</c> is then the argument at fault.
/// </summary>
internal sealed record ToolOperation(string? Name, string? Method, string? Problem) {
    public const int MaxLength = 200;
    private const int MaxArguments = 3;

    private static readonly string[] HttpMethods = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

    /// <summary>What's stored for a request: null when the tool isn't general-purpose, empty when the operation is unclear.</summary>
    public string Stored => Name ?? "";

    public static ToolOperation? FromStored(string? stored) => stored is null ? null : new(stored.Length == 0 ? null : stored, null, null);

    /// <summary>Null when nothing says which arguments name the tool's operation.</summary>
    public static ToolOperation? Find(string argumentsJson, string? operationArgument) {
        var names = (operationArgument ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (names.Length == 0) {
            return null;
        }
        if (names.Length > MaxArguments) {
            return Unclear(string.Join(", ", names));
        }
        JsonElement root;
        try {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(argumentsJson) ? "{}" : argumentsJson);
            root = document.RootElement.Clone();
        } catch (JsonException) {
            return Unclear(names[0]);
        }
        var values = new List<string>();
        foreach (var name in names) {
            if (Value(root, name) is not { } value) {
                return Unclear(name);
            }
            values.Add(value);
        }
        var operation = string.Join(' ', values);
        if (operation.Length > MaxLength) {
            return Unclear(names[^1]);
        }
        var method = values[0].ToUpperInvariant();
        return new(operation, HttpMethods.Contains(method) ? method : null, null);
    }

    private static ToolOperation Unclear(string argument) => new(null, null, argument.Length <= 64 ? argument : argument[..64]);

    private static string? Value(JsonElement root, string name) {
        if (root.ValueKind != JsonValueKind.Object) {
            return null;
        }
        // Some servers ignore case in argument names, so "Name" beside "name" could run something other than what's shown.
        var matches = root.EnumerateObject().Where(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
        if (matches.Count != 1 || matches[0].Name != name || matches[0].Value.ValueKind != JsonValueKind.String) {
            return null;
        }
        var value = matches[0].Value.GetString()!.Trim();
        // A query string can carry secrets, and the operation is shown in the audit log.
        if (value.StartsWith('/') || value.Contains("://", StringComparison.Ordinal)) {
            value = value.Split('?', '#')[0];
        }
        return value.Length == 0 || value.Any(c => char.IsControl(c) || char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Format
            or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator) ? null : value;
    }
}
