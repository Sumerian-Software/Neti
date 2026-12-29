using System.Text.Json;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Admin.Features.Approvals;

/// <summary>
/// One argument of a recorded request. <c>Value</c> is null when a rule can't compare it, such as a list or a hidden
/// value; <c>Note</c> then says why.
/// </summary>
internal sealed record ArgumentLeaf(string Name, RuleValueKind Kind, string? Value, string? Note = null) {
    private const int MaxValue = 500;

    public static IReadOnlyList<ArgumentLeaf> Read(string json) {
        try {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == JsonValueKind.Object ? [.. Read(document.RootElement, "")] : [];
        } catch (JsonException) {
            return [];
        }
    }

    private static IEnumerable<ArgumentLeaf> Read(JsonElement parent, string prefix) => parent.EnumerateObject().SelectMany(p => {
        var name = prefix + p.Name;
        if (p.Name.Contains('.', StringComparison.Ordinal)) {
            return [new ArgumentLeaf(name, RuleValueKind.Text, null, "dot in its name")];
        }
        return p.Value.ValueKind switch {
            JsonValueKind.Object when p.Value.EnumerateObject().Any() => Read(p.Value, name + ".").ToList(),
            JsonValueKind.String => [Text(name, p.Value.GetString()!)],
            JsonValueKind.Number => [new ArgumentLeaf(name, RuleValueKind.Number, p.Value.GetRawText())],
            JsonValueKind.True or JsonValueKind.False => [new ArgumentLeaf(name, RuleValueKind.TrueFalse, p.Value.GetRawText())],
            JsonValueKind.Array when p.Value.GetArrayLength() is var count => [new ArgumentLeaf(name, RuleValueKind.Text, null, count == 1 ? "1 item" : $"{count} items")],
            _ => [new ArgumentLeaf(name, RuleValueKind.Text, null, "empty")],
        };
    });

    private static ArgumentLeaf Text(string name, string value) {
        var note = string.IsNullOrWhiteSpace(value) ? "empty"
            : value == "[hidden by Neti]" || value.Contains("[redacted by Neti:", StringComparison.Ordinal) ? "hidden"
            : value.Length > MaxValue || value.Contains('\n', StringComparison.Ordinal) || value.Contains('\r', StringComparison.Ordinal) ? "long text"
            : null;
        return new(name, RuleValueKind.Text, note is null ? value : null, note);
    }
}
