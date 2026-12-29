using System.Globalization;
using System.Text.Json;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>
/// Decides whether a rule's conditions match a call. Loosely, an unclear call matches too, such as one that gives an
/// argument twice or writes a value in other letter case. A rule that never asks doesn't match loosely.
/// </summary>
internal static class RuleMatcher {
    public static bool Matches(ConditionalRuleInfo rule, RiskLevel risk, ToolOperation? operation, string? subject, IReadOnlyList<Guid> groups, JsonElement? arguments, bool loosely) {
        var c = rule.Conditions;
        var never = rule.Rule == ToolApprovalRule.Never;
        loosely &= !never;
        if (c.IsEmpty || (never && ((risk == RiskLevel.High && !rule.CoversHigh) || operation is { Name: null }))) {
            return false;
        }
        return Who(c, subject, groups, loosely) && Operation(c, operation, loosely) && c.Arguments.All(a => Argument(a, arguments, loosely));
    }

    public static JsonElement? Parse(string json) {
        try {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(json) ? "{}" : json);
            return document.RootElement.ValueKind == JsonValueKind.Object ? document.RootElement.Clone() : null;
        } catch (JsonException) {
            return null;
        }
    }

    private static bool Who(RuleConditions c, string? subject, IReadOnlyList<Guid> groups, bool loosely) =>
        (c.People.Count == 0 && c.Groups.Count == 0)
        || (subject is null ? loosely : c.People.Any(p => p.Id == subject) || c.Groups.Any(g => Guid.TryParse(g.Id, out var id) && groups.Contains(id)));

    private static bool Operation(RuleConditions c, ToolOperation? operation, bool loosely) =>
        c.Operation is null || (loosely
            ? operation?.Name is null || string.Equals(operation.Name, c.Operation, StringComparison.OrdinalIgnoreCase)
            : operation?.Name == c.Operation);

    private static bool Argument(RuleArgument condition, JsonElement? arguments, bool loosely) {
        if (arguments is not { } current) {
            return loosely;
        }
        foreach (var name in condition.Name.Split('.')) {
            if (current.ValueKind != JsonValueKind.Object) {
                return false;
            }
            var found = current.EnumerateObject().Where(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
            if (found.Count != 1) {
                return loosely && found.Count > 1;
            }
            if (!loosely && found[0].Name != name) {
                return false;
            }
            current = found[0].Value;
        }
        return loosely ? Resembles(condition, current) : Equals(condition, current);
    }

    private static bool Equals(RuleArgument condition, JsonElement value) => (condition.Kind, value.ValueKind) switch {
        (RuleValueKind.Text, JsonValueKind.String) => condition.Values.Contains(value.GetString()!, StringComparer.Ordinal),
        (RuleValueKind.Number, JsonValueKind.Number) => condition.Values.Contains(value.GetRawText(), StringComparer.Ordinal),
        (RuleValueKind.TrueFalse, JsonValueKind.True or JsonValueKind.False) => condition.Values.Contains(value.GetRawText(), StringComparer.Ordinal),
        _ => false,
    };

    private static bool Resembles(RuleArgument condition, JsonElement value) {
        if (value.ValueKind == JsonValueKind.Array) {
            return value.EnumerateArray().Any(item => Resembles(condition, item));
        }
        var text = (value.ValueKind == JsonValueKind.String ? value.GetString()! : value.GetRawText()).Trim();
        return condition.Values.Any(v => string.Equals(v.Trim(), text, StringComparison.OrdinalIgnoreCase)
            || (condition.Kind == RuleValueKind.Number && Number(v) is { } wanted && Number(text) == wanted));
    }

    private static double? Number(string text) => double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out var number) ? number : null;
}
