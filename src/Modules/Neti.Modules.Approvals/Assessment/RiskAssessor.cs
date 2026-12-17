using System.Text.Json;
using System.Text.RegularExpressions;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>The impact of a call and the plain-language reasons for it.</summary>
internal sealed record Assessment(RiskLevel Risk, IReadOnlyList<string> Reasons);

/// <summary>
/// Judges a tool call's impact from what the server says about the tool and from the call's arguments: how many targets it
/// names, whether it reaches everything, and what any script in it does. Deterministic and offline, so every result can be
/// explained.
/// </summary>
internal static partial class RiskAssessor {
    private const int MaxDepth = 8;

    private static readonly string[] DestructiveVerbs =
        ["delete", "remove", "purge", "wipe", "destroy", "drop", "erase", "reset", "disable", "terminate", "uninstall", "revoke", "deprovision", "offboard"];

    private static readonly string[] BulkWords = ["bulk", "mass", "batch", "all"];

    private static readonly string[] ScriptRunners = ["run_script", "runscript", "execute_script", "run_command", "invoke_command", "run_powershell", "shell", "exec"];

    private static readonly string[] EverythingValues = ["*", "all", "everyone", "everything", "%", "any"];

    public static Assessment Assess(string tool, ToolRiskHints hints, string argumentsJson, int bulkMedium, int bulkHigh) {
        var reasons = new List<string>();
        var risk = RiskLevel.None;
        void Raise(RiskLevel level, string reason) {
            if (level > risk) {
                risk = level;
            }
            if (!reasons.Contains(reason)) {
                reasons.Add(reason);
            }
        }

        switch (hints.DeclaredRisk?.Trim().ToLowerInvariant()) {
            case "high" or "critical":
                Raise(RiskLevel.High, "the server rates this tool high risk");
                break;
            case "medium" or "moderate":
                Raise(RiskLevel.Medium, "the server rates this tool medium risk");
                break;
        }
        if (hints.Destructive == true && hints.ReadOnly != true) {
            Raise(RiskLevel.Medium, "the server marks this tool as destructive");
        }

        var name = tool.ToLowerInvariant();
        var destructiveName = DestructiveVerbs.FirstOrDefault(v => Word(name, v));
        if (destructiveName is not null && hints.ReadOnly != true) {
            Raise(RiskLevel.Medium, $"the tool's name says it will {destructiveName}");
        }
        var bulkName = BulkWords.FirstOrDefault(w => Word(name, w));
        var runsScripts = ScriptRunners.Any(r => name.Contains(r, StringComparison.Ordinal));
        if (runsScripts) {
            Raise(RiskLevel.Medium, "the tool runs scripts or commands");
        }

        var changes = hints.ReadOnly != true && (destructiveName is not null || hints.Destructive == true || runsScripts || bulkName is not null);
        var largest = 0;
        string? largestField = null;
        var everything = new List<string>();
        var scripts = new List<string>();
        JsonElement root;
        try {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(argumentsJson) ? "{}" : argumentsJson);
            root = document.RootElement.Clone();
        } catch (JsonException) {
            root = default;
        }
        if (root.ValueKind != JsonValueKind.Undefined) {
            Walk(root, null, 0, (field, element) => {
                switch (element.ValueKind) {
                    case JsonValueKind.Array when element.GetArrayLength() > largest:
                        largest = element.GetArrayLength();
                        largestField = field;
                        break;
                    case JsonValueKind.String:
                        var text = element.GetString() ?? "";
                        if (EverythingValues.Contains(text.Trim().ToLowerInvariant()) && field is not null) {
                            everything.Add(field);
                        } else if (CountList(text) is var items && items > largest) {
                            largest = items;
                            largestField = field;
                        }
                        if (LooksLikeScript(text)) {
                            scripts.Add(text);
                        }
                        break;
                    case JsonValueKind.True when field is not null && AllFlag().IsMatch(field):
                        everything.Add(field);
                        break;
                }
            });
        }

        if (largest >= bulkHigh) {
            Raise(changes ? RiskLevel.High : RiskLevel.Medium, $"it names {largest} items in \"{largestField}\"");
        } else if (largest >= bulkMedium) {
            Raise(changes ? RiskLevel.Medium : RiskLevel.None, $"it names {largest} items in \"{largestField}\"");
        }
        if (everything.Count > 0) {
            Raise(changes ? RiskLevel.High : RiskLevel.Medium, $"it targets everything (\"{everything[0]}\")");
        }
        if (bulkName is not null && hints.ReadOnly != true) {
            Raise(RiskLevel.Medium, $"the tool's name says it works in {bulkName}");
        }
        foreach (var script in scripts.Take(5)) {
            var (level, reason) = AssessScript(script);
            if (level > RiskLevel.None) {
                Raise(level, reason);
            }
        }
        if (risk == RiskLevel.None) {
            reasons.Clear();
        }
        return new Assessment(risk, reasons);
    }

    private static (RiskLevel, string) AssessScript(string script) {
        var destructive = DestructiveScript().Match(script);
        var unboundedSql = UnboundedSql().IsMatch(script);
        var loop = ScriptLoop().IsMatch(script);
        var remote = RemoteExecution().IsMatch(script);
        if (unboundedSql) {
            return (RiskLevel.High, "its script changes every row of a table (no WHERE)");
        }
        if (destructive.Success && (loop || remote)) {
            return (RiskLevel.High, $"its script runs \"{destructive.Value.Trim()}\" {(loop ? "in a loop" : "on remote machines")}");
        }
        if (destructive.Success) {
            return (RiskLevel.Medium, $"its script runs \"{destructive.Value.Trim()}\"");
        }
        if (remote && loop) {
            return (RiskLevel.Medium, "its script runs commands on many machines");
        }
        return (RiskLevel.None, "");
    }

    private static void Walk(JsonElement element, string? field, int depth, Action<string?, JsonElement> visit) {
        if (depth > MaxDepth) {
            return;
        }
        visit(field, element);
        switch (element.ValueKind) {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject()) {
                    Walk(property.Value, property.Name, depth + 1, visit);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray().Take(1000)) {
                    Walk(item, field, depth + 1, visit);
                }
                break;
        }
    }

    private static bool Word(string name, string word) =>
        Regex.IsMatch(name, $@"(^|[^a-z]){Regex.Escape(word)}($|[^a-z])", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50))
        || name.StartsWith(word, StringComparison.Ordinal);

    private static int CountList(string text) {
        if (text.Length > 20_000 || text.Contains('\n', StringComparison.Ordinal) && LooksLikeScript(text)) {
            return 0;
        }
        var separators = text.Count(c => c is ',' or ';' or '\n');
        return separators >= 2 ? separators + 1 : 0;
    }

    private static bool LooksLikeScript(string text) =>
        text.Length >= 12 && (text.Contains('\n', StringComparison.Ordinal) || DestructiveScript().IsMatch(text) || UnboundedSql().IsMatch(text))
        && (PowerShellCmdlet().IsMatch(text) || ShellCommand().IsMatch(text) || SqlStatement().IsMatch(text));

    [GeneratedRegex(@"\b(Remove|Clear|Disable|Stop|Set|Reset|Uninstall|Revoke|Format|Restart)-[A-Z][A-Za-z]+|\brm\s+-[a-z]*r[a-z]*f|\bdel\s+/[a-z]|\bDROP\s+(TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\b|\bDELETE\s+FROM\b|\bshutdown\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex DestructiveScript();

    [GeneratedRegex(@"\b(DELETE\s+FROM|UPDATE)\s+[\w\.\[\]""]+(\s+SET\s+[^;]*?)?\s*(;|$)(?![^;]*\bWHERE\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex UnboundedSql();

    [GeneratedRegex(@"\bforeach\b|ForEach-Object|%\s*\{|\bfor\s*\(|\bfor\s+\w+\s+in\b|\bwhile\b|\|\s*xargs\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex ScriptLoop();

    [GeneratedRegex(@"Invoke-Command|Enter-PSSession|-ComputerName|\bpsexec\b|\bssh\s+\w", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex RemoteExecution();

    [GeneratedRegex(@"\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b", RegexOptions.CultureInvariant, 200)]
    private static partial Regex PowerShellCmdlet();

    [GeneratedRegex(@"(^|\n|;|\|)\s*(sudo\s+)?(rm|mv|cp|chmod|chown|systemctl|kill|curl|wget|bash|sh|for|while|xargs|sed|awk)\b", RegexOptions.CultureInvariant, 200)]
    private static partial Regex ShellCommand();

    [GeneratedRegex(@"\b(SELECT|UPDATE|DELETE|INSERT|DROP|TRUNCATE|ALTER)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex SqlStatement();

    [GeneratedRegex(@"^(all|everyone|every|entire|whole)([A-Z_]|$)|(^|_)all(_|$)", RegexOptions.CultureInvariant, 200)]
    private static partial Regex AllFlag();
}
