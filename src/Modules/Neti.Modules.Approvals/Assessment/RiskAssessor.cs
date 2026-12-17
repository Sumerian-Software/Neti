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
    private const int ScriptBudget = 256 * 1024;

    private static readonly string[] DestructiveVerbs =
        ["delete", "remove", "purge", "wipe", "destroy", "drop", "erase", "reset", "disable", "terminate", "uninstall", "revoke", "deprovision", "offboard"];

    private static readonly string[] BulkWords = ["bulk", "mass", "batch", "all"];

    private static readonly string[] ReadVerbs = ["get", "list", "read", "search", "find", "query", "show", "describe", "fetch", "count", "lookup", "view"];

    private static readonly string[] ScriptRunners = ["run_script", "runscript", "execute_script", "run_command", "invoke_command", "run_powershell", "shell", "exec"];

    private static readonly string[] EverythingValues = ["*", "all", "everyone", "everything", "%", "any"];

    private static readonly string[] SqlStatementStarts =
        ["select", "insert", "update", "delete", "merge", "drop", "truncate", "create", "alter", "exec", "execute", "go", "begin", "commit", "declare", "set", "print", "grant", "revoke"];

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

        var words = NameWords(tool);
        var destructiveName = DestructiveVerbs.FirstOrDefault(v => words.Any(w => w.StartsWith(v, StringComparison.Ordinal)));
        var bulkName = BulkWords.FirstOrDefault(b => words.Any(w => w == b || b != "all" && w.StartsWith(b, StringComparison.Ordinal)));
        var readName = words.Any(w => ReadVerbs.Contains(w));
        var name = tool.ToLowerInvariant();
        var runsScripts = ScriptRunners.Any(r => name.Contains(r, StringComparison.Ordinal));
        if (runsScripts) {
            Raise(RiskLevel.Medium, "the tool runs scripts or commands");
        }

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
                        var items = CountList(text);
                        var script = text.Length > ScriptBudget ? IdentifierTokens(text) == 0 : LooksLikeScript(text);
                        if (EverythingValues.Contains(text.Trim().ToLowerInvariant()) && field is not null) {
                            everything.Add(field);
                        } else if (!(script && text.Contains('\n', StringComparison.Ordinal)) && items > largest) {
                            largest = items;
                            largestField = field;
                        }
                        if (script) {
                            scripts.Add(text);
                        }
                        break;
                    case JsonValueKind.True when field is not null && AllFlag().IsMatch(field):
                        everything.Add(field);
                        break;
                }
            });
        }

        var scriptResults = new List<(RiskLevel Level, string Reason)>();
        var budget = ScriptBudget;
        foreach (var script in scripts) {
            if (budget <= 0) {
                scriptResults.Add((RiskLevel.High, "too much script text to assess"));
                break;
            }
            var part = script.Length <= budget ? script : script[..budget];
            budget -= script.Length;
            scriptResults.AddRange(AssessScript(part));
            if (part.Length < script.Length) {
                scriptResults.Add((RiskLevel.High, "too much script text to assess"));
            }
        }
        var scriptChanges = scriptResults.Any(r => r.Level > RiskLevel.None);

        var readOnly = hints.ReadOnly == true;
        if (readOnly) {
            string? mismatch = null;
            if (destructiveName is not null) {
                mismatch = $"its name says it will {destructiveName}";
            } else if (hints.Destructive == true) {
                mismatch = "it also marks it destructive";
            } else if (runsScripts || scriptChanges) {
                mismatch = "it runs a script that changes things";
            } else if (bulkName is not null && !readName && (everything.Count > 0 || largest >= bulkHigh)) {
                mismatch = $"its name says it works in {bulkName}";
            }
            if (mismatch is not null) {
                readOnly = false;
                Raise(RiskLevel.Medium, $"the server marks it read-only, but {mismatch}");
            }
        }

        if (hints.Destructive == true && !readOnly) {
            Raise(RiskLevel.Medium, "the server marks this tool as destructive");
        }
        if (destructiveName is not null && hints.ReadOnly != true) {
            Raise(RiskLevel.Medium, $"the tool's name says it will {destructiveName}");
        }
        var changes = !readOnly && (destructiveName is not null || hints.Destructive == true || runsScripts || bulkName is not null || scriptChanges);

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
        foreach (var (level, reason) in scriptResults.Where(r => r.Level > RiskLevel.None)) {
            Raise(level, reason);
        }
        if (risk == RiskLevel.None) {
            reasons.Clear();
        }
        return new Assessment(risk, reasons);
    }

    private static List<(RiskLevel, string)> AssessScript(string script) {
        var results = new List<(RiskLevel, string)>();
        try {
            var destructive = DestructiveScript().Match(script);
            var loop = ScriptLoop().IsMatch(script);
            var remote = RemoteExecution().IsMatch(script);
            var encoded = RunsEncoded(script);
            var unbounded = HasUnboundedSql(script);
            if (unbounded) {
                results.Add((RiskLevel.High, "its script changes every row of a table (no WHERE)"));
            }
            if (destructive.Success && (loop || remote)) {
                results.Add((RiskLevel.High, $"its script runs \"{destructive.Value.Trim()}\" {(loop ? "in a loop" : "on remote machines")}"));
            } else if (destructive.Success && PipedDestructive().IsMatch(script) && EverythingQuery().IsMatch(script)) {
                results.Add((RiskLevel.High, $"its script runs \"{destructive.Value.Trim()}\" on everything it finds"));
            } else if (destructive.Success && !unbounded) {
                results.Add((RiskLevel.Medium, $"its script runs \"{destructive.Value.Trim()}\""));
            } else if (remote && loop) {
                results.Add((RiskLevel.Medium, "its script runs commands on many machines"));
            }
            if (encoded) {
                results.Add((remote || loop ? RiskLevel.High : RiskLevel.Medium,
                    remote || loop ? "its script runs encoded commands on many machines" : "its script runs encoded commands"));
            }
        } catch (RegexMatchTimeoutException) {
            results.Add((RiskLevel.High, "too much script text to assess"));
        }
        return results;
    }

    private static bool HasUnboundedSql(string script) {
        for (var match = SqlChange().Match(script); match.Success; match = match.NextMatch()) {
            if (!BoundedByWhere(script, match.Index + match.Length)) {
                return true;
            }
        }
        return false;
    }

    private static bool BoundedByWhere(string text, int start) {
        var depth = 0;
        var i = start;
        while (i < text.Length) {
            var c = text[i];
            if (c is '\'' or '"' or '`') {
                var end = text.IndexOf(c, i + 1);
                i = end < 0 ? text.Length : end + 1;
            } else if (c == '-' && i + 1 < text.Length && text[i + 1] == '-') {
                var end = text.IndexOf('\n', i);
                i = end < 0 ? text.Length : end + 1;
            } else if (c == '/' && i + 1 < text.Length && text[i + 1] == '*') {
                var end = text.IndexOf("*/", i + 2, StringComparison.Ordinal);
                i = end < 0 ? text.Length : end + 2;
            } else if (c == '[') {
                var end = text.IndexOf(']', i + 1);
                i = end < 0 ? text.Length : end + 1;
            } else if (c == '(') {
                depth++;
                i++;
            } else if (c == ')') {
                depth = Math.Max(0, depth - 1);
                i++;
            } else if (c == ';' && depth == 0) {
                return false;
            } else if (char.IsLetter(c) && (i == 0 || !IsWordChar(text[i - 1]))) {
                var end = i;
                while (end < text.Length && IsWordChar(text[end])) {
                    end++;
                }
                if (depth == 0) {
                    var word = text[i..end].ToLowerInvariant();
                    if (word == "where" && (end >= text.Length || text[end] != '-')) {
                        return true;
                    }
                    if (SqlStatementStarts.Contains(word)) {
                        return false;
                    }
                }
                i = end;
            } else {
                i++;
            }
        }
        return false;
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '$' or '@' or '#';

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

    private static List<string> NameWords(string tool) {
        var words = new List<string>();
        var start = 0;
        for (var i = 0; i <= tool.Length; i++) {
            var boundary = i == tool.Length || !char.IsLetterOrDigit(tool[i]);
            var camel = !boundary && i > start && char.IsUpper(tool[i])
                && (char.IsLower(tool[i - 1]) || char.IsDigit(tool[i - 1]) || i + 1 < tool.Length && char.IsLower(tool[i + 1]));
            if (boundary || camel) {
                if (i > start) {
                    words.Add(tool[start..i].ToLowerInvariant());
                }
                start = boundary ? i + 1 : i;
            }
        }
        return words;
    }

    private static int CountList(string text) => Math.Max(PunctuatedItems(text), IdentifierTokens(text));

    // Items split on commas, semicolons or lines count only when they read like list entries rather than sentences.
    private static int PunctuatedItems(string text) {
        int items = 0, listLike = 0, start = 0;
        for (var i = 0; i <= text.Length; i++) {
            if (i < text.Length && text[i] is not (',' or ';' or '\n' or '\r')) {
                continue;
            }
            var item = text.AsSpan(start, i - start).Trim();
            if (item.Length > 0) {
                items++;
                if (item.Length <= 100 && item.Count(' ') <= 3) {
                    listLike++;
                }
            }
            start = i + 1;
        }
        return items >= 3 && listLike * 5 >= items * 4 ? items : 0;
    }

    private static int IdentifierTokens(string text) {
        int tokens = 0, identifiers = 0, start = 0;
        for (var i = 0; i <= text.Length; i++) {
            if (i < text.Length && !char.IsWhiteSpace(text[i]) && text[i] is not (',' or ';' or '|')) {
                continue;
            }
            if (i > start) {
                tokens++;
                if (IsIdentifier(text.AsSpan(start, i - start).Trim("<>\"'()[]"))) {
                    identifiers++;
                }
            }
            start = i + 1;
        }
        return identifiers >= 2 && identifiers * 10 >= tokens * 9 ? identifiers : 0;
    }

    private static bool IsIdentifier(ReadOnlySpan<char> token) {
        if (token.Length is < 3 or > 254) {
            return false;
        }
        var at = token.IndexOf('@');
        if (at > 0) {
            return token.LastIndexOf('@') == at && IsHostName(token[(at + 1)..]);
        }
        if (Guid.TryParse(token, out _) || System.Net.IPAddress.TryParse(token, out _) && (token.Contains('.') || token.Count(':') >= 2)) {
            return true;
        }
        if (IsHostName(token)) {
            return true;
        }
        var letters = false;
        var digits = false;
        foreach (var c in token) {
            if (char.IsAsciiLetter(c)) {
                letters = true;
            } else if (char.IsAsciiDigit(c)) {
                digits = true;
            } else if (c is not ('-' or '_' or '$')) {
                return false;
            }
        }
        return letters && digits;
    }

    private static bool IsHostName(ReadOnlySpan<char> name) {
        var dot = name.LastIndexOf('.');
        if (dot <= 0 || dot == name.Length - 1 || name[0] is '.' or '-') {
            return false;
        }
        foreach (var c in name) {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '.' or '_')) {
                return false;
            }
        }
        var top = name[(dot + 1)..];
        foreach (var c in top) {
            if (!char.IsAsciiLetter(c)) {
                return false;
            }
        }
        return top.Length >= 2 && !name.Contains("..", StringComparison.Ordinal);
    }

    private static bool LooksLikeScript(string text) {
        if (text.Length < 12) {
            return false;
        }
        try {
            return DestructiveScript().IsMatch(text) || RunsEncoded(text)
                || text.Contains('\n', StringComparison.Ordinal) && (PowerShellCmdlet().IsMatch(text) || ShellCommand().IsMatch(text) || SqlStatement().IsMatch(text));
        } catch (RegexMatchTimeoutException) {
            return true;
        }
    }

    private static bool RunsEncoded(string text) => EncodedCommand().IsMatch(text) || FromBase64().IsMatch(text) && InvokeExpression().IsMatch(text);

    [GeneratedRegex(@"\b(Remove|Clear|Disable|Stop|Set|Reset|Uninstall|Revoke|Restart)-[A-Z][A-Za-z]+|\bFormat-Volume\b|\brm\s+-[a-z]*r|(?<=(^|[|;{(\n])\s*)(?-i:ri)(?=\s+\S)|\b(rmdir|rd)\s+/s\b|\b(del|erase)\s+[^\r\n|;&]{0,200}?/[fqs]\b|\bformat(\.com)?\s+[a-z]:|\bdiskpart\b|\bcipher(\.exe)?\s+/w|\bDROP\s+(TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\bTRUNCATE\s+[\w.\[\]""`]+\s*(;|$)|\bDELETE\s+FROM\b|\bUPDATE\s+[\w.\[\]""`]+\s+(AS\s+\w+\s+)?SET\b|\bshutdown(\.exe)?\s+([/-][a-z]|now\b)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex DestructiveScript();

    [GeneratedRegex(@"\bUPDATE\s+[\w.\[\]""`]+(\s+(AS\s+)?\w+)?\s+SET\b|(?<!\bON\s+)\bDELETE\s+(\w+\s+)?FROM\s+[\w.\[\]""`]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex SqlChange();

    [GeneratedRegex(@"\bforeach\b|ForEach-Object|%\s*\{|\bfor\s*\(|\bfor\s+\w+\s+in\b|\bwhile\b|\|\s*xargs\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex ScriptLoop();

    [GeneratedRegex(@"Invoke-Command|Enter-PSSession|-ComputerName|\bpsexec\b|\bssh\s+\w", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex RemoteExecution();

    [GeneratedRegex(@"\|\s*(Remove|Clear|Disable|Stop|Reset|Uninstall|Revoke)-[a-z]+|\|\s*ri\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex PipedDestructive();

    [GeneratedRegex(@"-(Filter|Identity)\s+['""]?\*|-ResultSize\s+Unlimited\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex EverythingQuery();

    [GeneratedRegex(@"\b(powershell|pwsh)(\.exe)?\b[^\r\n]{0,200}?\s[-/]e(c|n|nc|nco|ncod|ncode|ncoded|ncodedc[a-z]*)?\s+['""]?[A-Za-z0-9+/]{16,}|-EncodedCommand\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex EncodedCommand();

    [GeneratedRegex(@"FromBase64String", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex FromBase64();

    [GeneratedRegex(@"\biex\b|Invoke-Expression|\[scriptblock\]::Create|\|\s*(bash|sh|pwsh|powershell)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex InvokeExpression();

    [GeneratedRegex(@"\b(Get|Set|New|Remove|Add|Clear|Disable|Enable|Invoke|Start|Stop|Restart|Reset|Uninstall|Install|Revoke|Grant|Format|Move|Rename|Copy|Import|Export|Update|Write|Out|Select|Where|ForEach|Enter|Exit|Test|Search|Send|Unlock|Lock|Suspend|Resume|Connect|Disconnect|Register|Unregister|Sync|Wait|Measure|Sort|Group|Convert|ConvertTo|ConvertFrom|Read|Join|Split|Publish|Unpublish|Mount|Dismount|Backup|Restore|Initialize|Approve|Deny|Block|Unblock|Protect|Unprotect|Push|Pop|Compare|Find|Save|Use|Debug|Trace|Close|Open|Edit|Expand|Compress|Confirm|Request|Receive|Submit|Undo|Redo|Assert|Repair|Optimize|Limit|Show|Hide|Watch|Skip|Step|Merge|Ping|Resolve|Checkpoint|Complete|Deploy|Build)-[A-Za-z]{3,}\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex PowerShellCmdlet();

    [GeneratedRegex(@"(^|\n|;|\|)\s*(sudo\s+)?(rm|mv|cp|chmod|chown|systemctl|kill|curl|wget|bash|sh|for|while|xargs|sed|awk)\b", RegexOptions.CultureInvariant, 200)]
    private static partial Regex ShellCommand();

    [GeneratedRegex(@"\b(SELECT|UPDATE|DELETE|INSERT|DROP|TRUNCATE|ALTER)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 200)]
    private static partial Regex SqlStatement();

    [GeneratedRegex(@"^(all|everyone|every|entire|whole)([A-Z_]|$)|(^|_)all(_|$)", RegexOptions.CultureInvariant, 200)]
    private static partial Regex AllFlag();
}
