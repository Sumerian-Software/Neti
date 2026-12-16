using System.Text.RegularExpressions;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>
/// Validates and compiles administrators' rules. Expressions run with the non-backtracking engine, so a pattern can't
/// take more than linear time, and each match is still bounded by a timeout.
/// </summary>
internal static class CustomRules {
    public const int MaxPattern = 4000;
    public const int MaxRules = 100;
    public const string IdPrefix = "custom-";
    private const int MaxPhrases = 100;
    private const int MaxPhrase = 200;
    private const int MaxSample = 20_000;
    private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(250);

    public static string NewId() => IdPrefix + Guid.CreateVersion7().ToString("N")[..12];

    public static bool IsCustom(string id) => id.StartsWith(IdPrefix, StringComparison.Ordinal);

    /// <summary>Why the draft can't be saved, or null.</summary>
    public static string? Invalid(CustomRuleDraft draft) {
        if (string.IsNullOrWhiteSpace(draft.Name) || draft.Name.Trim().Length > 60) {
            return "Give the rule a name of up to 60 characters.";
        }
        if (RuleCatalog.All.Any(r => string.Equals(r.Name, draft.Name.Trim(), StringComparison.OrdinalIgnoreCase))) {
            return "A built-in rule already has that name.";
        }
        if (draft.Description?.Trim() is { Length: > 300 }) {
            return "The description can be at most 300 characters.";
        }
        if (draft.Points.Count == 0) {
            return "Choose at least one thing to check: tool arguments, tool results or tool descriptions.";
        }
        if (!Enum.IsDefined(draft.Severity) || !Enum.IsDefined(draft.Action) || !Enum.IsDefined(draft.Kind) || draft.Points.Any(p => !Enum.IsDefined(p))) {
            return "Unknown severity, action, kind or check.";
        }
        if (draft.Pattern.Length > MaxPattern) {
            return $"The pattern can be at most {MaxPattern} characters.";
        }
        if (draft.Kind == CustomRuleKind.Phrases) {
            var phrases = Phrases(draft.Pattern);
            if (phrases.Count == 0) {
                return "Add at least one phrase, one per line.";
            }
            if (phrases.Count > MaxPhrases || phrases.Any(p => p.Length > MaxPhrase)) {
                return $"Use at most {MaxPhrases} phrases of up to {MaxPhrase} characters each.";
            }
        }
        return Compile(draft).Error;
    }

    public static (Regex? Regex, string? Error) Compile(CustomRuleDraft draft) {
        var source = draft.Kind == CustomRuleKind.Phrases
            ? string.Join("|", Phrases(draft.Pattern).Select(Regex.Escape))
            : draft.Pattern.Trim();
        if (source.Length == 0) {
            return (null, "The expression is empty.");
        }
        try {
            var regex = new Regex(source, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking, Timeout);
            return regex.IsMatch("") ? (null, "The expression matches empty text, so it would match everything.") : (regex, null);
        } catch (ArgumentException ex) {
            return (null, $"The expression isn't valid: {ex.Message}");
        } catch (NotSupportedException ex) {
            return (null, $"The expression uses something the linear-time engine can't run: {ex.Message.Replace("RegexOptions.NonBacktracking is not supported in conjunction with expressions containing: ", "", StringComparison.Ordinal)}");
        }
    }

    public static RuleTestResult Test(CustomRuleDraft draft, string sample) {
        var (regex, error) = Compile(draft);
        if (regex is null) {
            return new RuleTestResult(error, []);
        }
        var text = sample.Length > MaxSample ? sample[..MaxSample] : sample;
        try {
            return new RuleTestResult(null, regex.Matches(text).Where(m => m.Length > 0).Take(20).Select(m => m.Value).ToList());
        } catch (RegexMatchTimeoutException) {
            return new RuleTestResult("The expression took too long on this sample.", []);
        }
    }

    public static RuleDefinition? ToDefinition(CustomRuleRecord record) {
        var draft = ToDraft(record);
        var regex = Compile(draft).Regex;
        return regex is null ? null : new RuleDefinition {
            Id = record.Id,
            Name = record.Name,
            Description = record.Description ?? "",
            Points = [.. draft.Points],
            Severity = record.Severity,
            Action = record.Action,
            Secret = record.Secret,
            Find = text => regex.Matches(text).Where(m => m.Length > 0).Select(m => new Span(m.Index, m.Length)),
        };
    }

    public static CustomRuleDraft ToDraft(CustomRuleRecord r) => new(r.Name, r.Description, r.Kind, r.Pattern,
        [.. new[] { (r.CheckArguments, ScanPoint.ToolArguments), (r.CheckResults, ScanPoint.ToolResult), (r.CheckDescriptions, ScanPoint.ToolDescription) }
            .Where(p => p.Item1).Select(p => p.Item2)],
        r.Severity, r.Action, r.Secret);

    public static void Apply(CustomRuleRecord record, CustomRuleDraft draft) {
        record.Name = draft.Name.Trim();
        record.Description = string.IsNullOrWhiteSpace(draft.Description) ? null : draft.Description.Trim();
        record.Kind = draft.Kind;
        record.Pattern = draft.Kind == CustomRuleKind.Phrases ? string.Join('\n', Phrases(draft.Pattern)) : draft.Pattern.Trim();
        record.CheckArguments = draft.Points.Contains(ScanPoint.ToolArguments);
        record.CheckResults = draft.Points.Contains(ScanPoint.ToolResult);
        record.CheckDescriptions = draft.Points.Contains(ScanPoint.ToolDescription);
        record.Severity = draft.Severity;
        record.Action = draft.Action;
        record.Secret = draft.Secret;
    }

    private static List<string> Phrases(string text) =>
        [.. text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
}
