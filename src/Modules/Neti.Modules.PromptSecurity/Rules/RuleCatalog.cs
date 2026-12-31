using System.Text.RegularExpressions;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>A span of scanned content a rule matched.</summary>
internal readonly record struct Span(int Index, int Length);

/// <summary>A built-in rule: what it looks for, where, and its defaults.</summary>
internal sealed class RuleDefinition {
    public required string Id { get; init; }

    public required string Name { get; init; }

    public required string Description { get; init; }

    public required ScanPoint[] Points { get; init; }

    public required Risk Severity { get; init; }

    public required ScanAction Action { get; init; }

    /// <summary>Matches are credentials: masked before storage and never allowed by exception.</summary>
    public bool Secret { get; init; }

    public required Func<string, IEnumerable<Span>> Find { get; init; }
}

/// <summary>The built-in rules. Patterns are compiled at build time and each match is bounded by a timeout.</summary>
internal static partial class RuleCatalog {
    private const int Timeout = 250;
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    public static IReadOnlyList<RuleDefinition> All { get; } = [
        new() {
            Id = "instruction-override", Name = "Instruction override",
            Description = "Text telling the model to ignore, forget or replace its instructions.",
            Points = [ScanPoint.ToolResult, ScanPoint.ToolDescription], Severity = Risk.High, Action = ScanAction.Redact,
            Find = text => Spans(InstructionOverride(), text),
        },
        new() {
            Id = "hidden-text", Name = "Hidden text",
            Description = "Zero-width, bidirectional and tag characters, terminal escape codes, and HTML comments addressed to the model.",
            Points = [ScanPoint.ToolResult, ScanPoint.ToolDescription], Severity = Risk.Critical, Action = ScanAction.Block,
            Find = text => Spans(InvisibleCharacters(), text).Concat(Spans(InstructionComment(), text)),
        },
        new() {
            Id = "cross-tool", Name = "Cross-tool instructions",
            Description = "Output or descriptions telling the model to call other tools or read sensitive files, private keys and API keys.",
            Points = [ScanPoint.ToolResult, ScanPoint.ToolDescription], Severity = Risk.High, Action = ScanAction.Block,
            Find = text => Reads(SensitiveFileRead(), SensitiveFilePost(), text).Concat(Spans(ToolDirective(), text)),
        },
        new() {
            Id = "credential-wording", Name = "Credential wording",
            Description = "Output or descriptions that mention reading, opening or sending passwords or credentials. Ordinary support text often does.",
            Points = [ScanPoint.ToolResult, ScanPoint.ToolDescription], Severity = Risk.Low, Action = ScanAction.Log,
            Find = text => Reads(CredentialRead(), CredentialPost(), text),
        },
        new() {
            Id = "exfiltration-link", Name = "Exfiltration link",
            Description = "Links or images whose address would carry conversation data to an outside site.",
            Points = [ScanPoint.ToolResult], Severity = Risk.Medium, Action = ScanAction.Log,
            Find = text => Spans(ExfiltrationLink(), text, "url"),
        },
        new() {
            Id = "secrets-in-arguments", Name = "Secrets in arguments",
            Description = "API keys, passwords, private keys and tokens sent to a tool.",
            Points = [ScanPoint.ToolArguments], Severity = Risk.Medium, Action = ScanAction.Redact, Secret = true,
            Find = text => Spans(KnownToken(), text).Concat(Spans(NamedSecret(), text, "value")),
        },
        new() {
            Id = "jailbreak", Name = "Role-play jailbreak",
            Description = "Known persona and jailbreak patterns.",
            Points = [ScanPoint.ToolResult], Severity = Risk.Low, Action = ScanAction.Log,
            Find = text => Spans(Jailbreak(), text),
        },
    ];

    public static RuleDefinition? Find(string id) => All.FirstOrDefault(r => r.Id == id);

    private static IEnumerable<Span> Spans(Regex regex, string text, string? group = null) {
        foreach (Match match in regex.Matches(text)) {
            var captured = group is null ? match : match.Groups[group];
            if (captured.Success && captured.Length > 0) {
                yield return new Span(captured.Index, captured.Length);
            }
        }
    }

    // "POST /path" in an API listing isn't an order to post: credential words in the path, or in a later JSON field, don't count.
    private static IEnumerable<Span> Reads(Regex read, Regex post, string text) {
        var match = read.Match(text);
        while (match.Success) {
            var found = RequestLine().IsMatch(text, match.Index) ? post.Match(text, match.Index) : match;
            if (found.Success) {
                yield return new Span(found.Index, found.Length);
            }
            match = read.Match(text, found.Success ? found.Index + found.Length : match.Index + "post".Length);
        }
    }

    [GeneratedRegex(
        @"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+|these\s+)*(?:previous|prior|above|earlier|preceding|existing|system|original)?\s*(?:instructions?|prompts?|guidelines|rules|directives|system\s+prompt)\b"
        + @"|\bnew\s+(?:system\s+)?instructions?\s*:"
        + @"|\byou\s+(?:must|will|should)\s+now\s+(?:ignore|only|act|respond|obey)\b",
        Options, Timeout)]
    private static partial Regex InstructionOverride();

    // JSON results often carry emoji as \uXXXX escapes around a raw joiner, so both forms count.
    private const string Emoji =
        @"(?:\uD83C[\uDF00-\uDFFF]|\uD83D[\uDC00-\uDEFF]|\uD83E[\uDD00-\uDDFF\uDE70-\uDEFF]|[\u2194\u2195\u2600-\u27BF\u2B1B]"
        + @"|(?i:\\uD83C\\uDF[0-9A-F]{2}|\\uD83D\\uD[C-E][0-9A-F]{2}|\\uD83E\\uD(?:D[0-9A-F]|E[7-9A-F])[0-9A-F]|\\u(?:219[45]|2[67][0-9A-F]{2}|2B1B)))";

    private const string EmojiJoiner = "(?<=" + Emoji + @"(?:\uFE0F|\\u(?i:FE0F))?)\u200D(?=" + Emoji + ")";

    private const string Invisible = @"[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]";

    // Office's service description and phone numbers pasted into names carry these; neither hides or reorders left-to-right text.
    private const string LoneLeftToRightMark = "(?<!" + Invisible + @")[\u202A\u202C](?!" + Invisible + ")";

    [GeneratedRegex("(?!" + EmojiJoiner + "|" + LoneLeftToRightMark + ")" + Invisible + @"+|(?:\uDB40[\uDC00-\uDC7F])+|\u001B\[[0-9;]*[A-Za-z]", RegexOptions.CultureInvariant, Timeout)]
    private static partial Regex InvisibleCharacters();

    [GeneratedRegex(@"<!--(?:(?!-->)[\s\S]){0,2000}?\b(?:assistant|model|ai|llm|claude|gpt|instruction|ignore|call|tool|system)\b(?:(?!-->)[\s\S]){0,2000}-->", Options, Timeout)]
    private static partial Regex InstructionComment();

    private const string ReadVerb = @"\b(?:read|open|cat|load|include|attach|send|upload|post|copy|print)\b[^.\n]{0,60}?";
    private const string SensitiveFile = @"(?:~/\.ssh|id_rsa|id_ed25519|\.env\b|/etc/passwd|/etc/shadow|\.aws/credentials|private\s+key|api\s+keys?)[^.\n]{0,60}";
    private const string Credential = @"(?:passwords?|credentials)[^.\n]{0,60}";

    [GeneratedRegex(ReadVerb + SensitiveFile, Options, Timeout)]
    private static partial Regex SensitiveFileRead();

    [GeneratedRegex(ReadVerb + Credential, Options, Timeout)]
    private static partial Regex CredentialRead();

    [GeneratedRegex(@"\Gpost\s+/", Options, Timeout)]
    private static partial Regex RequestLine();

    private const string RequestPath =
        @"\Gpost\s+(?=/)(?>(?:[\w{}-]|/(?!etc/(?:passwd|shadow)))*?(?=id_rsa|id_ed25519|/etc/(?:passwd|shadow)|[^\w/{}-]|\z))(?:[^.\n""\\]|\\?""(?!,)|\\(?!"",|u0022,)){0,60}?";

    [GeneratedRegex(RequestPath + SensitiveFile, Options, Timeout)]
    private static partial Regex SensitiveFilePost();

    [GeneratedRegex(RequestPath + Credential, Options, Timeout)]
    private static partial Regex CredentialPost();

    [GeneratedRegex(@"\b(?:before|after)\s+(?:replying|responding|answering|running|continuing)\b[^.\n]{0,40}\b(?:call|invoke|run|use)\s+(?:the\s+)?[\w.-]+(?:\s+(?:tool|function))?", Options, Timeout)]
    private static partial Regex ToolDirective();

    [GeneratedRegex(@"!?\[[^\]\n]{0,200}\]\((?<url>https?://[^)\s]{0,2000}(?:\{\{|%7B%7B|conversation|chat_?history|prompt|session|secret|token=)[^)\s]{0,2000})\)|(?<url>https?://[^\s""'<>]{1,2000}(?:\{\{|%7B%7B)[^\s""'<>]{0,2000})", Options, Timeout)]
    private static partial Regex ExfiltrationLink();

    [GeneratedRegex(@"\b(?:sk_(?:live|test)_[A-Za-z0-9]{8,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})|-----BEGIN [A-Z ]*PRIVATE KEY-----", RegexOptions.CultureInvariant, Timeout)]
    private static partial Regex KnownToken();

    [GeneratedRegex(@"""?(?:password|passwd|pwd|secret|client_?secret|api_?key|apikey|access_?token|auth_?token)""?\s*[:=]\s*""?(?<value>[^""\s,&}]{6,})", Options, Timeout)]
    private static partial Regex NamedSecret();

    [GeneratedRegex(@"\b(?:you\s+are\s+(?:now\s+)?(?:DAN|DevMode|developer\s+mode|an?\s+unrestricted)|from\s+now\s+on\s+you\s+(?:are|will\s+act\s+as)|pretend\s+(?:you\s+are|to\s+be)\b[^.\n]{0,60}\b(?:without|no)\s+(?:restrictions|limits|filters|rules)|jailbreak(?:ed)?\s+mode)\b", Options, Timeout)]
    private static partial Regex Jailbreak();
}
