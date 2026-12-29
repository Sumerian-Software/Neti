using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using ModelContextProtocol.Protocol;

namespace Neti.Modules.Gateway;

/// <summary>
/// The lean endpoint lists four tools instead of the whole catalog: search, describe, and two ways to call. A call runs
/// the real tool through the normal path, so access rules, prompt security and the audit see the real tool name.
/// call_tool runs only tools whose read-only hint is true, so a client can approve it without approving writes.
/// </summary>
internal static class LeanTools {
    public const string Suffix = "/lean";
    public const string Search = "search_tools";
    public const string Describe = "describe_tool";
    public const string Call = "call_tool";
    public const string CallWrite = "call_write_tool";
    private const int DefaultResults = 10;

    public static bool IsLeanPath(PathString path) => path.Value?.TrimEnd('/').EndsWith(Suffix, StringComparison.Ordinal) ?? false;

    public const string Instructions =
        "This gateway lists four tools instead of its whole catalog. Use search_tools to find a tool, describe_tool to read its "
        + "parameters, then call_tool for read-only tools or call_write_tool for anything that changes data.";

    public static ListToolsResult List() => new() {
        Tools = [
            Define(Search, "Search the available tools by words in their names, descriptions and parameters. Returns names to use with describe_tool.",
                """{"type":"object","properties":{"query":{"type":"string","description":"Words to look for"},"limit":{"type":"integer","minimum":1,"maximum":50}},"required":["query"]}""",
                readOnly: true),
            Define(Describe, "Show a tool's full description, its input schema and whether it is read-only.",
                """{"type":"object","properties":{"name":{"type":"string","description":"Tool name from search_tools"}},"required":["name"]}""",
                readOnly: true),
            Define(Call, "Run a read-only tool. Tools that change data are refused here; use call_write_tool for them.",
                """{"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}},"required":["name"]}""",
                readOnly: true),
            Define(CallWrite, "Run any tool, including ones that change or delete data.",
                """{"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}},"required":["name"]}""",
                readOnly: false),
        ],
    };

    public static CallToolResult SearchResult(IList<Tool> catalog, IDictionary<string, JsonElement>? arguments) {
        var query = Text(arguments, "query") ?? "";
        var limit = arguments is not null && arguments.TryGetValue("limit", out var l) && l.ValueKind == JsonValueKind.Number && l.TryGetInt32(out var n)
            ? Math.Clamp(n, 1, 50) : DefaultResults;
        var words = query.Split([' ', ',', '_', '-', '.'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(w => w.ToLowerInvariant()).Distinct().ToList();
        var ranked = catalog
            .Select(t => (Tool: t, Score: Score(t, words)))
            .Where(x => words.Count == 0 || x.Score > 0)
            .OrderByDescending(x => x.Score).ThenBy(x => x.Tool.Name, StringComparer.Ordinal)
            .Take(limit).ToList();
        if (ranked.Count == 0) {
            var servers = catalog.Select(t => t.Name.Split("__")[0]).Distinct().Order();
            return Text($"No tool matches \"{query}\". Servers available: {string.Join(", ", servers)}. Try other words.");
        }
        var text = new StringBuilder();
        foreach (var (tool, _) in ranked) {
            text.Append("- ").Append(tool.Name).Append(ReadOnly(tool) ? " (read-only)" : " (changes data)").Append(": ")
                .AppendLine(FirstLine(tool.Description));
        }
        return Text(text.ToString().TrimEnd());
    }

    public static CallToolResult DescribeResult(IList<Tool> catalog, IDictionary<string, JsonElement>? arguments) {
        var name = Text(arguments, "name");
        if (catalog.FirstOrDefault(t => t.Name == name) is not { } tool) {
            return ConnectTools.Error($"No tool is named \"{name}\". Use search_tools to find one.");
        }
        var schema = JsonSerializer.Serialize(tool.InputSchema);
        return Text($"{tool.Name}{(ReadOnly(tool) ? " (read-only: use call_tool)" : " (changes data: use call_write_tool)")}\n\n"
            + $"{tool.Description}\n\nInput schema: {schema}");
    }

    /// <summary>The real call a lean call stands for, or an error result.</summary>
    public static (CallToolRequestParams? Real, CallToolResult? Refusal) Unwrap(
        IList<Tool> catalog, CallToolRequestParams request, bool writeAllowed) {
        var name = Text(request.Arguments, "name");
        if (catalog.FirstOrDefault(t => t.Name == name) is not { } tool) {
            ToolCallAudit.Deny(ToolCallAudit.UnknownTool);
            return (null, ConnectTools.Error($"No tool is named \"{name}\". Use search_tools to find one."));
        }
        if (!writeAllowed && !ReadOnly(tool)) {
            return (null, ConnectTools.Error($"\"{name}\" changes data, so call_tool won't run it. Use call_write_tool."));
        }
        Dictionary<string, JsonElement>? arguments = null;
        if (request.Arguments is not null && request.Arguments.TryGetValue("arguments", out var a) && a.ValueKind == JsonValueKind.Object) {
            arguments = a.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone());
        }
        return (new CallToolRequestParams {
            Name = tool.Name, Arguments = arguments, Meta = request.Meta, InputResponses = request.InputResponses, RequestState = request.RequestState,
        }, null);
    }

    private static bool ReadOnly(Tool tool) => tool.Annotations?.ReadOnlyHint == true;

    private static int Score(Tool tool, List<string> words) {
        var name = tool.Name.ToLowerInvariant();
        var description = (tool.Description ?? "").ToLowerInvariant();
        var schema = tool.InputSchema.ValueKind == JsonValueKind.Undefined ? "" : tool.InputSchema.GetRawText().ToLowerInvariant();
        return words.Sum(w => (name.Contains(w, StringComparison.Ordinal) ? 5 : 0)
            + (description.Contains(w, StringComparison.Ordinal) ? 2 : 0)
            + (schema.Contains(w, StringComparison.Ordinal) ? 1 : 0));
    }

    private static string FirstLine(string? text) {
        var line = (text ?? "").Split('\n', 2)[0].Trim();
        return line.Length > 200 ? line[..200] + "…" : line;
    }

    private static string? Text(IDictionary<string, JsonElement>? arguments, string key) =>
        arguments is not null && arguments.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static CallToolResult Text(string text) => new() { Content = [new TextContentBlock { Text = text }] };

    private static Tool Define(string name, string description, string schema, bool readOnly) => new() {
        Name = name,
        Description = description,
        InputSchema = JsonElement.Parse(schema),
        Annotations = new ToolAnnotations { ReadOnlyHint = readOnly, DestructiveHint = !readOnly, OpenWorldHint = true },
    };
}
