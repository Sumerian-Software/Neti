using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Admin.Components;

/// <summary>Parses "claim = value" lines, naming every line that isn't one.</summary>
internal static class ClaimLines {
    public static (List<ClaimMatch> Rules, string? Error) Parse(string? text) {
        var rules = new List<ClaimMatch>();
        var bad = new List<int>();
        var lines = (text ?? "").Split('\n');
        for (var i = 0; i < lines.Length; i++) {
            var line = lines[i].Trim();
            if (line.Length == 0) {
                continue;
            }
            var equals = line.IndexOf('=');
            if (equals <= 0 || equals == line.Length - 1) {
                bad.Add(i + 1);
                continue;
            }
            rules.Add(new ClaimMatch(line[..equals].Trim(), line[(equals + 1)..].Trim()));
        }
        return (rules, bad.Count == 0 ? null : $"Write each rule as claim = value (line{(bad.Count == 1 ? "" : "s")} {string.Join(", ", bad)}).");
    }
}
