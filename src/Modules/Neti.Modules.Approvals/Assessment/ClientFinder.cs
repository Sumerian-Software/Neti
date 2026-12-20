using System.Text.Json;
using System.Text.RegularExpressions;

namespace Neti.Modules.Approvals;

/// <summary>
/// Finds which client tenant a call acts on: the argument the server names in the tool's metadata, otherwise the one
/// argument whose name says tenant, client, customer, organisation, company or domain, labelled as a guess.
/// </summary>
internal static partial class ClientFinder {
    private const int MaxLength = 256;

    public static string? Find(string argumentsJson, string? declaredArgument) {
        JsonElement root;
        try {
            using var document = JsonDocument.Parse(string.IsNullOrWhiteSpace(argumentsJson) ? "{}" : argumentsJson);
            root = document.RootElement.Clone();
        } catch (JsonException) {
            return null;
        }
        if (root.ValueKind != JsonValueKind.Object) {
            return null;
        }
        if (declaredArgument is { Length: > 0 }) {
            return root.TryGetProperty(declaredArgument, out var declared) ? Text(declared, MaxLength) : null;
        }
        var candidates = root.EnumerateObject()
            .Concat(root.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Object).SelectMany(p => p.Value.EnumerateObject()))
            .Where(p => ClientName().IsMatch(p.Name) && Text(p.Value, MaxLength) is not null)
            .Take(2)
            .ToList();
        if (candidates.Count != 1) {
            return null;
        }
        var argument = candidates[0].Name.Length <= 64 ? candidates[0].Name : candidates[0].Name[..64];
        var suffix = $" (guessed from \"{argument}\")";
        return Text(candidates[0].Value, MaxLength - suffix.Length) + suffix;
    }

    private static string? Text(JsonElement value, int max) => value.ValueKind switch {
        JsonValueKind.String when value.GetString() is { } s && !string.IsNullOrWhiteSpace(s) => s.Length <= max ? s.Trim() : s[..max],
        JsonValueKind.Number => value.GetRawText(),
        _ => null,
    };

    [GeneratedRegex(@"^(tenant|client|customer|company|organi[sz]ation|org|domain|site|account)(_?(id|name|domain))?$|tenant", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 100)]
    private static partial Regex ClientName();
}
