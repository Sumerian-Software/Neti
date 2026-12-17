using System.Text.Json;
using System.Text.RegularExpressions;

namespace Neti.Modules.Approvals;

/// <summary>
/// Finds which client tenant a call acts on: the argument the server names in the tool's metadata, otherwise the first
/// argument whose name says tenant, client, customer, organisation, company or domain.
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
        if (declaredArgument is { Length: > 0 } && root.TryGetProperty(declaredArgument, out var declared) && Text(declared) is { } named) {
            return named;
        }
        foreach (var property in root.EnumerateObject()) {
            if (ClientName().IsMatch(property.Name) && Text(property.Value) is { } value) {
                return value;
            }
        }
        foreach (var property in root.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Object)) {
            foreach (var inner in property.Value.EnumerateObject()) {
                if (ClientName().IsMatch(inner.Name) && Text(inner.Value) is { } value) {
                    return value;
                }
            }
        }
        return null;
    }

    private static string? Text(JsonElement value) => value.ValueKind switch {
        JsonValueKind.String when value.GetString() is { Length: > 0 } s => s.Length <= MaxLength ? s.Trim() : s[..MaxLength],
        JsonValueKind.Number => value.GetRawText(),
        _ => null,
    };

    [GeneratedRegex(@"^(tenant|client|customer|company|organi[sz]ation|org|domain|site|account)(_?(id|name|domain))?$|tenant", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 100)]
    private static partial Regex ClientName();
}
