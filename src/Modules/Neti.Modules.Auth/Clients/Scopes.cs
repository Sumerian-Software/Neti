namespace Neti.Modules.Auth;

internal static class Scopes {
    /// <summary>The requested space-delimited scopes when all are allowed, or every allowed scope when none are requested.</summary>
    public static bool TryNarrow(string? requested, IEnumerable<string> allowed, out IReadOnlyList<string> scopes) {
        var allowedSet = allowed as IReadOnlySet<string> ?? allowed.ToHashSet(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(requested)) {
            scopes = [.. allowedSet];
            return true;
        }
        var parts = requested.Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();
        scopes = parts;
        return parts.All(allowedSet.Contains);
    }
}
