using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Neti.Modules.Auth.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Admin;

/// <summary>Puts identity-provider group names in place of their IDs in text for people. Rules and audit entries keep the IDs.</summary>
internal sealed partial class GroupNames(IWolverineRuntime runtime, TimeProvider time) : PeerClient(runtime) {
    private static readonly TimeSpan Known = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan Unknown = TimeSpan.FromMinutes(1);
    private readonly ConcurrentDictionary<string, (string? Name, DateTimeOffset Until)> _names = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether the text is about groups and holds IDs that may have names.</summary>
    public static bool Applies(string? text) => text is not null && text.Contains("groups", StringComparison.Ordinal) && Ids().IsMatch(text);

    public async Task<string> InAsync(string text, string? provider = null) {
        if (!Applies(text)) {
            return text;
        }
        var ids = Ids().Matches(text).Select(m => m.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var now = time.GetUtcNow();
        var missing = ids.Where(id => !_names.TryGetValue($"{provider}|{id}", out var known) || known.Until <= now).ToList();
        if (missing.Count > 0) {
            IReadOnlyDictionary<string, string> found = new Dictionary<string, string>();
            try {
                found = (await AskAsync<ProviderGroupNames>(new DescribeProviderGroups(provider, missing), CancellationToken.None).ConfigureAwait(false)).Names;
            } catch (Exception ex) when (ex is not OperationCanceledException) {
                // The IDs are shown instead.
            }
            foreach (var id in missing) {
                var name = found.FirstOrDefault(f => string.Equals(f.Key, id, StringComparison.OrdinalIgnoreCase)).Value;
                _names[$"{provider}|{id}"] = (name, now + (name is null ? Unknown : Known));
            }
        }
        foreach (var id in ids) {
            if (_names.TryGetValue($"{provider}|{id}", out var known) && known.Name is { } name) {
                text = text.Replace($"{name} ({id})", name, StringComparison.OrdinalIgnoreCase).Replace(id, name, StringComparison.OrdinalIgnoreCase);
            }
        }
        return text;
    }

    [GeneratedRegex("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")]
    private static partial Regex Ids();
}
