namespace Neti.Modules.Auth;

/// <summary>Single-node store. Configure Redis for anything beyond one instance.</summary>
internal sealed class InMemoryTokenStore(TimeProvider time, AuthOptions options) : ITokenStore {
    private readonly Lock _gate = new();
    private readonly Dictionary<string, AccessTokenGrant> _access = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RefreshGrant> _refresh = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RefreshGrant> _spent = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _families = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AuthorizationCodeGrant> _codes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _consents = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (DateTimeOffset At, DateTimeOffset Until)> _signedOut = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Dictionary<string, DateTimeOffset>> _subjects = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _familySubjects = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _revokedFamilies = new(StringComparer.Ordinal);
    private int _writesSincePrune;

    private DateTimeOffset Now => time.GetUtcNow();

    public ValueTask<AccessTokenGrant?> FindAccessAsync(string tokenHash, CancellationToken cancellationToken) {
        lock (_gate) {
            return ValueTask.FromResult(Live(_access, tokenHash, g => g.ExpiresAt) is { } grant && !IsRevoked(grant.FamilyId) ? grant : null);
        }
    }

    public ValueTask StoreAccessAsync(string tokenHash, AccessTokenGrant grant, RefreshGrant? family, CancellationToken cancellationToken) {
        lock (_gate) {
            _access[tokenHash] = grant;
            if (family is not null) {
                Family(family.FamilyId).Add(AccessMember(tokenHash));
                IndexFamily(family.Subject, family.FamilyId, grant.ExpiresAt);
            }
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask RemoveAccessAsync(string tokenHash, CancellationToken cancellationToken) {
        lock (_gate) {
            _access.Remove(tokenHash);
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<RefreshGrant?> FindRefreshAsync(string tokenHash, CancellationToken cancellationToken) {
        lock (_gate) {
            return ValueTask.FromResult(Live(_refresh, tokenHash, g => g.ExpiresAt) is { } grant && !IsRevoked(grant.FamilyId) ? grant : null);
        }
    }

    public ValueTask StoreRefreshAsync(string tokenHash, RefreshGrant grant, CancellationToken cancellationToken) {
        lock (_gate) {
            PruneOccasionally();
            _refresh[tokenHash] = grant;
            Family(grant.FamilyId).Add(RefreshMember(tokenHash));
            IndexFamily(grant.Subject, grant.FamilyId, grant.ExpiresAt);
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<RefreshRedemption> RedeemRefreshAsync(string tokenHash, CancellationToken cancellationToken) {
        lock (_gate) {
            if (Live(_refresh, tokenHash, g => g.ExpiresAt) is { } grant) {
                _refresh.Remove(tokenHash);
                _spent[tokenHash] = grant;
                return ValueTask.FromResult(IsRevoked(grant.FamilyId)
                    ? new RefreshRedemption(RefreshRedemptionStatus.Unknown, null)
                    : new RefreshRedemption(RefreshRedemptionStatus.Redeemed, grant));
            }
            if (Live(_spent, tokenHash, g => g.FamilyExpiresAt) is { } spent) {
                return ValueTask.FromResult(new RefreshRedemption(RefreshRedemptionStatus.Reused, spent));
            }
            return ValueTask.FromResult(new RefreshRedemption(RefreshRedemptionStatus.Unknown, null));
        }
    }

    public ValueTask<IReadOnlyList<string>> RemoveFamilyAsync(string familyId, CancellationToken cancellationToken) {
        lock (_gate) {
            _revokedFamilies[familyId] = Now + options.SessionMaxLifetime;
            UnindexFamily(familyId);
            if (!_families.Remove(familyId, out var members)) {
                return ValueTask.FromResult<IReadOnlyList<string>>([]);
            }
            var removed = new List<string>();
            foreach (var member in members) {
                var hash = member[2..];
                if (member.StartsWith("a:", StringComparison.Ordinal)) {
                    if (_access.Remove(hash)) {
                        removed.Add(hash);
                    }
                } else {
                    _refresh.Remove(hash);
                }
            }
            return ValueTask.FromResult<IReadOnlyList<string>>(removed);
        }
    }

    public ValueTask<IReadOnlyList<string>> FamiliesOfAsync(string subject, CancellationToken cancellationToken) {
        lock (_gate) {
            if (!_subjects.TryGetValue(subject, out var families)) {
                return ValueTask.FromResult<IReadOnlyList<string>>([]);
            }
            var now = Now;
            return ValueTask.FromResult<IReadOnlyList<string>>([.. families.Where(f => f.Value > now && !IsRevoked(f.Key)).Select(f => f.Key)]);
        }
    }

    public ValueTask<IReadOnlyList<string>> SubjectsAsync(CancellationToken cancellationToken) {
        lock (_gate) {
            var now = Now;
            return ValueTask.FromResult<IReadOnlyList<string>>([.. _subjects.Where(s => s.Value.Values.Any(until => until > now)).Select(s => s.Key)]);
        }
    }

    public ValueTask StoreCodeAsync(string codeHash, AuthorizationCodeGrant grant, CancellationToken cancellationToken) {
        lock (_gate) {
            _codes[codeHash] = grant;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<AuthorizationCodeGrant?> TakeCodeAsync(string codeHash, CancellationToken cancellationToken) {
        lock (_gate) {
            var grant = Live(_codes, codeHash, g => g.ExpiresAt);
            _codes.Remove(codeHash);
            return ValueTask.FromResult(grant);
        }
    }

    public ValueTask<bool> HasConsentAsync(string subject, string clientId, CancellationToken cancellationToken) {
        lock (_gate) {
            return ValueTask.FromResult(_consents.TryGetValue(ConsentKey(subject, clientId), out var until) && until > Now);
        }
    }

    public ValueTask StoreConsentAsync(string subject, string clientId, TimeSpan lifetime, CancellationToken cancellationToken) {
        lock (_gate) {
            _consents[ConsentKey(subject, clientId)] = Now + lifetime;
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask MarkSignedOutAsync(string subject, DateTimeOffset at, TimeSpan keep, CancellationToken cancellationToken) {
        lock (_gate) {
            _signedOut[subject] = (at, Now + keep);
        }
        return ValueTask.CompletedTask;
    }

    public ValueTask<DateTimeOffset?> SignedOutAtAsync(string subject, CancellationToken cancellationToken) {
        lock (_gate) {
            return ValueTask.FromResult<DateTimeOffset?>(_signedOut.TryGetValue(subject, out var mark) && mark.Until > Now ? mark.At : null);
        }
    }

    public ValueTask<RefreshGrant?> CurrentRefreshAsync(string familyId, CancellationToken cancellationToken) {
        lock (_gate) {
            if (IsRevoked(familyId) || !_families.TryGetValue(familyId, out var members)) {
                return ValueTask.FromResult<RefreshGrant?>(null);
            }
            return ValueTask.FromResult(members.Where(m => m.StartsWith("r:", StringComparison.Ordinal))
                .Select(m => Live(_refresh, m[2..], g => g.ExpiresAt)).Where(g => g is not null).MaxBy(g => g!.ExpiresAt));
        }
    }

    internal static string ConsentKey(string subject, string clientId) => TokenHash.Compute(subject + "\n" + clientId);

    internal static string AccessMember(string hash) => "a:" + hash;

    internal static string RefreshMember(string hash) => "r:" + hash;

    private void PruneOccasionally() {
        if (++_writesSincePrune < 1024) {
            return;
        }
        _writesSincePrune = 0;
        var now = Now;
        Prune(_access, g => g.ExpiresAt, now);
        Prune(_refresh, g => g.ExpiresAt, now);
        Prune(_spent, g => g.FamilyExpiresAt, now);
        Prune(_codes, g => g.ExpiresAt, now);
        foreach (var (familyId, until) in _revokedFamilies) {
            if (until <= now) {
                _revokedFamilies.Remove(familyId);
            }
        }
        foreach (var (subject, families) in _subjects) {
            foreach (var (familyId, until) in families) {
                if (until <= now) {
                    families.Remove(familyId);
                    _familySubjects.Remove(familyId);
                }
            }
            if (families.Count == 0) {
                _subjects.Remove(subject);
            }
        }
    }

    private bool IsRevoked(string? familyId) =>
        familyId is not null && _revokedFamilies.TryGetValue(familyId, out var until) && until > Now;

    private void IndexFamily(string subject, string familyId, DateTimeOffset until) {
        if (!_subjects.TryGetValue(subject, out var families)) {
            families = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
            _subjects[subject] = families;
        }
        if (!families.TryGetValue(familyId, out var current) || until > current) {
            families[familyId] = until;
        }
        _familySubjects[familyId] = subject;
    }

    private void UnindexFamily(string familyId) {
        if (_familySubjects.Remove(familyId, out var subject) && _subjects.TryGetValue(subject, out var families)
            && families.Remove(familyId) && families.Count == 0) {
            _subjects.Remove(subject);
        }
    }

    private static void Prune<T>(Dictionary<string, T> map, Func<T, DateTimeOffset> expiresAt, DateTimeOffset now) {
        foreach (var (key, value) in map) {
            if (expiresAt(value) <= now) {
                map.Remove(key);
            }
        }
    }

    private HashSet<string> Family(string familyId) {
        if (!_families.TryGetValue(familyId, out var members)) {
            members = new HashSet<string>(StringComparer.Ordinal);
            _families[familyId] = members;
        }
        return members;
    }

    private T? Live<T>(Dictionary<string, T> map, string key, Func<T, DateTimeOffset> expiresAt) where T : class {
        if (!map.TryGetValue(key, out var value)) {
            return null;
        }
        if (expiresAt(value) > Now) {
            return value;
        }
        map.Remove(key);
        return null;
    }
}
