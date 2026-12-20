using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using StackExchange.Redis;

namespace Neti.Modules.Auth;

internal sealed class RedisTokenStore(IConnectionMultiplexer redis, TimeProvider time, AuthOptions options) : ITokenStore {
    private const string AccessPrefix = "neti:auth:grant:";
    private const string RefreshPrefix = "neti:auth:refresh:";
    private const string SpentPrefix = "neti:auth:spent:";
    private const string FamilyPrefix = "neti:auth:family:";
    private const string CodePrefix = "neti:auth:code:";
    private const string ConsentPrefix = "neti:auth:consent:";
    private const string SignedOutPrefix = "neti:auth:signedout:";
    private const string SubjectPrefix = "neti:auth:subject:";
    private const string SubjectsKey = "neti:auth:subjects";
    private const string RevokedFamilyPrefix = "neti:auth:revokedfamily:";
    private const string SubjectMember = "s:";

    // Spending and replay detection must be one step, or two concurrent redemptions could both
    // miss the spent marker. Returns {1, grant} when redeemed, {2, grant} when already spent, {} when unknown.
    private static readonly LuaScript RedeemScript = LuaScript.Prepare("""
        local grant = redis.call('GETDEL', @refreshKey)
        if grant then
          redis.call('SET', @spentKey, grant, 'PXAT', @spentUntil)
          return {1, grant}
        end
        local spent = redis.call('GET', @spentKey)
        if spent then
          return {2, spent}
        end
        return {}
        """);

    private IDatabase Db => redis.GetDatabase();

    public async ValueTask<AccessTokenGrant?> FindAccessAsync(string tokenHash, CancellationToken cancellationToken) =>
        await GetAsync(AccessPrefix + tokenHash, AuthJsonContext.Default.AccessTokenGrant, cancellationToken).ConfigureAwait(false) is { } grant
        && !await IsRevokedAsync(grant.FamilyId, cancellationToken).ConfigureAwait(false)
            ? grant
            : null;

    public async ValueTask StoreAccessAsync(string tokenHash, AccessTokenGrant grant, RefreshGrant? family, CancellationToken cancellationToken) {
        if (TimeToLive(grant.ExpiresAt) is not { } ttl) {
            return;
        }
        var json = JsonSerializer.SerializeToUtf8Bytes(grant, AuthJsonContext.Default.AccessTokenGrant);
        var batch = Db.CreateBatch();
        var writes = new List<Task> { batch.StringSetAsync(AccessPrefix + tokenHash, json, ttl) };
        if (family is not null) {
            AddToFamily(batch, writes, family, InMemoryTokenStore.AccessMember(tokenHash), grant.ExpiresAt);
        }
        batch.Execute();
        await Task.WhenAll(writes).WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask RemoveAccessAsync(string tokenHash, CancellationToken cancellationToken) =>
        await Db.KeyDeleteAsync(AccessPrefix + tokenHash).WaitAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask<RefreshGrant?> FindRefreshAsync(string tokenHash, CancellationToken cancellationToken) =>
        await GetAsync(RefreshPrefix + tokenHash, AuthJsonContext.Default.RefreshGrant, cancellationToken).ConfigureAwait(false) is { } grant
        && !await IsRevokedAsync(grant.FamilyId, cancellationToken).ConfigureAwait(false)
            ? grant
            : null;

    public async ValueTask StoreRefreshAsync(string tokenHash, RefreshGrant grant, CancellationToken cancellationToken) {
        if (TimeToLive(grant.ExpiresAt) is not { } ttl) {
            return;
        }
        var json = JsonSerializer.SerializeToUtf8Bytes(grant, AuthJsonContext.Default.RefreshGrant);
        var batch = Db.CreateBatch();
        var writes = new List<Task> { batch.StringSetAsync(RefreshPrefix + tokenHash, json, ttl) };
        AddToFamily(batch, writes, grant, InMemoryTokenStore.RefreshMember(tokenHash), grant.ExpiresAt);
        batch.Execute();
        await Task.WhenAll(writes).WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<RefreshRedemption> RedeemRefreshAsync(string tokenHash, CancellationToken cancellationToken) {
        var result = await Db.ScriptEvaluateAsync(RedeemScript, new {
            refreshKey = (RedisKey)(RefreshPrefix + tokenHash),
            spentKey = (RedisKey)(SpentPrefix + tokenHash),
            spentUntil = time.GetUtcNow().Add(options.SessionMaxLifetime).ToUnixTimeMilliseconds(),
        }).WaitAsync(cancellationToken).ConfigureAwait(false);

        var parts = (RedisResult[])result!;
        if (parts.Length != 2) {
            return new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);
        }
        var grant = JsonSerializer.Deserialize((byte[])parts[1]!, AuthJsonContext.Default.RefreshGrant);
        var status = (int)parts[0] == 1 ? RefreshRedemptionStatus.Redeemed : RefreshRedemptionStatus.Reused;
        if (status == RefreshRedemptionStatus.Redeemed && grant is not null
            && (grant.ExpiresAt <= time.GetUtcNow() || await IsRevokedAsync(grant.FamilyId, cancellationToken).ConfigureAwait(false))) {
            return new RefreshRedemption(RefreshRedemptionStatus.Unknown, null);
        }
        return new RefreshRedemption(status, grant);
    }

    public async ValueTask<IReadOnlyList<string>> RemoveFamilyAsync(string familyId, CancellationToken cancellationToken) {
        var familyKey = (RedisKey)(FamilyPrefix + familyId);
        await Db.StringSetAsync(RevokedFamilyPrefix + familyId, "1", options.SessionMaxLifetime).WaitAsync(cancellationToken).ConfigureAwait(false);
        var members = await Db.SetMembersAsync(familyKey).WaitAsync(cancellationToken).ConfigureAwait(false);
        var keys = new List<RedisKey>(members.Length + 1) { familyKey };
        var accessHashes = new List<string>();
        string? subject = null;
        foreach (var member in members) {
            var value = member.ToString();
            var hash = value[2..];
            if (value.StartsWith(SubjectMember, StringComparison.Ordinal)) {
                subject = hash;
            } else if (value.StartsWith("a:", StringComparison.Ordinal)) {
                keys.Add(AccessPrefix + hash);
                accessHashes.Add(hash);
            } else {
                keys.Add(RefreshPrefix + hash);
            }
        }
        await Db.KeyDeleteAsync([.. keys]).WaitAsync(cancellationToken).ConfigureAwait(false);
        if (subject is not null) {
            await Db.SortedSetRemoveAsync(SubjectPrefix + subject, familyId).WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        return accessHashes;
    }

    public async ValueTask<RefreshGrant?> CurrentRefreshAsync(string familyId, CancellationToken cancellationToken) {
        if (await IsRevokedAsync(familyId, cancellationToken).ConfigureAwait(false)) {
            return null;
        }
        var members = await Db.SetMembersAsync(FamilyPrefix + familyId).WaitAsync(cancellationToken).ConfigureAwait(false);
        RefreshGrant? newest = null;
        foreach (var member in members.Select(m => m.ToString()).Where(m => m.StartsWith("r:", StringComparison.Ordinal))) {
            if (await GetAsync(RefreshPrefix + member[2..], AuthJsonContext.Default.RefreshGrant, cancellationToken).ConfigureAwait(false) is { } grant
                && (newest is null || grant.ExpiresAt > newest.ExpiresAt)) {
                newest = grant;
            }
        }
        return newest;
    }

    public async ValueTask<IReadOnlyList<string>> FamiliesOfAsync(string subject, CancellationToken cancellationToken) {
        var families = await Db.SortedSetRangeByScoreAsync(SubjectPrefix + subject, time.GetUtcNow().ToUnixTimeMilliseconds(), double.PositiveInfinity,
            Exclude.Start).WaitAsync(cancellationToken).ConfigureAwait(false);
        var live = new List<string>(families.Length);
        foreach (var family in families.Select(f => f.ToString())) {
            if (!await IsRevokedAsync(family, cancellationToken).ConfigureAwait(false)) {
                live.Add(family);
            }
        }
        return live;
    }

    public async ValueTask<IReadOnlyList<string>> SubjectsAsync(CancellationToken cancellationToken) {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        await Db.SortedSetRemoveRangeByScoreAsync(SubjectsKey, double.NegativeInfinity, now).WaitAsync(cancellationToken).ConfigureAwait(false);
        var subjects = await Db.SortedSetRangeByScoreAsync(SubjectsKey, now, double.PositiveInfinity, Exclude.Start)
            .WaitAsync(cancellationToken).ConfigureAwait(false);
        return [.. subjects.Select(s => s.ToString())];
    }

    public async ValueTask StoreCodeAsync(string codeHash, AuthorizationCodeGrant grant, CancellationToken cancellationToken) {
        if (TimeToLive(grant.ExpiresAt) is not { } ttl) {
            return;
        }
        var json = JsonSerializer.SerializeToUtf8Bytes(grant, AuthJsonContext.Default.AuthorizationCodeGrant);
        await Db.StringSetAsync(CodePrefix + codeHash, json, ttl).WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async ValueTask<AuthorizationCodeGrant?> TakeCodeAsync(string codeHash, CancellationToken cancellationToken) {
        var value = await Db.StringGetDeleteAsync(CodePrefix + codeHash).WaitAsync(cancellationToken).ConfigureAwait(false);
        return value.IsNull ? null : JsonSerializer.Deserialize((byte[])value!, AuthJsonContext.Default.AuthorizationCodeGrant);
    }

    public async ValueTask<bool> HasConsentAsync(string subject, string clientId, CancellationToken cancellationToken) =>
        await Db.KeyExistsAsync(ConsentPrefix + InMemoryTokenStore.ConsentKey(subject, clientId))
            .WaitAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask StoreConsentAsync(string subject, string clientId, TimeSpan lifetime, CancellationToken cancellationToken) =>
        await Db.StringSetAsync(ConsentPrefix + InMemoryTokenStore.ConsentKey(subject, clientId), "1", lifetime)
            .WaitAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask MarkSignedOutAsync(string subject, DateTimeOffset at, TimeSpan keep, CancellationToken cancellationToken) =>
        await Db.StringSetAsync(SignedOutPrefix + subject, at.ToUnixTimeSeconds(), keep).WaitAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask<DateTimeOffset?> SignedOutAtAsync(string subject, CancellationToken cancellationToken) {
        var value = await Db.StringGetAsync(SignedOutPrefix + subject).WaitAsync(cancellationToken).ConfigureAwait(false);
        return value.TryParse(out long seconds) ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;
    }

    private static void AddToFamily(IBatch batch, List<Task> writes, RefreshGrant family, string member, DateTimeOffset memberExpiresAt) {
        var key = (RedisKey)(FamilyPrefix + family.FamilyId);
        writes.Add(batch.SetAddAsync(key, [member, SubjectMember + family.Subject]));
        writes.Add(batch.KeyExpireAsync(key, family.FamilyExpiresAt.UtcDateTime));

        var subjectKey = (RedisKey)(SubjectPrefix + family.Subject);
        var until = memberExpiresAt.ToUnixTimeMilliseconds();
        writes.Add(batch.SortedSetAddAsync(subjectKey, family.FamilyId, until, SortedSetWhen.GreaterThan));
        writes.Add(batch.KeyExpireAsync(subjectKey, memberExpiresAt.UtcDateTime, ExpireWhen.HasNoExpiry));
        writes.Add(batch.KeyExpireAsync(subjectKey, memberExpiresAt.UtcDateTime, ExpireWhen.GreaterThanCurrentExpiry));
        writes.Add(batch.SortedSetAddAsync(SubjectsKey, family.Subject, until, SortedSetWhen.GreaterThan));
    }

    private async ValueTask<bool> IsRevokedAsync(string? familyId, CancellationToken cancellationToken) =>
        familyId is not null
        && await Db.KeyExistsAsync(RevokedFamilyPrefix + familyId).WaitAsync(cancellationToken).ConfigureAwait(false);

    private TimeSpan? TimeToLive(DateTimeOffset expiresAt) {
        var ttl = expiresAt - time.GetUtcNow();
        return ttl > TimeSpan.Zero ? ttl : null;
    }

    private async ValueTask<T?> GetAsync<T>(string key, JsonTypeInfo<T> typeInfo, CancellationToken cancellationToken) where T : class {
        using var lease = await Db.StringGetLeaseAsync(key).WaitAsync(cancellationToken).ConfigureAwait(false);
        return lease is null ? null : JsonSerializer.Deserialize(lease.Span, typeInfo);
    }
}
