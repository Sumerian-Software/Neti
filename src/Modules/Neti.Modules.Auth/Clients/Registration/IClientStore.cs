using System.Collections.Concurrent;
using System.Text.Json;
using StackExchange.Redis;

namespace Neti.Modules.Auth;

/// <summary>Dynamically registered clients. Each lookup extends the registration, so only unused ones expire.</summary>
internal interface IClientStore {
    ValueTask<RegisteredClient?> FindAsync(string clientId, TimeSpan slidingLifetime, CancellationToken cancellationToken);

    ValueTask StoreAsync(RegisteredClient client, TimeSpan lifetime, CancellationToken cancellationToken);
}

internal sealed class InMemoryClientStore(TimeProvider time) : IClientStore {
    private readonly ConcurrentDictionary<string, (RegisteredClient Client, DateTimeOffset ExpiresAt)> _clients =
        new(StringComparer.Ordinal);

    public ValueTask<RegisteredClient?> FindAsync(string clientId, TimeSpan slidingLifetime, CancellationToken cancellationToken) {
        var now = time.GetUtcNow();
        if (!_clients.TryGetValue(clientId, out var entry)) {
            return ValueTask.FromResult<RegisteredClient?>(null);
        }
        if (entry.ExpiresAt <= now) {
            _clients.TryRemove(clientId, out _);
            return ValueTask.FromResult<RegisteredClient?>(null);
        }
        _clients[clientId] = (entry.Client, now + slidingLifetime);
        return ValueTask.FromResult<RegisteredClient?>(entry.Client);
    }

    public ValueTask StoreAsync(RegisteredClient client, TimeSpan lifetime, CancellationToken cancellationToken) {
        _clients[client.ClientId] = (client, time.GetUtcNow() + lifetime);
        return ValueTask.CompletedTask;
    }
}

internal sealed class RedisClientStore(IConnectionMultiplexer redis) : IClientStore {
    private const string KeyPrefix = "neti:auth:client:";

    public async ValueTask<RegisteredClient?> FindAsync(string clientId, TimeSpan slidingLifetime, CancellationToken cancellationToken) {
        var value = await redis.GetDatabase().StringGetSetExpiryAsync(KeyPrefix + clientId, slidingLifetime)
            .WaitAsync(cancellationToken).ConfigureAwait(false);
        return value.IsNull ? null : JsonSerializer.Deserialize((byte[])value!, AuthJsonContext.Default.RegisteredClient);
    }

    public async ValueTask StoreAsync(RegisteredClient client, TimeSpan lifetime, CancellationToken cancellationToken) {
        var json = JsonSerializer.SerializeToUtf8Bytes(client, AuthJsonContext.Default.RegisteredClient);
        await redis.GetDatabase().StringSetAsync(KeyPrefix + client.ClientId, json, lifetime)
            .WaitAsync(cancellationToken).ConfigureAwait(false);
    }
}
