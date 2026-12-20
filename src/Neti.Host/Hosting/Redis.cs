using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.StackExchangeRedis;
using Microsoft.Extensions.Caching.StackExchangeRedis;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using StackExchange.Redis;

namespace Neti.Host.Hosting;

internal static class Redis {
    public static string? ConnectionString(IConfiguration configuration) {
        var value = configuration.GetConnectionString("Redis");
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    public static IServiceCollection AddNetiRedis(this IServiceCollection services, IConfiguration configuration) {
        if (ConnectionString(configuration) is not { } connectionString) {
            return services;
        }

        services.AddSingleton<IConnectionMultiplexer>(sp => {
            var options = ConfigurationOptions.Parse(connectionString);
            options.AbortOnConnectFail = false;
            options.ClientName ??= "neti";
            options.LoggerFactory = sp.GetRequiredService<ILoggerFactory>();
            return ConnectionMultiplexer.Connect(options);
        });

        services.AddStackExchangeRedisCache(o => o.InstanceName = "neti:cache:");
        services.AddOptions<RedisCacheOptions>().Configure<IServiceProvider>((o, sp) =>
            o.ConnectionMultiplexerFactory = () => Task.FromResult(sp.GetRequiredService<IConnectionMultiplexer>()));

        services.AddDataProtection().SetApplicationName("neti");
        services.AddOptions<KeyManagementOptions>().Configure<IServiceProvider>((o, sp) =>
            o.XmlRepository = new RedisXmlRepository(
                () => sp.GetRequiredService<IConnectionMultiplexer>().GetDatabase(), "neti:dataprotection:keys"));

        services.AddHealthChecks().AddCheck<RedisHealthCheck>("redis");
        return services;
    }
}

internal sealed class RedisHealthCheck(IConnectionMultiplexer redis) : IHealthCheck {
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) {
        if (!redis.IsConnected) {
            return HealthCheckResult.Unhealthy("redis not connected");
        }
        try {
            await redis.GetDatabase().PingAsync().WaitAsync(Timeout, cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy();
        } catch (Exception ex) when (ex is RedisException or TimeoutException) {
            return HealthCheckResult.Unhealthy("redis ping failed");
        }
    }
}
