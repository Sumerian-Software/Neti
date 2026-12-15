using Microsoft.Extensions.Caching.Hybrid;

namespace Neti.Host.Hosting;

internal static class Caching {
    public static IServiceCollection AddNetiCaching(this IServiceCollection services, IConfiguration configuration) {
        var section = configuration.GetSection("Neti:Cache");
        services.AddHybridCache(o => {
            o.DefaultEntryOptions = new HybridCacheEntryOptions {
                Expiration = section.GetValue("Expiration", TimeSpan.FromMinutes(5)),
                LocalCacheExpiration = section.GetValue("LocalExpiration", TimeSpan.FromMinutes(1)),
            };
        });
        return services;
    }
}
