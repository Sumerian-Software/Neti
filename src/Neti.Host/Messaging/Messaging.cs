using JasperFx.CodeGeneration;
using Neti.Abstractions.Messaging;
using Neti.Host.Hosting;
using StackExchange.Redis;
using Wolverine;
using Wolverine.Redis;

namespace Neti.Host.Messaging;

internal static class Messaging {
    public const string BroadcastStream = "neti:broadcast";
    public const string BroadcastGroupPrefix = "neti-node-";

    // The Redis client cannot block on a shared connection, so Wolverine polls; this bounds broadcast latency.
    private static readonly TimeSpan BroadcastPollInterval = TimeSpan.FromMilliseconds(100);

    public static string BroadcastGroup => BroadcastGroupPrefix + NodeIdentity.Id;

    public static void UseNetiMessaging(this WebApplicationBuilder builder) {
        var redis = Redis.ConnectionString(builder.Configuration) is not null;

        builder.Host.UseWolverine(opts => {
            opts.ServiceName = "neti";
            opts.ApplicationAssembly = typeof(Messaging).Assembly;
            foreach (var module in NetiModules.All) {
                opts.Discovery.IncludeAssembly(module.GetType().Assembly);
            }
            // Handler code is pre-generated into Internal/Generated; regenerate with scripts/wolverine-codegen.sh.
            opts.CodeGeneration.TypeLoadMode = TypeLoadMode.Static;

            if (redis) {
                opts.UseRedisTransport(sp => sp.GetRequiredService<IConnectionMultiplexer>())
                    .AutoProvision()
                    .SystemQueuesEnabled(false);
                opts.Publish(rule => {
                    rule.MessagesImplementing<IBroadcastMessage>();
                    rule.ToRedisStream(BroadcastStream);
                });
                opts.ListenToRedisStream(BroadcastStream, BroadcastGroup, StartFrom.NewMessages)
                    .ConsumerName(NodeIdentity.Id)
                    .BlockTimeout(BroadcastPollInterval);
            }
        });

        if (redis) {
            builder.Services.AddHostedService<BroadcastStreamJanitor>();
        }
    }
}
