using JasperFx.CodeGeneration;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;
using Neti.Host.Hosting;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Persistence;
using Wolverine.EntityFrameworkCore;
using Wolverine.Postgresql;
using StackExchange.Redis;
using Wolverine;
using Wolverine.Redis;
using Wolverine.Sqlite;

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

            if (NetiStorage.IsMemory(builder.Configuration)) {
                opts.PersistMessagesWithSqlite(NetiStorage.MemoryConnectionString);
            } else {
                opts.PersistMessagesWithPostgresql(ModuleDatabases.ConnectionString(builder.Configuration), ModuleDbContext.MessagingSchema);
            }
            opts.AutoBuildMessageStorageOnStartup = JasperFx.AutoCreate.CreateOrUpdate;
            opts.UseEntityFrameworkCoreTransactions();
            opts.Policies.AutoApplyTransactions();
            // Shared with the scoped module DbContext so a refusal can discard the handler's pending changes.
            opts.CodeGeneration.AlwaysUseServiceLocationFor<AuditScope>();
            opts.Policies.ForMessagesOfType<IAuditedCommand>().AddMiddleware(typeof(PermissionMiddleware));
            opts.Policies.ForMessagesOfType<IAuditedCommand>().AddMiddleware(typeof(AuditMiddleware));
            opts.Policies.UseDurableLocalQueues();
            opts.Policies.UseDurableOutboxOnAllSendingEndpoints();
            // One sequential queue keeps audit events in publish order; batches become one insert each.
            opts.BatchMessagesOf<AuditRecorded>(batching => {
                batching.BatchSize = 500;
                batching.TriggerTime = TimeSpan.FromMilliseconds(250);
            }).Sequential();
            // Repeats of one text update the same row, so parallel handlers would only collide.
            opts.LocalQueueFor<DetectionsBlocked>().Sequential();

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

        builder.Services.AddSingleton<IAuditWriter, AuditPublisher>();
        builder.Services.AddScoped<AuditScope>();
        if (redis) {
            builder.Services.AddHostedService<BroadcastStreamJanitor>();
        }
    }
}
