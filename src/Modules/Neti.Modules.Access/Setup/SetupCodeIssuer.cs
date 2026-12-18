using Neti.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Neti.Modules.Access;

/// <summary>
/// At start, while Neti has no owner, issues the one-time setup code and prints it to the log: only someone who can read
/// the server's logs can claim ownership. A code another node issued in the last two minutes is left alone.
/// </summary>
internal sealed partial class SetupCodeIssuer(
    IDbContextFactory<AccessDbContext> databases, AccessPolicy policy, IConfiguration configuration, TimeProvider time,
    ILogger<SetupCodeIssuer> logger) : BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        if (policy.HasConfiguredOwners) {
            return;
        }
        for (var attempt = 0; attempt < 30 && !stoppingToken.IsCancellationRequested; attempt++) {
            try {
                await IssueAsync(stoppingToken).ConfigureAwait(false);
                return;
            } catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException or DbUpdateException) {
                LogRetry(logger, ex);
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false);
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not issue the setup code yet; retrying")]
    private static partial void LogRetry(ILogger logger, Exception ex);

    private async Task IssueAsync(CancellationToken ct) {
        var db = await databases.CreateDbContextAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var transaction = await db.Database.BeginTransactionAsync(ct).ConfigureAwait(false);
            await using (transaction.ConfigureAwait(false)) {
                if (!NetiStorage.IsMemory(db)) {
                    await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock(hashtextextended('neti.access.setup', 0))", ct).ConfigureAwait(false);
                }
                if (await db.Owners.AnyAsync(ct).ConfigureAwait(false)) {
                    return;
                }
                var now = time.GetUtcNow();
                var setup = await db.Setup.FirstOrDefaultAsync(s => s.Id == 1, ct).ConfigureAwait(false);
                if (setup is { CodeHash: not null, IssuedAt: { } issued } && issued > now.AddMinutes(-2) && setup.IssuedBy != Environment.MachineName) {
                    LogIssuedElsewhere(logger, setup.IssuedBy ?? "another node");
                    return;
                }
                if (setup is null) {
                    setup = new SetupRecord();
                    db.Setup.Add(setup);
                }
                var configured = configuration["Neti:Setup:Code"];
                var code = string.IsNullOrWhiteSpace(configured) ? SetupCodes.New() : configured;
                setup.CodeHash = SetupCodes.Hash(code);
                setup.IssuedAt = now;
                setup.ExpiresAt = now + SetupCodes.Lifetime;
                setup.IssuedBy = Environment.MachineName;
                setup.FailedAttempts = 0;
                setup.LastFailedAt = null;
                await db.SaveChangesAsync(ct).ConfigureAwait(false);
                await transaction.CommitAsync(ct).ConfigureAwait(false);
                var url = $"{configuration["Neti:Auth:Issuer"]?.TrimEnd('/') ?? ""}/admin/setup";
                if (string.IsNullOrWhiteSpace(configured)) {
                    LogCode(logger, code, url, SetupCodes.Lifetime.TotalHours);
                } else {
                    LogConfiguredCode(logger, url);
                }
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = """
        Neti has no owner yet. To set it up, open {Url} and enter this one-time setup code: {Code}
        It works once, for {Hours} hours; restart Neti for a new one.
        """)]
    private static partial void LogCode(ILogger logger, string code, string url, double hours);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Neti has no owner yet. To set it up, open {Url} and enter the setup code from Neti:Setup:Code")]
    private static partial void LogConfiguredCode(ILogger logger, string url);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Neti has no owner yet. {Node} issued the setup code moments ago; it is in that node's log")]
    private static partial void LogIssuedElsewhere(ILogger logger, string node);
}
