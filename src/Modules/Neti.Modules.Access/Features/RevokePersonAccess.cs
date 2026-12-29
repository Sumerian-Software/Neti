using Microsoft.Extensions.Logging;
using System.Globalization;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.Connections.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Revokes everything a person holds, one part at a time, so a failure in one part doesn't stop the others.</summary>
public static class RevokePersonAccessHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonAccessRevoked> Handle(RevokePersonAccess command, IMessageBus bus, AuditScope audit, ILoggerFactory logging,
        CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(bus);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(logging);
        var log = logging.CreateLogger(typeof(RevokePersonAccessHandler));
        bool Wanted(string part) => command.Parts is null || command.Parts.Contains(part, StringComparer.Ordinal);
        Task<PersonAccessPart> RunAsync(string part, Func<Task<(string Summary, IReadOnlyList<string> FollowUp)>> run) => RunPartAsync(part, run, log);
        var parts = new List<PersonAccessPart>();
        if (Wanted("sessions")) {
            parts.Add(await RunAsync("sessions", async () => {
                var result = await bus.InvokeAsync<PersonSessionsRevoked>(
                    new RevokePersonSessions(command.Subject, command.Actor.Subject, command.Actor.Name), cancellationToken).ConfigureAwait(false);
                return (result.Count == 0 ? "none to end" : $"{result.Count} ended", []);
            }).ConfigureAwait(false));
        }
        if (Wanted("connections")) {
            parts.Add(await RunAsync("connections", async () => {
                var result = await bus.InvokeAsync<PersonDisconnected>(
                    new DisconnectPerson(command.Subject, command.Actor.Subject, command.Actor.Name), cancellationToken).ConfigureAwait(false);
                return (result.Count == 0 ? "none to disconnect" : $"{result.Count} disconnected", result.NotRevokedAt);
            }).ConfigureAwait(false));
        }
        if (Wanted("approvals")) {
            parts.Add(await RunAsync("approvals", async () => {
                var result = await bus.InvokeAsync<PersonApprovalsRevoked>(
                    new RevokePersonApprovals(command.Subject, new ApprovalActor(command.Actor.Subject, command.Actor.Name)), cancellationToken).ConfigureAwait(false);
                return (result.Requests + result.Standing + result.Rules == 0 ? "none to end"
                    : $"{Count(result.Requests, "request")} ended, {Count(result.Standing, "standing approval")} revoked{(result.Rules == 0 ? "" : $", taken out of {Count(result.Rules, "rule")} that never ask")}", []);
            }).ConfigureAwait(false));
        }
        audit.Changed(command.Subject, string.Join("; ", parts.Select(p => $"{p.Part}: {(p.Succeeded ? p.Summary : "failed")}")));
        return new(parts);
    }

    private static async Task<PersonAccessPart> RunPartAsync(string part, Func<Task<(string Summary, IReadOnlyList<string> FollowUp)>> run, ILogger log) {
        try {
            var (summary, followUp) = await run().ConfigureAwait(false);
            return new(part, true, summary, followUp);
        } catch (UnauthorizedAccessException) {
            return new(part, false, "Your roles don't allow this part.", []);
        } catch (Exception ex) when (ex is TimeoutException or TaskCanceledException) {
            return new(part, false, "It timed out. Nothing may have changed; try again.", []);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            LogPartFailed(log, part, ex);
            return new(part, false, "Neti hit an error (it's in Neti's log). Nothing may have changed; try again.", []);
        }
    }

    private static readonly Action<ILogger, string, Exception?> LogPartFailed =
        LoggerMessage.Define<string>(LogLevel.Error, new EventId(1, "RevokePartFailed"), "Revoking a person's {Part} failed");

    private static string Count(int count, string noun) => string.Create(CultureInfo.InvariantCulture, $"{count} {noun}{(count == 1 ? "" : "s")}");
}
