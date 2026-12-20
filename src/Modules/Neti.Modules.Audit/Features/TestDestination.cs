using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

/// <summary>Sends one audit.destination.test event straight to a destination, outside the trail and its checkpoint.</summary>
public static class TestAuditDestinationHandler {
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>Wolverine handler.</summary>
    public static async Task<AuditDestinationResult> Handle(
        TestAuditDestination command, AuditDestinationStore store, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AuditDestinationRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Destinations.AsNoTracking().FirstOrDefaultAsync(d => d.Id == command.Id, cancellationToken).ConfigureAwait(false);
        }
        if (record is null) {
            return AuditDestinationResult.Fail("That destination no longer exists.");
        }
        record.Actions = [];
        var test = new ExportedAuditEvent(ExportedAuditEvent.Type, 0, store.Time.GetUtcNow(), "audit.destination.test",
            nameof(AuditOutcome.Success), command.Actor.Subject, command.Actor.Name, null, record.Name, "Test event sent from the admin UI", null, null, AuditContext.ClientIp);
        try {
            var exporter = DestinationRules.CreateExporter(record, store.Protector, store.Time, store.PublicOnly);
            await using (exporter.ConfigureAwait(false)) {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(Timeout);
                var warning = await exporter.SendAsync([test], timeout.Token).ConfigureAwait(false);
                return warning is null ? AuditDestinationResult.Ok() : AuditDestinationResult.Fail($"Delivered with a warning: {warning}");
            }
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
            return AuditDestinationResult.Fail($"No answer within {Timeout.TotalSeconds:0} seconds.");
        } catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException) {
            return AuditDestinationResult.Fail(ex.Message);
        }
    }
}
