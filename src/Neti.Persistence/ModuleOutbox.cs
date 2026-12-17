using Microsoft.EntityFrameworkCore;
using Wolverine.EntityFrameworkCore;

namespace Neti.Persistence;

/// <summary>Saves a module's changes together with the integration events they raise.</summary>
public static class ModuleOutbox {
    /// <summary>
    /// Saves the context's pending changes and the messages in one database transaction, then sends the messages. If the
    /// save fails nothing is sent; once it commits, the messages are delivered even if this process stops.
    /// </summary>
    public static async Task SaveAsync(IDbContextOutbox outbox, DbContext db, CancellationToken cancellationToken, params object[] messages) {
        ArgumentNullException.ThrowIfNull(outbox);
        ArgumentNullException.ThrowIfNull(messages);
        outbox.Enroll(db);
        foreach (var message in messages) {
            await outbox.PublishAsync(message).ConfigureAwait(false);
        }
        await outbox.SaveChangesAndFlushMessagesAsync(cancellationToken).ConfigureAwait(false);
    }
}
