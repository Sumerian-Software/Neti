using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Remembers who signed in and the claims group rules match; nodes reload only when those claims changed.</summary>
public static class RecordSignInHandler {
    private const int MaxClaims = 200;

    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        RecordSignIn command, AccessStore store, AccessPolicy policy, IMessageContext messaging, CancellationToken cancellationToken) {
        var claims = command.Claims
            .Where(c => c.Type.Length is > 0 and <= 200 && c.Value.Length is > 0 and <= 300)
            .Distinct().OrderBy(c => c.Type, StringComparer.Ordinal).ThenBy(c => c.Value, StringComparer.Ordinal).Take(MaxClaims).ToList();
        var json = AccessJson.From(claims);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        bool changed;
        await using (db.ConfigureAwait(false)) {
            var person = await db.People.FirstOrDefaultAsync(p => p.Subject == command.Subject, cancellationToken).ConfigureAwait(false);
            if (person is null) {
                person = new PersonRecord { Subject = command.Subject, FirstSeenAt = now, Claims = "[]" };
                db.People.Add(person);
            }
            changed = !AccessJson.Claims(person.Claims).SequenceEqual(claims) || db.Entry(person).State == EntityState.Added;
            person.Name = command.Name is { Length: > 256 } name ? name[..256] : command.Name;
            person.Provider = command.Provider;
            person.Claims = json;
            person.LastSignInAt = now;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        if (changed) {
            policy.Invalidate();
            await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        }
    }
}
