using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Remembers who signed in and the claims group rules match; nodes reload only when those claims changed.</summary>
public static class RecordSignInHandler {
    private const int MaxRetries = 10;

    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        RecordSignIn command, AccessStore store, AccessPolicy policy, IMessageContext messaging, CancellationToken cancellationToken) {
        var claims = PersonClaims.Clean(command.Claims);
        var changed = false;
        for (var attempt = 0; ; attempt++) {
            try {
                changed = await SaveAsync(command, claims, store, cancellationToken).ConfigureAwait(false);
                break;
            } catch (DbUpdateException) when (attempt < MaxRetries) {
                // An import or another sign-in saved the same person first.
            }
        }
        if (changed) {
            policy.Invalidate();
            await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        }
    }

    private static async Task<bool> SaveAsync(RecordSignIn command, List<PersonClaim> claims, AccessStore store, CancellationToken cancellationToken) {
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var person = await db.People.FirstOrDefaultAsync(p => p.Subject == command.Subject, cancellationToken).ConfigureAwait(false);
            if (person is null) {
                person = new PersonRecord { Subject = command.Subject, Claims = "[]" };
                db.People.Add(person);
            }
            var changed = !AccessJson.Claims(person.Claims).SequenceEqual(claims) || db.Entry(person).State == EntityState.Added;
            if (person.LastSignInAt is null) {
                person.FirstSeenAt = now;
            }
            person.Name = PersonClaims.Name(command.Name);
            person.Provider = command.Provider;
            person.Claims = AccessJson.From(claims);
            person.LastSignInAt = now;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            return changed;
        }
    }
}

internal static class PersonClaims {
    private const int MaxClaims = 200;

    public static List<PersonClaim> Clean(IEnumerable<PersonClaim> claims) => claims
        .Where(c => c.Type.Length is > 0 and <= 200 && c.Value.Length is > 0 and <= 300)
        .Distinct().OrderBy(c => c.Type, StringComparer.Ordinal).ThenBy(c => c.Value, StringComparer.Ordinal).Take(MaxClaims).ToList();

    public static string? Name(string? name) => name is { Length: > 256 } ? name[..256] : name;
}
