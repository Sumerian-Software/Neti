using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

internal static class PeopleImportRules {
    public const int MaxPeople = 5000;
    public const int MaxGroups = 50;

    public static string? Invalid(ImportPeople c) {
        if (string.IsNullOrWhiteSpace(c.Provider) || c.Provider.Length > 64) {
            return "Pick a sign-in provider.";
        }
        if (c.Groups.Count > MaxGroups || c.Groups.Any(g => string.IsNullOrWhiteSpace(g.Id) || g.Id.Length > 300 || g.Name.Length > 300)) {
            return $"Pick at most {MaxGroups} groups.";
        }
        if (c.People.Count > MaxPeople) {
            return $"Import at most {MaxPeople} people.";
        }
        if (c.Groups.Count == 0 && c.People.Count > 0) {
            return "Pick the groups to import from.";
        }
        if (c.People.Any(p => p.Subject.Length > 300 || !p.Subject.StartsWith(c.Provider + ":", StringComparison.Ordinal))) {
            return "The people don't belong to this sign-in provider.";
        }
        return null;
    }

    public static async Task<(PeopleImportPlan Plan, Dictionary<string, PersonRecord> Existing)> PlanAsync(
        AccessDbContext db, AccessPolicy policy, string provider, IReadOnlyList<ImportedPerson> people, CancellationToken ct) {
        var existing = await db.People.Where(p => p.Provider == provider).ToDictionaryAsync(p => p.Subject, StringComparer.Ordinal, ct).ConfigureAwait(false);
        var named = new HashSet<string>(policy.Owners.Subjects, StringComparer.Ordinal);
        named.UnionWith((await db.Groups.Select(g => g.Subjects).ToListAsync(ct).ConfigureAwait(false)).SelectMany(s => s));
        named.UnionWith((await db.Roles.Select(r => r.Subjects).ToListAsync(ct).ConfigureAwait(false)).SelectMany(s => s));
        named.UnionWith(await db.Owners.Select(o => o.Subject).ToListAsync(ct).ConfigureAwait(false));

        var added = new List<string>();
        var updated = new List<string>();
        var signedIn = 0;
        foreach (var person in people.DistinctBy(p => p.Subject)) {
            if (!existing.TryGetValue(person.Subject, out var record)) {
                added.Add(person.Subject);
            } else if (record.LastSignInAt is not null) {
                signedIn++;
            } else if (record.Name != PersonClaims.Name(person.Name) || !AccessJson.Claims(record.Claims).SequenceEqual(PersonClaims.Clean(person.Claims))) {
                updated.Add(person.Subject);
            }
        }
        var found = people.Select(p => p.Subject).ToHashSet(StringComparer.Ordinal);
        var leaving = existing.Values.Where(p => p.LastSignInAt is null && !found.Contains(p.Subject))
            .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToLookup(p => named.Contains(p.Subject), p => new LeavingPerson(p.Subject, p.Name));
        return (new(added, updated, signedIn, [.. leaving[false]], [.. leaving[true]]), existing);
    }
}

/// <summary>Reads the imports set up so far, and works out what one would change.</summary>
public static class PeopleImportQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PeopleImports> Handle(ListPeopleImports query, AccessStore store, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var imports = await db.PeopleImports.AsNoTracking().OrderBy(i => i.Provider).ToListAsync(cancellationToken).ConfigureAwait(false);
            return new([.. imports.Select(i => new PeopleImportInfo(i.Provider, AccessJson.Groups(i.Groups), i.SyncedAt, i.SyncedBy))]);
        }
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<PeopleImportPlan> Handle(PlanPeopleImport query, AccessStore store, AccessPolicy policy, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            return (await PeopleImportRules.PlanAsync(db, policy, query.Provider, query.People, cancellationToken).ConfigureAwait(false)).Plan;
        }
    }
}

/// <summary>Adds and refreshes people who haven't signed in yet; the claims of people who have come only from their sign-in.</summary>
public static class ImportPeopleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        ImportPeople command, AccessDbContext db, AccessStore store, AccessPolicy policy, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        if (PeopleImportRules.Invalid(command) is { } error) {
            return audit.Refuse(error);
        }
        var now = store.Time.GetUtcNow();
        var (plan, existing) = await PeopleImportRules.PlanAsync(db, policy, command.Provider, command.People, cancellationToken).ConfigureAwait(false);
        var people = command.People.DistinctBy(p => p.Subject).ToDictionary(p => p.Subject, StringComparer.Ordinal);
        foreach (var subject in plan.Added) {
            db.People.Add(new PersonRecord {
                Subject = subject, Provider = command.Provider, Name = PersonClaims.Name(people[subject].Name),
                Claims = AccessJson.From(PersonClaims.Clean(people[subject].Claims)), FirstSeenAt = now,
            });
        }
        foreach (var subject in plan.Updated) {
            existing[subject].Name = PersonClaims.Name(people[subject].Name);
            existing[subject].Claims = AccessJson.From(PersonClaims.Clean(people[subject].Claims));
        }
        foreach (var person in plan.Removed) {
            db.People.Remove(existing[person.Subject]);
        }
        foreach (var person in plan.Kept) {
            existing[person.Subject].Claims = "[]";
        }

        var import = await db.PeopleImports.FirstOrDefaultAsync(i => i.Provider == command.Provider, cancellationToken).ConfigureAwait(false);
        if (command.Groups.Count == 0) {
            if (import is not null) {
                db.PeopleImports.Remove(import);
            }
        } else {
            if (import is null) {
                import = new PeopleImportRecord { Provider = command.Provider };
                db.PeopleImports.Add(import);
            }
            import.Groups = AccessJson.From(command.Groups.DistinctBy(g => g.Id));
            import.SyncedAt = now;
            import.SyncedBy = AccessChanges.Who(command.Actor);
        }
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateException) {
            return audit.Refuse("Someone signed in or changed the import at the same moment; try again.");
        }
        audit.Changed(command.Provider, $"{plan.Added.Count} added, {plan.Updated.Count} updated, {plan.Removed.Count} removed; groups: "
            + (command.Groups.Count == 0 ? "none" : string.Join(", ", command.Groups.Select(g => $"{g.Name} ({g.Id})"))));
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }
}
