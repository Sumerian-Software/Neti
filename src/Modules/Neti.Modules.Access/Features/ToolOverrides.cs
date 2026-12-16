using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;
using Wolverine;

namespace Neti.Modules.Access;

/// <summary>Changes what clients see of one tool, or retires it.</summary>
public static class SetToolOverrideHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetToolOverride command, AccessStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var o = command.Override;
        if (o.Title is { Length: > 100 } || o.Description is { Length: > 4000 } || o.RetiredHint is { Length: > 500 }) {
            return AccessResult.Fail("Keep the title to 100, the description to 4000 and the retirement note to 500 characters.");
        }
        if (Unprintable(o.Title) || Unprintable(o.RetiredHint) || (o.Description?.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')) ?? false)) {
            return AccessResult.Fail("Remove control characters from the text.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        ToolRecord? tool;
        await using (db.ConfigureAwait(false)) {
            tool = await db.Tools.FirstOrDefaultAsync(t => t.ServerId == command.ServerId && t.Name == command.Tool, cancellationToken).ConfigureAwait(false);
            if (tool is null) {
                return AccessResult.Fail("Neti hasn't seen that tool; list the server's tools first.");
            }
            tool.TitleOverride = Blank(o.Title);
            tool.DescriptionOverride = Blank(o.Description);
            tool.ReadOnlyHint = o.ReadOnlyHint;
            tool.DestructiveHint = o.DestructiveHint;
            tool.RetiredAt = o.Retired ? tool.RetiredAt ?? store.Time.GetUtcNow() : null;
            tool.RetiredHint = o.Retired ? Blank(o.RetiredHint) : null;
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        var changes = new[] {
            tool.TitleOverride is not null ? $"title=\"{tool.TitleOverride}\"" : null,
            tool.DescriptionOverride is not null ? $"description replaced ({tool.DescriptionOverride.Length} chars)" : null,
            tool.ReadOnlyHint is { } ro ? $"readOnlyHint={ro}" : null,
            tool.DestructiveHint is { } de ? $"destructiveHint={de}" : null,
            tool.RetiredAt is not null ? $"retired{(tool.RetiredHint is null ? "" : $": {tool.RetiredHint}")}" : null,
        }.OfType<string>().ToList();
        await AccessChanges.ChangedAsync(audit, messaging, "access.tool.override", command.Actor, $"{command.ServerName}__{command.Tool}",
            changes.Count == 0 ? "server's own" : string.Join("; ", changes), cancellationToken).ConfigureAwait(false);
        return AccessResult.Ok();
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool Unprintable(string? value) => value?.Any(char.IsControl) ?? false;
}
