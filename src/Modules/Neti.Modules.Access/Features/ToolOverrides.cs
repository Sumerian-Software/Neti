using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Changes what clients see of one tool, or retires it.</summary>
public static class SetToolOverrideHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessResult> Handle(
        SetToolOverride command, AccessDbContext db, AccessStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var o = command.Override;
        if (o.Title is { Length: > 100 } || o.Description is { Length: > 4000 } || o.RetiredHint is { Length: > 500 }) {
            return audit.Refuse("Keep the title to 100, the description to 4000 and the retirement note to 500 characters.");
        }
        if (Unprintable(o.Title) || Unprintable(o.RetiredHint) || (o.Description?.Any(c => char.IsControl(c) && c is not ('\n' or '\r' or '\t')) ?? false)) {
            return audit.Refuse("Remove control characters from the text.");
        }
        var operation = (o.OperationArgument ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        if (operation.Length > 3 || operation.Any(a => a.Length > 64 || a.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.' or '$')))) {
            return audit.Refuse("Name up to three arguments that hold the operation, separated by commas, for example: method, endpoint.");
        }
        var tool = await db.Tools.FirstOrDefaultAsync(t => t.ServerId == command.ServerId && t.Name == command.Tool, cancellationToken).ConfigureAwait(false);
        if (tool is null) {
            return audit.Refuse("Neti hasn't seen that tool; list the server's tools first.");
        }
        tool.TitleOverride = Blank(o.Title);
        tool.DescriptionOverride = Blank(o.Description);
        tool.ReadOnlyHint = o.ReadOnlyHint;
        tool.DestructiveHint = o.DestructiveHint;
        tool.OperationArgument = operation.Length == 0 ? null : string.Join(", ", operation);
        tool.RetiredAt = o.Retired ? tool.RetiredAt ?? store.Time.GetUtcNow() : null;
        tool.RetiredHint = o.Retired ? Blank(o.RetiredHint) : null;
        var changes = new[] {
            tool.TitleOverride is not null ? $"title=\"{tool.TitleOverride}\"" : null,
            tool.DescriptionOverride is not null ? $"description replaced ({tool.DescriptionOverride.Length} chars)" : null,
            tool.ReadOnlyHint is { } ro ? $"readOnlyHint={ro}" : null,
            tool.DestructiveHint is { } de ? $"destructiveHint={de}" : null,
            tool.OperationArgument is not null ? $"operation in {tool.OperationArgument}" : null,
            tool.RetiredAt is not null ? $"retired{(tool.RetiredHint is null ? "" : $": {tool.RetiredHint}")}" : null,
        }.OfType<string>().ToList();
        audit.Changed($"{command.ServerName}__{command.Tool}", changes.Count == 0 ? "server's own" : string.Join("; ", changes));
        await messaging.PublishAsync(new AccessChanged()).ConfigureAwait(false);
        return AccessResult.Ok();
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool Unprintable(string? value) => value?.Any(char.IsControl) ?? false;
}
