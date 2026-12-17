using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal static class DestinationChanges {
    public static string Who(AuditActor actor) => actor.Name ?? actor.Subject;

    public static string Describe(AuditDestinationRecord record) =>
        $"{record.Type} {new Uri(record.Url).GetLeftPart(UriPartial.Path)} enabled={record.Enabled}"
        + (record.Actions.Count > 0 ? $" actions={string.Join(',', record.Actions)}" : "");
}
