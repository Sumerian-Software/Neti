using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

internal static class AccessChanges {
    public static string Who(AccessActor actor) => actor.Name ?? actor.Subject;
}
