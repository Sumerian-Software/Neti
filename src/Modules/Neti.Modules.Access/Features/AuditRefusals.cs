using Neti.Abstractions.Audit;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

internal static class AuditRefusals {
    public static AccessResult Refuse(this AuditScope audit, string error) {
        audit.Refused(error);
        return AccessResult.Fail(error);
    }

    public static AccessResult Deny(this AuditScope audit, string error) {
        audit.Denied(error);
        return AccessResult.Fail(error);
    }
}
