using Neti.Abstractions.Audit;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Audit;

internal static class AuditRefusals {
    public static AuditDestinationResult Refuse(this AuditScope audit, string error) {
        audit.Refused(error);
        return AuditDestinationResult.Fail(error);
    }
}
