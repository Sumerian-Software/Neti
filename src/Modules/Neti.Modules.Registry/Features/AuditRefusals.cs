using Neti.Abstractions.Audit;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Registry;

internal static class AuditRefusals {
    public static RegistryResult Refuse(this AuditScope audit, string error) {
        audit.Refused(error);
        return RegistryResult.Fail(error);
    }
}
