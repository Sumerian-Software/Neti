using Neti.Abstractions.Audit;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

internal static class AuditRefusals {
    public static SignInProviderResult Refuse(this AuditScope audit, string error) {
        audit.Refused(error);
        return new(false, error);
    }
}
