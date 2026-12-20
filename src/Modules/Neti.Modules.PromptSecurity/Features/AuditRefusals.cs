using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

internal static class AuditRefusals {
    public static PromptSecurityResult Refuse(this AuditScope audit, string error) {
        audit.Refused(error);
        return PromptSecurityResult.Fail(error);
    }
}
