using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Reloads this node's policy when settings change anywhere.</summary>
public static class PromptSecurityChangedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(PromptSecurityChanged message, PolicyCache policies) => policies.Invalidate();
}
