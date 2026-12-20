namespace Neti.Abstractions.Security;

/// <summary>Names shared between the module that defines authorization and the modules that require it.</summary>
public static class NetiAuthorization {
    /// <summary>Policy every MCP endpoint requires.</summary>
    public const string McpPolicy = "neti.mcp";

    /// <summary>Policy every admin page and the admin circuit require.</summary>
    public const string AdminPolicy = "neti.admin";

    /// <summary>Where people sign in to the admin interface; takes a local ReturnUrl.</summary>
    public const string AdminSignInPath = "/admin/signin";

    /// <summary>Form POST that signs an administrator out; needs an antiforgery token.</summary>
    public const string AdminSignOutPath = "/admin/signout";

    /// <summary>Policy of the pages people use in a browser for their own account, e.g. their backend connections.</summary>
    public const string AccountPolicy = "neti.account";

    /// <summary>Where people sign in to their account pages; takes a local ReturnUrl.</summary>
    public const string AccountSignInPath = "/account/signin";

    /// <summary>Form POST that signs a person out of their account pages; needs an antiforgery token.</summary>
    public const string AccountSignOutPath = "/account/signout";
}
