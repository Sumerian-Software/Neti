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
}
