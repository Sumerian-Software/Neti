namespace Neti.Modules.Access;

/// <summary>The administrators named in configuration (Neti:Auth:Administrators); they own Neti and hold every permission.</summary>
internal sealed class OwnerOptions {
    public const string Section = "Neti:Auth:Administrators";

    public IList<string> Subjects { get; } = [];

    public IList<OwnerClaimRule> Claims { get; } = [];
}

internal sealed class OwnerClaimRule {
    public string Claim { get; set; } = "";

    public IList<string> Values { get; } = [];
}
