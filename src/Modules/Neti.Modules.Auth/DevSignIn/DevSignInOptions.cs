namespace Neti.Modules.Auth;

/// <summary>A stand-in identity provider for local development: anyone who knows the passphrase signs in as any email.</summary>
internal sealed class DevSignInOptions {
    public const string Section = "Neti:Auth:DevSignIn";
    public const int MinPasswordLength = 12;

    public bool Enabled { get; set; }

    public string Password { get; set; } = "";
}
