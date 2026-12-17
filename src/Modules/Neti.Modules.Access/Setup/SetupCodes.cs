using System.Security.Cryptography;
using System.Text;

namespace Neti.Modules.Access;

internal static class SetupCodes {
    public const int MaxAttempts = 10;

    public static readonly TimeSpan Lockout = TimeSpan.FromMinutes(15);

    public static bool IsLocked(SetupRecord setup, DateTimeOffset now) =>
        setup.FailedAttempts >= MaxAttempts && setup.LastFailedAt > now - Lockout;
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    // Crockford base32: no I, L, O or U, so a code read from a log can't be mistyped as a lookalike.
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>Twelve characters, 60 bits, shown as XXXX-XXXX-XXXX.</summary>
    public static string New() {
        Span<char> chars = stackalloc char[12];
        for (var i = 0; i < chars.Length; i++) {
            chars[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }
        return $"{chars[..4]}-{chars[4..8]}-{chars[8..]}";
    }

    public static string Hash(string code) {
        var normalized = new string([.. code.ToUpperInvariant().Where(char.IsAsciiLetterOrDigit)])
            .Replace('I', '1').Replace('L', '1').Replace('O', '0');
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
    }

    public static bool Matches(string code, string? hash) =>
        hash is not null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(code)), Encoding.ASCII.GetBytes(hash));
}
