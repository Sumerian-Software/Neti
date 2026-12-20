using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Neti.Modules.Auth;

/// <summary>PKCE with S256 only (RFC 7636); OAuth 2.1 drops plain.</summary>
internal static class Pkce {
    public static bool IsValidVerifier(string verifier) =>
        verifier.Length is >= 43 and <= 128
        && verifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    public static bool Matches(string verifier, string challenge) {
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(Encoding.ASCII.GetBytes(verifier), hash);
        Span<byte> expected = stackalloc byte[SHA256.HashSizeInBytes];
        return Base64Url.TryDecodeFromChars(challenge, expected, out var written)
            && written == expected.Length
            && CryptographicOperations.FixedTimeEquals(hash, expected);
    }
}
