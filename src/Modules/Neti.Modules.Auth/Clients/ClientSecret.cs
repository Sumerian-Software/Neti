using System.Buffers.Text;
using System.Security.Cryptography;

namespace Neti.Modules.Auth;

internal static class ClientSecret {
    public static bool Matches(string secret, byte[] expectedHash) {
        Span<byte> actual = stackalloc byte[SHA256.HashSizeInBytes];
        if (!Base64Url.TryDecodeFromChars(TokenHash.Compute(secret), actual, out var written) || written != actual.Length) {
            return false;
        }
        return CryptographicOperations.FixedTimeEquals(actual, expectedHash);
    }
}
