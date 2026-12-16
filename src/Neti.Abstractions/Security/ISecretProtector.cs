namespace Neti.Abstractions.Security;

/// <summary>
/// Encrypts secrets stored in the database (upstream tokens, client secrets) with keys kept outside it.
/// The context binds a ciphertext to its row, so it cannot be copied onto another one.
/// </summary>
public interface ISecretProtector {
    /// <summary>Whether keys are configured; without them nothing can be protected.</summary>
    bool IsAvailable { get; }

    string Protect(string plaintext, string context);

    /// <exception cref="System.Security.Cryptography.CryptographicException">Tampered, foreign or unknown-key ciphertext.</exception>
    string Unprotect(string ciphertext, string context);
}
