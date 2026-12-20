using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Security;

namespace Neti.Host.Hosting;

internal sealed class SecretKeyOptions {
    public string Id { get; set; } = "";

    /// <summary>32 random bytes, base64: <c>openssl rand -base64 32</c>.</summary>
    public string Key { get; set; } = "";
}

/// <summary>The first key encrypts; every listed key decrypts, so a key is rotated by putting a new one first.</summary>
internal sealed class SecretsOptions {
    public const string Section = "Neti:Secrets";

    public IList<SecretKeyOptions> Keys { get; } = [];
}

internal sealed class SecretsOptionsValidator : IValidateOptions<SecretsOptions> {
    public ValidateOptionsResult Validate(string? name, SecretsOptions options) {
        var errors = new List<string>();
        var ids = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < options.Keys.Count; i++) {
            var key = options.Keys[i];
            if (key.Id.Length is 0 or > 16 || !key.Id.All(char.IsAsciiLetterOrDigit) || !ids.Add(key.Id)) {
                errors.Add($"{SecretsOptions.Section}:Keys:{i}:Id must be unique, 1-16 letters or digits");
            }
            if (!KeyRingSecretProtector.TryDecodeKey(key.Key, out _)) {
                errors.Add($"{SecretsOptions.Section}:Keys:{i}:Key must be 32 bytes, base64 (openssl rand -base64 32)");
            }
        }
        return errors.Count > 0 ? ValidateOptionsResult.Fail(errors) : ValidateOptionsResult.Success;
    }
}

/// <summary>AES-256-GCM. Format: <c>v1.&lt;key id&gt;.&lt;base64url(nonce | ciphertext | tag)&gt;</c>.</summary>
internal sealed class KeyRingSecretProtector : ISecretProtector {
    private const string Version = "v1";
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly Dictionary<string, byte[]> _keys = new(StringComparer.Ordinal);
    private readonly string? _activeId;

    public KeyRingSecretProtector(IOptions<SecretsOptions> options) {
        foreach (var key in options.Value.Keys) {
            if (TryDecodeKey(key.Key, out var bytes)) {
                _keys[key.Id] = bytes;
                _activeId ??= key.Id;
            }
        }
    }

    public bool IsAvailable => _activeId is not null;

    public string Protect(string plaintext, string context) {
        if (_activeId is null) {
            throw new InvalidOperationException($"{SecretsOptions.Section}:Keys is not configured.");
        }
        var data = Encoding.UTF8.GetBytes(plaintext);
        var output = new byte[NonceSize + data.Length + TagSize];
        var nonce = output.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_keys[_activeId], TagSize);
        aes.Encrypt(nonce, data, output.AsSpan(NonceSize, data.Length), output.AsSpan(NonceSize + data.Length), AssociatedData(_activeId, context));
        return $"{Version}.{_activeId}.{Base64Url.EncodeToString(output)}";
    }

    public string Unprotect(string ciphertext, string context) {
        var parts = ciphertext.Split('.');
        if (parts.Length != 3 || parts[0] != Version || !_keys.TryGetValue(parts[1], out var key)) {
            throw new CryptographicException("Unknown secret format or key.");
        }
        var input = Base64Url.DecodeFromChars(parts[2]);
        if (input.Length < NonceSize + TagSize) {
            throw new CryptographicException("Secret is truncated.");
        }
        var data = new byte[input.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(input.AsSpan(0, NonceSize), input.AsSpan(NonceSize, data.Length), input.AsSpan(NonceSize + data.Length), data,
            AssociatedData(parts[1], context));
        return Encoding.UTF8.GetString(data);
    }

    internal static bool TryDecodeKey(string? value, out byte[] key) {
        key = [];
        if (string.IsNullOrWhiteSpace(value)) {
            return false;
        }
        try {
            key = Convert.FromBase64String(value.Trim());
        } catch (FormatException) {
            return false;
        }
        return key.Length == 32;
    }

    private static byte[] AssociatedData(string keyId, string context) {
        var id = Encoding.UTF8.GetBytes(keyId);
        var ctx = Encoding.UTF8.GetBytes(context);
        var buffer = new byte[4 + id.Length + ctx.Length];
        BinaryPrimitives.WriteInt32BigEndian(buffer, id.Length);
        id.CopyTo(buffer, 4);
        ctx.CopyTo(buffer, 4 + id.Length);
        return buffer;
    }
}

internal static class Secrets {
    public static IServiceCollection AddNetiSecrets(this IServiceCollection services, IConfiguration configuration) {
        services.AddOptions<SecretsOptions>().Bind(configuration.GetSection(SecretsOptions.Section)).ValidateOnStart();
        services.AddSingleton<IValidateOptions<SecretsOptions>, SecretsOptionsValidator>();
        services.AddSingleton<ISecretProtector, KeyRingSecretProtector>();
        return services;
    }
}
