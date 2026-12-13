// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace Vault.Core.Bitwarden;

/// <summary>How the master key is derived, as the server tells the client at login.</summary>
public enum KdfType { Pbkdf2 = 0, Argon2id = 1 }

public sealed record KdfSettings(KdfType Type, int Iterations, int? MemoryMiB = null, int? Parallelism = null)
{
    public static KdfSettings Default => new(KdfType.Pbkdf2, 600_000);
    public static KdfSettings DefaultArgon2 => new(KdfType.Argon2id, 3, 64, 4);
}

/// <summary>A key of 64 bytes: 32 to encrypt (AES-256-CBC), 32 to authenticate (HMAC-SHA256).</summary>
public sealed class SymmetricKey
{
    public byte[] EncKey { get; }
    public byte[] MacKey { get; }

    public SymmetricKey(byte[] key64)
    {
        if (key64.Length != 64) throw new ArgumentException("A symmetric key is 64 bytes");
        EncKey = key64[..32];
        MacKey = key64[32..];
    }

    public byte[] Bytes => [.. EncKey, .. MacKey];
    public static SymmetricKey New() => new(RandomNumberGenerator.GetBytes(64));
}

/// <summary>
/// The cryptography of the Bitwarden protocol, the one the Bitwarden apps speak, as described in the
/// Bitwarden Security Whitepaper: everything is encrypted on the device, the server keeps sealed data.
/// Written from the published description, no code of Bitwarden's.
/// </summary>
public static class BwCrypto
{
    // ------------------------------------------------------------ master key and login hash

    /// <summary>The master key: the master password stretched with the e-mail as salt. It never leaves the device.</summary>
    public static byte[] MasterKey(string password, string email, KdfSettings kdf)
    {
        var pw = Encoding.UTF8.GetBytes(password);
        var salt = Encoding.UTF8.GetBytes(email.Trim().ToLowerInvariant());
        return kdf.Type switch
        {
            KdfType.Pbkdf2 => Rfc2898DeriveBytes.Pbkdf2(pw, salt, kdf.Iterations, HashAlgorithmName.SHA256, 32),
            KdfType.Argon2id => new Argon2id(pw)
            {
                Salt = SHA256.HashData(salt),
                Iterations = kdf.Iterations,
                MemorySize = (kdf.MemoryMiB ?? 64) * 1024,
                DegreeOfParallelism = kdf.Parallelism ?? 4,
            }.GetBytes(32),
            _ => throw new NotSupportedException("Unknown key derivation"),
        };
    }

    /// <summary>What the client sends at login instead of the password: one more derivation of the master key.</summary>
    public static string MasterPasswordHash(byte[] masterKey, string password) =>
        Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(masterKey, Encoding.UTF8.GetBytes(password), 1, HashAlgorithmName.SHA256, 32));

    /// <summary>The master key stretched to 64 bytes with HKDF-Expand ("enc" and "mac"): it seals the user key.</summary>
    public static SymmetricKey StretchMasterKey(byte[] masterKey) =>
        new([.. HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, "enc"u8.ToArray()),
             .. HKDF.Expand(HashAlgorithmName.SHA256, masterKey, 32, "mac"u8.ToArray())]);

    // ------------------------------------------------------------ sealed values ("EncString")

    /// <summary>Type 2: AES-256-CBC with HMAC-SHA256 over IV and ciphertext. "2.iv|data|mac", base64.</summary>
    public static string Encrypt(byte[] plain, SymmetricKey key)
    {
        var iv = RandomNumberGenerator.GetBytes(16);
        using var aes = Aes.Create();
        aes.Key = key.EncKey;
        var ct = aes.EncryptCbc(plain, iv, PaddingMode.PKCS7);
        var mac = HMACSHA256.HashData(key.MacKey, (byte[])[.. iv, .. ct]);
        return $"2.{Convert.ToBase64String(iv)}|{Convert.ToBase64String(ct)}|{Convert.ToBase64String(mac)}";
    }

    public static string Encrypt(string plain, SymmetricKey key) => Encrypt(Encoding.UTF8.GetBytes(plain), key);

    public static byte[] Decrypt(string encString, SymmetricKey key)
    {
        var (type, parts) = Parse(encString);
        if (type != 2 || parts.Length != 3) throw new CryptographicException("Not an AES-CBC-HMAC value");
        var iv = Convert.FromBase64String(parts[0]);
        var ct = Convert.FromBase64String(parts[1]);
        var mac = Convert.FromBase64String(parts[2]);
        if (!CryptographicOperations.FixedTimeEquals(mac, HMACSHA256.HashData(key.MacKey, (byte[])[.. iv, .. ct])))
            throw new CryptographicException("The value was altered or the key is wrong");
        using var aes = Aes.Create();
        aes.Key = key.EncKey;
        return aes.DecryptCbc(ct, iv, PaddingMode.PKCS7);
    }

    public static string DecryptString(string encString, SymmetricKey key) => Encoding.UTF8.GetString(Decrypt(encString, key));

    /// <summary>Type 4: RSA-2048 with OAEP (SHA-1), used to hand a key to one person through their public key.</summary>
    public static string EncryptRsa(byte[] plain, byte[] publicKeySpki)
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
        return "4." + Convert.ToBase64String(rsa.Encrypt(plain, RSAEncryptionPadding.OaepSHA1));
    }

    public static byte[] DecryptRsa(string encString, byte[] privateKeyPkcs8)
    {
        var (type, parts) = Parse(encString);
        if (type is not (3 or 4) || parts.Length < 1) throw new CryptographicException("Not an RSA value");
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(privateKeyPkcs8, out _);
        return rsa.Decrypt(Convert.FromBase64String(parts[0]), type == 4 ? RSAEncryptionPadding.OaepSHA1 : RSAEncryptionPadding.OaepSHA256);
    }

    /// <summary>The public key (SPKI) of a private key (PKCS#8): our own, made here, never as the server tells it.</summary>
    public static byte[] RsaPublicKey(byte[] privateKeyPkcs8)
    {
        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(privateKeyPkcs8, out _);
        return rsa.ExportSubjectPublicKeyInfo();
    }

    /// <summary>A new key pair: the public key (SPKI) in clear, the private key (PKCS#8) to be sealed with the user key.</summary>
    public static (byte[] PublicSpki, byte[] PrivatePkcs8) NewKeyPair()
    {
        using var rsa = RSA.Create(2048);
        return (rsa.ExportSubjectPublicKeyInfo(), rsa.ExportPkcs8PrivateKey());
    }

    /// <summary>Whether a string looks like a sealed value: the server stores only these, and refuses clear text where it expects them.</summary>
    public static bool IsEncString(string? value)
    {
        if (string.IsNullOrEmpty(value)) return false;
        try
        {
            var (type, parts) = Parse(value);
            return type switch
            {
                0 or 1 or 2 => parts.Length is 2 or 3 && parts.All(IsBase64),
                3 or 4 or 5 or 6 => parts.Length >= 1 && IsBase64(parts[0]),
                _ => false,
            };
        }
        catch (FormatException) { return false; }
    }

    private static bool IsBase64(string s) => s.Length > 0 && Convert.TryFromBase64String(s, new byte[s.Length], out _);

    /// <summary>
    /// An AES-CBC-HMAC value (type 2) written in its one form: "2.", then three parts in strict base64 that encode again to the
    /// very same text (no spaces, line breaks or other padding a lenient reader takes). Two such texts are equal exactly when
    /// the sealed values are.
    /// </summary>
    public static bool IsCanonical(string? value)
    {
        if (value is null || !value.StartsWith("2.", StringComparison.Ordinal)) return false;
        var parts = value[2..].Split('|');
        if (parts.Length != 3) return false;
        foreach (var p in parts)
        {
            var bytes = new byte[p.Length];
            if (p.Length == 0 || !Convert.TryFromBase64String(p, bytes, out var n) || Convert.ToBase64String(bytes, 0, n) != p) return false;
        }
        return true;
    }

    private static (int Type, string[] Parts) Parse(string encString)
    {
        var dot = encString.IndexOf('.');
        if (dot < 1 || !int.TryParse(encString.AsSpan(0, dot), out var type)) throw new FormatException("Not a sealed value");
        return (type, encString[(dot + 1)..].Split('|'));
    }
}
