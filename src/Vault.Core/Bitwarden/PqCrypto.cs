// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Vault.Core.Bitwarden;

/// <summary>
/// Post-quantum hand-over of keys between Passwordkept clients: ML-KEM-1024 (NIST FIPS 203, the level
/// NSA CNSA 2.0 asks for) instead of the RSA of the Bitwarden protocol. Each user has an ML-KEM key pair;
/// the private part is sealed with the user key like everything else. A key for someone is sealed with a
/// secret only their private key can recover, stretched with HKDF-SHA256, then AES-256-CBC + HMAC-SHA256.
/// Everything here is symmetric with 256-bit keys or ML-KEM: nothing a quantum computer is known to break.
/// </summary>
public static class PqCrypto
{
    private static readonly MLKemParameters Params = MLKemParameters.ml_kem_1024;
    private const string Prefix = "pq1.";

    /// <summary>A new key pair: the public key to publish, the private seed (64 bytes) to seal with the user key.</summary>
    public static (byte[] PublicKey, byte[] PrivateSeed) NewKeyPair()
    {
        var gen = new MLKemKeyPairGenerator();
        gen.Init(new MLKemKeyGenerationParameters(new SecureRandom(), Params));
        var pair = gen.GenerateKeyPair();
        return (((MLKemPublicKeyParameters)pair.Public).GetEncoded(), ((MLKemPrivateKeyParameters)pair.Private).GetSeed());
    }

    /// <summary>The public key of a private seed: our own, made here, never as the server tells it.</summary>
    public static byte[] PublicKeyOf(byte[] privateSeed) =>
        MLKemPrivateKeyParameters.FromSeed(Params, privateSeed).GetPublicKey().GetEncoded();

    /// <summary>Whether bytes are a valid public key of the right size.</summary>
    public static bool IsPublicKey(byte[] key)
    {
        try { MLKemPublicKeyParameters.FromEncoding(Params, key); return true; }
        catch (Exception) { return false; }
    }

    /// <summary>Seals <paramref name="secret"/> for the owner of <paramref name="publicKey"/>: "pq1.&lt;ciphertext&gt;~&lt;sealed value&gt;".</summary>
    public static string Seal(byte[] secret, byte[] publicKey)
    {
        var enc = new MLKemEncapsulator(Params);
        enc.Init(MLKemPublicKeyParameters.FromEncoding(Params, publicKey));
        var ct = new byte[enc.EncapsulationLength];
        var shared = new byte[enc.SecretLength];
        enc.Encapsulate(ct, 0, ct.Length, shared, 0, shared.Length);
        try { return Prefix + Convert.ToBase64String(ct) + "~" + BwCrypto.Encrypt(secret, WrapKey(shared, ct)); }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    public static byte[] Open(string sealedValue, byte[] privateSeed)
    {
        if (!IsSealed(sealedValue)) throw new CryptographicException("Not a post-quantum sealed value");
        var tilde = sealedValue.IndexOf('~');
        var ct = Convert.FromBase64String(sealedValue[Prefix.Length..tilde]);
        var dec = new MLKemDecapsulator(Params);
        dec.Init(MLKemPrivateKeyParameters.FromSeed(Params, privateSeed));
        if (ct.Length != dec.EncapsulationLength) throw new CryptographicException("Wrong ciphertext size");
        var shared = new byte[dec.SecretLength];
        dec.Decapsulate(ct, 0, ct.Length, shared, 0, shared.Length);
        try { return BwCrypto.Decrypt(sealedValue[(tilde + 1)..], WrapKey(shared, ct)); }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    /// <summary>The shape of a sealed value, checked by the server, which cannot open it.</summary>
    public static bool IsSealed(string? value)
    {
        if (value is null || !value.StartsWith(Prefix, StringComparison.Ordinal)) return false;
        var tilde = value.IndexOf('~');
        if (tilde < 0) return false;
        var ct = value[Prefix.Length..tilde];
        return ct.Length > 0 && Convert.TryFromBase64String(ct, new byte[ct.Length], out var n) && n == 1568
               && BwCrypto.IsEncString(value[(tilde + 1)..]);
    }

    // The ciphertext goes into the derivation too: the key belongs to this one hand-over only.
    private static SymmetricKey WrapKey(byte[] shared, byte[] ct) =>
        new(HKDF.DeriveKey(HashAlgorithmName.SHA256, shared, 64, salt: SHA256.HashData(ct), info: "passwordkept pq key wrap v1"u8.ToArray()));
}
