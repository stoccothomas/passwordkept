// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;

namespace Vault.Core.Model;

/// <summary>An SSH key as Bitwarden and OpenSSH write it: the private key, the public key line, its SHA256 fingerprint.</summary>
public sealed record SshKeyText(string PrivateKey, string PublicKey, string Fingerprint);

/// <summary>Makes Ed25519 keys and reads the keys people paste. Nothing here talks to a server or an agent.</summary>
public static class SshKeys
{
    private const string OpenSshBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    private const string OpenSshEnd = "-----END OPENSSH PRIVATE KEY-----";

    /// <summary>A new Ed25519 key, in the OpenSSH format that ssh-keygen writes (without a passphrase).</summary>
    public static SshKeyText Generate(string comment = "")
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)pair.Private;
        var pub = (Ed25519PublicKeyParameters)pair.Public;
        var pubBlob = OpenSshPublicKeyUtilities.EncodePublicKey(pub);
        var privateText = Armor(OpenSshContainer(pubBlob, priv.GetEncoded(), pub.GetEncoded(), comment));
        return new SshKeyText(privateText, PublicLine(pubBlob, comment), Fingerprint(pubBlob));
    }

    /// <summary>
    /// The public key and fingerprint of a private key that was pasted: OpenSSH (also with a passphrase, whose
    /// public key is written in clear), or PEM (RSA, EC, PKCS#8). Null when the text is not a key read here.
    /// </summary>
    public static SshKeyText? Describe(string privateKey)
    {
        var text = privateKey.Trim().Replace("\r\n", "\n");
        if (text.Length == 0) return null;
        try
        {
            byte[]? pubBlob = null;
            var comment = "";
            if (text.StartsWith(OpenSshBegin, StringComparison.Ordinal))
            {
                var end = text.IndexOf(OpenSshEnd, StringComparison.Ordinal);
                if (end < 0) return null;
                var raw = Convert.FromBase64String(new string(text[OpenSshBegin.Length..end].Where(c => !char.IsWhiteSpace(c)).ToArray()));
                pubBlob = PublicFromContainer(raw, out comment);
            }
            else if (text.StartsWith("-----BEGIN ", StringComparison.Ordinal))
            {
                using var reader = new StringReader(text);
                var obj = new Org.BouncyCastle.OpenSsl.PemReader(reader).ReadObject();
                var pub = obj switch
                {
                    AsymmetricCipherKeyPair pair => pair.Public,
                    AsymmetricKeyParameter { IsPrivate: true } p => PublicOf(p),
                    _ => null,
                };
                if (pub is not null) pubBlob = OpenSshPublicKeyUtilities.EncodePublicKey(pub);
            }
            if (pubBlob is null) return null;
            return new SshKeyText(privateKey, PublicLine(pubBlob, comment), Fingerprint(pubBlob));
        }
        catch (Exception e) when (e is FormatException or IOException or ArgumentException or InvalidOperationException
                                       or IndexOutOfRangeException or InvalidCastException or Org.BouncyCastle.Security.SecurityUtilityException
                                       or Org.BouncyCastle.Crypto.CryptoException) { return null; }
    }

    /// <summary>"SHA256:…": the fingerprint ssh-keygen -l shows, from the public key line or blob.</summary>
    public static string Fingerprint(byte[] publicBlob) => "SHA256:" + Convert.ToBase64String(SHA256.HashData(publicBlob)).TrimEnd('=');

    /// <summary>The fingerprint of a public key line ("ssh-ed25519 AAAA… comment"), or null.</summary>
    public static string? FingerprintOfLine(string publicKey)
    {
        var parts = publicKey.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return null;
        try { return Fingerprint(Convert.FromBase64String(parts[1])); }
        catch (FormatException) { return null; }
    }

    /// <summary>"SHA256:abcd…wxyz": short enough for a list.</summary>
    public static string ShortFingerprint(string fingerprint) =>
        fingerprint.Length > 22 && fingerprint.StartsWith("SHA256:", StringComparison.Ordinal)
            ? fingerprint[..13] + "…" + fingerprint[^4..] : fingerprint;

    private static string PublicLine(byte[] blob, string comment)
    {
        var type = Encoding.ASCII.GetString(ReadString(blob, 0, out _));
        var line = type + " " + Convert.ToBase64String(blob);
        return comment.Length > 0 ? line + " " + comment : line;
    }

    private static AsymmetricKeyParameter? PublicOf(AsymmetricKeyParameter p) => p switch
    {
        RsaPrivateCrtKeyParameters rsa => new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent),
        Ed25519PrivateKeyParameters ed => ed.GeneratePublicKey(),
        ECPrivateKeyParameters { PublicKeyParamSet: { } set } ec => new ECPublicKeyParameters(ec.AlgorithmName, ec.Parameters.G.Multiply(ec.D).Normalize(), set),
        _ => null,
    };

    // ---------------------------------------------------------------- the "openssh-key-v1" container

    private static readonly byte[] Magic = "openssh-key-v1\0"u8.ToArray();

    /// <summary>The public key the container carries in clear, and the comment when the key has no passphrase.</summary>
    private static byte[] PublicFromContainer(byte[] raw, out string comment)
    {
        comment = "";
        if (!raw.AsSpan().StartsWith(Magic)) throw new FormatException("Not an OpenSSH key.");
        var at = Magic.Length;
        var cipher = Encoding.ASCII.GetString(ReadString(raw, at, out at));
        ReadString(raw, at, out at); // kdf name
        ReadString(raw, at, out at); // kdf options
        var count = BinaryPrimitives.ReadUInt32BigEndian(raw.AsSpan(at, 4));
        at += 4;
        if (count < 1) throw new FormatException("No key in the container.");
        var pub = ReadString(raw, at, out at);
        if (cipher == "none")
        {
            // checkint ×2, then key type, its parts, the comment.
            var priv = ReadString(raw, at, out _);
            var p = 8;
            var type = Encoding.ASCII.GetString(ReadString(priv, p, out p));
            var parts = type switch
            {
                "ssh-ed25519" => 2,
                "ssh-rsa" => 6,
                _ when type.StartsWith("ecdsa-sha2-", StringComparison.Ordinal) => 3,
                _ when type.StartsWith("sk-", StringComparison.Ordinal) => -1,
                _ => -1,
            };
            if (parts > 0)
            {
                for (var i = 0; i < parts; i++) ReadString(priv, p, out p);
                comment = Encoding.UTF8.GetString(ReadString(priv, p, out _));
            }
        }
        return pub;
    }

    private static byte[] OpenSshContainer(byte[] pubBlob, byte[] seed, byte[] pubKey, string comment)
    {
        var check = RandomNumberGenerator.GetBytes(4);
        var priv = new MemoryStream();
        priv.Write(check);
        priv.Write(check);
        WriteString(priv, "ssh-ed25519"u8);
        WriteString(priv, pubKey);
        WriteString(priv, [.. seed, .. pubKey]);
        WriteString(priv, Encoding.UTF8.GetBytes(comment));
        for (byte pad = 1; priv.Length % 8 != 0; pad++) priv.WriteByte(pad);

        var o = new MemoryStream();
        o.Write(Magic);
        WriteString(o, "none"u8);
        WriteString(o, "none"u8);
        WriteString(o, []);
        Span<byte> one = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(one, 1);
        o.Write(one);
        WriteString(o, pubBlob);
        WriteString(o, priv.ToArray());
        return o.ToArray();
    }

    private static string Armor(byte[] raw)
    {
        var b64 = Convert.ToBase64String(raw);
        var sb = new StringBuilder(OpenSshBegin).Append('\n');
        for (var i = 0; i < b64.Length; i += 70) sb.Append(b64, i, Math.Min(70, b64.Length - i)).Append('\n');
        return sb.Append(OpenSshEnd).Append('\n').ToString();
    }

    private static byte[] ReadString(byte[] buf, int at, out int next)
    {
        var len = (int)BinaryPrimitives.ReadUInt32BigEndian(buf.AsSpan(at, 4));
        if (len < 0 || at + 4 + len > buf.Length) throw new FormatException("Truncated SSH key.");
        next = at + 4 + len;
        return buf.AsSpan(at + 4, len).ToArray();
    }

    private static void WriteString(Stream s, ReadOnlySpan<byte> data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)data.Length);
        s.Write(len);
        s.Write(data);
    }
}
