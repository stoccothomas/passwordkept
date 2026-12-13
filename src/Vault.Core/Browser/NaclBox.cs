// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Vault.Core.Browser;

/// <summary>
/// NaCl "crypto_box" (X25519, HSalsa20, XSalsa20-Poly1305), the encryption the KeePassXC-Browser
/// extension uses with TweetNaCl. Output as crypto_box_easy: the 16-byte tag, then the ciphertext.
/// </summary>
public static class NaclBox
{
    public const int KeyBytes = 32, NonceBytes = 24, MacBytes = 16;

    public static (byte[] PublicKey, byte[] SecretKey) NewKeyPair()
    {
        var secret = RandomNumberGenerator.GetBytes(KeyBytes);
        return (PublicKeyOf(secret), secret);
    }

    public static byte[] PublicKeyOf(byte[] secretKey)
    {
        var pub = new byte[KeyBytes];
        new X25519PrivateKeyParameters(secretKey).GeneratePublicKey().Encode(pub, 0);
        return pub;
    }

    public static byte[] Seal(byte[] message, byte[] nonce, byte[] theirPublicKey, byte[] mySecretKey) =>
        SecretBoxSeal(message, nonce, SharedKey(theirPublicKey, mySecretKey));

    /// <summary>The message, or null if it was not made with these keys or was changed on the way.</summary>
    public static byte[]? Open(byte[] boxed, byte[] nonce, byte[] theirPublicKey, byte[] mySecretKey) =>
        SecretBoxOpen(boxed, nonce, SharedKey(theirPublicKey, mySecretKey));

    /// <summary>crypto_box_beforenm: HSalsa20 of the X25519 shared secret with a zero nonce.</summary>
    public static byte[] SharedKey(byte[] theirPublicKey, byte[] mySecretKey)
    {
        if (theirPublicKey.Length != KeyBytes || mySecretKey.Length != KeyBytes) throw new CryptographicException("Bad key length");
        var shared = new byte[KeyBytes];
        var agreement = new X25519Agreement();
        agreement.Init(new X25519PrivateKeyParameters(mySecretKey));
        agreement.CalculateAgreement(new X25519PublicKeyParameters(theirPublicKey), shared, 0);
        return HSalsa20(shared, new byte[16]);
    }

    public static byte[] SecretBoxSeal(byte[] message, byte[] nonce, byte[] key)
    {
        var (stream, polyKey) = Start(nonce, key);
        var output = new byte[MacBytes + message.Length];
        stream.ProcessBytes(message, 0, message.Length, output, MacBytes);
        Tag(polyKey, output.AsSpan(MacBytes)).CopyTo(output, 0);
        return output;
    }

    public static byte[]? SecretBoxOpen(byte[] boxed, byte[] nonce, byte[] key)
    {
        if (boxed.Length < MacBytes) return null;
        var (stream, polyKey) = Start(nonce, key);
        var expected = Tag(polyKey, boxed.AsSpan(MacBytes));
        if (!CryptographicOperations.FixedTimeEquals(expected, boxed.AsSpan(0, MacBytes))) return null;
        var message = new byte[boxed.Length - MacBytes];
        stream.ProcessBytes(boxed, MacBytes, message.Length, message, 0);
        return message;
    }

    /// <summary>The XSalsa20 stream: its first 32 bytes are the one-time Poly1305 key, the rest encrypts.</summary>
    private static (XSalsa20Engine Stream, byte[] PolyKey) Start(byte[] nonce, byte[] key)
    {
        if (nonce.Length != NonceBytes || key.Length != KeyBytes) throw new CryptographicException("Bad nonce or key length");
        var stream = new XSalsa20Engine();
        stream.Init(true, new ParametersWithIV(new KeyParameter(key), nonce));
        var polyKey = new byte[32];
        stream.ProcessBytes(new byte[32], 0, 32, polyKey, 0);
        return (stream, polyKey);
    }

    private static byte[] Tag(byte[] polyKey, ReadOnlySpan<byte> ciphertext)
    {
        var mac = new Poly1305();
        mac.Init(new KeyParameter(polyKey));
        mac.BlockUpdate(ciphertext);
        var tag = new byte[MacBytes];
        mac.DoFinal(tag, 0);
        return tag;
    }

    /// <summary>HSalsa20: 20 Salsa20 rounds on key, constants and a 16-byte input, without the final addition.</summary>
    internal static byte[] HSalsa20(byte[] key, byte[] input)
    {
        Span<uint> x = stackalloc uint[16];
        x[0] = 0x61707865; x[5] = 0x3320646e; x[10] = 0x79622d32; x[15] = 0x6b206574;
        for (var i = 0; i < 4; i++)
        {
            x[1 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(i * 4));
            x[11 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key.AsSpan(16 + i * 4));
            x[6 + i] = BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(i * 4));
        }
        static uint R(uint v, int c) => (v << c) | (v >> (32 - c));
        for (var round = 0; round < 20; round += 2)
        {
            x[4] ^= R(x[0] + x[12], 7); x[8] ^= R(x[4] + x[0], 9); x[12] ^= R(x[8] + x[4], 13); x[0] ^= R(x[12] + x[8], 18);
            x[9] ^= R(x[5] + x[1], 7); x[13] ^= R(x[9] + x[5], 9); x[1] ^= R(x[13] + x[9], 13); x[5] ^= R(x[1] + x[13], 18);
            x[14] ^= R(x[10] + x[6], 7); x[2] ^= R(x[14] + x[10], 9); x[6] ^= R(x[2] + x[14], 13); x[10] ^= R(x[6] + x[2], 18);
            x[3] ^= R(x[15] + x[11], 7); x[7] ^= R(x[3] + x[15], 9); x[11] ^= R(x[7] + x[3], 13); x[15] ^= R(x[11] + x[7], 18);
            x[1] ^= R(x[0] + x[3], 7); x[2] ^= R(x[1] + x[0], 9); x[3] ^= R(x[2] + x[1], 13); x[0] ^= R(x[3] + x[2], 18);
            x[6] ^= R(x[5] + x[4], 7); x[7] ^= R(x[6] + x[5], 9); x[4] ^= R(x[7] + x[6], 13); x[5] ^= R(x[4] + x[7], 18);
            x[11] ^= R(x[10] + x[9], 7); x[8] ^= R(x[11] + x[10], 9); x[9] ^= R(x[8] + x[11], 13); x[10] ^= R(x[9] + x[8], 18);
            x[12] ^= R(x[15] + x[14], 7); x[13] ^= R(x[12] + x[15], 9); x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
        }
        var output = new byte[32];
        int[] pick = [0, 5, 10, 15, 6, 7, 8, 9];
        for (var i = 0; i < 8; i++) BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(i * 4), x[pick[i]]);
        return output;
    }

    /// <summary>sodium_increment: the nonce as a little-endian number, plus one.</summary>
    public static byte[] Increment(byte[] nonce)
    {
        var n = (byte[])nonce.Clone();
        for (var i = 0; i < n.Length; i++)
            if (++n[i] != 0) break;
        return n;
    }
}
