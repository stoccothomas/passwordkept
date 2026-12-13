// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace Vault.Core.Kdbx;

/// <summary>The ciphers a KDBX file can use for its contents, and the streams for its protected fields.</summary>
public static class Ciphers
{
    public static readonly byte[] Aes256 = Convert.FromHexString("31C1F2E6BF714350BE5805216AFC5AFF");
    public static readonly byte[] ChaCha20 = Convert.FromHexString("D6038A2B8B6F4CB5A524339A31DBB59A");
    public static readonly byte[] Twofish = Convert.FromHexString("AD68F29F576F4BB9A36AD47AF965346C");

    public static int IvLength(byte[] cipher) => cipher.AsSpan().SequenceEqual(ChaCha20) ? 12 : 16;

    public static byte[] Decrypt(byte[] cipher, byte[] key, byte[] iv, byte[] data)
    {
        if (cipher.AsSpan().SequenceEqual(ChaCha20)) return new ChaCha20(key, iv).Transform(data);
        try
        {
            if (cipher.AsSpan().SequenceEqual(Aes256))
            {
                using var aes = Aes.Create();
                aes.Key = key;
                return aes.DecryptCbc(data, iv, PaddingMode.PKCS7);
            }
            if (cipher.AsSpan().SequenceEqual(Twofish)) return TwofishCbc(false, key, iv, data);
        }
        catch (Exception e) when (e is CryptographicException or Org.BouncyCastle.Crypto.InvalidCipherTextException)
        {
            throw new InvalidKeyException();
        }
        throw new NotSupportedException("Unknown cipher");
    }

    public static byte[] Encrypt(byte[] cipher, byte[] key, byte[] iv, byte[] data)
    {
        if (cipher.AsSpan().SequenceEqual(ChaCha20)) return new ChaCha20(key, iv).Transform(data);
        if (cipher.AsSpan().SequenceEqual(Twofish)) return TwofishCbc(true, key, iv, data);
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCbc(data, iv, PaddingMode.PKCS7);
    }

    private static byte[] TwofishCbc(bool encrypt, byte[] key, byte[] iv, byte[] data)
    {
        var c = new PaddedBufferedBlockCipher(new CbcBlockCipher(new TwofishEngine()), new Pkcs7Padding());
        c.Init(encrypt, new ParametersWithIV(new KeyParameter(key), iv));
        return c.DoFinal(data);
    }

    /// <summary>The stream that hides the protected fields (passwords) inside the XML.</summary>
    public interface IInnerStream { byte[] Transform(byte[] data); }

    public const uint InnerSalsa20 = 2, InnerChaCha20 = 3;

    public static IInnerStream InnerStream(uint id, byte[] key) => id switch
    {
        InnerChaCha20 => new ChaChaInner(key),
        InnerSalsa20 => new SalsaInner(key),
        _ => throw new NotSupportedException($"Protection of the fields with stream {id} is not supported"),
    };

    private sealed class ChaChaInner : IInnerStream
    {
        private readonly ChaCha20 _c;
        public ChaChaInner(byte[] key) { var h = SHA512.HashData(key); _c = new ChaCha20(h.AsSpan(0, 32), h.AsSpan(32, 12)); }
        public byte[] Transform(byte[] data) => _c.Transform(data);
    }

    private sealed class SalsaInner : IInnerStream
    {
        private static readonly byte[] Nonce = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];
        private readonly Salsa20Engine _s = new();
        public SalsaInner(byte[] key) => _s.Init(true, new ParametersWithIV(new KeyParameter(SHA256.HashData(key)), Nonce));
        public byte[] Transform(byte[] data) { var o = new byte[data.Length]; _s.ProcessBytes(data, 0, data.Length, o, 0); return o; }
    }
}
