// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using Konscious.Security.Cryptography;

namespace Vault.Core.Kdbx;

/// <summary>
/// Key derivation of KDBX 4: slow on purpose, so that guessing the master password of a stolen file
/// costs a lot. Argon2id for new files; Argon2d and AES-KDF are read for compatibility.
/// </summary>
public static class Kdf
{
    public static readonly byte[] AesKdf = Convert.FromHexString("C9D9F39A628A4460BF740D08C18A4FEA");
    public static readonly byte[] Argon2d = Convert.FromHexString("EF636DDF8C29444B91F7A9A403E30A0C");
    public static readonly byte[] Argon2id = Convert.FromHexString("9E298B1956DB4773B23DFC3EC6F0A1E6");

    /// <summary>Limits on what a file may ask for, so that a crafted file cannot exhaust the computer.</summary>
    public const ulong MaxArgon2Memory = 4UL << 30;
    public const ulong MaxArgon2Iterations = 1_000_000;
    public const ulong MaxAesRounds = 2_000_000_000;

    /// <summary>Parameters for a new file: Argon2id, 64 MiB, 2 lanes, with the given number of passes.</summary>
    public static VariantDictionary NewArgon2id(ulong iterations = 10, ulong memory = 64UL << 20, uint parallelism = 2)
    {
        var p = new VariantDictionary();
        p.SetBytes("$UUID", Argon2id);
        p.SetBytes("S", RandomNumberGenerator.GetBytes(32));
        p.SetUInt32("P", parallelism);
        p.SetUInt64("M", memory);
        p.SetUInt64("I", iterations);
        p.SetUInt32("V", 0x13);
        return p;
    }

    /// <summary>A new salt (or seed) for each save, as KeePass does.</summary>
    public static void Reseed(VariantDictionary p) => p.SetBytes("S", RandomNumberGenerator.GetBytes(32));

    public static byte[] Transform(VariantDictionary p, byte[] compositeKey)
    {
        var uuid = p.GetBytes("$UUID") ?? throw new InvalidDataException("Key derivation not specified");
        var salt = p.GetBytes("S") ?? throw new InvalidDataException("Key derivation salt missing");
        if (uuid.AsSpan().SequenceEqual(AesKdf))
        {
            var rounds = p.GetUInt64("R") ?? throw new InvalidDataException("AES-KDF rounds missing");
            if (rounds > MaxAesRounds) throw new InvalidDataException("AES-KDF rounds too many");
            // The seed is the AES-256 key: any other length is a damaged file, not a crash in AES.
            if (salt.Length != 32) throw new InvalidDataException("AES-KDF seed must be 32 bytes");
            return AesTransform(compositeKey, salt, rounds);
        }
        var isId = uuid.AsSpan().SequenceEqual(Argon2id);
        if (!isId && !uuid.AsSpan().SequenceEqual(Argon2d)) throw new NotSupportedException("Unknown key derivation function");
        var memory = p.GetUInt64("M") ?? throw new InvalidDataException("Argon2 memory missing");
        var iterations = p.GetUInt64("I") ?? throw new InvalidDataException("Argon2 iterations missing");
        var parallelism = p.GetUInt32("P") ?? throw new InvalidDataException("Argon2 parallelism missing");
        var version = p.GetUInt32("V") ?? 0x13;
        if (version != 0x13) throw new NotSupportedException($"Argon2 version {version:X} not supported");
        // Argon2 needs at least 8 KiB per lane (RFC 9106).
        if (memory > MaxArgon2Memory || memory < 8 * 1024UL * Math.Max(parallelism, 1) || iterations is 0 or > MaxArgon2Iterations || parallelism is 0 or > 64)
            throw new InvalidDataException("Argon2 parameters out of range");
        Argon2 a = isId ? new Argon2id(compositeKey) : new Argon2d(compositeKey);
        a.Salt = salt;
        a.DegreeOfParallelism = (int)parallelism;
        a.MemorySize = (int)(memory / 1024);
        a.Iterations = (int)iterations;
        if (p.GetBytes("K") is { Length: > 0 } secret) a.KnownSecret = secret;
        if (p.GetBytes("A") is { Length: > 0 } ad) a.AssociatedData = ad;
        return a.GetBytes(32);
    }

    private static byte[] AesTransform(byte[] key, byte[] seed, ulong rounds)
    {
        using var aes = Aes.Create();
        aes.Key = seed;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var enc = aes.CreateEncryptor();
        var block = (byte[])key.Clone();
        for (ulong i = 0; i < rounds; i++) enc.TransformBlock(block, 0, 32, block, 0);
        return SHA256.HashData(block);
    }
}
