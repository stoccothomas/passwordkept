// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Numerics;

namespace Vault.Core.Kdbx;

/// <summary>
/// The ChaCha20 stream cipher of RFC 8439: 32-byte key, 12-byte nonce, 32-bit block counter from 0.
/// .NET only exposes it combined with Poly1305; KDBX 4 uses it alone, both for the file contents and
/// for the protected fields inside the XML.
/// </summary>
public sealed class ChaCha20
{
    private readonly uint[] _state = new uint[16];
    private readonly byte[] _block = new byte[64];
    private int _used = 64;

    public ChaCha20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter = 0)
    {
        if (key.Length != 32) throw new ArgumentException("ChaCha20 needs a 32-byte key", nameof(key));
        if (nonce.Length != 12) throw new ArgumentException("ChaCha20 needs a 12-byte nonce", nameof(nonce));
        _state[0] = 0x61707865; _state[1] = 0x3320646e; _state[2] = 0x79622d32; _state[3] = 0x6b206574;
        for (var i = 0; i < 8; i++) _state[4 + i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
        _state[12] = counter;
        for (var i = 0; i < 3; i++) _state[13 + i] = BinaryPrimitives.ReadUInt32LittleEndian(nonce[(i * 4)..]);
    }

    /// <summary>XORs the key stream into <paramref name="data"/>: encryption and decryption are the same.</summary>
    public void Transform(Span<byte> data)
    {
        for (var i = 0; i < data.Length; i++)
        {
            if (_used == 64) NextBlock();
            data[i] ^= _block[_used++];
        }
    }

    public byte[] Transform(ReadOnlySpan<byte> data)
    {
        var copy = data.ToArray();
        Transform(copy.AsSpan());
        return copy;
    }

    private void NextBlock()
    {
        Span<uint> x = stackalloc uint[16];
        _state.CopyTo(x);
        for (var i = 0; i < 10; i++)
        {
            Quarter(x, 0, 4, 8, 12); Quarter(x, 1, 5, 9, 13); Quarter(x, 2, 6, 10, 14); Quarter(x, 3, 7, 11, 15);
            Quarter(x, 0, 5, 10, 15); Quarter(x, 1, 6, 11, 12); Quarter(x, 2, 7, 8, 13); Quarter(x, 3, 4, 9, 14);
        }
        for (var i = 0; i < 16; i++) BinaryPrimitives.WriteUInt32LittleEndian(_block.AsSpan(i * 4), x[i] + _state[i]);
        _state[12]++;
        if (_state[12] == 0) throw new InvalidOperationException("ChaCha20 counter overflow");
        _used = 0;
    }

    private static void Quarter(Span<uint> x, int a, int b, int c, int d)
    {
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = BitOperations.RotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = BitOperations.RotateLeft(x[b] ^ x[c], 7);
    }
}
