// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Text;

namespace Vault.Core.Kdbx;

/// <summary>
/// The typed key-value list of KDBX 4, used for the key derivation parameters and the public custom
/// data of the header. The order of the items is kept as read.
/// </summary>
public sealed class VariantDictionary
{
    private const ushort Version = 0x0100;

    public enum ValueType : byte
    {
        UInt32 = 0x04, UInt64 = 0x05, Bool = 0x08, Int32 = 0x0C, Int64 = 0x0D, String = 0x18, Bytes = 0x42,
    }

    private readonly List<(string Key, ValueType Type, byte[] Raw)> _items = [];

    public IEnumerable<string> Keys => _items.Select(i => i.Key);

    public bool Contains(string key) => _items.Any(i => i.Key == key);

    private byte[]? Raw(string key, ValueType type)
    {
        foreach (var i in _items)
            if (i.Key == key) return i.Type == type ? i.Raw : throw new InvalidDataException($"'{key}' has type {i.Type}, not {type}");
        return null;
    }

    private void Set(string key, ValueType type, byte[] raw)
    {
        var at = _items.FindIndex(i => i.Key == key);
        if (at >= 0) _items[at] = (key, type, raw); else _items.Add((key, type, raw));
    }

    public byte[]? GetBytes(string key) => Raw(key, ValueType.Bytes);
    public uint? GetUInt32(string key) => Raw(key, ValueType.UInt32) is { } r ? BinaryPrimitives.ReadUInt32LittleEndian(r) : null;
    public ulong? GetUInt64(string key) => Raw(key, ValueType.UInt64) is { } r ? BinaryPrimitives.ReadUInt64LittleEndian(r) : null;

    public void SetBytes(string key, byte[] value) => Set(key, ValueType.Bytes, value);
    public void SetUInt32(string key, uint value) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, value); Set(key, ValueType.UInt32, b); }
    public void SetUInt64(string key, ulong value) { var b = new byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(b, value); Set(key, ValueType.UInt64, b); }

    public static VariantDictionary Read(ReadOnlySpan<byte> data)
    {
        var d = new VariantDictionary();
        if (data.Length < 2) throw new InvalidDataException("Variant dictionary too short");
        var version = BinaryPrimitives.ReadUInt16LittleEndian(data);
        if ((version & 0xFF00) != (Version & 0xFF00)) throw new InvalidDataException($"Unsupported variant dictionary version {version:X4}");
        var pos = 2;
        while (true)
        {
            if (pos >= data.Length) throw new InvalidDataException("Variant dictionary not terminated");
            var type = data[pos++];
            if (type == 0) break;
            var keyLength = ReadLength(data, ref pos);
            var key = Encoding.UTF8.GetString(Slice(data, ref pos, keyLength));
            var valueLength = ReadLength(data, ref pos);
            var value = Slice(data, ref pos, valueLength).ToArray();
            d._items.Add((key, (ValueType)type, value));
        }
        return d;
    }

    public byte[] Write()
    {
        using var ms = new MemoryStream();
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(buf, Version); ms.Write(buf[..2]);
        foreach (var (key, type, raw) in _items)
        {
            ms.WriteByte((byte)type);
            var k = Encoding.UTF8.GetBytes(key);
            BinaryPrimitives.WriteInt32LittleEndian(buf, k.Length); ms.Write(buf); ms.Write(k);
            BinaryPrimitives.WriteInt32LittleEndian(buf, raw.Length); ms.Write(buf); ms.Write(raw);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static int ReadLength(ReadOnlySpan<byte> data, ref int pos)
    {
        var n = BinaryPrimitives.ReadInt32LittleEndian(Slice(data, ref pos, 4));
        return n >= 0 ? n : throw new InvalidDataException("Negative length in variant dictionary");
    }

    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> data, ref int pos, int length)
    {
        if (length > data.Length - pos) throw new InvalidDataException("Variant dictionary truncated");
        var s = data.Slice(pos, length);
        pos += length;
        return s;
    }
}
