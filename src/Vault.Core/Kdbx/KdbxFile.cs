// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using Vault.Core.IO;

namespace Vault.Core.Kdbx;

/// <summary>The key is wrong: the file cannot be opened with it.</summary>
public sealed class InvalidKeyException() : Exception("Wrong password or key file");

/// <summary>An attachment, stored once and referred to by position from the entries.</summary>
public sealed record KdbxBinary(byte[] Data, bool Protected);

/// <summary>
/// A KeePass 2 file, KDBX 3.1 or 4.x (KeePass, KeePassXC, KeePassDX, Strongbox): reading and writing.
///
/// The XML is kept whole, with the protected values in clear, so that everything another program
/// wrote, even what this one does not know, is written back unchanged. A 3.1 file is turned into the
/// 4.x form when read (times as base64 seconds, attachments in <see cref="Binaries"/>) and back when
/// written, so that the rest of the program deals with one form only.
/// </summary>
public sealed class KdbxFile
{
    private const uint Signature1 = 0x9AA2D903, Signature2 = 0xB54BFB67;
    private const int BlockSize = 1 << 20;

    /// <summary>
    /// The most an archive may hold once decrypted and uncompressed: far beyond any real one, and still bearable
    /// in memory. Counted on the bytes really read, so a small file made to grow without end stops here.
    /// </summary>
    public const long MaxContentBytes = 1L << 30;
    private const string What = "The archive";
    private long _max = MaxContentBytes;

    public ushort MajorVersion { get; set; } = 4;
    public ushort MinorVersion { get; set; }
    public byte[] Cipher { get; set; } = Ciphers.Aes256;
    public bool Compressed { get; set; } = true;
    public VariantDictionary KdfParameters { get; set; } = Kdf.NewArgon2id();
    /// <summary>Public custom data of a 4.x header, kept as read.</summary>
    public byte[]? PublicCustomData { get; set; }
    public XDocument Xml { get; set; } = new();
    public List<KdbxBinary> Binaries { get; } = [];

    public static byte[] CipherAes256 => Ciphers.Aes256;
    public static byte[] CipherChaCha20 => Ciphers.ChaCha20;
    public static byte[] CipherTwofish => Ciphers.Twofish;

    // ================================================================ reading

    public static KdbxFile Read(Stream input, CompositeKey key, long maxContentBytes = MaxContentBytes)
    {
        var reader = new BinaryReader(input);
        uint s1 = reader.ReadUInt32(), s2 = reader.ReadUInt32();
        if (s1 != Signature1 || s2 != Signature2)
            throw new InvalidDataException(s1 == Signature1 && s2 == 0xB54BFB65 ? "KeePass 1 files (.kdb) are not supported: open it in KeePass 2 and save it as .kdbx" : "This is not a KeePass file");
        var minor = reader.ReadUInt16();
        var major = reader.ReadUInt16();
        var file = new KdbxFile { MajorVersion = major, MinorVersion = minor, _max = maxContentBytes };
        try
        {
            return major switch
            {
                4 => file.Read4(reader, key),
                3 => file.Read3(reader, key),
                _ => throw new NotSupportedException($"KDBX {major}.{minor} files are not supported"),
            };
        }
        // Damage the checks above could not catch (a 3.1 header is verified only after decryption):
        // the same answer as any other damage, never a crash.
        catch (Exception e) when (e is XmlException or FormatException or ArgumentException or OverflowException
                                   or IndexOutOfRangeException or InvalidOperationException)
        {
            throw new InvalidDataException("The file is damaged", e);
        }
    }

    private static void WritePrefix(Stream s, ushort major, ushort minor)
    {
        Span<byte> p = stackalloc byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(p, Signature1);
        BinaryPrimitives.WriteUInt32LittleEndian(p[4..], Signature2);
        BinaryPrimitives.WriteUInt16LittleEndian(p[8..], minor);
        BinaryPrimitives.WriteUInt16LittleEndian(p[10..], major);
        s.Write(p);
    }

    private KdbxFile Read4(BinaryReader reader, CompositeKey key)
    {
        using var headerCopy = new MemoryStream();
        WritePrefix(headerCopy, 4, MinorVersion);
        byte[]? masterSeed = null, iv = null;
        var hw = new BinaryWriter(headerCopy);
        while (true)
        {
            var id = reader.ReadByte();
            var size = reader.ReadInt32();
            if (size is < 0 or > 1 << 20) throw new InvalidDataException("Header field too large");
            var data = ReadExactly(reader, size);
            hw.Write(id); hw.Write(size); hw.Write(data);
            if (id == 0) break;
            switch (id)
            {
                case 2: Cipher = data; break;
                case 3: Compressed = BinaryPrimitives.ReadUInt32LittleEndian(data) == 1; break;
                case 4: masterSeed = data; break;
                case 7: iv = data; break;
                case 11: KdfParameters = VariantDictionary.Read(data); break;
                case 12: PublicCustomData = data; break;
                default: throw new InvalidDataException($"Unknown header field {id}");
            }
        }
        hw.Flush();
        if (masterSeed is not { Length: 32 } || iv is null) throw new InvalidDataException("Header incomplete");
        var header = headerCopy.ToArray();

        var storedHash = ReadExactly(reader, 32);
        if (!CryptographicOperations.FixedTimeEquals(storedHash, SHA256.HashData(header)))
            throw new InvalidDataException("The file is damaged: its header does not match its checksum");
        var storedHmac = ReadExactly(reader, 32);

        var transformed = Kdf.Transform(KdfParameters, key.Raw());
        var hmacKey = SHA512.HashData([.. masterSeed, .. transformed, 1]);
        if (!CryptographicOperations.FixedTimeEquals(storedHmac, HMACSHA256.HashData(BlockKey(ulong.MaxValue, hmacKey), header)))
            throw new InvalidKeyException();

        // Blocks: each one authenticated, so a damaged or altered file is refused before decryption.
        using var payload = new MemoryStream();
        for (ulong index = 0; ; index++)
        {
            var mac = ReadExactly(reader, 32);
            var size = reader.ReadInt32();
            if (size < 0) throw new InvalidDataException("Negative block size");
            if (payload.Length + size > _max) throw LimitedReadStream.TooLarge(What, _max);
            var data = ReadExactly(reader, size);
            if (!CryptographicOperations.FixedTimeEquals(mac, BlockMac(index, hmacKey, data)))
                throw new InvalidDataException("The file is damaged or was altered");
            if (size == 0) break;
            payload.Write(data);
        }

        byte[] plain;
        try { plain = Ciphers.Decrypt(Cipher, SHA256.HashData([.. masterSeed, .. transformed]), iv, payload.ToArray()); }
        catch (InvalidKeyException) { throw new InvalidDataException("The file is damaged: decryption failed"); }
        var inner = new MemoryStream(Decompress(plain));
        var ir = new BinaryReader(inner);

        uint streamId = 0;
        byte[]? streamKey = null;
        while (true)
        {
            var id = ir.ReadByte();
            var size = ir.ReadInt32();
            if (size < 0) throw new InvalidDataException("Negative inner header size");
            var data = ReadExactly(ir, size);
            if (id == 0) break;
            switch (id)
            {
                case 1: streamId = BinaryPrimitives.ReadUInt32LittleEndian(data); break;
                case 2: streamKey = data; break;
                case 3: Binaries.Add(new KdbxBinary(data[1..], (data[0] & 1) != 0)); break;
            }
        }
        if (streamKey is null) throw new InvalidDataException("Inner stream key missing");
        LoadXml(inner, Ciphers.InnerStream(streamId, streamKey));
        return this;
    }

    private KdbxFile Read3(BinaryReader reader, CompositeKey key)
    {
        using var headerCopy = new MemoryStream();
        WritePrefix(headerCopy, 3, MinorVersion);
        var hw = new BinaryWriter(headerCopy);
        byte[]? masterSeed = null, iv = null, transformSeed = null, streamKey = null, startBytes = null;
        ulong rounds = 0;
        uint streamId = 0;
        while (true)
        {
            var id = reader.ReadByte();
            var size = reader.ReadUInt16();
            var data = ReadExactly(reader, size);
            hw.Write(id); hw.Write(size); hw.Write(data);
            if (id == 0) break;
            switch (id)
            {
                case 2: Cipher = data; break;
                case 3: Compressed = BinaryPrimitives.ReadUInt32LittleEndian(data) == 1; break;
                case 4: masterSeed = data; break;
                case 5: transformSeed = data; break;
                case 6: rounds = BinaryPrimitives.ReadUInt64LittleEndian(data); break;
                case 7: iv = data; break;
                case 8: streamKey = data; break;
                case 9: startBytes = data; break;
                case 10: streamId = BinaryPrimitives.ReadUInt32LittleEndian(data); break;
                case 1: break; // comment
                default: throw new InvalidDataException($"Unknown header field {id}");
            }
        }
        hw.Flush();
        if (masterSeed is null || iv is null || transformSeed is null || streamKey is null || startBytes is not { Length: 32 })
            throw new InvalidDataException("Header incomplete");
        var header = headerCopy.ToArray();

        var kdf = new VariantDictionary();
        kdf.SetBytes("$UUID", Kdf.AesKdf);
        kdf.SetUInt64("R", rounds);
        kdf.SetBytes("S", transformSeed);
        KdfParameters = kdf;
        var transformed = Kdf.Transform(kdf, key.Raw());

        var encrypted = ReadToEnd(reader.BaseStream, _max);
        var plain = Ciphers.Decrypt(Cipher, SHA256.HashData([.. masterSeed, .. transformed]), iv, encrypted);
        if (plain.Length < 32 || !CryptographicOperations.FixedTimeEquals(plain.AsSpan(0, 32), startBytes))
            throw new InvalidKeyException();

        // Hashed blocks: index, SHA-256, size, data; an empty block closes.
        using var payload = new MemoryStream();
        var br = new BinaryReader(new MemoryStream(plain, 32, plain.Length - 32));
        for (uint expected = 0; ; expected++)
        {
            var index = br.ReadUInt32();
            var hash = ReadExactly(br, 32);
            var size = br.ReadInt32();
            if (index != expected || size < 0) throw new InvalidDataException("The file is damaged");
            if (size == 0) break;
            if (payload.Length + size > _max) throw LimitedReadStream.TooLarge(What, _max);
            var data = ReadExactly(br, size);
            if (!CryptographicOperations.FixedTimeEquals(hash, SHA256.HashData(data))) throw new InvalidDataException("The file is damaged or was altered");
            payload.Write(data);
        }

        LoadXml(new MemoryStream(Decompress(payload.ToArray())), Ciphers.InnerStream(streamId, streamKey));
        var stored = Xml.Root?.Element("Meta")?.Element("HeaderHash")?.Value;
        if (!string.IsNullOrEmpty(stored) && !Convert.FromBase64String(stored).AsSpan().SequenceEqual(SHA256.HashData(header)))
            throw new InvalidDataException("The file is damaged: its header does not match the hash in its contents");
        From3();
        return this;
    }

    private void LoadXml(Stream s, Ciphers.IInnerStream stream)
    {
        using (var xr = XmlReader.Create(s, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
            Xml = XDocument.Load(xr);
        if (Xml.Root?.Name != "KeePassFile") throw new InvalidDataException("Unexpected contents");
        foreach (var value in ProtectedValues(Xml))
            value.Value = Encoding.UTF8.GetString(stream.Transform(Convert.FromBase64String(value.Value)));
    }

    private byte[] Decompress(byte[] data)
    {
        if (!Compressed) return data;
        return Gunzip(data, _max);
    }

    private static byte[] Gunzip(byte[] data, long max)
    {
        using var gz = new LimitedReadStream(new GZipStream(new MemoryStream(data), CompressionMode.Decompress), max, What);
        using var o = new MemoryStream();
        gz.CopyTo(o);
        return o.ToArray();
    }

    // ================================================================ 3.1 <-> 4.x forms

    /// <summary>Elements that hold a date and time.</summary>
    private static readonly HashSet<string> TimeElements =
    [
        "CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged", "DeletionTime",
        "DatabaseNameChanged", "DatabaseDescriptionChanged", "DefaultUserNameChanged", "MasterKeyChanged",
        "RecycleBinChanged", "EntryTemplatesGroupChanged", "SettingsChanged",
    ];

    private static readonly DateTime Epoch = new(1, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>A time in the 4.x form: seconds since year 1, as base64 of a little-endian 64-bit integer.</summary>
    public static string FormatTime(DateTime time)
    {
        var seconds = (long)(time.ToUniversalTime() - Epoch).TotalSeconds;
        var b = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(b, seconds);
        return Convert.ToBase64String(b);
    }

    /// <summary>Reads a time in either form: base64 seconds (4.x) or ISO 8601 (3.1).</summary>
    public static DateTime ParseTime(string value)
    {
        if (value.Contains('-') && DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var iso))
            return DateTime.SpecifyKind(iso, DateTimeKind.Utc);
        var bytes = Convert.FromBase64String(value);
        return Epoch.AddSeconds(BinaryPrimitives.ReadInt64LittleEndian(bytes));
    }

    private void From3()
    {
        foreach (var e in Xml.Descendants().Where(e => TimeElements.Contains(e.Name.LocalName) && !e.HasElements).ToList())
            if (e.Value.Length > 0) e.Value = FormatTime(ParseTime(e.Value));
        var meta = Xml.Root!.Element("Meta");
        meta?.Element("HeaderHash")?.Remove();
        var pool = meta?.Element("Binaries");
        if (pool is null) return;
        var map = new Dictionary<string, int>();
        // The attachments together, once uncompressed, within the same limit as the archive.
        var left = _max;
        foreach (var b in pool.Elements("Binary"))
        {
            var data = b.Value.Length == 0 ? [] : Convert.FromBase64String(b.Value);
            if (string.Equals((string?)b.Attribute("Compressed"), "True", StringComparison.OrdinalIgnoreCase))
            {
                try { data = Gunzip(data, left); }
                catch (InvalidDataException e) when (LimitedReadStream.IsTooLarge(e)) { throw LimitedReadStream.TooLarge(What, _max); }
            }
            left -= data.Length;
            if (left < 0) throw LimitedReadStream.TooLarge(What, _max);
            map[(string?)b.Attribute("ID") ?? ""] = Binaries.Count;
            Binaries.Add(new KdbxBinary(data, Protected: false));
        }
        pool.Remove();
        foreach (var r in Xml.Descendants("Binary").Select(b => b.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
            if (map.TryGetValue(r.Value, out var index)) r.Value = index.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>The XML as a 3.1 file holds it: ISO times, attachments in the Meta, the header hash.</summary>
    private XDocument To3(byte[] header)
    {
        var xml = new XDocument(Xml);
        foreach (var e in xml.Descendants().Where(e => TimeElements.Contains(e.Name.LocalName) && !e.HasElements).ToList())
            if (e.Value.Length > 0) e.Value = ParseTime(e.Value).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        var meta = xml.Root!.Element("Meta") ?? throw new InvalidDataException("Meta missing");
        meta.Element("HeaderHash")?.Remove();
        var hash = new XElement("HeaderHash", Convert.ToBase64String(SHA256.HashData(header)));
        if (meta.Element("Generator") is { } gen) gen.AddAfterSelf(hash); else meta.AddFirst(hash);
        meta.Element("Binaries")?.Remove();
        if (Binaries.Count > 0)
        {
            var pool = new XElement("Binaries");
            for (var i = 0; i < Binaries.Count; i++)
            {
                using var o = new MemoryStream();
                using (var gz = new GZipStream(o, CompressionLevel.Optimal, leaveOpen: true)) gz.Write(Binaries[i].Data);
                pool.Add(new XElement("Binary", new XAttribute("ID", i), new XAttribute("Compressed", "True"), Convert.ToBase64String(o.ToArray())));
            }
            var after = meta.Element("CustomIcons") ?? meta.Element("LastTopVisibleGroup") ?? meta.Element("LastSelectedGroup");
            if (after is not null) after.AddAfterSelf(pool); else meta.Add(pool);
        }
        return xml;
    }

    // ================================================================ writing

    /// <summary>
    /// Writes the file. A 3.1 file stays 3.1 when it can: with a key derivation other than AES-KDF or a
    /// ChaCha20 cipher it becomes 4.0, as KeePass does.
    /// </summary>
    public void Write(Stream output, CompositeKey key)
    {
        var aesKdf = KdfParameters.GetBytes("$UUID") is { } u && u.AsSpan().SequenceEqual(Kdf.AesKdf);
        if (MajorVersion == 3 && (!aesKdf || Cipher.AsSpan().SequenceEqual(Ciphers.ChaCha20)))
        {
            MajorVersion = 4;
            MinorVersion = 0;
        }
        if (MajorVersion == 3) Write3(output, key); else Write4(output, key);
    }

    private void Write4(Stream output, CompositeKey key)
    {
        var masterSeed = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(Ciphers.IvLength(Cipher));
        Kdf.Reseed(KdfParameters);

        using var headerStream = new MemoryStream();
        WritePrefix(headerStream, 4, MinorVersion);
        var w = new BinaryWriter(headerStream);
        void Field(byte id, byte[] data) { w.Write(id); w.Write(data.Length); w.Write(data); }
        Field(2, Cipher);
        Field(3, BitConverter.GetBytes(Compressed ? 1u : 0u));
        Field(4, masterSeed);
        Field(7, iv);
        Field(11, KdfParameters.Write());
        if (PublicCustomData is not null) Field(12, PublicCustomData);
        Field(0, "\r\n\r\n"u8.ToArray());
        w.Flush();
        var header = headerStream.ToArray();

        var transformed = Kdf.Transform(KdfParameters, key.Raw());
        var hmacKey = SHA512.HashData([.. masterSeed, .. transformed, 1]);

        using var inner = new MemoryStream();
        var iw = new BinaryWriter(inner);
        var streamKey = RandomNumberGenerator.GetBytes(64);
        iw.Write((byte)1); iw.Write(4); iw.Write(Ciphers.InnerChaCha20);
        iw.Write((byte)2); iw.Write(64); iw.Write(streamKey);
        foreach (var b in Binaries) { iw.Write((byte)3); iw.Write(b.Data.Length + 1); iw.Write((byte)(b.Protected ? 1 : 0)); iw.Write(b.Data); }
        iw.Write((byte)0); iw.Write(0);
        iw.Flush();
        SaveXml(inner, new XDocument(Xml), Ciphers.InnerStream(Ciphers.InnerChaCha20, streamKey));

        var encrypted = Ciphers.Encrypt(Cipher, SHA256.HashData([.. masterSeed, .. transformed]), iv, Compress(inner.ToArray()));

        var o = new BinaryWriter(output);
        o.Write(header);
        o.Write(SHA256.HashData(header));
        o.Write(HMACSHA256.HashData(BlockKey(ulong.MaxValue, hmacKey), header));
        // Blocks of 1 MiB at most, then an empty one that closes the file.
        ulong index = 0;
        for (var pos = 0; ; index++)
        {
            var size = Math.Min(BlockSize, encrypted.Length - pos);
            var data = encrypted.AsSpan(pos, size).ToArray();
            o.Write(BlockMac(index, hmacKey, data));
            o.Write(size);
            o.Write(data);
            pos += size;
            if (size == 0) break;
        }
        o.Flush();
    }

    private void Write3(Stream output, CompositeKey key)
    {
        var masterSeed = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(16);
        var streamKey = RandomNumberGenerator.GetBytes(32);
        var startBytes = RandomNumberGenerator.GetBytes(32);
        Kdf.Reseed(KdfParameters);
        var rounds = KdfParameters.GetUInt64("R") ?? 600_000;
        var seed = KdfParameters.GetBytes("S")!;

        using var headerStream = new MemoryStream();
        WritePrefix(headerStream, 3, MinorVersion);
        var w = new BinaryWriter(headerStream);
        void Field(byte id, byte[] data) { w.Write(id); w.Write((ushort)data.Length); w.Write(data); }
        Field(2, Cipher);
        Field(3, BitConverter.GetBytes(Compressed ? 1u : 0u));
        Field(4, masterSeed);
        Field(5, seed);
        Field(6, BitConverter.GetBytes(rounds));
        Field(7, iv);
        Field(8, streamKey);
        Field(9, startBytes);
        Field(10, BitConverter.GetBytes(Ciphers.InnerSalsa20));
        Field(0, "\r\n\r\n"u8.ToArray());
        w.Flush();
        var header = headerStream.ToArray();

        using var xmlStream = new MemoryStream();
        SaveXml(xmlStream, To3(header), Ciphers.InnerStream(Ciphers.InnerSalsa20, streamKey));
        var content = Compress(xmlStream.ToArray());

        using var blocks = new MemoryStream();
        var bw = new BinaryWriter(blocks);
        bw.Write(startBytes);
        uint index = 0;
        for (var pos = 0; pos < content.Length; pos += BlockSize, index++)
        {
            var data = content.AsSpan(pos, Math.Min(BlockSize, content.Length - pos)).ToArray();
            bw.Write(index); bw.Write(SHA256.HashData(data)); bw.Write(data.Length); bw.Write(data);
        }
        bw.Write(index); bw.Write(new byte[32]); bw.Write(0);
        bw.Flush();

        var transformed = Kdf.Transform(KdfParameters, key.Raw());
        var encrypted = Ciphers.Encrypt(Cipher, SHA256.HashData([.. masterSeed, .. transformed]), iv, blocks.ToArray());
        output.Write(header);
        output.Write(encrypted);
        output.Flush();
    }

    private static void SaveXml(Stream s, XDocument xml, Ciphers.IInnerStream stream)
    {
        foreach (var value in ProtectedValues(xml))
            value.Value = Convert.ToBase64String(stream.Transform(Encoding.UTF8.GetBytes(value.Value)));
        using var xw = XmlWriter.Create(s, new XmlWriterSettings { Encoding = new UTF8Encoding(false), Indent = true, IndentChars = "\t" });
        xml.Save(xw);
    }

    private byte[] Compress(byte[] data)
    {
        if (!Compressed) return data;
        using var o = new MemoryStream();
        using (var gz = new GZipStream(o, CompressionLevel.Optimal, leaveOpen: true)) gz.Write(data);
        return o.ToArray();
    }

    // ================================================================ helpers

    /// <summary>The values marked Protected="True", in document order: the order of the inner stream.</summary>
    private static List<XElement> ProtectedValues(XDocument xml) =>
        xml.Descendants("Value").Where(v => string.Equals((string?)v.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)).ToList();

    private static byte[] BlockKey(ulong index, byte[] hmacKey)
    {
        var b = new byte[8 + 64];
        BinaryPrimitives.WriteUInt64LittleEndian(b, index);
        hmacKey.CopyTo(b, 8);
        return SHA512.HashData(b);
    }

    private static byte[] BlockMac(ulong index, byte[] hmacKey, byte[] data)
    {
        var signed = new byte[12 + data.Length];
        BinaryPrimitives.WriteUInt64LittleEndian(signed, index);
        BinaryPrimitives.WriteInt32LittleEndian(signed.AsSpan(8), data.Length);
        data.CopyTo(signed, 12);
        return HMACSHA256.HashData(BlockKey(index, hmacKey), signed);
    }

    private static byte[] ReadExactly(BinaryReader r, int count)
    {
        // A size the file does not have is refused before anything is set aside for it.
        var s = r.BaseStream;
        if (s.CanSeek && count > s.Length - s.Position) throw new InvalidDataException("The file is truncated");
        if (s.CanSeek || count <= BlockSize)
        {
            var b = r.ReadBytes(count);
            return b.Length == count ? b : throw new InvalidDataException("The file is truncated");
        }
        // A stream of unknown length: read in steps, so memory grows only with what really arrives.
        using var m = new MemoryStream();
        var step = new byte[BlockSize];
        while (m.Length < count)
        {
            var n = r.Read(step, 0, (int)Math.Min(step.Length, count - m.Length));
            if (n == 0) throw new InvalidDataException("The file is truncated");
            m.Write(step, 0, n);
        }
        return m.ToArray();
    }

    private static byte[] ReadToEnd(Stream s, long max)
    {
        using var limited = new LimitedReadStream(s, max, What, leaveOpen: true);
        using var m = new MemoryStream();
        limited.CopyTo(m);
        return m.ToArray();
    }
}
