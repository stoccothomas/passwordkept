using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Tests;

/// <summary>
/// Damaged files: whatever the damage, opening fails with one of the errors the program explains to
/// the user, never with an unexpected crash, and never opens with wrong contents.
/// </summary>
public class RobustnessTests
{
    private static readonly Type[] Expected =
        [typeof(InvalidDataException), typeof(InvalidKeyException), typeof(NotSupportedException), typeof(EndOfStreamException)];

    private static byte[] Sample(bool v3, bool chacha = false)
    {
        var db = VaultDatabase.Create("x", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 16));
        db.Root.AddEntry("uno", "u", "p ☃").Edit(e => e.AddAttachment("a", [1, 2, 3]));
        if (v3)
        {
            var kdf = new VariantDictionary();
            kdf.SetBytes("$UUID", Kdf.AesKdf); kdf.SetUInt64("R", 10); kdf.SetBytes("S", new byte[32]);
            db.File.KdfParameters = kdf;
            db.File.MajorVersion = 3; db.File.MinorVersion = 1;
        }
        if (chacha) db.File.Cipher = KdbxFile.CipherChaCha20;
        var ms = new MemoryStream();
        db.Save(ms);
        return ms.ToArray();
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void Damaged_files_fail_cleanly(bool v3, bool chacha)
    {
        var good = Sample(v3, chacha);
        var rng = new Random(v3 ? 31 : chacha ? 32 : 33);
        for (var i = 0; i < 400; i++)
        {
            var bad = (byte[])good.Clone();
            switch (i % 3)
            {
                case 0: bad[rng.Next(bad.Length)] ^= (byte)(1 << rng.Next(8)); break;               // one bit
                case 1: Array.Resize(ref bad, rng.Next(bad.Length)); break;                         // truncated
                default: for (var k = 0; k < 8; k++) bad[rng.Next(bad.Length)] = (byte)rng.Next(256); break;
            }
            try
            {
                var k = KdbxFile.Read(new MemoryStream(bad), new CompositeKey("pw"));
                // Opened anyway: only possible when the change hit something unchecked, and then the contents must be right.
                Assert.Equal("p ☃", new VaultDatabase(k).Entries().Single().Password);
            }
            catch (Exception e) when (Expected.Contains(e.GetType())) { }
        }
    }

    // ------------------------------------------------------------ crafted headers, with a checksum that matches

    /// <summary>A 4.x file with its header fields changed and the header checksum made right again, as a crafted file would.</summary>
    private static byte[] Crafted4(byte[] good, Func<List<(byte Id, byte[] Data)>, List<(byte Id, byte[] Data)>> change)
    {
        var fields = new List<(byte, byte[])>();
        var pos = 12;
        while (true)
        {
            var id = good[pos];
            var size = BitConverter.ToInt32(good, pos + 1);
            var data = good[(pos + 5)..(pos + 5 + size)];
            pos += 5 + size;
            if (id == 0) break;
            fields.Add((id, data));
        }
        var header = new MemoryStream();
        header.Write(good, 0, 12);
        foreach (var (id, data) in change(fields).Append(((byte)0, "\r\n\r\n"u8.ToArray())))
        {
            header.WriteByte(id);
            header.Write(BitConverter.GetBytes(data.Length));
            header.Write(data);
        }
        var bytes = header.ToArray();
        return [.. bytes, .. System.Security.Cryptography.SHA256.HashData(bytes), .. good[(pos + 32)..]];
    }

    private static VariantDictionary Dict(params (string Key, object Value)[] items)
    {
        var d = new VariantDictionary();
        foreach (var (key, value) in items)
            switch (value)
            {
                case byte[] b: d.SetBytes(key, b); break;
                case uint u: d.SetUInt32(key, u); break;
                case ulong l: d.SetUInt64(key, l); break;
            }
        return d;
    }

    private static readonly byte[] Salt = new byte[32];

    public static TheoryData<string, VariantDictionary> OddKdfs => new()
    {
        { "AES-KDF seed of 5 bytes", Dict(("$UUID", Kdf.AesKdf), ("R", 10UL), ("S", new byte[5])) },
        { "AES-KDF seed missing", Dict(("$UUID", Kdf.AesKdf), ("R", 10UL)) },
        { "AES-KDF rounds of the wrong type", Dict(("$UUID", Kdf.AesKdf), ("R", 10U), ("S", Salt)) },
        { "AES-KDF rounds beyond the limit", Dict(("$UUID", Kdf.AesKdf), ("R", ulong.MaxValue), ("S", Salt)) },
        { "Argon2 salt empty", Dict(("$UUID", Kdf.Argon2id), ("S", Array.Empty<byte>()), ("P", 1U), ("M", 1UL << 16), ("I", 1UL), ("V", 0x13U)) },
        { "Argon2 salt of 3 bytes", Dict(("$UUID", Kdf.Argon2id), ("S", new byte[3]), ("P", 1U), ("M", 1UL << 16), ("I", 1UL), ("V", 0x13U)) },
        { "Argon2 64 lanes in 8 KiB", Dict(("$UUID", Kdf.Argon2d), ("S", Salt), ("P", 64U), ("M", 8UL * 1024), ("I", 1UL), ("V", 0x13U)) },
        { "Argon2 memory beyond the limit", Dict(("$UUID", Kdf.Argon2id), ("S", Salt), ("P", 1U), ("M", ulong.MaxValue), ("I", 1UL), ("V", 0x13U)) },
        { "Argon2 iterations beyond the limit", Dict(("$UUID", Kdf.Argon2id), ("S", Salt), ("P", 1U), ("M", 1UL << 16), ("I", ulong.MaxValue), ("V", 0x13U)) },
        { "Argon2 version 0x10", Dict(("$UUID", Kdf.Argon2id), ("S", Salt), ("P", 1U), ("M", 1UL << 16), ("I", 1UL), ("V", 0x10U)) },
        { "unknown KDF", Dict(("$UUID", new byte[16]), ("S", Salt)) },
        { "no KDF at all", Dict() },
    };

    /// <summary>Whatever key derivation a file asks for: a clear error at once, never a hang or an unexpected crash.</summary>
    [Theory]
    [MemberData(nameof(OddKdfs))]
    public void Odd_key_derivations_fail_cleanly(string what, VariantDictionary kdf)
    {
        var bad = Crafted4(Sample(v3: false), f => [.. f.Where(x => x.Id != 11), (11, kdf.Write())]);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var e = Record.Exception(() => KdbxFile.Read(new MemoryStream(bad), new CompositeKey("pw")));
        Assert.True(e is not null && Expected.Contains(e.GetType()), $"{what}: {e}");
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(20), $"{what}: {watch.Elapsed}");
    }

    public static TheoryData<string, byte, byte[]?> OddFields => new()
    {
        { "unknown cipher", 2, new byte[16] },
        { "cipher id of 1 byte", 2, [1] },
        { "compression flag of 1 byte", 3, [1] },
        { "compression flag unknown", 3, [7, 0, 0, 0] },
        { "IV empty", 7, [] },
        { "IV of 3 bytes", 7, [1, 2, 3] },
        { "IV of 64 bytes", 7, new byte[64] },
        { "master seed of 31 bytes", 4, new byte[31] },
        { "no IV", 7, null },
        { "no master seed", 4, null },
        { "KDF parameters empty", 11, [] },
        { "KDF parameters cut", 11, [0, 1, 0x42, 5, 0, 0, 0] },
        { "unknown field", 99, [1] },
    };

    [Theory]
    [MemberData(nameof(OddFields))]
    public void Odd_header_fields_fail_cleanly(string what, byte id, byte[]? data)
    {
        foreach (var chacha in new[] { false, true })
        {
            var bad = Crafted4(Sample(v3: false, chacha), f => data is null ? [.. f.Where(x => x.Id != id)] : [.. f.Where(x => x.Id != id), (id, data)]);
            var e = Record.Exception(() => KdbxFile.Read(new MemoryStream(bad), new CompositeKey("pw")));
            Assert.True(e is not null && Expected.Contains(e.GetType()), $"{what}: {e}");
        }
    }

    /// <summary>The 3.1 header has no checksum before the key is derived: its fields reach the derivation as they are.</summary>
    [Theory]
    [InlineData(5, 5)]   // transform seed: AES wants 16, 24 or 32 bytes
    [InlineData(5, 0)]
    [InlineData(6, 3)]   // rounds in fewer than 8 bytes
    [InlineData(7, 5)]   // IV
    [InlineData(2, 3)]   // cipher
    [InlineData(10, 1)]  // inner stream id
    [InlineData(4, 0)]   // master seed
    public void Odd_3_1_header_fields_fail_cleanly(byte id, int length)
    {
        var good = Sample(v3: true);
        var o = new MemoryStream();
        o.Write(good, 0, 12);
        var pos = 12;
        while (true)
        {
            var fid = good[pos];
            var size = BitConverter.ToUInt16(good, pos + 1);
            var data = good[(pos + 3)..(pos + 3 + size)];
            pos += 3 + size;
            if (fid == id) data = new byte[length];
            o.WriteByte(fid);
            o.Write(BitConverter.GetBytes((ushort)data.Length));
            o.Write(data);
            if (fid == 0) break;
        }
        o.Write(good, pos, good.Length - pos);
        var e = Record.Exception(() => KdbxFile.Read(new MemoryStream(o.ToArray()), new CompositeKey("pw")));
        Assert.True(e is not null && Expected.Contains(e.GetType()), $"field {id}: {e}");
    }

    [Fact]
    public void Wrong_keys_say_so()
    {
        foreach (var v3 in new[] { false, true })
        {
            var good = Sample(v3);
            foreach (var key in new[] { new CompositeKey("PW"), new CompositeKey(""), new CompositeKey("pw", [1, 2, 3]), new CompositeKey(new string('p', 100_000)) })
                Assert.Throws<InvalidKeyException>(() => KdbxFile.Read(new MemoryStream(good), key));
        }
    }

    /// <summary>
    /// A save that cannot be written (here the temporary file cannot be made) leaves the archive on disk as it was, and
    /// it still opens with its old contents.
    /// </summary>
    [Fact]
    public void A_failed_save_never_damages_the_file()
    {
        var dir = Directory.CreateTempSubdirectory("pk-save-");
        try
        {
            var path = Path.Combine(dir.FullName, "a.kdbx");
            var db = VaultDatabase.Create("x", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 16));
            db.Root.AddEntry("uno", "u", "vecchia");
            db.Save(path);
            var before = File.ReadAllBytes(path);

            db.Entries().Single().Edit(e => e.Password = "nuova");
            Directory.CreateDirectory(path + ".tmp");
            Assert.NotNull(Record.Exception(() => db.Save()));
            Assert.Equal(before, File.ReadAllBytes(path));

            // The way clear again, the next save goes through.
            Directory.Delete(path + ".tmp");
            db.Save();
            var reopened = VaultDatabase.Open(path, new CompositeKey("pw"));
            Assert.Equal("nuova", reopened.Entries().Single().Password);
        }
        finally { dir.Delete(true); }
    }

    /// <summary>A file on disk changed by another program into something that does not open: the save stops, the file is kept.</summary>
    [Fact]
    public void A_save_over_a_damaged_file_keeps_it()
    {
        var dir = Directory.CreateTempSubdirectory("pk-save-");
        try
        {
            var path = Path.Combine(dir.FullName, "a.kdbx");
            var db = VaultDatabase.Create("x", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 16));
            db.Root.AddEntry("uno", "u", "vecchia");
            db.Save(path);
            var damaged = File.ReadAllBytes(path)[..200];
            File.WriteAllBytes(path, damaged);
            db.Entries().Single().Edit(e => e.Password = "nuova");
            var e = Record.Exception(() => db.Save());
            Assert.True(e is not null && Expected.Contains(e.GetType()), e?.ToString());
            Assert.Equal(damaged, File.ReadAllBytes(path));
        }
        finally { dir.Delete(true); }
    }
}
