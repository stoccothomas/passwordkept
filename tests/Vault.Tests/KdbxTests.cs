using System.Security.Cryptography;
using System.Xml.Linq;
using Vault.Core.Kdbx;

namespace Vault.Tests;

public class ChaCha20Tests
{
    [Fact]
    public void Rfc8439_section_2_4_2()
    {
        var key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        var nonce = Convert.FromHexString("000000000000004a00000000");
        var plain = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."u8.ToArray();
        var cipher = new ChaCha20(key, nonce, counter: 1).Transform(plain);
        Assert.Equal("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
            Convert.ToHexString(cipher).ToLowerInvariant());
    }
}

public class KdbxTests
{
    private static string Data(string name) => Path.Combine(AppContext.BaseDirectory, "Data", name);

    /// <summary>A file written by KeePassXC (its own test data), password "t".</summary>
    [Fact]
    public void Reads_a_KeePassXC_file()
    {
        using var f = File.OpenRead(Data("Format400.kdbx"));
        var kdbx = KdbxFile.Read(f, new CompositeKey("t"));
        var root = kdbx.Xml.Root!.Element("Root")!.Element("Group")!;
        Assert.Equal("Format400", root.Element("Name")!.Value);
        var entry = root.Element("Entry")!;
        string Field(string k) => entry.Elements("String").First(s => s.Element("Key")!.Value == k).Element("Value")!.Value;
        Assert.Equal("Format400", Field("Title"));
        Assert.Equal("Format400", Field("UserName"));
        Assert.Equal("Format400", Field("Format400"));
        Assert.Single(kdbx.Binaries);
        Assert.Equal("Format400\n"u8.ToArray(), kdbx.Binaries[0].Data);
    }

    [Fact]
    public void Wrong_password_is_refused()
    {
        using var f = File.OpenRead(Data("Format400.kdbx"));
        Assert.Throws<InvalidKeyException>(() => KdbxFile.Read(f, new CompositeKey("x")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Round_trip_keeps_everything(bool chacha)
    {
        using var f = File.OpenRead(Data("Format400.kdbx"));
        var kdbx = KdbxFile.Read(f, new CompositeKey("t"));
        kdbx.Cipher = chacha ? KdbxFile.CipherChaCha20 : KdbxFile.CipherAes256;
        kdbx.KdfParameters = Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
        var before = kdbx.Xml.ToString();
        using var ms = new MemoryStream();
        kdbx.Write(ms, new CompositeKey("nuova password ☃"));
        ms.Position = 0;
        var again = KdbxFile.Read(ms, new CompositeKey("nuova password ☃"));
        Assert.Equal(before, again.Xml.ToString());
        Assert.Equal(kdbx.Binaries.Select(b => Convert.ToHexString(b.Data)), again.Binaries.Select(b => Convert.ToHexString(b.Data)));
    }

    [Fact]
    public void A_changed_byte_is_detected()
    {
        using var f = File.OpenRead(Data("Format400.kdbx"));
        var kdbx = KdbxFile.Read(f, new CompositeKey("t"));
        kdbx.KdfParameters = Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
        using var ms = new MemoryStream();
        kdbx.Write(ms, new CompositeKey("t"));
        var bytes = ms.ToArray();
        bytes[^40] ^= 1; // inside the encrypted data
        Assert.Throws<InvalidDataException>(() => KdbxFile.Read(new MemoryStream(bytes), new CompositeKey("t")));
    }

    [Fact]
    public void Key_files_in_every_format()
    {
        var key32 = RandomNumberGenerator.GetBytes(32);
        Assert.Equal(key32, CompositeKey.KeyFromFile(key32));
        Assert.Equal(key32, CompositeKey.KeyFromFile(System.Text.Encoding.ASCII.GetBytes(Convert.ToHexString(key32))));
        var v1 = $"<?xml version=\"1.0\"?><KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{Convert.ToBase64String(key32)}</Data></Key></KeyFile>";
        Assert.Equal(key32, CompositeKey.KeyFromFile(System.Text.Encoding.UTF8.GetBytes(v1)));
        var hash = Convert.ToHexString(SHA256.HashData(key32).AsSpan(0, 4));
        var v2 = $"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{hash}\">{Convert.ToHexString(key32)}</Data></Key></KeyFile>";
        Assert.Equal(key32, CompositeKey.KeyFromFile(System.Text.Encoding.UTF8.GetBytes(v2)));
        var other = "qualunque file"u8.ToArray();
        Assert.Equal(SHA256.HashData(other), CompositeKey.KeyFromFile(other));
    }
}

public class Kdbx3Tests
{
    private static string Data(string name) => Path.Combine(AppContext.BaseDirectory, "Data", name);

    private static string Field(XElement entry, string key) =>
        entry.Elements("String").First(s => s.Element("Key")!.Value == key).Element("Value")!.Value;

    /// <summary>KeePassXC test files in the 3.1 format, password "a".</summary>
    [Fact]
    public void Reads_KeePassXC_3_1_files()
    {
        var k = KdbxFile.Read(File.OpenRead(Data("NewDatabase.kdbx")), new CompositeKey("a"));
        Assert.Equal(3, k.MajorVersion);
        var entries = k.Xml.Descendants("Entry").Where(e => e.Parent!.Name != "History").ToList();
        Assert.Contains(entries, e => Field(e, "Title") == "Sample Entry" && Field(e, "Password") == "Password");
        Assert.Contains(entries, e => Field(e, "Title") == "Subgroup Entry" && Field(e, "Password") == "SecurePassword");
        var unicode = KdbxFile.Read(File.OpenRead(Data("NewDatabase2.kdbx")), new CompositeKey("a"));
        Assert.Contains(unicode.Xml.Descendants("Entry"), e => Field(e, "Password") == "¯\\_(ツ)_/¯");
        // Times turned into the 4.x form, attachments out of the XML
        Assert.DoesNotContain(k.Xml.Descendants("CreationTime"), t => t.Value.Contains('-'));
        Assert.Null(k.Xml.Root!.Element("Meta")!.Element("Binaries"));
        Assert.NotEmpty(k.Binaries);
    }

    [Fact]
    public void A_3_1_file_stays_3_1_and_keeps_its_contents()
    {
        var k = KdbxFile.Read(File.OpenRead(Data("NewDatabase.kdbx")), new CompositeKey("a"));
        k.KdfParameters.SetUInt64("R", 1000);
        var before = k.Xml.ToString();
        var ms = new MemoryStream();
        k.Write(ms, new CompositeKey("b"));
        ms.Position = 0;
        var again = KdbxFile.Read(ms, new CompositeKey("b"));
        Assert.Equal(3, again.MajorVersion);
        Assert.Equal(before, again.Xml.ToString());
        Assert.Equal(k.Binaries.Select(b => Convert.ToHexString(b.Data)), again.Binaries.Select(b => Convert.ToHexString(b.Data)));
    }

    [Fact]
    public void A_3_1_file_with_Argon2_becomes_4()
    {
        var k = KdbxFile.Read(File.OpenRead(Data("NewDatabase.kdbx")), new CompositeKey("a"));
        k.KdfParameters = Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
        var ms = new MemoryStream();
        k.Write(ms, new CompositeKey("a"));
        ms.Position = 0;
        Assert.Equal(4, KdbxFile.Read(ms, new CompositeKey("a")).MajorVersion);
    }

    [Fact]
    public void Wrong_password_on_3_1()
    {
        Assert.Throws<InvalidKeyException>(() => KdbxFile.Read(File.OpenRead(Data("NewDatabase.kdbx")), new CompositeKey("b")));
    }

    [Fact]
    public void Twofish_round_trip()
    {
        var k = KdbxFile.Read(File.OpenRead(Data("Format400.kdbx")), new CompositeKey("t"));
        k.Cipher = KdbxFile.CipherTwofish;
        k.KdfParameters = Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
        var ms = new MemoryStream();
        k.Write(ms, new CompositeKey("t"));
        ms.Position = 0;
        Assert.Equal(k.Xml.ToString(), KdbxFile.Read(ms, new CompositeKey("t")).Xml.ToString());
    }

    [Theory]
    [InlineData("2019-07-03T09:12:45Z")]
    [InlineData("0001-01-01T00:00:00Z")]
    [InlineData("9999-12-31T23:59:59Z")]
    public void Times_in_both_forms(string iso)
    {
        var t = KdbxFile.ParseTime(iso);
        Assert.Equal(t, KdbxFile.ParseTime(KdbxFile.FormatTime(t)));
    }
}
