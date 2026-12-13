// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Import;
using Xunit;

namespace Vault.Tests;

/// <summary>
/// Builds OPVault vaults following AgileBits' published design (support.1password.com/opvault-design)
/// and reads them back with the importer.
/// </summary>
public sealed class OpVaultTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("opvault").FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private const string Password = "Prova-1Password-è";

    private sealed class Writer
    {
        private readonly byte[] _masterEnc, _masterMac, _overviewEnc, _overviewMac;
        public readonly JsonObject Profile, Folders = [];
        public readonly Dictionary<char, JsonObject> Bands = [];

        public Writer(string password, int iterations = 1000)
        {
            var salt = RandomNumberGenerator.GetBytes(16);
            var derived = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA512, 64);
            var master = RandomNumberGenerator.GetBytes(256);
            var overview = RandomNumberGenerator.GetBytes(64);
            var mh = SHA512.HashData(master);
            var oh = SHA512.HashData(overview);
            (_masterEnc, _masterMac, _overviewEnc, _overviewMac) = (mh[..32], mh[32..], oh[..32], oh[32..]);
            Profile = new JsonObject
            {
                ["lastUpdatedBy"] = "Windows",
                ["profileName"] = "default",
                ["salt"] = Convert.ToBase64String(salt),
                ["passwordHint"] = "",
                ["masterKey"] = Convert.ToBase64String(OpData(master, derived[..32], derived[32..])),
                ["iterations"] = iterations,
                ["uuid"] = Uuid(),
                ["overviewKey"] = Convert.ToBase64String(OpData(overview, derived[..32], derived[32..])),
            };
        }

        public static string Uuid() => Guid.NewGuid().ToString("N").ToUpperInvariant();

        public static byte[] OpData(byte[] plain, byte[] enc, byte[] mac)
        {
            var pad = plain.Length % 16 == 0 ? 16 : 16 - plain.Length % 16;
            var padded = RandomNumberGenerator.GetBytes(pad).Concat(plain).ToArray();
            var iv = RandomNumberGenerator.GetBytes(16);
            using var aes = Aes.Create();
            aes.Key = enc;
            var cipher = aes.EncryptCbc(padded, iv, PaddingMode.None);
            var body = "opdata01"u8.ToArray().Concat(BitConverter.GetBytes((long)plain.Length)).Concat(iv).Concat(cipher).ToArray();
            return body.Concat(HMACSHA256.HashData(mac, body)).ToArray();
        }

        public string Folder(string name, string? parent = null)
        {
            var uuid = Uuid();
            var f = new JsonObject
            {
                ["created"] = 1700000000, ["updated"] = 1700000000, ["tx"] = 1700000000, ["uuid"] = uuid,
                ["overview"] = Convert.ToBase64String(OpData(Encoding.UTF8.GetBytes(new JsonObject { ["title"] = name }.ToJsonString()), _overviewEnc, _overviewMac)),
            };
            if (parent is not null) f["parent"] = parent;
            Folders[uuid] = f;
            return uuid;
        }

        public void Item(string category, JsonObject overview, JsonObject details, string? folder = null, bool trashed = false, long? fave = null)
        {
            var uuid = Uuid();
            var itemEnc = RandomNumberGenerator.GetBytes(32);
            var itemMac = RandomNumberGenerator.GetBytes(32);
            var iv = RandomNumberGenerator.GetBytes(16);
            using var aes = Aes.Create();
            aes.Key = _masterEnc;
            var ivCipher = iv.Concat(aes.EncryptCbc(itemEnc.Concat(itemMac).ToArray(), iv, PaddingMode.None)).ToArray();
            var k = ivCipher.Concat(HMACSHA256.HashData(_masterMac, ivCipher)).ToArray();
            var item = new JsonObject
            {
                ["category"] = category,
                ["created"] = 1600000000,
                ["updated"] = 1650000000,
                ["tx"] = 1650000000,
                ["uuid"] = uuid,
                ["k"] = Convert.ToBase64String(k),
                ["o"] = Convert.ToBase64String(OpData(Encoding.UTF8.GetBytes(overview.ToJsonString()), _overviewEnc, _overviewMac)),
                ["d"] = Convert.ToBase64String(OpData(Encoding.UTF8.GetBytes(details.ToJsonString()), itemEnc, itemMac)),
                ["hmac"] = Convert.ToBase64String(new byte[32]),
            };
            if (folder is not null) item["folder"] = folder;
            if (trashed) item["trashed"] = true;
            if (fave is not null) item["fave"] = fave;
            if (!Bands.TryGetValue(uuid[0], out var band)) Bands[uuid[0]] = band = [];
            band[uuid] = item;
        }

        public IEnumerable<(string Name, string Text)> Files()
        {
            yield return ("profile.js", "var profile=" + Profile.ToJsonString() + ";");
            yield return ("folders.js", "loadFolders(" + Folders.ToJsonString() + ");");
            foreach (var (c, band) in Bands) yield return ($"band_{c}.js", "ld(" + band.ToJsonString() + ");");
        }
    }

    private static Writer Sample()
    {
        var w = new Writer(Password);
        var work = w.Folder("Lavoro");
        var bank = w.Folder("Banca", work);
        w.Item("001",
            new JsonObject
            {
                ["title"] = "Intranet", ["url"] = "https://intranet.example.it", ["ainfo"] = "mario",
                ["URLs"] = new JsonArray(new JsonObject { ["u"] = "https://intranet.example.it" }, new JsonObject { ["u"] = "https://vpn.example.it", ["l"] = "VPN" }),
                ["tags"] = new JsonArray("ufficio"),
            },
            new JsonObject
            {
                ["fields"] = new JsonArray(
                    new JsonObject { ["designation"] = "username", ["name"] = "user", ["type"] = "T", ["value"] = "mario" },
                    new JsonObject { ["designation"] = "password", ["name"] = "pass", ["type"] = "P", ["value"] = "Segreta-2026" },
                    new JsonObject { ["name"] = "remember", ["type"] = "C", ["value"] = "✓" }),
                ["notesPlain"] = "nota del login",
                ["sections"] = new JsonArray(new JsonObject
                {
                    ["name"] = "extra",
                    ["fields"] = new JsonArray(
                        new JsonObject { ["k"] = "concealed", ["n"] = "pin", ["t"] = "PIN", ["v"] = "4321" },
                        new JsonObject { ["k"] = "string", ["n"] = "socio", ["t"] = "Codice socio", ["v"] = "A-17" }),
                }),
                ["passwordHistory"] = new JsonArray(new JsonObject { ["value"] = "Vecchia-2025", ["time"] = 1640000000 }),
            },
            folder: bank, fave: 1000);
        w.Item("003", new JsonObject { ["title"] = "Appunti" }, new JsonObject { ["notesPlain"] = "riga uno\nriga due" }, folder: work);
        w.Item("005", new JsonObject { ["title"] = "Generata", ["url"] = "https://shop.example.it" }, new JsonObject { ["password"] = "Gen-xyz-123" });
        w.Item("001", new JsonObject { ["title"] = "Vecchio" },
            new JsonObject { ["fields"] = new JsonArray(new JsonObject { ["designation"] = "password", ["value"] = "old" }) }, trashed: true);
        w.Item("099", new JsonObject(), new JsonObject());
        return w;
    }

    private string WriteFolder(Writer w)
    {
        var folder = Path.Combine(_dir, "Prova.opvault", "default");
        Directory.CreateDirectory(folder);
        foreach (var (name, text) in w.Files()) File.WriteAllText(Path.Combine(folder, name), text);
        return Path.Combine(_dir, "Prova.opvault");
    }

    private string WriteZip(Writer w, string prefix = "Prova.opvault/default/")
    {
        var path = Path.Combine(_dir, "1Password 2026-12-01 183343 (4 items).opvault_zip");
        using var zip = ZipFile.Open(path, ZipArchiveMode.Create);
        foreach (var (name, text) in w.Files())
            using (var s = new StreamWriter(zip.CreateEntry(prefix + name).Open())) s.Write(text);
        return path;
    }

    [Fact]
    public void A_vault_folder_is_read_with_its_password()
    {
        var path = WriteFolder(Sample());
        Assert.True(OnePasswordOpVault.IsOpVault(path));
        var items = OnePasswordOpVault.Read(path, Password, "Password generate");
        Assert.Equal(4, items.Count);

        var login = items.Single(i => i.Title == "Intranet");
        Assert.Equal("mario", login.UserName);
        Assert.Equal("Segreta-2026", login.Password);
        Assert.Equal("https://intranet.example.it", login.Url);
        Assert.Equal("nota del login", login.Notes);
        Assert.Equal(["Lavoro", "Banca"], login.Folder);
        Assert.Equal(["ufficio"], login.Tags);
        Assert.True(login.Favorite);
        Assert.Equal(new DateTime(2020, 9, 13, 12, 26, 40, DateTimeKind.Utc), login.Created);
        Assert.Contains(login.Fields, f => f.Name == "PIN" && f.Value == "4321" && f.Protected);
        Assert.Contains(login.Fields, f => f.Name == "Codice socio" && f.Value == "A-17" && !f.Protected);
        Assert.Contains(login.Fields, f => f.Name == "VPN" && f.Value == "https://vpn.example.it");
        Assert.DoesNotContain(login.Fields, f => f.Name == "remember");
        Assert.Single(login.PasswordHistory);
        Assert.Equal("Vecchia-2025", login.PasswordHistory[0].Password);

        var note = items.Single(i => i.Title == "Appunti");
        Assert.Equal("riga uno\nriga due", note.Notes);
        Assert.Equal(["Lavoro"], note.Folder);

        var generated = items.Single(i => i.Title == "Generata");
        Assert.Equal("Gen-xyz-123", generated.Password);
        Assert.Equal(["Password generate"], generated.Folder);

        Assert.True(items.Single(i => i.Title == "Vecchio").Trashed);
    }

    [Fact]
    public void The_opvault_zip_backup_of_1Password_4_is_read()
    {
        var path = WriteZip(Sample());
        Assert.True(OnePasswordOpVault.IsOpVault(path));
        var items = OnePasswordOpVault.Read(path, Password, "Password generate");
        Assert.Equal(4, items.Count);
        Assert.Equal("Segreta-2026", items.Single(i => i.Title == "Intranet").Password);
    }

    [Fact]
    public void A_zip_with_the_files_at_its_root_is_read_too()
    {
        var items = OnePasswordOpVault.Read(WriteZip(Sample(), ""), Password, "Password generate");
        Assert.Equal(4, items.Count);
    }

    [Fact]
    public void A_wrong_password_is_told_apart()
    {
        var path = WriteZip(Sample());
        Assert.Throws<OnePasswordWrongPasswordException>(() => OnePasswordOpVault.Read(path, "sbagliata", "G"));
    }

    [Fact]
    public void A_tampered_item_is_refused()
    {
        var w = Sample();
        var band = w.Bands.Values.First(b => b.Any(i => i.Value!["category"]!.GetValue<string>() == "001"));
        var item = (JsonObject)band.First(i => i.Value!["category"]!.GetValue<string>() == "001").Value!;
        var d = Convert.FromBase64String(item["d"]!.GetValue<string>());
        d[40] ^= 1;
        item["d"] = Convert.ToBase64String(d);
        Assert.ThrowsAny<CryptographicException>(() => OnePasswordOpVault.Read(WriteFolder(w), Password, "G"));
    }

    [Fact]
    public void Other_files_are_not_taken_for_a_vault()
    {
        var pif = Path.Combine(_dir, "data.1pif");
        File.WriteAllText(pif, "{}");
        Assert.False(OnePasswordOpVault.IsOpVault(pif));
        var zip = Path.Combine(_dir, "altro.zip");
        using (var z = ZipFile.Open(zip, ZipArchiveMode.Create)) z.CreateEntry("readme.txt");
        Assert.False(OnePasswordOpVault.IsOpVault(zip));
        var fake = Path.Combine(_dir, "finto.opvault_zip");
        File.WriteAllText(fake, "non è uno zip");
        Assert.Throws<InvalidDataException>(() => OnePasswordOpVault.Read(fake, Password, "G"));
    }
}
