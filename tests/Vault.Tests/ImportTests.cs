// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Diagnostics;
using Vault.Core.Import;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Xunit;

namespace Vault.Tests;

/// <summary>Imports from 1Password (.1pif) and from the CSV of Chrome, Edge and Firefox. All the data here is made up.</summary>
public sealed class ImportTests : IDisposable
{
    private static readonly CompositeKey Key = new("pw");
    private static VariantDictionary Fast => Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }
    private string F(string name) => Path.Combine(_dir, name);

    private const string Sep = "\n***5642bee8-a5ff-11dc-8314-0800200c9a66***\n";

    // The shapes 1Password 4 for Windows writes: one JSON object per item, a marker line between them.
    private static readonly string[] Pif =
    [
        """{"uuid":"F1","typeName":"system.folder.Regular","title":"Lavoro","createdAt":1400000000,"updatedAt":1400000000}""",
        """{"uuid":"F2","typeName":"system.folder.Regular","title":"Clienti","folderUuid":"F1","createdAt":1400000000,"updatedAt":1400000000}""",
        """{"uuid":"A1","typeName":"webforms.WebForm","title":"VPN TT","location":"https://vpn.example.it/login","folderUuid":"F2","faveIndex":3,"createdAt":1500000000,"updatedAt":1784064599,"openContents":{"tags":["rete"]},"secureContents":{"fields":[{"value":"thomas","name":"user","type":"T","designation":"username"},{"value":"Vpn-2026!xx","name":"pass","type":"P","designation":"password"},{"value":"Accedi","name":"submit","type":"I"},{"value":"Dominio","name":"domain","type":"T"}],"URLs":[{"label":"","url":"https://vpn.example.it/login"},{"label":"backup","url":"https://vpn2.example.it"}],"notesPlain":"Porta 443","passwordHistory":[{"value":"Vecchia-1","time":1600000000},{"value":"Vecchia-2","time":1700000000}]}}""",
        """{"uuid":"N1","typeName":"securenotes.SecureNote","title":"Codici","createdAt":1700000000,"updatedAt":1742662679,"secureContents":{"notesPlain":"Allarme: 1234\nCancello: 9876"}}""",
        """{"uuid":"L1","typeName":"wallet.computer.License","title":"licenza adobe","createdAt":1440000000,"updatedAt":1440671126,"secureContents":{"sections":[{"name":"","title":"","fields":[{"k":"string","n":"product_version","t":"versione","v":"CS6"},{"k":"string","n":"reg_code","t":"codice di licenza","v":"1111-2222-3333"},{"k":"date","n":"order_date","t":"data acquisto","v":1440000000}]}]}}""",
        """{"uuid":"G1","typeName":"passwords.Password","title":"Password generata","createdAt":1600000000,"updatedAt":1600000000,"secureContents":{"password":"gen-xyz-123"}}""",
        """{"uuid":"T1","typeName":"webforms.WebForm","title":"Vecchio sito","trashed":true,"createdAt":1400000000,"updatedAt":1400000000,"secureContents":{"fields":[{"value":"io","designation":"username"},{"value":"pw-vecchia","designation":"password"}]}}""",
        """{"uuid":"W1","typeName":"wallet.computer.Router","title":"wifi4all","createdAt":1473000000,"updatedAt":1473237766,"secureContents":{"network_name":"wifi4all","sections":[{"fields":[{"k":"string","n":"network_name","t":"nome rete","v":"wifi4all"},{"k":"concealed","n":"wireless_password","t":"password wireless","v":"WiFi-segreta"}]}]}}""",
        """{"uuid":"X1","typeName":"system.Tombstone","title":"Eliminato","createdAt":1400000000,"updatedAt":1400000000}""",
    ];

    private List<ImportedItem> ReadPif()
    {
        File.WriteAllText(F("data.1pif"), string.Join(Sep, Pif) + Sep);
        return OnePasswordPif.Read(F("data.1pif"), "Password generate");
    }

    [Fact]
    public void OnePassword_items_are_read_with_their_kind()
    {
        var items = ReadPif();
        Assert.Equal(6, items.Count); // folders and tombstones are not items
        var vpn = items.Single(i => i.Title == "VPN TT");
        Assert.Equal(("thomas", "Vpn-2026!xx", "https://vpn.example.it/login", "Porta 443"), (vpn.UserName, vpn.Password, vpn.Url, vpn.Notes));
        Assert.Equal(["Lavoro", "Clienti"], vpn.Folder);
        Assert.True(vpn.Favorite);
        Assert.Equal(["rete"], vpn.Tags);
        Assert.Contains(vpn.Fields, f => f.Name == "domain" && f.Value == "Dominio");
        Assert.Contains(vpn.Fields, f => f.Name == "backup" && f.Value == "https://vpn2.example.it");
        Assert.DoesNotContain(vpn.Fields, f => f.Value == "Accedi");
        Assert.Equal(new DateTime(2026, 7, 14, 21, 29, 59, DateTimeKind.Utc), vpn.Modified);
        Assert.Equal(["Vecchia-1", "Vecchia-2"], vpn.PasswordHistory.Select(h => h.Password));

        Assert.Equal("Allarme: 1234\nCancello: 9876", items.Single(i => i.Title == "Codici").Notes);
        var lic = items.Single(i => i.Title == "licenza adobe");
        Assert.Contains(lic.Fields, f => f.Name == "codice di licenza" && f.Value == "1111-2222-3333" && !f.Protected);
        Assert.Contains(lic.Fields, f => f.Name == "data acquisto" && f.Value == "19/08/2015");
        var wifi = items.Single(i => i.Title == "wifi4all");
        Assert.Contains(wifi.Fields, f => f.Name == "password wireless" && f.Protected);
        Assert.Equal(["Password generate"], items.Single(i => i.Title == "Password generata").Folder);
        Assert.True(items.Single(i => i.Title == "Vecchio sito").Trashed);
    }

    [Fact]
    public void OnePassword_import_lands_in_the_archive_and_survives_a_save()
    {
        var path = F("a.kdbx");
        var db = VaultDatabase.Create("x", Key, Fast);
        var result = Importer.Apply(db, ReadPif());
        // A licence or a wifi network has no user name, password or site: it shows among the notes, with its fields.
        Assert.Equal(new ImportResult(Accounts: 3, Notes: 3, Skipped: 0), result);
        db.Save(path);

        var back = VaultDatabase.Open(path, Key);
        var vpn = back.Entries().Single(e => e.Title == "VPN TT");
        Assert.Equal("Clienti", vpn.Group.Name);
        Assert.True(vpn.IsFavorite);
        Assert.Equal(new DateTime(2026, 7, 14, 21, 29, 59, DateTimeKind.Utc), vpn.Modified);
        Assert.Equal(new DateTime(2017, 7, 14, 2, 40, 0, DateTimeKind.Utc), vpn.Created);
        Assert.Equal(["Vecchia-1", "Vecchia-2"], vpn.History.Select(h => h.Password));
        Assert.True(back.Entries().Single(e => e.Title == "Codici").IsNote);
        Assert.DoesNotContain(back.Entries(), e => e.Title == "Vecchio sito");
        Assert.Contains(back.Entries(includeRecycleBin: true), e => e.Title == "Vecchio sito" && e.IsInRecycleBin);
        Assert.Equal("Password generate", back.Entries().Single(e => e.Title == "Password generata").Group.Name);
        Assert.True(back.Entries().Single(e => e.Title == "wifi4all").CustomFields.Single(c => c.Name == "password wireless").Protected);
    }

    [Fact]
    public void Importing_twice_skips_what_is_already_there()
    {
        var db = VaultDatabase.Create("x", Key, Fast);
        Importer.Apply(db, ReadPif());
        var again = Importer.Apply(db, ReadPif());
        Assert.Equal(new ImportResult(0, 0, 6), again);
        Assert.Single(db.Groups(), g => g.Name == "Lavoro");
    }

    [Fact]
    public void A_file_that_is_not_a_1Password_export_is_refused()
    {
        File.WriteAllText(F("x.1pif"), "name,url\n");
        Assert.Throws<InvalidDataException>(() => OnePasswordPif.Read(F("x.1pif"), "g"));
    }

    [Fact]
    public void Chrome_and_Edge_csv_is_read_with_quotes_and_line_breaks()
    {
        File.WriteAllText(F("Chrome Passwords.csv"),
            "\uFEFFname,url,username,password,note\r\n" +
            "amazon.it,https://www.amazon.it/ap/signin,casa@example.com,\"pw,con\"\"virgola\",\"riga 1\nriga 2\"\r\n" +
            ",https://www.esempio.it/login,io,segreta,\r\n");
        var items = BrowserCsv.Read(F("Chrome Passwords.csv"), "Chrome");
        Assert.Equal(2, items.Count);
        Assert.Equal(("amazon.it", "casa@example.com", "pw,con\"virgola", "riga 1\nriga 2"), (items[0].Title, items[0].UserName, items[0].Password, items[0].Notes));
        Assert.Equal("esempio.it", items[1].Title);
        Assert.Equal(["Chrome"], items[1].Folder);

        var db = VaultDatabase.Create("x", Key, Fast);
        Assert.Equal(new ImportResult(2, 0, 0), Importer.Apply(db, items));
        Assert.Equal("Chrome", db.Entries().Single(e => e.Title == "esempio.it").Group.Name);
    }

    [Fact]
    public void Firefox_csv_columns_in_another_order_are_found()
    {
        File.WriteAllText(F("logins.csv"), "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://posta.example.it\",\"me\",\"pw1\",,\"https://posta.example.it\",\"{1}\"\n");
        var item = Assert.Single(BrowserCsv.Read(F("logins.csv"), ""));
        Assert.Equal(("posta.example.it", "me", "pw1"), (item.Title, item.UserName, item.Password));
        Assert.Empty(item.Folder);
    }

    [Fact]
    public void A_csv_without_passwords_is_refused()
    {
        File.WriteAllText(F("x.csv"), "a,b\n1,2\n");
        Assert.Throws<InvalidDataException>(() => BrowserCsv.Read(F("x.csv"), ""));
    }

    [Fact]
    public void KeePassXC_reads_an_imported_archive()
    {
        var cli = new[] { "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "/usr/bin/keepassxc-cli", @"C:\Program Files\KeePassXC\keepassxc-cli.exe" }.FirstOrDefault(File.Exists);
        if (cli is null) return;
        var path = F("k.kdbx");
        var db = VaultDatabase.Create("x", Key, Fast);
        Importer.Apply(db, ReadPif());
        db.Save(path);
        var psi = new ProcessStartInfo(cli) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in new[] { "show", "-q", "-s", path, "Lavoro/Clienti/VPN TT" }) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.StandardInput.Write("pw\n"); p.StandardInput.Close();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
        Assert.Contains("UserName: thomas", output);
        Assert.Contains("Password: Vpn-2026!xx", output);
    }

    // ------------------------------------------------------------ 1Password 8 (.1pux)

    /// <summary>The structure documented at support.1password.com/1pux-format, with made-up data.</summary>
    private const string PuxData = """
    {"accounts":[{"attrs":{"accountName":"Prova","uuid":"ACC1"},"vaults":[
      {"attrs":{"uuid":"v1","name":"Personale","type":"P"},"items":[
        {"uuid":"i1","favIndex":1,"createdAt":1700000000,"updatedAt":1700001000,"state":"active","categoryUuid":"001",
         "overview":{"title":"Banca","url":"https://banca.example","urls":[{"label":"","url":"https://banca.example"},{"label":"App","url":"https://app.banca.example"}],"tags":["lavoro"]},
         "details":{"loginFields":[{"value":"mario","name":"user","fieldType":"T","designation":"username"},
                                   {"value":"Segreta, \"con\" virgolette","name":"pass","fieldType":"P","designation":"password"},
                                   {"value":"","name":"remember","fieldType":"C"}],
                    "notesPlain":"Conto principale",
                    "sections":[{"title":"Dati","name":"s1","fields":[
                        {"title":"PIN","id":"pin","value":{"concealed":"12345"}},
                        {"title":"Codice cliente","id":"cc","value":{"string":"C-778"}},
                        {"title":"E-mail di recupero","id":"em","value":{"email":{"email_address":"recupero@example.com","provider":null}}},
                        {"title":"Scadenza","id":"exp","value":{"monthYear":202712}}]}],
                    "passwordHistory":[{"value":"vecchia1","time":1690000000}]}},
        {"uuid":"i2","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"003",
         "overview":{"title":"Wi-Fi ufficio"},"details":{"notesPlain":"Rete: Ufficio\nChiave: xyz"}},
        {"uuid":"i3","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"archived","categoryUuid":"001",
         "overview":{"title":"Vecchio forum"},"details":{"loginFields":[{"value":"m","designation":"username"},{"value":"p","designation":"password"}]}}]},
      {"attrs":{"uuid":"v2","name":"Lavoro","type":"U"},"items":[
        {"uuid":"i4","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"005",
         "overview":{"title":"Generata"},"details":{"password":"gen-123"}},
        {"uuid":"i5","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"100",
         "overview":{"title":"Licenza Office"},"details":{"sections":[{"title":"","name":"s","fields":[
            {"title":"Codice","id":"reg_code","value":{"string":"AAAA-BBBB"}},
            {"title":"Utente","id":"username","value":{"string":"ufficio"}}]}]}}]}]}]}
    """;

    private string WritePux(string data = PuxData)
    {
        var path = F($"export-{Guid.NewGuid():N}.1pux");
        using var zip = System.IO.Compression.ZipFile.Open(path, System.IO.Compression.ZipArchiveMode.Create);
        using (var w = new StreamWriter(zip.CreateEntry("export.attributes").Open()))
            w.Write("""{"version":3,"description":"1Password Unencrypted Export","createdAt":1700002000}""");
        using (var w = new StreamWriter(zip.CreateEntry("export.data").Open())) w.Write(data);
        return path;
    }

    [Fact]
    public void OnePassword_8_export_is_read()
    {
        var items = OnePasswordPux.Read(WritePux(), "Password generate", "Archiviati");
        Assert.Equal(5, items.Count);

        var banca = items.Single(i => i.Title == "Banca");
        Assert.Equal("mario", banca.UserName);
        Assert.Equal("Segreta, \"con\" virgolette", banca.Password);
        Assert.Equal("https://banca.example", banca.Url);
        Assert.Equal("Conto principale", banca.Notes);
        Assert.True(banca.Favorite);
        Assert.Equal(["Personale"], banca.Folder);
        Assert.Equal(["lavoro"], banca.Tags);
        Assert.Contains(banca.Fields, f => f is { Name: "PIN", Value: "12345", Protected: true });
        Assert.Contains(banca.Fields, f => f is { Name: "Codice cliente", Value: "C-778", Protected: false });
        Assert.Contains(banca.Fields, f => f is { Name: "E-mail di recupero", Value: "recupero@example.com" });
        Assert.Contains(banca.Fields, f => f is { Name: "Scadenza", Value: "12/2027" });
        Assert.Contains(banca.Fields, f => f is { Name: "App", Value: "https://app.banca.example" });
        Assert.DoesNotContain(banca.Fields, f => f.Name == "remember");
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700001000).UtcDateTime, banca.Modified);
        Assert.Equal("vecchia1", Assert.Single(banca.PasswordHistory).Password);

        Assert.Equal("Rete: Ufficio\nChiave: xyz", items.Single(i => i.Title == "Wi-Fi ufficio").Notes);
        Assert.Equal(["Personale", "Archiviati"], items.Single(i => i.Title == "Vecchio forum").Folder);
        var gen = items.Single(i => i.Title == "Generata");
        Assert.Equal("gen-123", gen.Password);
        Assert.Equal(["Lavoro", "Password generate"], gen.Folder);
        var lic = items.Single(i => i.Title == "Licenza Office");
        Assert.Equal("ufficio", lic.UserName);
        Assert.Contains(lic.Fields, f => f is { Name: "Codice", Value: "AAAA-BBBB" });
    }

    [Fact]
    public void OnePassword_8_export_goes_into_the_archive_and_twice_is_skipped()
    {
        var db = VaultDatabase.Create("x", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 2, memory: 1 << 20));
        var first = Importer.Apply(db, OnePasswordPux.Read(WritePux(), "Password generate", "Archiviati"));
        Assert.Equal(new ImportResult(4, 1, 0), first);
        Assert.Equal(new ImportResult(0, 0, 5), Importer.Apply(db, OnePasswordPux.Read(WritePux(), "Password generate", "Archiviati")));
        var banca = db.Entries().Single(e => e.Title == "Banca");
        Assert.Equal("Personale", banca.Group.Name);
        Assert.Single(banca.History);
    }

    [Fact]
    public void OnePassword_cards_identities_and_SSH_keys_become_Passwordkept_ones()
    {
        var key = SshKeys.Generate();
        var data = """
        {"accounts":[{"attrs":{"name":"Prova"},"vaults":[{"attrs":{"uuid":"v1","name":"Privato","type":"P"},"items":[
          {"uuid":"c1","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"002",
           "overview":{"title":"Visa aziendale"},"details":{"sections":[{"title":"","name":"","fields":[
              {"title":"titolare","id":"cardholder","value":{"string":"Mario Rossi"}},
              {"title":"tipo","id":"type","value":{"creditCardType":"visa"}},
              {"title":"numero","id":"ccnum","value":{"creditCardNumber":"4111 1111 1111 1111"}},
              {"title":"CVV","id":"cvv","value":{"concealed":"123"}},
              {"title":"scadenza","id":"expiry","value":{"monthYear":202703}},
              {"title":"banca","id":"bank","value":{"string":"Banca Esempio"}}]}]}},
          {"uuid":"c2","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"004",
           "overview":{"title":"Io"},"details":{"sections":[{"title":"","name":"name","fields":[
              {"title":"nome","id":"firstname","value":{"string":"Mario"}},
              {"title":"cognome","id":"lastname","value":{"string":"Rossi"}},
              {"title":"indirizzo","id":"address","value":{"address":{"street":"Via Roma 1","city":"Treviso","country":"it","zip":"31100","state":"TV"}}},
              {"title":"e-mail","id":"email","value":{"email":{"email_address":"mario@esempio.it","provider":null}}},
              {"title":"nome utente","id":"username","value":{"string":"mrossi"}}]}]}},
          {"uuid":"c3","favIndex":0,"createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"114",
           "overview":{"title":"Chiave server"},"details":{"sections":[{"title":"","name":"","fields":[
              {"title":"chiave privata","id":"private_key","value":{"sshKey":{"privateKey":"PRIVATE","metadata":{}}}}]}]}}]}]}]}
        """.Replace("PRIVATE", key.PrivateKey.Replace("\n", "\\n"));
        var db = VaultDatabase.Create("x", Key, Fast);
        Importer.Apply(db, OnePasswordPux.Read(WritePux(data), "g", "a"));
        var card = db.Entries().Single(e => e.Title == "Visa aziendale");
        Assert.Equal(ItemKind.Card, card.Kind);
        Assert.Equal(("Mario Rossi", "Visa", "4111111111111111", "3", "2027", "123"),
            (card.Part(ItemKind.Card, "cardholderName"), card.Part(ItemKind.Card, "brand"), card.Part(ItemKind.Card, "number"),
             card.Part(ItemKind.Card, "expMonth"), card.Part(ItemKind.Card, "expYear"), card.Part(ItemKind.Card, "code")));
        Assert.Contains(card.ExtraFields, f => f is { Name: "banca", Value: "Banca Esempio" });
        var me = db.Entries().Single(e => e.Title == "Io");
        Assert.Equal(ItemKind.Identity, me.Kind);
        Assert.Equal(("Mario", "Rossi", "Via Roma 1", "Treviso", "31100", "TV", "IT", "mario@esempio.it", "mrossi", ""),
            (me.Part(ItemKind.Identity, "firstName"), me.Part(ItemKind.Identity, "lastName"), me.Part(ItemKind.Identity, "address1"),
             me.Part(ItemKind.Identity, "city"), me.Part(ItemKind.Identity, "postalCode"), me.Part(ItemKind.Identity, "state"),
             me.Part(ItemKind.Identity, "country"), me.Part(ItemKind.Identity, "email"), me.Part(ItemKind.Identity, "username"), me.UserName));
        var ssh = db.Entries().Single(e => e.Title == "Chiave server");
        Assert.Equal(ItemKind.SshKey, ssh.Kind);
        Assert.Equal(key.PublicKey, ssh.Part(ItemKind.SshKey, "publicKey"));
        Assert.Equal(key.Fingerprint, ssh.Part(ItemKind.SshKey, "keyFingerprint"));
        // Two cards with the same name are two cards, not a duplicate.
        var again = Importer.Apply(db, OnePasswordPux.Read(WritePux(data.Replace("4111 1111 1111 1111", "5555 5555 5555 4444")), "g", "a"));
        Assert.Equal(1, again.Accounts);
    }

    [Fact]
    public void Other_files_are_not_taken_for_a_1pux()
    {
        File.WriteAllText(F("finto.1pux"), "non è uno zip");
        Assert.Throws<InvalidDataException>(() => OnePasswordPux.Read(F("finto.1pux"), "g", "a"));
        var path = F("vuoto.1pux");
        using (var zip = System.IO.Compression.ZipFile.Open(path, System.IO.Compression.ZipArchiveMode.Create)) zip.CreateEntry("altro.txt");
        Assert.Throws<InvalidDataException>(() => OnePasswordPux.Read(path, "g", "a"));
    }

    [Fact]
    public void Imported_attachments_keep_the_date_of_the_other_program()
    {
        var db = VaultDatabase.Create("Prova", new Vault.Core.Kdbx.CompositeKey("x"));
        var item = new ImportedItem { Title = "Con allegato", UserName = "u", Password = "p", Modified = new DateTime(2020, 5, 4, 3, 2, 1, DateTimeKind.Utc) };
        item.Attachments.Add(("a.txt", [1, 2, 3]));
        Importer.Apply(db, [item]);
        var e = db.Entries().Single();
        Assert.Equal(new DateTime(2020, 5, 4, 3, 2, 1, DateTimeKind.Utc), e.Modified);
        Assert.Equal([1, 2, 3], e.AttachmentData("a.txt"));
    }
}
