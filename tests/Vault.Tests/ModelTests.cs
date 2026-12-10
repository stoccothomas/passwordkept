using System.Xml.Linq;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Tests;

public class ModelTests
{
    private static VariantDictionary FastKdf => Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
    private static readonly CompositeKey Key = new("pw");

    private static VaultDatabase Reopen(VaultDatabase db)
    {
        var ms = new MemoryStream();
        db.Save(ms);
        ms.Position = 0;
        return VaultDatabase.Open(ms, Key);
    }

    [Fact]
    public void New_archive_with_accounts_survives_a_save()
    {
        var db = VaultDatabase.Create("Personale", Key, FastKdf);
        var work = db.Root.AddGroup("Lavoro");
        work.AddEntry("Banca", "TS-1", "segreta ☃", "https://banca.it", "riga 1\nriga 2");
        db.Root.AddEntry("GitHub", "stocco", "gh");
        var again = Reopen(db);
        Assert.Equal("Personale", again.Name);
        var banca = again.Entries().Single(e => e.Title == "Banca");
        Assert.Equal(("TS-1", "segreta ☃", "https://banca.it", "riga 1\nriga 2", "Lavoro"), (banca.UserName, banca.Password, banca.Url, banca.Notes, banca.Group.Name));
        Assert.Equal(2, again.Entries().Count());
        // The password is protected inside the file, the title is not
        var pw = banca.Element.Elements("String").Single(s => s.Element("Key")!.Value == "Password").Element("Value")!;
        Assert.Equal("True", (string?)pw.Attribute("Protected"));
    }

    [Fact]
    public void Editing_keeps_the_old_version_in_history()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var e = db.Root.AddEntry("Sito", "io", "vecchia");
        e.Edit(x => x.Password = "nuova");
        e.Edit(x => x.Password = "nuova"); // no change, no history
        Assert.Equal("nuova", e.Password);
        Assert.Single(e.History);
        Assert.Equal("vecchia", e.History[0].Password);
        e.Restore(e.History[0]);
        Assert.Equal("vecchia", e.Password);
        Assert.Equal(2, e.History.Count);
        Assert.Equal("nuova", Reopen(db).Entries().Single().History[1].Password);
    }

    [Fact]
    public void History_is_limited()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var e = db.Root.AddEntry("Sito");
        for (var i = 0; i < 25; i++) e.Edit(x => x.Password = "p" + i);
        Assert.Equal(10, e.History.Count);
        Assert.Equal("p23", e.History[^1].Password);
    }

    [Fact]
    public void Delete_goes_to_the_recycle_bin_then_for_good()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var e = db.Root.AddEntry("Da buttare");
        var id = e.Uuid;
        e.Delete();
        Assert.Empty(db.Entries());
        Assert.True(db.FindEntry(id)!.IsInRecycleBin);
        Assert.Equal("Recycle Bin", db.RecycleBin!.Name);
        db.FindEntry(id)!.Delete();
        Assert.Null(db.FindEntry(id));
        var deleted = db.File.Xml.Descendants("DeletedObject").Single();
        Assert.Equal(id, deleted.Element("UUID")!.Value);
        Assert.Null(Reopen(db).FindEntry(id));
    }

    [Fact]
    public void Groups_go_to_the_recycle_bin_with_their_entries()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var g = db.Root.AddGroup("Vecchio");
        g.AddEntry("a"); g.AddEntry("b");
        g.Delete();
        Assert.Empty(db.Entries());
        Assert.Equal(2, db.Entries(includeRecycleBin: true).Count());
        db.FindGroup(g.Uuid)!.Delete();
        Assert.Empty(db.Entries(includeRecycleBin: true));
        Assert.Equal(3, db.File.Xml.Descendants("DeletedObject").Count());
    }

    [Fact]
    public void Attachments_are_stored_once_and_dropped_when_unused()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var a = db.Root.AddEntry("a");
        var b = db.Root.AddEntry("b");
        a.Edit(x => x.AddAttachment("doc.pdf", [1, 2, 3]));
        b.Edit(x => x.AddAttachment("copia.pdf", [1, 2, 3]));
        b.Edit(x => x.AddAttachment("altro.txt", "ciao"u8.ToArray()));
        Assert.Equal(2, db.File.Binaries.Count);
        var again = Reopen(db);
        Assert.Equal([1, 2, 3], again.Entries().Single(e => e.Title == "b").AttachmentData("copia.pdf"));
        // Removing the attachment everywhere, history included, drops it from the file
        foreach (var e in again.Entries()) e.Edit(x => { x.RemoveAttachment("altro.txt"); });
        foreach (var h in again.File.Xml.Descendants("History").Elements("Entry").Elements("Binary").Where(x => x.Element("Key")!.Value == "altro.txt").ToList()) h.Remove();
        Assert.Single(Reopen(again).File.Binaries);
    }

    [Fact]
    public void Custom_fields_and_favorites()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var e = db.Root.AddEntry("Banca");
        e.Edit(x => { x.Set("PIN", "12345", protect: true); x.Set("Filiale", "Rovigo"); x.Favorite = true; });
        var again = Reopen(db).Entries().Single();
        Assert.True(again.IsFavorite);
        Assert.Contains(new CustomField("PIN", "12345", true), again.CustomFields);
        Assert.Contains(new CustomField("Filiale", "Rovigo", false), again.CustomFields);
    }

    [Fact]
    public void Unknown_elements_written_by_other_apps_are_kept()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        var e = db.Root.AddEntry("Sito", "io", "pw");
        e.Element.Add(new XElement("CustomData", new XElement("Item", new XElement("Key", "KPXC_BROWSER"), new XElement("Value", "{...}"))));
        e.Edit(x => x.Password = "nuova");
        var again = Reopen(db).Entries().Single();
        Assert.Equal("KPXC_BROWSER", again.Element.Element("CustomData")!.Element("Item")!.Element("Key")!.Value);
    }

    [Fact]
    public void Save_to_disk_is_atomic_and_reopens()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(dir.FullName, "a.kdbx");
            var db = VaultDatabase.Create("x", Key, FastKdf);
            db.Root.AddEntry("uno");
            db.Save(path);
            db.Root.AddEntry("due");
            db.Save();
            Assert.False(File.Exists(path + ".tmp"));
            Assert.Equal(2, VaultDatabase.Open(path, Key).Entries().Count());
            Assert.Throws<InvalidKeyException>(() => VaultDatabase.Open(path, new CompositeKey("no")));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Changing_the_master_password()
    {
        var db = VaultDatabase.Create("x", Key, FastKdf);
        db.Root.AddEntry("uno");
        db.ChangeKey(new CompositeKey("nuova"));
        var ms = new MemoryStream();
        db.Save(ms);
        ms.Position = 0;
        Assert.Single(VaultDatabase.Open(ms, new CompositeKey("nuova")).Entries());
    }
}
