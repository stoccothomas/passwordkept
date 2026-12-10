using System.Diagnostics;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Tests;

public sealed class MergeTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }
    private static readonly CompositeKey Key = new("pw");
    private static VariantDictionary Fast => Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);

    /// <summary>One archive on disk, opened twice: as two computers sharing it through a synced folder.</summary>
    private (string Path, VaultDatabase A, VaultDatabase B) TwoCopies(Action<VaultDatabase> seed)
    {
        var path = Path.Combine(_dir, "shared.kdbx");
        var db = VaultDatabase.Create("x", Key, Fast);
        seed(db);
        db.Save(path);
        return (path, VaultDatabase.Open(path, Key), VaultDatabase.Open(path, Key));
    }

    private static void Later() => Thread.Sleep(1100); // times have a resolution of one second

    [Fact]
    public void A_browser_linked_on_the_other_side_stays_linked()
    {
        var (path, a, b) = TwoCopies(_ => { });
        a.SetCustomData("KPXC_BROWSER_Edge", "chiave-a");
        a.Save();
        b.SetCustomData("KPXC_BROWSER_Chrome", "chiave-b");
        b.Save();
        var result = VaultDatabase.Open(path, Key).CustomData;
        Assert.Equal("chiave-a", result["KPXC_BROWSER_Edge"]);
        Assert.Equal("chiave-b", result["KPXC_BROWSER_Chrome"]);
    }

    [Fact]
    public void Additions_on_both_sides_are_kept()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Comune"));
        a.Root.AddEntry("Da A");
        a.Save();
        b.Root.AddGroup("Gruppo B").AddEntry("Da B");
        b.Save();
        Assert.True(b.MergedOnLastSave);
        var result = VaultDatabase.Open(path, Key);
        Assert.Equal(["Comune", "Da A", "Da B"], result.Entries().Select(e => e.Title).Order());
        Assert.Equal("Gruppo B", result.Entries().Single(e => e.Title == "Da B").Group.Name);
    }

    [Fact]
    public void Same_entry_changed_on_both_sides_newest_wins_other_in_history()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Banca", "u", "originale"));
        a.Entries().Single().Edit(e => e.Password = "da A");
        a.Save();
        Later();
        b.Entries().Single().Edit(e => e.Password = "da B, più recente");
        b.Save();
        var e = VaultDatabase.Open(path, Key).Entries().Single();
        Assert.Equal("da B, più recente", e.Password);
        Assert.Contains(e.History, h => h.Password == "da A");
        Assert.Contains(e.History, h => h.Password == "originale");
        Assert.Equal(e.History.Count, e.History.Select(h => h.Password).Distinct().Count()); // no version twice
    }

    [Fact]
    public void Older_local_change_loses_but_stays_in_history()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Banca", "u", "originale"));
        b.Entries().Single().Edit(e => e.Password = "da B, più vecchia");
        Later();
        a.Entries().Single().Edit(e => e.Password = "da A, più recente");
        a.Save();
        b.Save();
        var e = VaultDatabase.Open(path, Key).Entries().Single();
        Assert.Equal("da A, più recente", e.Password);
        Assert.Contains(e.History, h => h.Password == "da B, più vecchia");
    }

    [Fact]
    public void A_deletion_on_the_other_side_wins_over_an_older_version()
    {
        var (path, a, b) = TwoCopies(db => { db.Root.AddEntry("Via"); db.Root.AddEntry("Resta"); });
        var via = a.Entries().Single(e => e.Title == "Via");
        via.Delete(); // to the recycle bin
        a.Entries(includeRecycleBin: true).Single(e => e.Title == "Via").Delete(); // for good
        a.Save();
        b.Entries().Single(e => e.Title == "Resta").Edit(e => e.Notes = "toccata da B");
        b.Save();
        var result = VaultDatabase.Open(path, Key);
        Assert.DoesNotContain(result.Entries(includeRecycleBin: true), e => e.Title == "Via");
        Assert.Equal("toccata da B", result.Entries().Single().Notes);
    }

    [Fact]
    public void Attachments_from_the_other_side_are_carried_over()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Doc"));
        a.Entries().Single().Edit(e => e.AddAttachment("a.txt", "da A"u8.ToArray()));
        a.Save();
        b.Root.AddEntry("Altro").Edit(e => e.AddAttachment("b.txt", "da B"u8.ToArray()));
        b.Save();
        var result = VaultDatabase.Open(path, Key);
        Assert.Equal("da A"u8.ToArray(), result.Entries().Single(e => e.Title == "Doc").AttachmentData("a.txt"));
        Assert.Equal("da B"u8.ToArray(), result.Entries().Single(e => e.Title == "Altro").AttachmentData("b.txt"));
    }

    [Fact]
    public void No_change_on_disk_no_merge()
    {
        var (path, a, _) = TwoCopies(db => db.Root.AddEntry("x"));
        a.Root.AddEntry("y");
        a.Save();
        a.Save();
        Assert.False(a.MergedOnLastSave);
    }

    [Fact]
    public void KeePassXC_changes_the_file_while_we_have_it_open()
    {
        var cli = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";
        if (!File.Exists(cli)) return;
        var (path, a, _) = TwoCopies(db => db.Root.AddEntry("Banca", "u", "originale"));
        var psi = new ProcessStartInfo(cli) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "add", "-q", "-u", "kx", "-p", path, "Aggiunta da KeePassXC" }) psi.ArgumentList.Add(arg);
        using (var p = Process.Start(psi)!) { p.StandardInput.Write("pw\nsegreta kx\n"); p.StandardInput.Close(); p.WaitForExit(); Assert.Equal(0, p.ExitCode); }
        a.Entries().Single().Edit(e => e.Password = "nostra");
        a.Save();
        Assert.True(a.MergedOnLastSave);
        var result = VaultDatabase.Open(path, Key);
        Assert.Equal("nostra", result.Entries().Single(e => e.Title == "Banca").Password);
        Assert.Equal("segreta kx", result.Entries().Single(e => e.Title == "Aggiunta da KeePassXC").Password);
    }

    /// <summary>KeePassXC rewrites the whole file: every untouched entry must keep its history exactly, once.</summary>
    [Fact]
    public void A_change_made_elsewhere_does_not_duplicate_any_history()
    {
        var cli = "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli";
        if (!File.Exists(cli)) return;
        var (path, a, _) = TwoCopies(db =>
        {
            var e = db.Root.AddEntry("Intranet", "u", "uno");
            e.Edit(x => x.Password = "due");
            e.Edit(x => x.Password = "tre");
            db.Root.AddEntry("Banca", "b", "x").Edit(x => x.UserName = "b2");
            db.Root.AddEntry("Nota", "", "").Edit(x => x.Notes = "riga 1\nriga 2");
        });
        var before = a.Entries().ToDictionary(e => e.Title, e => e.History.Count);
        var psi = new ProcessStartInfo(cli) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "edit", "-q", "-u", "cambiato-da-kx", path, "Banca" }) psi.ArgumentList.Add(arg);
        using (var p = Process.Start(psi)!) { p.StandardInput.Write("pw\n"); p.StandardInput.Close(); p.WaitForExit(); Assert.Equal(0, p.ExitCode); }

        Assert.True(a.HasChangedOnDisk());
        a.Save();
        var result = VaultDatabase.Open(path, Key);
        Assert.Equal("cambiato-da-kx", result.Entries().Single(e => e.Title == "Banca").UserName);
        Assert.Equal(before["Intranet"], result.Entries().Single(e => e.Title == "Intranet").History.Count);
        Assert.Equal(before["Nota"], result.Entries().Single(e => e.Title == "Nota").History.Count);
        Assert.Equal(before["Banca"] + 1, result.Entries().Single(e => e.Title == "Banca").History.Count);
    }

    /// <summary>The other program saved the latest of everything: read it, do not rewrite the file.</summary>
    [Fact]
    public void A_change_on_disk_is_read_without_rewriting_the_file()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Banca", "u", "x"));
        b.Entries().Single().Edit(e => e.UserName = "da B");
        b.Save();
        var written = File.ReadAllBytes(path);
        Assert.True(a.JoinChangesOnDisk());
        Assert.Equal("da B", a.Entries().Single().UserName);
        Assert.Equal(written, File.ReadAllBytes(path));
        Assert.False(a.HasChangedOnDisk());
        Assert.False(a.JoinChangesOnDisk());
    }

    /// <summary>This side has something the file lacks: then the file is written, with both.</summary>
    [Fact]
    public void A_change_on_disk_and_one_here_are_both_written()
    {
        var (path, a, b) = TwoCopies(db => db.Root.AddEntry("Banca", "u", "x"));
        a.Root.AddEntry("Solo qui");      // not saved yet (as if the save had failed)
        b.Entries().Single().Edit(e => e.UserName = "da B");
        b.Save();
        Assert.True(a.JoinChangesOnDisk());
        var result = VaultDatabase.Open(path, Key);
        Assert.Equal(["Banca", "Solo qui"], result.Entries().Select(e => e.Title).Order());
        Assert.Equal("da B", result.Entries().Single(e => e.Title == "Banca").UserName);
    }
}
