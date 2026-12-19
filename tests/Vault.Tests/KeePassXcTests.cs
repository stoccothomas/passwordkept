using System.Diagnostics;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Tests;

/// <summary>
/// Compatibility with KeePassXC itself, through keepassxc-cli. Runs where KeePassXC is installed
/// (macOS application, or keepassxc-cli on the PATH); elsewhere the tests pass without checking.
/// </summary>
public sealed class KeePassXcTests : IDisposable
{
    private static readonly string? Cli = new[]
    {
        "/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli", "/usr/bin/keepassxc-cli", "/usr/local/bin/keepassxc-cli",
        @"C:\Program Files\KeePassXC\keepassxc-cli.exe",
    }.FirstOrDefault(File.Exists);

    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }
    private string F(string name) => Path.Combine(_dir, name);

    private static string Run(string input, params string[] args)
    {
        var psi = new ProcessStartInfo(Cli!) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        p.StandardInput.Write(input);
        p.StandardInput.Close();
        var output = p.StandardOutput.ReadToEnd();
        var error = p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new Exception($"keepassxc-cli {string.Join(' ', args)}: {error}");
        return output;
    }

    /// <summary>The OTP secret written by Passwordkept gives KeePassXC the same code (keepassxc-cli show --totp).</summary>
    [Theory]
    [InlineData("otpauth://totp/Microsoft:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Microsoft")]
    [InlineData("otpauth://totp/Esempio:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60")]
    [InlineData("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")]
    public void KeePassXC_makes_the_same_OTP_code(string secret)
    {
        if (Cli is null) return;
        var path = F("otp.kdbx");
        var v = VaultDatabase.Create("Nostro", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 2, memory: 8 << 20));
        v.Root.AddEntry("Conto", "anna", "x").Edit(e => e.Set(Vault.Core.Security.Totp.FieldName, Vault.Core.Security.Totp.ToStored(secret, "Conto", "anna"), protect: true));
        v.Save(path);
        for (var attempt = 0; ; attempt++)
        {
            var theirs = Run("pw\n", "show", "-q", "-t", path, "Conto").Trim().Split('\n')[^1].Trim();
            var ours = Vault.Core.Security.Totp.Parse(secret)!.Code(DateTimeOffset.UtcNow);
            if (theirs == ours || attempt == 1) { Assert.Equal(ours, theirs); break; }
        }
    }

    [Fact]
    public void KeePassXC_file_with_history_attachment_and_bin_is_read()
    {
        if (Cli is null) return;
        var db = F("kx.kdbx");
        Run("pw\npw\n", "db-create", "-q", "-p", "-t", "200", db);
        Run("pw\n", "mkdir", "-q", db, "Lavoro");
        Run("pw\nPàss€ ☃ 🔑\n", "add", "-q", "-u", "utente", "--url", "https://banca.it", "-p", db, "Lavoro/Banca");
        File.WriteAllText(F("doc.txt"), "allegato\n");
        Run("pw\n", "attachment-import", "-q", db, "Lavoro/Banca", "doc.txt", F("doc.txt"));
        Run("pw\nnuova\n", "edit", "-q", "-p", db, "Lavoro/Banca");
        Run("pw\nx\n", "add", "-q", "-p", db, "Via");
        Run("pw\n", "rm", "-q", db, "Via");

        var v = VaultDatabase.Open(db, new CompositeKey("pw"));
        var e = v.Entries().Single();
        Assert.Equal(("Banca", "utente", "nuova", "Lavoro"), (e.Title, e.UserName, e.Password, e.Group.Name));
        Assert.Contains(e.History, h => h.Password == "Pàss€ ☃ 🔑");
        Assert.Equal("allegato\n"u8.ToArray(), e.AttachmentData("doc.txt"));
        Assert.True(v.Entries(includeRecycleBin: true).Single(x => x.Title == "Via").IsInRecycleBin);
    }

    [Theory]
    [InlineData("aes")]
    [InlineData("chacha")]
    [InlineData("twofish")]
    public void Our_file_is_read_and_changed_by_KeePassXC(string cipher)
    {
        if (Cli is null) return;
        var path = F($"ours-{cipher}.kdbx");
        var v = VaultDatabase.Create("Nostro", new CompositeKey("pw ☃"), Kdf.NewArgon2id(iterations: 2, memory: 8 << 20));
        v.File.Cipher = cipher switch { "chacha" => KdbxFile.CipherChaCha20, "twofish" => KdbxFile.CipherTwofish, _ => KdbxFile.CipherAes256 };
        var e = v.Root.AddGroup("Lavoro").AddEntry("Banca", "TS-1", "vecchia", "https://banca.it", "nota");
        e.Edit(x => { x.Password = "nuova ☃"; x.Set("PIN", "123", protect: true); x.AddAttachment("doc.txt", "allegato"u8.ToArray()); });
        v.Root.AddEntry("Da cestinare").Delete();
        v.Save(path);

        var shown = Run("pw ☃\n", "show", "-q", "-s", "-a", "Password", "-a", "PIN", "-a", "URL", path, "Lavoro/Banca");
        Assert.Equal("nuova ☃\n123\nhttps://banca.it\n", shown);
        Assert.Equal("allegato", Run("pw ☃\n", "attachment-export", "-q", "--stdout", path, "Lavoro/Banca", "doc.txt"));

        Run("pw ☃\nda kx\n", "add", "-q", "-u", "kx", "-p", path, "Da KeePassXC");
        Run("pw ☃\ncambiata\n", "edit", "-q", "-p", path, "Lavoro/Banca");
        var again = VaultDatabase.Open(path, new CompositeKey("pw ☃"));
        Assert.Equal("da kx", again.Entries().Single(x => x.Title == "Da KeePassXC").Password);
        var banca = again.Entries().Single(x => x.Title == "Banca");
        Assert.Equal("cambiata", banca.Password);
        Assert.Contains(banca.History, h => h.Password == "nuova ☃");
        Assert.Contains(banca.CustomFields, c => c.Name == "PIN" && c.Protected);
    }

    [Fact]
    public void KeePassXC_key_file()
    {
        if (Cli is null) return;
        var db = F("k.kdbx");
        Run("pw\npw\n", "db-create", "-q", "-p", "--set-key-file", F("k.key"), "-t", "200", db);
        Run("pw\nsegreta\n", "add", "-q", "-k", F("k.key"), "-p", db, "Con chiave");
        var v = VaultDatabase.Open(db, new CompositeKey("pw", File.ReadAllBytes(F("k.key"))));
        Assert.Equal("segreta", v.Entries().Single().Password);
        Assert.Throws<InvalidKeyException>(() => VaultDatabase.Open(db, new CompositeKey("pw")));
    }
}
