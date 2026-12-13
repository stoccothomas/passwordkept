// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Diagnostics;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Xunit;

namespace Vault.Tests;

/// <summary>Cards, identities and SSH keys in a KeePass archive, and the SSH keys made or read here. All the data is made up.</summary>
public sealed class ItemKindTests : IDisposable
{
    private static readonly CompositeKey Key = new("pw");
    private static VariantDictionary Fast => Kdf.NewArgon2id(iterations: 2, memory: 1 << 20);
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    [Fact]
    public void Kinds_survive_a_save_and_are_ordinary_fields_for_other_apps()
    {
        var db = VaultDatabase.Create("x", Key, Fast);
        var card = db.Root.AddEntry("Carta aziendale");
        card.Edit(e =>
        {
            e.SetKind(ItemKind.Card);
            e.SetPart(ItemKind.Card, "cardholderName", "Mario Rossi");
            e.SetPart(ItemKind.Card, "number", "4111111111111111");
            e.SetPart(ItemKind.Card, "expMonth", "3");
            e.SetPart(ItemKind.Card, "expYear", "2027");
            e.SetPart(ItemKind.Card, "code", "123");
            e.SetPart(ItemKind.Card, "brand", "Visa");
            e.Set("PIN busta", "9999", true);
        });
        var id = db.Root.AddEntry("Documenti");
        id.Edit(e =>
        {
            e.SetKind(ItemKind.Identity);
            e.SetPart(ItemKind.Identity, "firstName", "Mario");
            e.SetPart(ItemKind.Identity, "lastName", "Rossi");
            e.SetPart(ItemKind.Identity, "ssn", "RSSMRA80A01H501U");
            e.SetPart(ItemKind.Identity, "city", "Treviso");
        });
        var empty = db.Root.AddEntry("Ancora vuota");
        empty.Edit(e => e.SetKind(ItemKind.Card));
        var key = SshKeys.Generate();
        var ssh = db.Root.AddEntry("Server di prova");
        ssh.Edit(e =>
        {
            e.SetKind(ItemKind.SshKey);
            e.SetPart(ItemKind.SshKey, "privateKey", key.PrivateKey);
            e.SetPart(ItemKind.SshKey, "publicKey", key.PublicKey);
            e.SetPart(ItemKind.SshKey, "keyFingerprint", key.Fingerprint);
        });
        var path = Path.Combine(_dir, "a.kdbx");
        db.Save(path);

        var back = VaultDatabase.Open(path, Key);
        var c = back.Entries().Single(e => e.Title == "Carta aziendale");
        Assert.Equal(ItemKind.Card, c.Kind);
        Assert.False(c.IsNote);
        Assert.Equal("4111111111111111", c.Part(ItemKind.Card, "number"));
        Assert.Equal("4111111111111111", c.Get("card_number")); // what KeePassXC's import writes, readable anywhere
        Assert.True(c.CustomFields.Single(f => f.Name == "card_number").Protected);
        Assert.True(c.CustomFields.Single(f => f.Name == "card_code").Protected);
        Assert.False(c.CustomFields.Single(f => f.Name == "card_cardholderName").Protected);
        Assert.Equal(["PIN busta"], c.ExtraFields.Select(f => f.Name));
        var i = back.Entries().Single(e => e.Title == "Documenti");
        Assert.Equal(ItemKind.Identity, i.Kind);
        Assert.Equal("Treviso", i.Part(ItemKind.Identity, "city"));
        Assert.True(i.CustomFields.Single(f => f.Name == "identity_ssn").Protected);
        Assert.Equal(ItemKind.Card, back.Entries().Single(e => e.Title == "Ancora vuota").Kind);
        var s = back.Entries().Single(e => e.Title == "Server di prova");
        Assert.Equal(ItemKind.SshKey, s.Kind);
        Assert.Equal(key.PrivateKey, s.Part(ItemKind.SshKey, "privateKey"));
        Assert.True(s.CustomFields.Single(f => f.Name == "ssh_privateKey").Protected);
    }

    [Fact]
    public void An_archive_from_KeePassXC_import_is_read_by_its_fields()
    {
        var db = VaultDatabase.Create("x", Key, Fast);
        var e = db.Root.AddEntry("Bancomat");
        e.Edit(x => { x.Set("card_number", "5555555555554444", false); x.Set("card_cardholderName", "Mario Rossi", false); });
        Assert.Equal(ItemKind.Card, e.Kind);
        var n = db.Root.AddEntry("Solo testo", notes: "ciao");
        Assert.Equal(ItemKind.Note, n.Kind);
        var a = db.Root.AddEntry("Sito", "mario", "pw");
        Assert.Equal(ItemKind.Login, a.Kind);
        // Emptied: the kind written when it was made still says what it is.
        e.Edit(x => { x.SetKind(ItemKind.Card); x.SetPart(ItemKind.Card, "number", ""); x.SetPart(ItemKind.Card, "cardholderName", ""); });
        Assert.Equal(ItemKind.Card, e.Kind);
        Assert.Empty(e.CustomFields);
    }

    [Theory]
    [InlineData("03/27", "3", "2027")]
    [InlineData("3/2027", "3", "2027")]
    [InlineData("12-29", "12", "2029")]
    [InlineData("0328", "3", "2028")]
    [InlineData("", "", "")]
    public void Expiry_reads_the_usual_ways(string text, string month, string year) =>
        Assert.Equal((month, year), ItemParts.ParseExpiry(text));

    [Theory]
    [InlineData("13/27")]
    [InlineData("marzo")]
    [InlineData("03/2")]
    public void Expiry_refuses_what_is_not_a_date(string text) => Assert.Null(ItemParts.ParseExpiry(text));

    [Fact]
    public void Card_number_is_shown_in_groups_and_summarised_by_its_last_digits()
    {
        Assert.Equal("4111 1111 1111 1111", ItemParts.GroupCardNumber("4111111111111111"));
        Assert.Equal("3782 822463 10005", ItemParts.GroupCardNumber("378282246310005"));
        Assert.Equal("Visa •••• 1111", ItemParts.CardSummary("Visa", "4111 1111 1111 1111"));
        Assert.Equal("03/27", ItemParts.Expiry("3", "2027"));
    }

    [Fact]
    public void A_generated_key_reads_back_the_same_and_ssh_keygen_agrees()
    {
        var key = SshKeys.Generate();
        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----\n", key.PrivateKey);
        Assert.StartsWith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5", key.PublicKey);
        Assert.StartsWith("SHA256:", key.Fingerprint);
        var again = SshKeys.Describe(key.PrivateKey)!;
        Assert.Equal(key.PublicKey, again.PublicKey);
        Assert.Equal(key.Fingerprint, again.Fingerprint);
        Assert.Equal(key.Fingerprint, SshKeys.FingerprintOfLine(key.PublicKey));

        if (!File.Exists("/usr/bin/ssh-keygen")) return;
        var file = Path.Combine(_dir, "id");
        File.WriteAllText(file, key.PrivateKey);
        File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.Equal(key.PublicKey, Run("-y", "-f", file).Trim());
        Assert.Contains(key.Fingerprint, Run("-l", "-f", file));
    }

    [Fact]
    public void Keys_made_by_ssh_keygen_are_read_also_with_a_passphrase()
    {
        if (!File.Exists("/usr/bin/ssh-keygen")) return;
        foreach (var (type, pass) in new[] { ("ed25519", ""), ("ed25519", "segreta"), ("rsa", ""), ("ecdsa", "") })
        {
            var file = Path.Combine(_dir, $"k-{type}-{pass.Length}");
            Run("-q", "-t", type, "-N", pass, "-C", "prova@esempio", "-f", file);
            var pub = File.ReadAllText(file + ".pub").Trim();
            var d = SshKeys.Describe(File.ReadAllText(file));
            Assert.NotNull(d);
            // With a passphrase the comment is sealed with the key: the public key is the same, without it.
            Assert.Equal(pass.Length == 0 ? pub : pub[..pub.LastIndexOf(' ')], d!.PublicKey);
            Assert.Contains(d.Fingerprint, Run("-l", "-f", file + ".pub"));
        }
        // The old PEM format of RSA keys.
        var pem = Path.Combine(_dir, "k-pem");
        Run("-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f", pem);
        Assert.StartsWith("-----BEGIN RSA PRIVATE KEY-----", File.ReadAllText(pem));
        var pemKey = SshKeys.Describe(File.ReadAllText(pem))!;
        Assert.Equal(File.ReadAllText(pem + ".pub").Split(' ')[1], pemKey.PublicKey.Split(' ')[1]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("non è una chiave")]
    [InlineData("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----")]
    public void Text_that_is_not_a_key_is_refused_quietly(string text) => Assert.Null(SshKeys.Describe(text));

    private static string Run(params string[] args)
    {
        var psi = new ProcessStartInfo("/usr/bin/ssh-keygen") { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, output);
        return output;
    }
}
