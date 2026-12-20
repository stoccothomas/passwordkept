using Vault.Core.Browser;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// Random items of every kind saved to the server as Bitwarden items and read back by another sign-in: every part as
/// it was (fields, OTP, passkeys ES256 and ML-DSA, cards, identities, notes, unicode, empty values).
/// </summary>
public sealed class RoundTripTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();
    private const string Pw = "Una password principale lunga 2026!";

    private async Task<ServerVault> Open(string email, bool register)
    {
        if (register) await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        var account = await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", _server.Server.CreateHandler());
        var v = new ServerVault(account);
        await v.LoadAsync();
        return v;
    }

    private static readonly string[] Texts =
    [
        "", "a", "Banca àèé ☃", "😀👍🏽", "line one\nline two\r\nthree", "  spaces around  ", "\t", "<xml>&amp;\"'", "日本語のテキスト",
        "Ñandú", "2.x|y|z", "{\"json\":true}", "%41%42", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "​", "á",
    ];

    private static readonly string[] FieldNames =
    [
        "PIN", "Cliente", "Domanda segreta", "Codice ☃", "x", "Note interne", "Numero contratto", "API key", "Ruolo", "Città",
    ];

    private static string Text(Random rng) => rng.Next(4) == 0 ? new string((char)rng.Next('a', 'z' + 1), rng.Next(1, 3000)) : Texts[rng.Next(Texts.Length)];

    private static Passkey NewPasskey(Random rng)
    {
        var alg = new[] { -7, -7, -48, -49, -50 }[rng.Next(5)];
        var reg = new WebAuthn.Registration("banca.it", "Banca", "anna", WebAuthn.B64Url([1, 2, (byte)rng.Next(256)]), [], true, "{}", []) { Algorithm = alg };
        var key = WebAuthn.Create(reg).Key;
        return key with { UserName = rng.Next(2) == 0 ? "anna" : "Ànna ☃", Counter = rng.Next(3) == 0 ? (uint)rng.Next(1, 1000) : 0 };
    }

    private static void Fill(VaultEntry e, Random rng, ItemKind? keep = null)
    {
        // Login, Note, Card, Identity (SSH keys have their own test); an item changed keeps its kind, as in the app.
        var kind = keep ?? (ItemKind)rng.Next(4);
        e.Edit(ed =>
        {
            ed.SetKind(kind);
            if (kind is ItemKind.Login)
            {
                ed.UserName = Text(rng);
                ed.Password = Text(rng);
                if (rng.Next(2) == 0) ed.Url = new[] { "https://banca.it", "http://192.168.1.1:8080/admin", "androidapp://it.banca", "banca.it" }[rng.Next(4)];
                if (rng.Next(3) == 0) ed.Set("otp", new[] { "otpauth://totp/Banca:anna?secret=JBSWY3DPEHPK3PXP&issuer=Banca",
                    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256" }[rng.Next(2)], protect: true);
                if (rng.Next(3) == 0) ed.SetPasskey(NewPasskey(rng));
            }
            ed.Notes = Text(rng);
            if (kind is ItemKind.Card or ItemKind.Identity)
                foreach (var key in ItemParts.KeysOf(kind).Where(_ => rng.Next(2) == 0))
                    ed.SetPart(kind, key, key is "expMonth" ? rng.Next(1, 13).ToString() : key is "expYear" ? "2030" : Text(rng) is { Length: > 0 } t ? t.Trim() is { Length: > 0 } tt ? tt : "v" : "v");
            foreach (var name in FieldNames.Where(_ => rng.Next(4) == 0))
                ed.Set(name, Text(rng), protect: rng.Next(2) == 0);
            ed.Favorite = rng.Next(4) == 0;
        });
    }

    private static string Snapshot(VaultEntry e)
    {
        var fields = e.CustomFields.OrderBy(f => f.Name, StringComparer.Ordinal).Select(f => $"{f.Name}={f.Value}|{f.Protected}");
        return string.Join("\n", new[] { $"kind={e.Kind}", $"title={e.Title}", $"user={e.UserName}", $"pw={e.Password}", $"url={e.Url}",
            $"notes={e.Notes}", $"fav={e.IsFavorite}", $"passkey={e.Passkey}" }.Concat(fields));
    }

    [Fact]
    public async Task Random_items_come_back_from_the_server_unchanged()
    {
        var rng = new Random(9);
        var vault = await Open("anna@esempio.it", register: true);
        var expected = new Dictionary<string, string>();
        for (var i = 0; i < 120; i++)
        {
            var e = vault.Database.Root.AddEntry("Voce " + i + " " + Texts[rng.Next(Texts.Length)]);
            Fill(e, rng);
            expected[e.Title] = Snapshot(e);
        }
        vault.Database.Save();

        var again = await Open("anna@esempio.it", register: false);
        var failures = new List<string>();
        foreach (var (title, before) in expected)
        {
            var e = again.Database.Entries().SingleOrDefault(x => x.Title == title);
            var after = e is null ? "(missing)" : Snapshot(e);
            if (after != before) failures.Add($"--- {title}\n{Diff(before, after)}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures.Take(10)));

        // Changed there (another kind, other fields, a passkey added or replaced) and read back once more.
        foreach (var e in again.Database.Entries().ToList())
        {
            if (rng.Next(2) == 0) continue;
            foreach (var f in e.CustomFields.Where(f => !f.Name.StartsWith(Passkey.Prefix, StringComparison.Ordinal) && rng.Next(2) == 0).ToList())
                e.Edit(ed => ed.Remove(f.Name));
            var kind = e.Kind;
            if (kind is ItemKind.Note && rng.Next(2) == 0) kind = ItemKind.Login; // a note that gets a password becomes an account
            Fill(e, rng, kind is ItemKind.Note ? ItemKind.Note : kind);
            expected[e.Title] = Snapshot(e);
        }
        again.Database.Save();
        var third = await Open("anna@esempio.it", register: false);
        foreach (var (title, before) in expected)
        {
            var e = third.Database.Entries().SingleOrDefault(x => x.Title == title);
            var after = e is null ? "(missing)" : Snapshot(e);
            if (after != before) failures.Add($"--- {title}\n{Diff(before, after)}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures.Take(10)));
    }

    private static string Diff(string a, string b)
    {
        var x = a.Split('\n'); var y = b.Split('\n');
        return string.Join("\n", x.Except(y).Select(l => "- " + Short(l)).Concat(y.Except(x).Select(l => "+ " + Short(l))));
    }

    private static string Short(string s) => s.Length > 120 ? s[..120] + "..." : s;

    /// <summary>
    /// An account of a KeePass archive with a field that happens to start like a card's, an identity's or a key's
    /// ("card_number", "identity_email", "ssh_host"): on the server it stays an account, with its user name,
    /// password, site, code and passkey. Before, it went as a card (or identity, key) and all of these were lost.
    /// </summary>
    [Theory]
    [InlineData("card_number")]
    [InlineData("identity_email")]
    [InlineData("ssh_host")]
    public async Task An_account_with_a_field_named_like_a_card_part_keeps_its_login(string field)
    {
        var vault = await Open("anna@esempio.it", register: true);
        var e = vault.Database.Root.AddEntry("Banca", "anna", "Segreta-1", "https://banca.it", "nota");
        var key = NewPasskey(new Random(1));
        e.Edit(ed =>
        {
            ed.Set(field, "4242", protect: false);
            ed.Set("otp", "otpauth://totp/Banca:anna?secret=JBSWY3DPEHPK3PXP&issuer=Banca", protect: true);
            ed.SetPasskey(key);
        });
        Assert.Equal(ItemKind.Login, e.Kind);
        vault.Database.Save();

        var again = await Open("anna@esempio.it", register: false);
        var back = again.Database.Entries().Single();
        Assert.Equal(("anna", "Segreta-1", "https://banca.it", "nota"), (back.UserName, back.Password, back.Url, back.Notes));
        Assert.Equal(ItemKind.Login, back.Kind);
        Assert.Equal(key.CredentialId, back.Passkey?.CredentialId);
        Assert.Contains(back.CustomFields, f => f.Name == "otp");
        Assert.Contains(back.CustomFields, f => f.Name.EndsWith(field, StringComparison.Ordinal) && f.Value == "4242");
    }
}
