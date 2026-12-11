// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.Core.Kdbx;
using Vault.Core.Model;
using Xunit;

namespace Vault.Tests;

public class DuplicatesTests
{
    private static VaultDatabase NewDb() => VaultDatabase.Create("T", new CompositeKey("x"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 20));

    [Fact]
    public void A_passkey_moves_whole_and_two_different_passkeys_are_not_merged()
    {
        var db = NewDb();
        Vault.Core.Browser.Passkey Key() => Vault.Core.Browser.WebAuthn.Create(new Vault.Core.Browser.WebAuthn.Registration(
            "github.com", "GitHub", "anna", "YQ", [], true, "{}", [])).Key;
        var old = db.Root.AddEntry("GitHub", "anna", "pw", "https://github.com");
        var copy = db.Root.AddEntry("GitHub", "anna", "pw", "https://github.com");
        var k = Key();
        copy.Edit(ed => ed.SetPasskey(k));
        var kept = Duplicates.Merge(Assert.Single(Duplicates.Find(db.Entries())));
        Assert.Equal(k, kept.Passkey);
        Assert.DoesNotContain(kept.CustomFields, f => f.Name.EndsWith(" (2)"));

        var other = db.Root.AddEntry("GitHub", "anna", "pw", "https://github.com");
        other.Edit(ed => ed.SetPasskey(Key()));
        Assert.Empty(Duplicates.Find(db.Entries()));
    }

    [Fact]
    public void Same_site_user_and_password_are_duplicates_whatever_the_address_looks_like()
    {
        var db = NewDb();
        var a = db.Root.AddEntry("Amazon", "Casa@example.com", "Segreta-1", "https://www.amazon.it/login");
        var b = db.Root.AddGroup("Importati da Edge").AddEntry("amazon.it", "casa@example.com", "Segreta-1", "amazon.it");
        db.Root.AddEntry("Amazon", "casa@example.com", "Altra-2", "amazon.it");          // another password
        db.Root.AddEntry("Amazon", "lavoro@example.com", "Segreta-1", "amazon.it");      // another user
        db.Root.AddEntry("Netflix", "casa@example.com", "Segreta-1", "netflix.com");     // another site
        db.Root.AddEntry("Nota", "", "", "", "testo");                                   // a note
        var groups = Duplicates.Find(db.Entries());
        var g = Assert.Single(groups);
        Assert.Equal(2, g.Count);
        Assert.Contains(a, g, new UuidComparer());
        Assert.Contains(b, g, new UuidComparer());
    }

    [Fact]
    public void Without_an_address_the_title_decides()
    {
        var db = NewDb();
        db.Root.AddEntry("Router ufficio", "admin", "Segreta-1", "");
        db.Root.AddEntry("router ufficio ", "admin", "Segreta-1", "");
        db.Root.AddEntry("Router casa", "admin", "Segreta-1", "");
        Assert.Equal(2, Assert.Single(Duplicates.Find(db.Entries())).Count);
    }

    [Fact]
    public void Merging_keeps_one_with_everything_and_the_others_go_to_the_bin()
    {
        var db = NewDb();
        var a = db.Root.AddEntry("Amazon", "casa@example.com", "Segreta-1", "amazon.it", "Conto di casa.");
        a.Edit(e => { e.Set("PIN", "1234", protect: true); e.Tags = ["acquisti"]; });
        var b = db.Root.AddEntry("Amazon", "casa@example.com", "Segreta-1", "https://www.amazon.it/", "Conto di casa.");
        b.Edit(e => { e.Set("PIN", "9999", protect: true); e.Set("Domanda", "gatto"); e.Favorite = true; e.AddAttachment("ricevuta.pdf", [1, 2, 3]); });
        var c = db.Root.AddEntry("Amazon", "casa@example.com", "Segreta-1", "https://amazon.it/prime", "Prime fino a marzo.");

        var group = Assert.Single(Duplicates.Find(db.Entries()));
        var kept = Duplicates.Merge(group);

        var live = db.Entries().ToList();
        Assert.Single(live);
        Assert.Equal(kept.Uuid, live[0].Uuid);
        Assert.Equal(2, db.Entries(includeRecycleBin: true).Count(e => e.IsInRecycleBin));
        Assert.Contains("Conto di casa.", kept.Notes);
        Assert.Contains("Prime fino a marzo.", kept.Notes);
        Assert.Equal(1, CountOf(kept.Notes, "Conto di casa."));
        Assert.True(kept.IsFavorite);
        Assert.Contains("acquisti", kept.Tags);
        Assert.Contains(kept.CustomFields, f => f.Name == "Domanda" && f.Value == "gatto");
        Assert.Equal(2, kept.CustomFields.Count(f => f.Name.StartsWith("PIN", StringComparison.Ordinal)));
        // Other addresses of the same site are kept too, as further addresses.
        Assert.Contains(kept.CustomFields, f => f.Name.StartsWith("KP2A_URL", StringComparison.Ordinal) && f.Value == "https://amazon.it/prime");
        Assert.Single(kept.CustomFields, f => f.Name.StartsWith("KP2A_URL", StringComparison.Ordinal)); // not "https://www.amazon.it/" again
        Assert.Equal([1, 2, 3], kept.AttachmentData("ricevuta.pdf"));
        Assert.Empty(Duplicates.Find(db.Entries()));
        Assert.NotEmpty(kept.History); // the version before the merge can be put back
    }

    [Fact]
    public void A_subdomain_is_the_same_site_but_two_customers_of_one_service_are_not()
    {
        var db = NewDb();
        db.Root.AddEntry("Zoom", "anna@example.com", "Segreta-1", "https://zoom.us/signin");
        db.Root.AddEntry("Zoom TECH", "anna@example.com", "Segreta-1", "https://us04web.zoom.us/");
        db.Root.AddEntry("SharePoint A", "anna@example.com", "Segreta-1", "https://azienda.sharepoint.com/sites/x");
        db.Root.AddEntry("SharePoint B", "anna@example.com", "Segreta-1", "https://cliente.sharepoint.com");
        db.Root.AddEntry("Pagine A", "anna@example.com", "Segreta-1", "https://anna.github.io");
        db.Root.AddEntry("Pagine B", "anna@example.com", "Segreta-1", "https://luca.github.io");
        db.Root.AddEntry("BBC", "anna@example.com", "Segreta-1", "https://bbc.co.uk");
        db.Root.AddEntry("Amazon UK", "anna@example.com", "Segreta-1", "https://amazon.co.uk");
        db.Root.AddEntry("NAS 1", "admin", "Segreta-1", "https://10.0.0.10");
        db.Root.AddEntry("NAS 2", "admin", "Segreta-1", "https://10.1.1.10");
        var g = Assert.Single(Duplicates.Find(db.Entries()));
        Assert.Equal(["Zoom", "Zoom TECH"], g.Select(e => e.Title).Order());
    }

    [Fact]
    public void A_domain_added_on_the_server_keeps_its_customers_apart()
    {
        var db = NewDb();
        db.Root.AddEntry("Gestionale 1", "anna", "Segreta-1", "https://uno.gestionale.example");
        db.Root.AddEntry("Gestionale 2", "anna", "Segreta-1", "https://due.gestionale.example");
        Assert.Single(Duplicates.Find(db.Entries()));
        try
        {
            Vault.Core.Browser.PublicSuffix.ExtraTenants = ["https://www.gestionale.example/", "nonsense", ""];
            Assert.Equal(["gestionale.example"], Vault.Core.Browser.PublicSuffix.ExtraTenants);
            Assert.Empty(Duplicates.Find(db.Entries()));
        }
        finally { Vault.Core.Browser.PublicSuffix.ExtraTenants = []; }
    }

    [Fact]
    public void Accounts_said_to_be_different_are_not_grouped()
    {
        var db = NewDb();
        var a = db.Root.AddEntry("A", "anna", "Segreta-1", "https://uno.example.com");
        var b = db.Root.AddEntry("B", "anna", "Segreta-1", "https://due.example.com");
        var c = db.Root.AddEntry("C", "anna", "Segreta-1", "https://example.com");
        Assert.Equal(3, Assert.Single(Duplicates.Find(db.Entries())).Count);
        var apart = new HashSet<string> { Duplicates.PairKey(b, a) };
        var g = Assert.Single(Duplicates.Find(db.Entries(), (x, y) => apart.Contains(Duplicates.PairKey(x, y))));
        Assert.Equal(2, g.Count);
        Assert.Contains(g, e => e.Uuid == c.Uuid);
        apart.Add(Duplicates.PairKey(a, c));
        apart.Add(Duplicates.PairKey(c, b));
        Assert.Empty(Duplicates.Find(db.Entries(), (x, y) => apart.Contains(Duplicates.PairKey(x, y))));
    }

    private static int CountOf(string text, string part) => (text.Length - text.Replace(part, "").Length) / part.Length;

    private sealed class UuidComparer : IEqualityComparer<VaultEntry>
    {
        public bool Equals(VaultEntry? x, VaultEntry? y) => x?.Uuid == y?.Uuid;
        public int GetHashCode(VaultEntry obj) => obj.Uuid.GetHashCode();
    }
}
