using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>Moving many items at once: into a collection (sealed again, sent together), into a folder, with rights and failures.</summary>
public sealed class BulkMoveTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    public void Dispose() => _server.Dispose();

    private async Task<ServerAccount> Account(string email, bool register = true)
    {
        if (register)
        {
            if (!_server.Db(db => db.Invitations.Any(i => i.Email == email) || db.OrgUsers.Any(o => o.Email == email))) _server.Invite(email);
            await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Server.CreateHandler());
        }
        return await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", _server.Server.CreateHandler());
    }

    private static async Task<ServerVault> Open(ServerAccount a)
    {
        var v = new ServerVault(a);
        await v.LoadAsync();
        return v;
    }

    /// <summary>An owner with collections "Condivise", reserved "Banche" and read-only "Archivio" for Marco, who is confirmed.</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, ServerAccount Marco)> Company()
    {
        var owner = await Account("titolare@esempio.it");
        var admin = new ServerAdmin(owner);
        await admin.CreateOrganizationAsync("Azienda", "Condivise");
        await Open(owner);
        var org = owner.Orgs.Values.Single();
        await admin.CreateCollectionAsync(org, "Banche", reserved: true);
        await admin.CreateCollectionAsync(org, "Archivio", reserved: false);
        var cols = await admin.CollectionsAsync(org);
        await admin.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, ReadOnly: c.Name == "Archivio", HidePasswords: false)));
        await Account("marco@esempio.it");
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        return (owner, org, await Account("marco@esempio.it", register: false));
    }

    [Fact]
    public async Task Only_an_administrator_adds_a_domain_with_separate_addresses_and_everybody_reads_it()
    {
        var (owner, _, marco) = await Company();
        await marco.ReadSettingsAsync();
        Assert.False(marco.CanAddTenantDomains);
        await Assert.ThrowsAsync<ServerRefusedException>(() => marco.AddTenantDomainAsync("portale.example"));
        await owner.ReadSettingsAsync();
        Assert.True(owner.CanAddTenantDomains);
        await owner.AddTenantDomainAsync("https://uno.portale.example/login");
        Assert.Equal(["uno.portale.example"], owner.TenantDomains);
        await owner.AddTenantDomainAsync("gestionale.example");
        await owner.AddTenantDomainAsync("gestionale.example");
        await marco.ReadSettingsAsync();
        Assert.Equal(["uno.portale.example", "gestionale.example"], marco.TenantDomains);
        Assert.True(_server.Db(db => db.Events.Any(e => e.Detail == "domini con più clienti: aggiunto gestionale.example")));
        await Assert.ThrowsAsync<ServerRefusedException>(() => marco.RemoveTenantDomainAsync("gestionale.example"));
        await owner.RemoveTenantDomainAsync("gestionale.example");
        Assert.Equal(["uno.portale.example"], owner.TenantDomains);
        await marco.ReadSettingsAsync();
        Assert.Equal(["uno.portale.example"], marco.TenantDomains);
    }

    private static VaultGroup Group(ServerVault v, string name) => v.Database.Groups().Single(g => g.Name == name);

    [Fact]
    public async Task Three_personal_items_go_into_a_collection_together_and_the_colleague_sees_them()
    {
        var (owner, _, marco) = await Company();
        var v = await Open(owner);
        var items = Enumerable.Range(1, 3).Select(n => v.Database.Root.AddEntry($"Conto {n}", "u", $"segreto-{n}", "https://esempio.it", "")).ToList();
        v.Database.Save();
        var steps = new List<(int, int)>();
        var outcome = await v.MoveAsync(items, Group(v, "Condivise"), new Progress<(int, int)>(steps.Add));
        Assert.Equal(3, outcome.Moved.Count);
        Assert.Empty(outcome.NotMoved);
        Assert.All(items, e => Assert.Equal("Condivise", e.Group.Name));
        Assert.Equal(3, _server.Db(db => db.Ciphers.Count(c => c.OrganizationId != null)));
        // One request for the three: the log has the bulk share of each.
        Assert.Equal(3, _server.Db(db => db.Events.Count(e => e.Detail == "condiviso con l'organizzazione")));
        v.Database.Save();   // nothing more to send
        var mv = await Open(marco);
        Assert.Equal(["segreto-1", "segreto-2", "segreto-3"], mv.Database.Entries().Where(e => e.Group.Name == "Condivise").Select(e => e.Password).Order());
    }

    [Fact]
    public async Task Into_a_reserved_collection_with_the_post_quantum_key_and_back_to_a_folder()
    {
        var (owner, _, marco) = await Company();
        var v = await Open(marco);
        var a = v.Database.Root.AddEntry("Banca A", "u", "pa", "https://a.it", "");
        var b = v.Database.Root.AddEntry("Banca B", "u", "pb", "https://b.it", "");
        v.Database.Save();
        var outcome = await v.MoveAsync([a, b], Group(v, "Banche"));
        Assert.Equal(2, outcome.Moved.Count);
        Assert.All(outcome.Moved, e => Assert.True(v.Rights(e)!.IsReserved));
        // A Bitwarden app of the owner does not see them: sealed with the reserved key, kept from the apps.
        var app = new Client(_server.CreateClient(), "titolare@esempio.it", Pw);
        await app.Login();
        Assert.Empty((await app.Sync())["ciphers"]!.AsArray());
        var ownerView = await Open(owner);
        Assert.Contains(ownerView.Database.Entries(), e => e.Title == "Banca A");

        // Items of the organization do not go back to personal: refused with the reason, left where they are.
        var folder = v.Database.Root.AddGroup("Mia cartella");
        var back = await v.MoveAsync([a], folder);
        Assert.Equal(MoveSkip.StaysInOrganization, back.NotMoved.Single().Reason);
        Assert.Equal("Banche", a.Group.Name);
    }

    [Fact]
    public async Task Rights_read_only_collections_are_not_a_destination_and_read_only_items_stay()
    {
        var (owner, org, marco) = await Company();
        var ov = await Open(owner);
        ov.Database.Groups().Single(g => g.Name == "Archivio").AddEntry("Vecchio", "u", "pv", "https://v.it", "");
        ov.Database.Save();

        var v = await Open(marco);
        Assert.False(v.CanAddTo(Group(v, "Archivio")));
        var mine = v.Database.Root.AddEntry("Mio", "u", "pm", "https://m.it", "");
        v.Database.Save();
        var refused = await v.MoveAsync([mine], Group(v, "Archivio"));
        Assert.Equal(MoveSkip.NotAllowed, refused.NotMoved.Single().Reason);
        Assert.True(mine.Group.IsRoot);

        var old = v.Database.Entries().Single(e => e.Title == "Vecchio");
        var outcome = await v.MoveAsync([old, mine], Group(v, "Condivise"));
        Assert.Equal([mine], outcome.Moved);
        Assert.Equal(MoveSkip.ReadOnly, outcome.NotMoved.Single().Reason);
        Assert.Equal("Archivio", old.Group.Name);
    }

    [Fact]
    public async Task One_item_the_server_refuses_stays_where_it_was_the_others_move()
    {
        var (owner, _, _) = await Company();
        var v = await Open(owner);
        var items = Enumerable.Range(1, 3).Select(n => v.Database.Root.AddEntry($"Voce {n}", "u", $"p{n}", "https://e.it", "")).ToList();
        v.Database.Save();
        // Gone from the server meanwhile (deleted from a Bitwarden app): the batch is refused, then each goes on its own.
        var goneId = _server.Db(db => db.Ciphers.Where(c => c.UserId != null).Select(c => c.Id).ToList()[1]);
        _server.Db(db => { db.Ciphers.Remove(db.Ciphers.Single(c => c.Id == goneId)); return db.SaveChanges(); });
        var outcome = await v.MoveAsync(items, Group(v, "Condivise"));
        Assert.Equal(2, outcome.Moved.Count);
        var failed = outcome.NotMoved.Single();
        Assert.Equal(MoveSkip.Refused, failed.Reason);
        Assert.True(failed.Entry.Group.IsRoot);
        Assert.Equal(2, _server.Db(db => db.Ciphers.Count(c => c.OrganizationId != null)));
    }

    [Fact]
    public async Task Bulk_share_endpoint_all_or_nothing_with_the_rights_of_the_caller()
    {
        var (owner, org, _) = await Company();
        var app = new Client(_server.CreateClient(), "marco@esempio.it", Pw);
        await app.Login();
        await app.Sync();
        var orgKey = app.OrgKeys[org.Id];
        var ids = new List<Guid>();
        for (var n = 0; n < 2; n++)
        {
            var r = await app.Http.PostAsJsonAsync("/api/ciphers", Client.LoginItem(app.UserKey!, $"Bw {n}", "u", "p"));
            ids.Add(Guid.Parse((await r.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString()));
        }
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        var shared = cols.Single(c => c.Name == "Condivise").Id;
        var archive = cols.Single(c => c.Name == "Archivio").Id;
        object Body(IEnumerable<Guid> which, Guid col) => new
        {
            ciphers = which.Select(id => new { id, type = 1, organizationId = org.Id, name = BwCrypto.Encrypt("x", orgKey), login = new { } }).ToArray(),
            collectionIds = new[] { col },
        };
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Http.PutAsJsonAsync("/api/ciphers/share", Body(ids, archive))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await app.Http.PutAsJsonAsync("/api/ciphers/share", Body([ids[0], Guid.NewGuid()], shared))).StatusCode);
        Assert.Equal(0, _server.Db(db => db.Ciphers.Count(c => c.OrganizationId != null)));   // nothing half done
        var ok = await app.Http.PutAsJsonAsync("/api/ciphers/share", Body(ids, shared));
        Assert.True(ok.IsSuccessStatusCode, await ok.Content.ReadAsStringAsync());
        Assert.Equal(2, (await ok.Content.ReadFromJsonAsync<JsonObject>())!["data"]!.AsArray().Count);
        Assert.Equal(2, _server.Db(db => db.Ciphers.Count(c => c.OrganizationId == org.Id)));
    }
}
