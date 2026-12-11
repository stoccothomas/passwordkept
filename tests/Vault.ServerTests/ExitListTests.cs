using System.Net;
using System.Net.Http.Json;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>The exit list of a member who leaves: what they reached, what they opened, what was changed since.</summary>
public sealed class ExitListTests : IDisposable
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

    private static VaultGroup Group(ServerVault v, string name) => v.Database.Groups().Single(g => g.Name == name);

    /// <summary>
    /// Marco reaches "Condivise" (may change), "Archivio" (read only), "Segrete" (passwords hidden) and the reserved "Banche";
    /// not "Direzione". One item in each, two in Banche.
    /// </summary>
    private async Task<(ServerAccount Owner, ServerAdmin Admin, OrgInfo Org, ServerAccount Marco, Guid MarcoId)> Company()
    {
        var owner = await Account("titolare@esempio.it");
        var admin = new ServerAdmin(owner);
        await admin.CreateOrganizationAsync("Azienda", "Condivise");
        await Open(owner);
        var org = owner.Orgs.Values.Single();
        foreach (var (name, reserved) in new[] { ("Banche", true), ("Archivio", false), ("Segrete", false), ("Direzione", false) })
            await admin.CreateCollectionAsync(org, name, reserved);
        var cols = await admin.CollectionsAsync(org);
        await admin.InviteAsync(org, ["marco@esempio.it"], 2, cols.Where(c => c.Name != "Direzione")
            .Select(c => new CollectionAccess(c.Id, ReadOnly: c.Name == "Archivio", HidePasswords: c.Name == "Segrete")));
        await Account("marco@esempio.it");
        var marcoMember = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        await admin.ConfirmAsync(org, marcoMember);

        var v = await Open(owner);
        foreach (var (group, title) in new[] { ("Condivise", "Posta"), ("Archivio", "Vecchio"), ("Segrete", "Nascosta"), ("Banche", "Banca X"), ("Banche", "Banca Y"), ("Direzione", "Fuori") })
            Group(v, group).AddEntry(title, "u", "pw-" + title, "https://esempio.it", "");
        v.Database.Save();
        return (owner, admin, org, await Account("marco@esempio.it", register: false), marcoMember.Id);
    }

    [Fact]
    public async Task A_removed_member_has_a_list_by_priority_and_changes_after_leaving_count()
    {
        var (owner, admin, org, marco, marcoId) = await Company();
        // Marco's device syncs (what it received is recorded) and opens one reserved item (logged).
        var mv = await Open(marco);
        await mv.EnsureFullAsync(mv.Database.Entries().Single(e => e.Title == "Banca X"));
        Assert.True(_server.Db(db => db.AccessHistory.Count(h => h.OrgUserId == marcoId)) >= 4);

        // A member is not an administrator: no exit lists.
        var marcoAdmin = new ServerAdmin(marco);
        await Assert.ThrowsAsync<ServerRefusedException>(() => marcoAdmin.ExitListAsync(marco.Orgs.Values.Single(), marcoId));

        // The owner changes one password before removing Marco: Marco may have it already, so it still counts.
        var ov = await Open(owner);
        ov.Database.Entries().Single(e => e.Title == "Vecchio").Edit(e => e.Password = "cambiata-prima");
        ov.Database.Save();
        await Task.Delay(20);
        await admin.RemoveMemberAsync(org, (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it"));
        await Task.Delay(20);

        var former = await admin.FormerMembersAsync(org);
        Assert.Equal("marco@esempio.it", former.Single().Email);
        Assert.Equal(marcoId, former.Single().Id);

        ov = await Open(owner);
        ov.Database.Entries().Single(e => e.Title == "Posta").Edit(e => e.Password = "cambiata-dopo");
        ov.Database.Save();
        ov = await Open(owner);

        var names = (await admin.CollectionsAsync(org)).ToDictionary(c => c.Id, c => c.Name);
        var list = ov.BuildExitList(await admin.ExitListAsync(org, marcoId), names);
        Assert.Equal("removed", list.Data.Status);
        var by = list.Items.ToDictionary(i => i.Entry.Title);
        Assert.DoesNotContain("Fuori", by.Keys);
        Assert.Equal(5, list.Items.Count);
        Assert.Equal((ExitPriority.Opened, ExitReason.OpenedReserved), (by["Banca X"].Priority, by["Banca X"].Reason));
        Assert.NotNull(by["Banca X"].LastOpened);
        Assert.Equal((ExitPriority.NoNeed, ExitReason.ReservedNotOpened), (by["Banca Y"].Priority, by["Banca Y"].Reason));
        Assert.Equal(ExitReason.CouldEdit, by["Posta"].Reason);
        Assert.Equal(ExitReason.ReadOnly, by["Vecchio"].Reason);
        Assert.Equal(ExitReason.PasswordHidden, by["Nascosta"].Reason);
        Assert.Equal(ExitPriority.Received, by["Nascosta"].Priority);
        // Order: the opened reserved one first, the ones never opened last.
        Assert.Equal("Banca X", list.Items[0].Entry.Title);
        Assert.Equal("Banca Y", list.Items[^1].Entry.Title);
        // Changed after the member left: done by itself. Changed before: still to change.
        Assert.True(by["Posta"].ChangedSince);
        Assert.False(by["Vecchio"].ChangedSince);
        Assert.Equal(3, list.ToChange);

        // A tick by hand is kept on the server, and can be taken back.
        var vecchio = by["Vecchio"].CipherId;
        await admin.SetExitMarkAsync(org, marcoId, vecchio, true);
        list = ov.BuildExitList(await admin.ExitListAsync(org, marcoId), names);
        Assert.True(list.Items.Single(i => i.CipherId == vecchio).Marked);
        Assert.Equal(2, list.ToChange);
        await admin.SetExitMarkAsync(org, marcoId, vecchio, false);
        list = ov.BuildExitList(await admin.ExitListAsync(org, marcoId), names);
        Assert.False(list.Items.Single(i => i.CipherId == vecchio).Marked);

        // The server keeps ids and dates only: nothing of the items in clear.
        Assert.DoesNotContain("pw-", list.ToCsv(_ => "p", _ => "s"));
    }

    [Fact]
    public async Task A_present_member_counts_from_the_first_opening_and_the_endpoints_are_for_administrators()
    {
        var (owner, admin, org, marco, marcoId) = await Company();
        // Marco never synced since: what the member reaches now is used.
        var data = await admin.ExitListAsync(org, marcoId);
        Assert.Equal("active", data.Status);
        Assert.NotNull(data.Reference);
        Assert.Equal(4, data.Collections.Count);
        Assert.All(data.Collections, c => Assert.True(c.Current));
        var first = data.Reference;
        await Task.Delay(20);
        Assert.Equal(first, (await admin.ExitListAsync(org, marcoId)).Reference);

        var ov = await Open(owner);
        ov.Database.Entries().Single(e => e.Title == "Posta").Edit(e => e.Password = "nuova");
        ov.Database.Save();
        ov = await Open(owner);
        var names = (await admin.CollectionsAsync(org)).ToDictionary(c => c.Id, c => c.Name);
        Assert.True(ov.BuildExitList(await admin.ExitListAsync(org, marcoId), names).Items.Single(i => i.Entry.Title == "Posta").ChangedSince);

        // Straight to the endpoints: a member gets 403; an unknown member 404; marks only on items of the organization.
        var http = _server.CreateClient();
        var app = new Client(_server.CreateClient(), "marco@esempio.it", Pw);
        await app.Login();
        var r = await app.Http.PostAsJsonAsync($"/api/organizations/{org.Id}/users/{marcoId}/exit-list", new { });
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        r = await app.Http.GetAsync($"/api/organizations/{org.Id}/former-members");
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        var owners = new Client(_server.CreateClient(), "titolare@esempio.it", Pw);
        await owners.Login();
        r = await owners.Http.PostAsJsonAsync($"/api/organizations/{org.Id}/users/{Guid.NewGuid()}/exit-list", new { });
        Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
        r = await owners.Http.PutAsJsonAsync($"/api/organizations/{org.Id}/users/{marcoId}/exit-list/marks/{Guid.NewGuid()}", new { changed = true });
        Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
        r = await http.GetAsync($"/api/organizations/{org.Id}/former-members");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
    }
}
