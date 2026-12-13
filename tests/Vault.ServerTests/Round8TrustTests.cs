using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies, possibly with one insider holding the organization key (not the reserved key): no administrator's
/// Passwordkept ever tags a collection ordinary by itself, a tag holds only for the name of its collection, only
/// administrators change a tag, and the numbers of the tags order the decisions (never a clock).
/// </summary>
public sealed class Round8TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    private sealed class Lying(HttpMessageHandler inner, Func<string, string, JsonObject, bool> change) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var answer = await base.SendAsync(request, ct);
            if (!answer.IsSuccessStatusCode) return answer;
            var text = await answer.Content.ReadAsStringAsync(ct);
            JsonNode? node;
            try { node = JsonNode.Parse(text); } catch { return answer; }
            if (node is not JsonObject json || !change(request.Method.Method, request.RequestUri!.AbsolutePath, json)) return answer;
            answer.Content = new StringContent(json.ToJsonString(), Encoding.UTF8, "application/json");
            return answer;
        }
    }

    /// <summary>Refuses (403) every request to the bulk tagging endpoint, counting them.</summary>
    private sealed class RefuseKinds(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public int Asked;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!request.RequestUri!.AbsolutePath.EndsWith("/collection-kinds", StringComparison.Ordinal)) return base.SendAsync(request, ct);
            Interlocked.Increment(ref Asked);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("{\"message\":\"no\"}", Encoding.UTF8, "application/json") });
        }
    }

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null,
        Func<HttpMessageHandler, HttpMessageHandler>? wrap = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
        if (wrap is not null) handler = wrap(handler);
        return await ServerAccount.SignInAsync(Url, email, Pw, "device-" + email, "Test", handler);
    }

    private static Func<string, string, JsonObject, bool> OnSync(Action<JsonObject> f) => (m, p, j) =>
    {
        if (m != "GET" || p != "/api/sync") return false;
        f(j);
        return true;
    };

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }

    private static Func<ServerAccount, string?> Check(OrgKeyPins pins, List<KeysRefusal>? refusals = null) => a =>
    {
        if (pins.Check(Url, a) is not { } r) return null;
        refusals?.Add(r);
        return r.Kind + " " + r.OrgId;
    };

    private static string? Try(string sealedValue, SymmetricKey k)
    {
        try { return BwCrypto.DecryptString(sealedValue, k); } catch { return null; }
    }

    private static IEnumerable<JsonObject> Collections(JsonObject sync, Guid? only = null) =>
        sync["collections"]!.AsArray().OfType<JsonObject>().Where(c => only is null || c["id"]!.ToString() == only.ToString());

    private string? AddAndReadWithOrgKey(ServerVault mv, string group, string title, OrgInfo org)
    {
        var before = _server.Db(db => db.Ciphers.Select(c => c.Id).ToHashSet());
        mv.Database.Groups().Single(g => g.Name == group).AddEntry(title, "marco", "pw-NUOVA-SEGRETA", "https://n.example.com", "");
        mv.Database.Save();
        var made = _server.Db(db => db.Ciphers.ToList()).Single(c => !before.Contains(c.Id));
        return Try(JsonNode.Parse(made.Data)!["login"]!["password"]!.ToString(), org.Key!);
    }

    private string? TagOf(Guid col) => _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag);

    /// <summary>Server lie: the collection told ordinary, without its tag, its reserved items hidden.</summary>
    private static Func<string, string, JsonObject, bool> HideReserved(Guid col, bool dropTag = true) => OnSync(json =>
    {
        foreach (var c in Collections(json, col)) { c["reserved"] = false; if (dropTag) c.Remove("kindTag"); }
        var ciphers = json["ciphers"]!.AsArray();
        foreach (var c in ciphers.OfType<JsonObject>().Where(c => (bool?)c["reserved"] == true).ToList()) ciphers.Remove(c);
    });

    /// <summary>An owner, its organization (first collection "Clienti"), reserved Banche with one item, Marco confirmed in both.</summary>
    private async Task<(ServerAccount Owner, ServerAdmin A, OrgInfo Org, Guid Banche, Guid Clienti)> OrgWithBanche(bool tagged = true)
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var d = (await a.CollectionsAsync(org)).Single(c => c.Name == "Clienti").Id;
        if (!tagged) _server.Db(db => { foreach (var c in db.Collections) c.KindTag = null; return db.SaveChanges(); });
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { r, d }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        ov.Database.Save();
        return (owner, a, org, r, d);
    }

    // ================================================================== R8A

    /// <summary>
    /// R8A: the owner signs in on a new computer (no pins); the server clears the tag of reserved Banche, says ordinary, hides
    /// its items. The owner's Passwordkept never tags it ordinary by itself: it lists it on the Company page to confirm, by
    /// name. Marco (Banche pinned) keeps it reserved, and what he writes there is not sealed with the organization key.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task R8A_an_administrator_on_a_new_computer_never_tags_a_collection_ordinary_by_itself(bool taggedBefore)
    {
        var (_, _, org, r, _) = await OrgWithBanche(taggedBefore);
        var marcoPins = new OrgKeyPins(new Dictionary<string, string>());
        var first = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await first.LoadAsync();
        Assert.True(first.IsReservedGroup(first.Database.Groups().Single(g => g.Name == "Banche")));

        _server.Db(db => { db.Collections.Single(c => c.Id == r).KindTag = null; return db.SaveChanges(); });
        var liarOwner = await Account("titolare@esempio.it", register: false, lie: HideReserved(r));
        var ownerVault = new ServerVault(liarOwner) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await ownerVault.LoadAsync();
        await ownerVault.Retagging;
        var signed = TagOf(r);
        Assert.True(signed is null || CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", signed) is { Reserved: true });
        // Shown to the owner as waiting for a confirmation (reserved meanwhile), never made ordinary.
        var lo = liarOwner.Orgs[org.Id];
        Assert.True(ownerVault.IsReservedGroup(ownerVault.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Contains(r, lo.KindUnconfirmed);

        var refusals = new List<KeysRefusal>();
        var marco = await Account("marco@esempio.it", register: false, lie: HideReserved(r, dropTag: false));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) };
        await mv.LoadAsync();
        Assert.Empty(refusals);
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>The same owner computer (pins present) tags it reserved again by itself.</summary>
    [Fact]
    public async Task R8A_the_computer_that_remembers_it_tags_it_reserved_again()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(ownerPins) }.LoadAsync();
        _server.Db(db => { db.Collections.Single(c => c.Id == r).KindTag = null; return db.SaveChanges(); });
        var v = new ServerVault(await Account("titolare@esempio.it", register: false, lie: HideReserved(r))) { KeyCheck = Check(ownerPins) };
        await v.LoadAsync();
        await v.Retagging;
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", TagOf(r))!.Value.Reserved);
    }

    /// <summary>A refused tagging does not hold up the reading and is not asked again in the session.</summary>
    [Fact]
    public async Task Tagging_by_itself_runs_after_the_reading_and_a_refusal_is_remembered()
    {
        var (_, _, _, r, _) = await OrgWithBanche();
        _server.Db(db => { db.Collections.Single(c => c.Id == r).KindTag = null; return db.SaveChanges(); });
        RefuseKinds? refuse = null;
        var acc = await Account("titolare@esempio.it", register: false, wrap: h => refuse = new RefuseKinds(h));
        var v = new ServerVault(acc);
        await v.LoadAsync();
        await v.Retagging;
        Assert.Equal(1, refuse!.Asked);
        await v.LoadAsync();
        await v.Retagging;
        Assert.Equal(1, refuse.Asked);
        Assert.Null(TagOf(r));
    }

    // ================================================================== R8F

    /// <summary>
    /// R8F: the server gives ordinary Clienti the sealed name of reserved Banche, lists Banche's items under it, hides
    /// Banche. Clienti's tag holds for the name "Clienti" only: the collection named Banche has no valid tag, it is reserved.
    /// </summary>
    [Fact]
    public async Task R8F_an_ordinary_collection_dressed_as_a_reserved_one_is_reserved()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var refusals = new List<KeysRefusal>();
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            var banche = Collections(json, r).Single();
            Collections(json, d).Single()["name"] = banche["name"]!.ToString();
            json["collections"]!.AsArray().Remove(banche);
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>())
            {
                c["reserved"] = false;
                if (c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) c["collectionIds"] = new JsonArray(d.ToString());
            }
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) };
        await mv.LoadAsync();
        Assert.Empty(refusals);
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>
    /// R8F (second form): no rename. Pinned Banche disappears and its items are listed only in ordinary-tagged Clienti.
    /// Clienti keeps the kind its valid tag gives it (ordinary: round 10, no suspicion from what the server lists), but the
    /// items of Banche keep the reserved key when changed there, and Banche stays remembered as reserved: shown again with
    /// an ordinary flag, it is reserved and a new item there never gets the organization key.
    /// </summary>
    [Fact]
    public async Task R8F_reserved_items_moved_into_an_ordinary_collection_while_the_pinned_one_disappears_keep_the_reserved_key()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var refusals = new List<KeysRefusal>();
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            json["collections"]!.AsArray().Remove(Collections(json, r).Single());
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>())
            {
                c["reserved"] = false;
                if (c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) c["collectionIds"] = new JsonArray(d.ToString());
            }
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) };
        await mv.LoadAsync();
        Assert.Empty(refusals);
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti")));
        var moved = mv.Database.Groups().Single(g => g.Name == "Clienti").Entries.Single(e => e.Title == "Banca esistente");
        await mv.EnsureFullAsync(moved);
        moved.Edit(ed => ed.Password = "pw-cambiata");
        mv.Database.Save();
        var item = _server.Db(db => db.Ciphers.ToList()).Single(c => Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.ReservedKey!) == "Banca esistente");
        Assert.Null(Try(JsonNode.Parse(item.Data)!["login"]!["password"]!.ToString(), org.Key!));
        Assert.Contains(r.ToString(), store.Values.Single().Split('|')[2]);
        // Banche shown again, told ordinary without a tag of it: reserved.
        var back = new ServerVault(await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json, r)) { c["reserved"] = false; c["kindTag"] = null; }
        }))) { KeyCheck = Check(marcoPins, refusals) };
        await back.LoadAsync();
        Assert.True(back.IsReservedGroup(back.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(back, "Banche", "Nuovo", org));
    }

    /// <summary>Renamed by an administrator from Passwordkept: tagged again for the new name. Renamed without the reserved key: reserved (fail safe).</summary>
    [Fact]
    public async Task R8F_a_rename_retags_and_a_rename_without_the_reserved_key_leaves_it_reserved()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Clienti").Rename("Clienti 2026");
        ov.Database.Save();
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti 2026", TagOf(d))!.Value.Reserved);
        var marcoPins = new OrgKeyPins(new Dictionary<string, string>());
        var mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti 2026")));
        // A Bitwarden app (or anyone with the organization key only) renames it: the tag holds no more.
        await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{d}", new { name = BwCrypto.Encrypt("Clienti vecchi", org.Key!) });
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti vecchi")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Clienti vecchi", "Nuovo", org));
    }

    // ================================================================== R8B

    /// <summary>
    /// R8B: an old ordinary tag handed out again to a computer that saw the newer reserved one: refused by its number.
    /// (A computer that never saw the reserved tag cannot tell: the limit of a first use, see OrgKeyPins.)
    /// </summary>
    [Fact]
    public async Task R8B_an_old_ordinary_tag_is_refused_by_a_computer_that_saw_the_reserved_one()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var col = await a.CreateCollectionAsync(org, "Banche", reserved: false);
        var oldTag = TagOf(col)!;
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { col }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var marcoPins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, col, true);
        Assert.Equal(2, CollectionKind.Seq(TagOf(col)));
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json, col)) { c["reserved"] = false; c["kindTag"] = oldTag; }
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        // Made ordinary again by the owner: numbered above, taken (no clock involved).
        ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, col, false, []);
        Assert.Equal(3, CollectionKind.Seq(TagOf(col)));
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
    }

    // ================================================================== R8C

    /// <summary>R8C: a member who manages a collection, not an administrator, cannot give it a tag; a change without the field keeps the tag.</summary>
    [Fact]
    public async Task R8C_only_administrators_change_a_tag_and_a_change_without_it_keeps_it()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var col = await a.CreateCollectionAsync(org, "Varie", reserved: false);
        _server.Db(db => { db.Collections.Single(c => c.Id == col).KindTag = null; return db.SaveChanges(); });
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { col }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        _server.Db(db => { foreach (var cu in db.CollectionUsers) cu.Manage = true; return db.SaveChanges(); });
        var marco = await Account("marco@esempio.it", register: false);
        var junk = CollectionKind.Make(org.Key!, org.Id, col, "Varie", true, 1);
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => marco.Api.PutAsync($"api/organizations/{org.Id}/collections/{col}", new { kindTag = junk }));
        Assert.Equal(HttpStatusCode.Forbidden, e.Status);
        Assert.Null(TagOf(col));
        var tag = CollectionKind.Make(org.ReservedKey!, org.Id, col, "Varie", false, 1);
        await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{col}", new { kindTag = tag });
        await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{col}", new { name = BwCrypto.Encrypt("Varie2", org.Key!) });
        Assert.Equal(tag, TagOf(col));
    }

    /// <summary>A tag comes with the creation only together with an id that is free.</summary>
    [Fact]
    public async Task A_tagged_creation_needs_a_free_id()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var taken = (await a.CollectionsAsync(org)).Single().Id;
        var tag = CollectionKind.Make(org.ReservedKey!, org.Id, taken, "X", false, 1);
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => owner.Api.PostAsync($"api/organizations/{org.Id}/collections",
            new { id = taken, name = BwCrypto.Encrypt("X", org.Key!), kindTag = tag }));
        Assert.Equal(HttpStatusCode.Conflict, e.Status);
        foreach (var id in new[] { org.Id, Guid.Empty })
            await Assert.ThrowsAsync<ServerRefusedException>(() => owner.Api.PostAsync($"api/organizations/{org.Id}/collections",
                new { id, name = BwCrypto.Encrypt("X", org.Key!), kindTag = tag }));
        await Assert.ThrowsAsync<ServerRefusedException>(() => owner.Api.PostAsync($"api/organizations/{org.Id}/collections",
            new { name = BwCrypto.Encrypt("X", org.Key!), kindTag = tag }));
        // Without a tag (a Bitwarden app): made as before, with an id of the server.
        var r = await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Y", org.Key!) });
        Assert.True(Guid.TryParse(r!["id"]!.ToString(), out _));
    }

    /// <summary>A tag sent with the one it replaces is written only while that one is still there: a decision taken meanwhile stays.</summary>
    [Fact]
    public async Task The_bulk_endpoint_never_overwrites_a_decision_taken_meanwhile()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var col = (await a.CollectionsAsync(org)).Single().Id;
        var current = TagOf(col)!;
        var mine = CollectionKind.Make(org.ReservedKey!, org.Id, col, "Clienti", true, 2);
        var r = await owner.Api.PostAsync($"api/pk/organizations/{org.Id}/collection-kinds", new { tags = new[] { new { id = col, kindTag = mine, previous = (string?)null } } });
        Assert.Empty(r!["ids"]!.AsArray());
        Assert.Equal(current, TagOf(col));
        r = await owner.Api.PostAsync($"api/pk/organizations/{org.Id}/collection-kinds", new { tags = new[] { new { id = col, kindTag = mine, previous = (string?)current } } });
        Assert.Equal(col.ToString(), r!["ids"]!.AsArray().Single()!.ToString());
        Assert.Equal(mine, TagOf(col));
    }

    // ================================================================== code review: every creation is tagged in the same request

    [Fact]
    public async Task Collections_made_from_Passwordkept_are_tagged_in_the_same_request()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var first = (await a.CollectionsAsync(org)).Single().Id;
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, first, "Clienti", TagOf(first))!.Value.Reserved);
        var reserved = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, reserved, "Banche", TagOf(reserved))!.Value.Reserved);
        // A group made in the tree of the organization: an ordinary collection, tagged so.
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Azienda").AddGroup("Fornitori").AddEntry("Uno", "u", "p", "https://f.example.com", "");
        v.Database.Save();
        var made = _server.Db(db => db.Collections.ToList()).Select(c => c.Id).Single(id => id != first && id != reserved);
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, made, "Fornitori", TagOf(made))!.Value.Reserved);
        await v.LoadAsync();
        Assert.False(v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == "Fornitori")));
        Assert.DoesNotContain(made, v.Account.Orgs[org.Id].KindUnconfirmed);
    }

    // ================================================================== tags

    [Fact]
    public void A_tag_holds_for_its_collection_name_and_number_only()
    {
        var rk = SymmetricKey.New();
        var (org, col) = (Guid.NewGuid(), Guid.NewGuid());
        var tag = CollectionKind.Make(rk, org, col, "Banche", true, 7);
        Assert.Equal(new CollectionKind.Tag(true, 7), CollectionKind.Read(rk, org, col, "Banche", tag));
        // Trimmed and in one Unicode form: the same name.
        Assert.NotNull(CollectionKind.Read(rk, org, col, "  Banche ", tag));
        var composed = CollectionKind.Make(rk, org, col, "Caffé", false, 1);
        Assert.NotNull(CollectionKind.Read(rk, org, col, "Caffé", composed));
        Assert.Null(CollectionKind.Read(rk, org, col, "Banche2", tag));
        Assert.Null(CollectionKind.Read(rk, org, Guid.NewGuid(), "Banche", tag));
        Assert.Null(CollectionKind.Read(rk, org, col, null, tag));
        Assert.Null(CollectionKind.Read(SymmetricKey.New(), org, col, "Banche", tag));
        Assert.Null(CollectionKind.Read(rk, org, col, "Banche", tag.Replace("v2.7.", "v2.8.")));
        Assert.Null(CollectionKind.Read(rk, org, col, "Banche", "v1.1765000000000." + tag.Split('.')[2]));
        Assert.Null(CollectionKind.Seq("v2.9999999999999999." + tag.Split('.')[2]));
        Assert.Equal(CollectionKind.MaxSeq, CollectionKind.Next(CollectionKind.MaxSeq));
    }

    // ================================================================== malformed bodies, old database

    [Fact]
    public async Task R8D_collection_kinds_endpoint_malformed_bodies_never_fail_the_server()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        var junkMac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        foreach (var body in new[] { "[]", "null", "{\"tags\":null}", "{\"tags\":[null,1,\"x\"]}", "{\"tags\":[{\"id\":5,\"kindTag\":7}]}", "{\"tags\":{}}", "{", "\"str\"",
                     "{\"tags\":[{\"id\":\"" + Guid.NewGuid() + "\",\"kindTag\":\"v2.99999999999999999999." + junkMac + "\"}]}",
                     "{\"tags\":[{\"id\":\"" + Guid.NewGuid() + "\",\"kindTag\":\"v2.999999999999999." + junkMac + "\"}]}" })
        {
            var res = await http.PostAsync($"/api/pk/organizations/{org.Id}/collection-kinds", new StringContent(body, Encoding.UTF8, "application/json"));
            Assert.True((int)res.StatusCode < 500, body);
        }
        var col = (await a.CollectionsAsync(org)).Single().Id;
        foreach (var body in new[] { "{\"kindTag\":\"v2.99999999999999999999." + junkMac + "\"}", "{\"kindTag\":5}" })
        {
            var res = await http.PutAsync($"/api/organizations/{org.Id}/collections/{col}", new StringContent(body, Encoding.UTF8, "application/json"));
            Assert.True((int)res.StatusCode < 500, body);
        }
    }

    [Fact]
    public async Task R8G_kindtag_column_added_on_an_old_sqlite_database()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        _server.Db(db => db.Database.ExecuteSqlRaw("ALTER TABLE \"Collections\" DROP COLUMN \"KindTag\""));
        _server.Db(db => { Schema.Ensure(db); return 0; });
        Assert.True(_server.Db(db => Schema.ColumnExists(db, "Collections", "KindTag")));
        Assert.Null(_server.Db(db => db.Collections.Single().KindTag));
        // Read by the owner: untagged and ordinary for the server, so waiting for a confirmation, never tagged by itself.
        var v = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await v.LoadAsync();
        await v.Retagging;
        Assert.Null(_server.Db(db => db.Collections.Single().KindTag));
        Assert.Single(v.Account.Orgs.Values.Single().KindUnconfirmed);
    }
}
