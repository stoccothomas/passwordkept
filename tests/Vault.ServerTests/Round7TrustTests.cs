using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies, possibly with one insider holding the organization key: the kind of a collection (reserved or
/// ordinary) is authenticated with the reserved key (see CollectionKind), never taken from the server alone; organizations
/// from before the tags keep working; a session ended while the access token had expired locks all the same.
/// </summary>
public sealed class Round7TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes any JSON answer: method + path + json.</summary>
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

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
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

    /// <summary>An owner, its organization (first collection "Clienti"), and Marco confirmed with his keys pinned on his computer.</summary>
    private async Task<(ServerAccount Owner, ServerAdmin A, OrgInfo Org, OrgKeyPins MarcoPins, Dictionary<string, string> Store)> OrgWithMarco()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var cols = await a.CollectionsAsync(org);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        return (owner, a, org, marcoPins, store);
    }

    private async Task GiveMarco(ServerAdmin a, OrgInfo org, params Guid[] collections)
    {
        var marco = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it");
        foreach (var c in collections) await a.SetCollectionPeopleAsync(org, c, [(marco.Id, new CollectionAccess(c, false, false))]);
    }

    /// <summary>Marco adds an item to <paramref name="group"/>: the server's copy of it, opened with the organization key, or null.</summary>
    private string? AddAndReadWithOrgKey(ServerVault mv, string group, string title, OrgInfo org)
    {
        var before = _server.Db(db => db.Ciphers.Select(c => c.Id).ToHashSet());
        mv.Database.Groups().Single(g => g.Name == group).AddEntry(title, "marco", "pw-NUOVA-SEGRETA", "https://n.example.com", "");
        mv.Database.Save();
        var made = _server.Db(db => db.Ciphers.ToList()).Single(c => !before.Contains(c.Id));
        Assert.Equal(org.Id, made.OrganizationId);
        return Try(JsonNode.Parse(made.Data)!["login"]!["password"]!.ToString(), org.Key!);
    }

    // ================================================================== R7A

    /// <summary>
    /// R7A: a reserved collection made after Marco pinned the keys is told ordinary to him with its items hidden; the server
    /// keeps its tag (0), drops it (1), or puts an ordinary tag made with the organization key in its place (2, an insider).
    /// The kind comes from the tag: reserved, and what Marco writes there is not sealed with the organization key.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task R7A_new_reserved_collection_told_ordinary_with_its_items_hidden_stays_reserved(int mode)
    {
        var (owner, a, org, marcoPins, _) = await OrgWithMarco();
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        await GiveMarco(a, org, r);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        v.Database.Save();
        Assert.NotNull(_server.Db(db => db.Collections.Single(c => c.Id == r).KindTag));
        var forged = CollectionKind.Make(org.Key!, org.Id, r, reserved: false);
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json))
            {
                c["reserved"] = false;
                if (c["id"]!.ToString() != r.ToString()) continue;
                if (mode == 1) c.Remove("kindTag");
                if (mode == 2) c["kindTag"] = forged;
            }
            var ciphers = json["ciphers"]!.AsArray();
            foreach (var c in ciphers.OfType<JsonObject>().Where(c => (bool?)c["reserved"] == true).ToList()) ciphers.Remove(c);
        }));
        var refusals = new List<KeysRefusal>();
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) };
        await mv.LoadAsync();
        Assert.Empty(refusals);
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        // The Company page of an administrator told the same (and an insider's tag) shows it reserved too.
        var liarOwner = await Account("titolare@esempio.it", register: false, lie: (m, p, json) =>
        {
            if (m != "GET" || !p.EndsWith("/collections", StringComparison.Ordinal)) return false;
            foreach (var c in json["data"]!.AsArray().OfType<JsonObject>()) { c["reserved"] = false; if (mode == 2) c["kindTag"] = forged; else if (mode == 1) c.Remove("kindTag"); }
            return true;
        });
        var lo = await Reload(liarOwner);
        Assert.True((await new ServerAdmin(liarOwner).CollectionsAsync(lo)).Single(c => c.Id == r).Reserved);
    }

    /// <summary>An ordinary tag made before the collection turned reserved, handed out again, is older than the reserved one seen.</summary>
    [Fact]
    public async Task R7A_an_old_ordinary_tag_handed_out_again_after_the_collection_turned_reserved_is_refused()
    {
        var (owner, a, org, marcoPins, _) = await OrgWithMarco();
        var col = await a.CreateCollectionAsync(org, "Banche", reserved: false);
        await GiveMarco(a, org, col);
        var oldTag = _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag)!;
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, col, true);
        Assert.NotEqual(oldTag, _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag));
        // Marco reads it reserved once.
        var seen = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await seen.LoadAsync();
        Assert.True(seen.IsReservedGroup(seen.Database.Groups().Single(g => g.Name == "Banche")));
        // Then the server hands out the old ordinary tag again.
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json, col)) { c["reserved"] = false; c["kindTag"] = oldTag; }
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    // ================================================================== R7B

    /// <summary>
    /// R7B: the administrator really makes Archivio ordinary (tagged so); the server flips Banche too. No question at all:
    /// Archivio is ordinary by its tag, Banche stays reserved (no tag says otherwise), nothing to accept by a click.
    /// </summary>
    [Fact]
    public async Task R7B_a_real_unreserve_does_not_carry_along_a_collection_the_server_flipped_with_it()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var ra = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var rb = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { ra, rb }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        ov.Database.Save();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        Assert.Contains(rb.ToString(), store.Values.Single());
        ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, ra, false, []);
        var lie = OnSync(json =>
        {
            foreach (var c in Collections(json, rb)) c["reserved"] = false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
        });
        var refusals = new List<KeysRefusal>();
        var mv = new ServerVault(await Account("marco@esempio.it", register: false, lie: lie)) { KeyCheck = Check(marcoPins, refusals) };
        await mv.LoadAsync();
        Assert.Empty(refusals);
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Archivio")));
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Contains(rb.ToString(), store.Values.Single().Split('|')[2]);
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        // Read again: still no refusal, still reserved.
        var again = new ServerVault(await Account("marco@esempio.it", register: false, lie: lie)) { KeyCheck = Check(marcoPins, refusals) };
        await again.LoadAsync();
        Assert.Empty(refusals);
        Assert.True(again.IsReservedGroup(again.Database.Groups().Single(g => g.Name == "Banche")));
    }

    // ================================================================== code review: an item in a reserved and an ordinary collection

    /// <summary>
    /// An item of reserved A is listed in ordinary B too: B, tagged ordinary, stays ordinary at every reading (no refusal
    /// that would lock the archive); untagged (made before the tags), it is kept reserved, also without a refusal.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_ordinary_collection_listing_an_item_of_a_reserved_one_never_locks_the_archive(bool tagged)
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var ra = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var rb = await a.CreateCollectionAsync(org, "Banche", reserved: false);
        if (!tagged) _server.Db(db => { db.Collections.Single(c => c.Id == rb).KindTag = null; return db.SaveChanges(); });
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { ra, rb }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Archivio").AddEntry("Doppio", "tt", "pw-doppio", "https://d.example.com", "");
        ov.Database.Save();
        var item = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == org.Id).Id);
        _server.Db(db => { db.CollectionCiphers.Add(new CollectionCipher { CollectionId = rb, CipherId = item }); return db.SaveChanges(); });
        var refusals = new List<KeysRefusal>();
        var marcoPins = new OrgKeyPins(new Dictionary<string, string>());
        for (var i = 0; i < 3; i++)
        {
            var mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins, refusals) };
            await mv.LoadAsync();
            Assert.Empty(refusals);
            Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Archivio")));
            Assert.Equal(!tagged, mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        }
    }

    // ================================================================== migration

    /// <summary>
    /// An organization from before the tags: its collections keep their kinds for a member (the rules of before), an
    /// administrator's Passwordkept tags them as it sees them, and from then on a tag taken away, or a new collection
    /// without one, is reserved.
    /// </summary>
    [Fact]
    public async Task Collections_from_before_the_tags_keep_working_get_tagged_by_an_administrator_and_lose_the_old_rules_once_tagged()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var banche = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var varie = await a.CreateCollectionAsync(org, "Varie", reserved: false);
        // As made by an earlier version: no tags.
        _server.Db(db => { foreach (var c in db.Collections) c.KindTag = null; return db.SaveChanges(); });
        var cols = await a.CollectionsAsync(org);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        var mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Varie")));
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.All(_server.Db(db => db.Collections.ToList()), c => Assert.Null(c.KindTag));

        // The owner signs in with this version: it tags them as its computer sees them.
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(ownerPins) }.LoadAsync();
        var tags = _server.Db(db => db.Collections.ToDictionary(c => c.Id, c => c.KindTag));
        Assert.All(tags.Values, Assert.NotNull);
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, banche, tags[banche]!)!.Value.Reserved);
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, varie, tags[varie]!)!.Value.Reserved);
        // A second time: the tags stay as they are.
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(ownerPins) }.LoadAsync();
        Assert.Equal(tags, _server.Db(db => db.Collections.ToDictionary(c => c.Id, c => c.KindTag)));

        // Marco reads the tags: the same kinds, and no collection follows the rules of before any more.
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Varie")));
        var parts = store.Values.Single().Split('|');
        Assert.Equal("1", parts[6]);
        Assert.True(parts.Length < 8 || parts[7].Length == 0);

        // The server takes the tag of Varie away: reserved for Marco now.
        var stripper = await Account("marco@esempio.it", register: false, lie: OnSync(json => { foreach (var c in Collections(json, varie)) c.Remove("kindTag"); }));
        mv = new ServerVault(stripper) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Varie")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Varie", "Nuovo", org));

        // A collection made without a tag (an older Passwordkept, a Bitwarden app) after the tags: reserved for Marco.
        var marcoMember = _server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").Id);
        var nuova = _server.Db(db =>
        {
            var c = new Collection { OrganizationId = org.Id, Name = BwCrypto.Encrypt("Nuova", org.Key!) };
            db.Collections.Add(c);
            db.CollectionUsers.Add(new CollectionUser { CollectionId = c.Id, OrgUserId = marcoMember });
            db.SaveChanges();
            return c.Id;
        });
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Nuova")));
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Varie")));
        // Made ordinary by an administrator from Passwordkept (a tag): ordinary for Marco.
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, nuova, false, []);
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Nuova")));
    }

    [Fact]
    public async Task Only_administrators_tag_collections_made_before_and_a_tag_given_is_never_replaced_that_way()
    {
        var (owner, a, org, _, _) = await OrgWithMarco();
        var varie = await a.CreateCollectionAsync(org, "Varie", reserved: false);
        var tag = _server.Db(db => db.Collections.Single(c => c.Id == varie).KindTag);
        var marco = await Account("marco@esempio.it", register: false);
        var forged = CollectionKind.Make(SymmetricKey.New(), org.Id, varie, true);
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            marco.Api.PostAsync($"api/pk/organizations/{org.Id}/collection-kinds", new { tags = new[] { new { id = varie, kindTag = forged } } }));
        Assert.Equal(HttpStatusCode.Forbidden, e.Status);
        await owner.Api.PostAsync($"api/pk/organizations/{org.Id}/collection-kinds", new { tags = new[] { new { id = varie, kindTag = forged } } });
        Assert.Equal(tag, _server.Db(db => db.Collections.Single(c => c.Id == varie).KindTag));
        await Assert.ThrowsAsync<ServerRefusedException>(() =>
            owner.Api.PostAsync($"api/pk/organizations/{org.Id}/collection-kinds", new { tags = new[] { new { id = varie, kindTag = "not a tag" } } }));
    }

    // ================================================================== Low: the session ended while the access token had expired

    [Fact]
    public async Task A_refused_token_renewal_says_the_session_ended()
    {
        var owner = await Account("titolare@esempio.it");
        Assert.NotEqual("", await owner.Api.GetTextAsync("api/accounts/revision-date"));
        _server.Db(db => { db.Users.Single().Disabled = true; return db.SaveChanges(); });
        typeof(ServerApi).GetField("_accessUntil", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(owner.Api, DateTime.UtcNow.AddMinutes(-1));
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => owner.Api.GetTextAsync("api/accounts/revision-date"));
        Assert.Equal(ServerApi.SessionEndedCode, e.Code);
        e = await Assert.ThrowsAsync<ServerRefusedException>(() => owner.Api.GetAsync("api/sync"));
        Assert.Equal(ServerApi.SessionEndedCode, e.Code);
    }
}
