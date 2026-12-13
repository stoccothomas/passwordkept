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
/// The tags of the kinds of the collections (version 2), round 9: no tag signed for an id the server chose, reserved items
/// as evidence, numbers taken only from tags that open, a reserved collection remembered here keeping its protection after
/// an update, and what the administrator reads and does on the Company page (adapted to the rules of round 10).
/// </summary>
public sealed class Round9TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes the answers of the server, and keeps what the client sent.</summary>
    private sealed class Lying(HttpMessageHandler inner, Func<string, string, JsonObject, bool> change) : DelegatingHandler(inner)
    {
        public readonly List<(string Method, string Path, string Body)> Sent = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            lock (Sent) Sent.Add((request.Method.Method, request.RequestUri!.AbsolutePath, body));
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

    private Lying? _last;

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        var handler = _last = new Lying(_server.Server.CreateHandler(), lie ?? ((_, _, _) => false));
        return await ServerAccount.SignInAsync(Url, email, Pw, "device-" + email, "Test", handler);
    }

    private static Func<string, string, JsonObject, bool> OnSync(Action<JsonObject> f) => (m, p, j) =>
    {
        if (m != "GET" || p != "/api/sync") return false;
        f(j);
        return true;
    };

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }

    private static Func<ServerAccount, string?> Check(OrgKeyPins pins) => a => pins.Check(Url, a) is { } r ? r.Kind + "" : null;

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

    private Guid ItemId(string title, OrgInfo org) =>
        _server.Db(db => db.Ciphers.ToList()).Single(c => c.OrganizationId == org.Id && Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.ReservedKey!) == title
                                                          || c.OrganizationId == org.Id && Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.Key!) == title).Id;

    private string? PasswordWithOrgKey(Guid item, OrgInfo org) =>
        Try(JsonNode.Parse(_server.Db(db => db.Ciphers.Single(c => c.Id == item)).Data)!["login"]!["password"]!.ToString(), org.Key!);

    /// <summary>The collections remembered as reserved in a pin (its third part).</summary>
    private static string[] PinnedIn(Dictionary<string, string> store) => store.Values.Single().Split('|') is { Length: > 2 } p ? p[2].Split(',') : [];

    /// <summary>An owner, its organization (first collection "Clienti"), reserved Banche with one item, Marco confirmed in both.</summary>
    private async Task<(ServerAccount Owner, ServerAdmin A, OrgInfo Org, Guid Banche, Guid Clienti)> OrgWithBanche()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var d = (await a.CollectionsAsync(org)).Single(c => c.Name == "Clienti").Id;
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { r, d }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        ov.Database.Save();
        return (owner, a, org, r, d);
    }

    private void Link(Guid item, Guid collection, bool on = true) => _server.Db(db =>
    {
        if (on) db.CollectionCiphers.Add(new CollectionCipher { CollectionId = collection, CipherId = item });
        else db.CollectionCiphers.Remove(db.CollectionCiphers.Single(cc => cc.CollectionId == collection && cc.CipherId == item));
        return db.SaveChanges();
    });

    /// <summary>Deleted elsewhere (another computer, the console): with its links to items.</summary>
    private void DeleteCollection(Guid col) => _server.Db(db =>
    {
        db.CollectionCiphers.RemoveRange(db.CollectionCiphers.Where(cc => cc.CollectionId == col));
        db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => cu.CollectionId == col));
        db.Collections.Remove(db.Collections.Single(c => c.Id == col));
        return db.SaveChanges();
    });

    private void DropTag(params Guid[] cols) => _server.Db(db =>
    {
        foreach (var c in db.Collections.Where(c => cols.Contains(c.Id))) c.KindTag = null;
        return db.SaveChanges();
    });

    // ================================================================== L1

    /// <summary>
    /// L1: the server answers a creation with the id of reserved Banche. No tag is signed for an id this computer did not
    /// choose: Banche keeps its reserved tag, and every computer (new, updated from 0.3.40, or remembering it) keeps it reserved.
    /// </summary>
    [Theory]
    [InlineData("fresh")]
    [InlineData("upgraded")]
    [InlineData("pinned")]
    public async Task L1_no_tag_is_signed_for_an_id_the_server_chose(string which)
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var before = TagOf(r);
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var liar = await Account("titolare@esempio.it", register: false, lie: (m, p, j) =>
        {
            if (m == "POST" && p.EndsWith("/collections", StringComparison.Ordinal)) { j["id"] = r.ToString(); return true; }
            return false;
        });
        var sent = _last!;
        var lo = await Reload(liar);
        var posted = await new ServerAdmin(liar, new MemberKeyPins(new Dictionary<string, string>())).CreateCollectionAsync(lo, "Banche", reserved: false);
        Assert.Equal(r, posted);
        Assert.Equal(before, TagOf(r));
        Assert.DoesNotContain(sent.Sent, s => s.Method == "PUT" && s.Path.Contains(r.ToString()));
        var nameCipher = JsonNode.Parse(sent.Sent.First(s => s.Path.EndsWith("/collections", StringComparison.Ordinal)).Body)!["name"]!.ToString();
        if (which == "fresh") store.Clear();
        if (which == "upgraded")
            foreach (var k in store.Keys.ToList())
            {
                var parts = store[k].Split('|').ToList();
                while (parts.Count < 9) parts.Add("");
                parts[6] = "1";
                store[k] = string.Join("|", parts);
            }
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json, r)) { c["reserved"] = false; c["name"] = nameCipher; }
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(x => x.Name == "Banche")));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>L1, the organization: a server answering with a first collection of its own gets no tag for it.</summary>
    [Fact]
    public async Task L1_the_first_collection_with_an_id_of_the_server_gets_no_tag()
    {
        var other = Guid.NewGuid();
        var owner = await Account("titolare@esempio.it", lie: (m, p, j) =>
        {
            if (m != "POST" || p != "/api/organizations") return false;
            j["collectionId"] = other.ToString();
            return true;
        });
        var sent = _last!;
        await new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>())).CreateOrganizationAsync("Azienda", "Clienti");
        Assert.DoesNotContain(sent.Sent, s => s.Method == "PUT" && s.Path.Contains("/collections/"));
        Assert.DoesNotContain(sent.Sent, s => s.Body.Contains(other.ToString()));
    }

    // ================================================================== L2

    /// <summary>
    /// L2: an untagged collection the server says ordinary, listing only items sealed with the reserved key: reserved and
    /// tagged so by an administrator's Passwordkept, never listed to confirm as ordinary.
    /// </summary>
    [Fact]
    public async Task L2_a_collection_holding_reserved_items_is_tagged_reserved_not_listed_to_confirm()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        var fake = Guid.NewGuid();
        var liar = await Account("titolare@esempio.it", register: false, lie: OnSync(json =>
        {
            var copy = (JsonObject)Collections(json, d).Single().DeepClone();
            copy["id"] = fake.ToString(); copy.Remove("kindTag"); copy["reserved"] = false;
            json["collections"]!.AsArray().Add(copy);
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>())
                if (c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) { c["collectionIds"] = new JsonArray(fake.ToString()); c["reserved"] = false; }
        }));
        var v = new ServerVault(liar) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        var oi = liar.Orgs[org.Id];
        Assert.Contains(fake, oi.CollectionsHoldingReserved);
        Assert.DoesNotContain(fake, oi.KindUnconfirmed);
        Assert.Contains(fake, oi.KindToRetag);
        Assert.Contains(fake, oi.KindReserved);
    }

    // ================================================================== L3

    /// <summary>
    /// L3: the server gives a tag that does not open, numbered at the top. The next decision is numbered from what opens
    /// (or was seen here), never from that number: an administrator can still make the collection ordinary afterwards.
    /// </summary>
    [Theory]
    [InlineData("999999999999999")]
    [InlineData("999999999999")]
    public async Task L3_a_raw_number_at_the_top_does_not_leave_a_collection_stuck_reserved(string number)
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var junk = $"v2.{number}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var liar = await Account("titolare@esempio.it", register: false, lie: OnSync(json => { foreach (var c in Collections(json, r)) c["kindTag"] = junk; }));
        var sent = _last!;
        var v = new ServerVault(liar) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await v.LoadAsync();
        await v.Retagging;
        var tag = JsonNode.Parse(sent.Sent.Single(s => s.Path.EndsWith("/collection-kinds", StringComparison.Ordinal)).Body)!["tags"]![0]!["kindTag"]!.ToString();
        Assert.True(CollectionKind.Seq(tag) < 10, tag);
        // A malicious server keeps it anyway.
        _server.Db(db => { db.Collections.Single(c => c.Id == r).KindTag = tag; return db.SaveChanges(); });
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        var ov2 = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await ov2.LoadAsync();
        await ov2.Retagging;
        Assert.False(ov2.IsReservedGroup(ov2.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", TagOf(r))!.Value.Reserved);
    }

    [Fact]
    public void L3_a_tag_numbered_above_the_cap_is_no_tag()
    {
        var rk = SymmetricKey.New();
        var (org, col) = (Guid.NewGuid(), Guid.NewGuid());
        var mac = CollectionKind.Make(rk, org, col, "Banche", true, 1).Split('.')[2];
        Assert.Null(CollectionKind.Seq($"v2.{CollectionKind.MaxSeq + 1}.{mac}"));
        Assert.Equal(CollectionKind.MaxSeq, CollectionKind.Seq($"v2.{CollectionKind.MaxSeq}.{mac}"));
        Assert.Equal(CollectionKind.MaxSeq, CollectionKind.Seq(CollectionKind.Make(rk, org, col, "Banche", true, long.MaxValue)));
        Assert.True(CollectionKind.MaxSeq <= 1_000_000_000_000);
    }

    // ================================================================== L4

    /// <summary>L4: the endpoints changed for the tags never fail (500), also with the same chosen id sent at once.</summary>
    [Fact]
    public async Task L4_malformed_bodies_and_a_race_on_the_same_id_never_fail_the_server()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var col = (await a.CollectionsAsync(org)).Single().Id;
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        var name = BwCrypto.Encrypt("X", org.Key!);
        var mac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var tag = "v2.1." + mac;
        var fails = new List<string>();
        async Task<HttpStatusCode> Send(HttpMethod m, string path, string body)
        {
            var res = await http.SendAsync(new HttpRequestMessage(m, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
            if ((int)res.StatusCode >= 500) lock (fails) fails.Add($"{m} {path} {body[..Math.Min(body.Length, 200)]} -> {(int)res.StatusCode}");
            return res.StatusCode;
        }
        var colBodies = new[]
        {
            $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":5}}", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":{{}}}}",
            $"{{\"name\":\"{name}\",\"kindTag\":5,\"id\":\"{Guid.NewGuid()}\"}}", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{org.Id}\"}}",
            $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{col}\"}}", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{owner.UserId}\"}}",
            $"{{\"name\":\"{name}\",\"kindTag\":\"v2.0.{mac}\",\"id\":\"{Guid.NewGuid()}\"}}",
        };
        foreach (var b in colBodies) await Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", b);
        var same = Guid.NewGuid();
        var race = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ =>
            Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{same}\"}}")));
        Assert.Equal(1, race.Count(s => s == HttpStatusCode.OK));
        Assert.All(race.Where(s => s != HttpStatusCode.OK), s => Assert.Equal(HttpStatusCode.Conflict, s));
        var kinds = new[]
        {
            $"{{\"tags\":[{{\"id\":\"{col}\",\"kindTag\":\"{tag}\",\"kind\":5}}]}}", $"{{\"tags\":[{{\"id\":\"{col}\",\"kindTag\":\"{tag}\",\"kind\":{{}}}}]}}",
            $"{{\"tags\":[{{\"id\":\"{col}\",\"kindTag\":\"{tag}\",\"kind\":\"{new string('x', 10000)}\"}}]}}",
        };
        foreach (var b in kinds) await Send(HttpMethod.Post, $"/api/pk/organizations/{org.Id}/collection-kinds", b);
        Assert.Empty(fails);
        Assert.Equal(1, _server.Db(db => db.Collections.Count(c => c.Id == same)));
    }

    // ================================================================== CR1

    /// <summary>
    /// CR1 (round 10): a collection made ordinary from this computer still lists an item sealed with the reserved key (it is
    /// in Banche too). Its tag disappears: an item sealed with the reserved key is a sign of reserved, so it is tagged
    /// reserved by itself (never ordinary by itself); an administrator makes it ordinary again, and then it is.
    /// </summary>
    [Fact]
    public async Task CR1_a_collection_that_loses_its_tag_while_listing_reserved_items_is_tagged_reserved_and_can_be_made_ordinary_again()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        Link(ItemId("Banca esistente", org), d);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, d, false, []);
        DropTag(d);
        var again = await Account("titolare@esempio.it", register: false);
        var v = new ServerVault(again) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        var oi = again.Orgs[org.Id];
        Assert.Contains(d, oi.CollectionsHoldingReserved);
        Assert.Contains(d, oi.KindToRetag);
        Assert.DoesNotContain(d, oi.KindUnconfirmed);
        await v.Retagging;
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti", TagOf(d))!.Value.Reserved);
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", TagOf(r))!.Value.Reserved);
        v = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        await v.SetCollectionReservedAsync(org.Id, d, false, []);
        Assert.False(v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.False(CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti", TagOf(d))!.Value.Reserved);
    }

    // ================================================================== CR2

    /// <summary>
    /// CR2 (round 10): a reserved collection deleted elsewhere stays remembered as reserved (a server hiding it looks the
    /// same): nothing else waits on it.
    /// </summary>
    [Fact]
    public async Task CR2_a_reserved_collection_deleted_elsewhere_stays_remembered()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        Assert.Contains(r.ToString(), PinnedIn(store));
        DeleteCollection(r);
        for (var i = 1; i <= OrgKeyPinsReadings + 1; i++)
        {
            var mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(pins) };
            await mv.LoadAsync();
            Assert.Contains(r.ToString(), PinnedIn(store));
            Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti")));
            Assert.Empty(mv.Account.Orgs[org.Id].KindUnconfirmed);
        }
    }

    private const int OrgKeyPinsReadings = 3;

    /// <summary>CR2: deleted from this computer: forgotten at once.</summary>
    [Fact]
    public async Task CR2_a_reserved_collection_deleted_here_is_forgotten_at_once()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        var ov = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await ov.LoadAsync();
        var r = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs[org.Id], "Vuota", reserved: true);
        await ov.LoadAsync();
        Assert.Contains(r.ToString(), PinnedIn(store));
        ov.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        ov.Database.Save();
        Assert.Equal(0, _server.Db(db => db.Collections.Count(c => c.Id == r)));
        await ov.LoadAsync();
        Assert.DoesNotContain(r.ToString(), PinnedIn(store));
    }

    /// <summary>
    /// CR2 (round 10): Banche deleted elsewhere while its item is also in ordinary Clienti. Clienti keeps its valid ordinary
    /// tag: ordinary on both computers, nothing to confirm; the item keeps the reserved key; Banche stays remembered on
    /// Marco's computer.
    /// </summary>
    [Fact]
    public async Task CR2_an_ordinary_collection_listing_items_of_a_deleted_reserved_one_stays_ordinary_and_the_items_keep_the_reserved_key()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var item = ItemId("Banca esistente", org);
        Link(item, d);
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        var marcoStore = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(marcoStore);
        var ownerVault = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(ownerPins) };
        await ownerVault.LoadAsync();
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        DeleteCollection(r);

        await ownerVault.LoadAsync();
        await ownerVault.Retagging;
        Assert.False(ownerVault.IsReservedGroup(ownerVault.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.Empty(ownerVault.Account.Orgs[org.Id].KindUnconfirmed);
        var mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Clienti")));
        var e = mv.Database.Groups().Single(g => g.Name == "Clienti").Entries.Single(x => x.Title == "Banca esistente");
        await mv.EnsureFullAsync(e);
        e.Edit(ed => ed.Password = "pw-cambiata");
        mv.Database.Save();
        Assert.Null(PasswordWithOrgKey(item, org));
        Assert.Contains(r.ToString(), PinnedIn(marcoStore));
    }

    // ================================================================== CR3

    /// <summary>
    /// CR3 (round 10): "confirm all" on two collections waiting for a confirmation, one holding an item added meanwhile with
    /// the reserved key: listed before, and it leaves the reserved key.
    /// </summary>
    [Fact]
    public async Task CR3_an_item_added_meanwhile_to_collections_confirmed_together_leaves_the_reserved_key()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var d = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Uno", org.Key!) }))!["id"]!.ToString());
        var x = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Due", org.Key!) }))!["id"]!.ToString());
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) };
        await ov.LoadAsync();
        var oi = ov.Account.Orgs[org.Id];
        Assert.Contains(d, oi.KindUnconfirmed);
        Assert.Contains(x, oi.KindUnconfirmed);
        ov.Database.Groups().Single(g => g.Name == "Uno").AddEntry("Nuova", "tt", "pw-nuova", "https://n.example.com", "");
        ov.Database.Save();
        var item = ItemId("Nuova", org);
        Assert.Null(PasswordWithOrgKey(item, org));
        Assert.Equal(item, ov.ItemsLeavingReserved(org.Id, [d, x]).Single().Id);
        Assert.Equal(2, await ov.ConfirmOrdinaryAsync(org.Id, [d, x]));
        Assert.Equal("pw-nuova", PasswordWithOrgKey(item, org));
    }

    // ================================================================== CR4

    /// <summary>
    /// CR4: Marco's computer remembers Banche as reserved and is updated from 0.3.40 (numbers forgotten). The server hands
    /// out an old ordinary tag of Banche (it was ordinary for a while): not taken, Banche stays reserved, and is listed to be
    /// tagged reserved again. Once a reserved tag was seen here, a newer ordinary decision is taken.
    /// </summary>
    [Fact]
    public async Task CR4_after_the_update_an_old_ordinary_tag_does_not_unreserve_a_collection_remembered_reserved()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        var oldOrdinary = TagOf(r)!;
        await ov.SetCollectionReservedAsync(org.Id, r, true);
        foreach (var k in store.Keys.ToList())
        {
            var parts = store[k].Split('|').ToList();
            while (parts.Count < 9) parts.Add("");
            parts[6] = "1";
            parts[8] = r + ":1765432100000";
            store[k] = string.Join("|", parts.Take(9));
        }
        var marco = await Account("marco@esempio.it", register: false, lie: OnSync(json =>
        {
            foreach (var c in Collections(json, r)) { c["reserved"] = false; c["kindTag"] = oldOrdinary; }
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.True(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Contains(r, marco.Orgs[org.Id].KindToRetag);
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        // Read honestly: the reserved tag is seen; a newer ordinary decision is then taken.
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        mv = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        Assert.False(mv.IsReservedGroup(mv.Database.Groups().Single(g => g.Name == "Banche")));
    }

    // ================================================================== CR7

    /// <summary>
    /// CR7: a member who manages a tagged collection but cannot tag it again does not rename it from Passwordkept (it would
    /// turn reserved, waiting for a confirmation, for everyone holding the reserved key): refused, the name stays. An
    /// administrator holding the reserved key renames it; an untagged collection can be renamed by its manager.
    /// </summary>
    [Fact]
    public async Task CR7_a_tagged_collection_is_renamed_only_by_whoever_can_tag_it_again()
    {
        var (owner, a, org, _, d) = await OrgWithBanche();
        var loose = await a.CreateCollectionAsync(org, "Varie", reserved: false);
        await a.SetCollectionPeopleAsync(org, loose, (await a.MembersAsync(org)).Select(m => (m.Id, new CollectionAccess(loose, false, false, true))));
        DropTag(loose);
        _server.Db(db => { foreach (var cu in db.CollectionUsers) cu.Manage = true; return db.SaveChanges(); });
        var marco = await Account("marco@esempio.it", register: false);
        var mv = new ServerVault(marco);
        await mv.LoadAsync();
        var clienti = mv.Database.Groups().Single(g => g.Name == "Clienti");
        Assert.False(mv.CanRenameGroup(clienti));
        Assert.True(mv.CanRenameGroup(mv.Database.Groups().Single(g => g.Name == "Varie")));
        var before = TagOf(d);
        clienti.Rename("Clienti di Marco");
        Assert.Throws<ServerSaveException>(() => mv.Database.Save());
        Assert.Equal(before, TagOf(d));
        var ov = new ServerVault(owner); await ov.LoadAsync();
        Assert.NotNull(ov.Database.Groups().SingleOrDefault(g => g.Name == "Clienti"));
        Assert.True(ov.CanRenameGroup(ov.Database.Groups().Single(g => g.Name == "Clienti")));
        // The untagged one: renamed by its manager as before.
        mv = new ServerVault(await Account("marco@esempio.it", register: false));
        await mv.LoadAsync();
        mv.Database.Groups().Single(g => g.Name == "Varie").Rename("Varie 2026");
        mv.Database.Save();
        Assert.Equal("Varie 2026", BwCrypto.DecryptString(_server.Db(db => db.Collections.Single(c => c.Id == loose)).Name, org.Key!));
    }

    // ================================================================== CR8, CR9

    /// <summary>
    /// CR8: two collections confirmed, one changed meanwhile elsewhere: the count says one. CR9: the log tells a reserved
    /// tag put by itself from an ordinary confirmation.
    /// </summary>
    [Fact]
    public async Task CR8_the_count_of_confirmed_collections_is_told_and_CR9_the_log_tells_the_kinds_apart()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var one = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Uno", org.Key!) }))!["id"]!.ToString());
        var two = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Due", org.Key!) }))!["id"]!.ToString());
        DropTag(r);
        var ov = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await ov.LoadAsync();
        await ov.Retagging;
        Assert.Contains(_server.Db(db => db.Events.Where(e => e.CollectionId == r).Select(e => e.Detail).ToList()), x => x == "tipo riservato");
        var oi = ov.Account.Orgs[org.Id];
        Assert.Contains(one, oi.KindUnconfirmed);
        Assert.Contains(two, oi.KindUnconfirmed);
        // Decided meanwhile elsewhere.
        _server.Db(db => { db.Collections.Single(c => c.Id == two).KindTag = CollectionKind.Make(org.ReservedKey!, org.Id, two, "Due", true, 1); return db.SaveChanges(); });
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(org.Id, [one, two]));
        Assert.Contains(_server.Db(db => db.Events.Where(e => e.CollectionId == one).Select(e => e.Detail).ToList()), x => x == "confermata come normale");
    }

    // ================================================================== audit: make ordinary without being in the collection

    /// <summary>
    /// An administrator who is not in a reserved collection (administrators not reaching every collection) does not get its
    /// name, which the tag holds: making it ordinary is refused here, nothing is sent (never an ordinary flag without a tag,
    /// ordinary for the Bitwarden apps and reserved for whoever holds the reserved key). Here the server would accept it.
    /// </summary>
    [Fact]
    public async Task Making_ordinary_a_collection_this_administrator_is_not_in_is_refused()
    {
        var (_, a, org, _, _) = await OrgWithBanche();
        var z = await a.CreateCollectionAsync(org, "Segreta", reserved: true);
        var tag = TagOf(z);
        var hidden = await Account("titolare@esempio.it", register: false, lie: OnSync(json => json["collections"]!.AsArray().Remove(Collections(json, z).Single())));
        var sent = _last!;
        var ov = new ServerVault(hidden);
        await ov.LoadAsync();
        Assert.False(ov.Account.Orgs[org.Id].CanTagKind(z, requireAdmin: true));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(org.Id, z, false, []));
        Assert.DoesNotContain(sent.Sent, s => s.Method == "PUT" && s.Path.Contains(z.ToString()));
        Assert.Equal(tag, TagOf(z));
        Assert.True(_server.Db(db => db.Collections.Single(c => c.Id == z).Reserved));
    }
}
