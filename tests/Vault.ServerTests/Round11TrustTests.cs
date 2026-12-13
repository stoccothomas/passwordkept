using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;
/// <summary>
/// The tags of the kinds of the collections, round 11. What versions before 0.3.44 remembered of the kinds is not read (a
/// computer updated from one starts as a new one for the kinds); a rename keeps the number of an ordinary decision; a new
/// decision counts the number of a tag that does not open, bounded; what is decided here is remembered at once, per
/// organization. Each attack test must fail.
/// </summary>
public sealed class Round11TrustTests : IDisposable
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

    private static string Part(string pin, int i) => pin.Split('|') is var p && p.Length > i ? p[i] : "";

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

    private static Func<string, string, JsonObject, bool> ShowOrdinary(Guid r, string? tag, bool hideItems) => OnSync(json =>
    {
        foreach (var c in Collections(json, r)) { c["reserved"] = false; c["kindTag"] = tag is null ? null : JsonValue.Create(tag); }
        var ciphers = json["ciphers"]!.AsArray();
        foreach (var c in ciphers.OfType<JsonObject>().ToList())
        {
            c["reserved"] = false;
            if (hideItems && c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) ciphers.Remove(c);
        }
    });

    private static Func<string, string, JsonObject, bool> SaysOrdinary(Guid r) => OnSync(json =>
    {
        foreach (var c in Collections(json, r)) c["reserved"] = false;
    });

    private async Task<ServerVault> Read(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie = null)
    {
        var v = new ServerVault(await Account(email, register: false, lie: lie)) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        return v;
    }

    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    /// <summary>Banche made ordinary and reserved again by the owner: the ordinary tag of then (numbered 2), which the server keeps.</summary>
    private async Task<string> OldOrdinaryTag(ServerAccount owner, OrgInfo org, Guid r)
    {
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        var old = TagOf(r)!;
        await ov.SetCollectionReservedAsync(org.Id, r, true);
        return old;
    }

    // ================================================================== F1 (R11A): a rename is no newer decision

    /// <summary>
    /// R11A: the owner on a new computer is shown an old ordinary tag of Banche (reserved since) and renames it twice, in
    /// normal use. Each rename keeps the number of that ordinary decision: it never climbs above the reserved decision
    /// Marco remembers, and Marco's computer keeps Banche reserved.
    /// </summary>
    [Fact]
    public async Task R11A_renames_on_a_new_computer_never_climb_above_a_reserved_decision()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        var oldOrdinary = await OldOrdinaryTag(owner, org, r);
        Assert.Equal(new CollectionKind.Tag(false, 2), CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", oldOrdinary));
        await Read("marco@esempio.it", mp);   // the reserved decision, numbered 3
        var fresh = new OrgKeyPins(new Dictionary<string, string>());
        var fv = await Read("titolare@esempio.it", fresh, ShowOrdinary(r, oldOrdinary, hideItems: true));
        fv.Database.Groups().Single(x => x.Name == "Banche").Rename("Banche 2026");
        fv.Database.Save();
        Assert.Equal(new CollectionKind.Tag(false, 2), CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche 2026", TagOf(r)));
        var fv2 = await Read("titolare@esempio.it", fresh, ShowOrdinary(r, TagOf(r), hideItems: true));
        fv2.Database.Groups().Single(x => x.Name == "Banche 2026").Rename("Banche");
        fv2.Database.Save();
        Assert.Equal(new CollectionKind.Tag(false, 2), CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", TagOf(r)));
        var mv = await Read("marco@esempio.it", mp, SaysOrdinary(r));
        Assert.True(Reserved(mv, "Banche"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>
    /// Nested collections: renaming the group above changes the names of the collections inside. Each ordinary one keeps
    /// its number; a nested one made reserved (seen by Marco), shown ordinary with its old tag to a new computer of the owner,
    /// stays below the reserved decision through two renames of the group above, and Marco keeps it reserved.
    /// </summary>
    [Fact]
    public async Task Nested_collections_renamed_with_the_group_above_keep_their_numbers()
    {
        var (owner, a, org, _, d) = await OrgWithBanche();
        var it = await a.CreateCollectionAsync(org, "Clienti/Italia", reserved: false);
        var de = await a.CreateCollectionAsync(org, "Clienti/Germania", reserved: false);
        await a.SetCollectionPeopleAsync(org, it, (await a.MembersAsync(org)).Select(m => (m.Id, new CollectionAccess(it, false, false, m.Email == "titolare@esempio.it"))));
        var oldOrdinary = TagOf(it)!;
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await ov.SetCollectionReservedAsync(org.Id, it, true);
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        Assert.True(Reserved(await Read("marco@esempio.it", mp), "Italia"));
        var fresh = new OrgKeyPins(new Dictionary<string, string>());
        foreach (var (from, to) in new[] { ("Clienti", "Clienti 2026"), ("Clienti 2026", "Clienti") })
        {
            var fv = await Read("titolare@esempio.it", fresh, ShowOrdinary(it, from == "Clienti" ? oldOrdinary : TagOf(it), hideItems: true));
            Assert.False(Reserved(fv, "Italia"));
            fv.Database.Groups().Single(x => x.Name == from).Rename(to);
            fv.Database.Save();
            Assert.Equal(new CollectionKind.Tag(false, 1), CollectionKind.Read(org.ReservedKey!, org.Id, d, to, TagOf(d)));
            Assert.Equal(new CollectionKind.Tag(false, 1), CollectionKind.Read(org.ReservedKey!, org.Id, de, to + "/Germania", TagOf(de)));
            Assert.Equal(new CollectionKind.Tag(false, 1), CollectionKind.Read(org.ReservedKey!, org.Id, it, to + "/Italia", TagOf(it)));
        }
        var mv = await Read("marco@esempio.it", mp, SaysOrdinary(it));
        Assert.True(Reserved(mv, "Italia"));
        Assert.False(Reserved(mv, "Clienti"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Italia", "Nuovo", org));
    }

    /// <summary>
    /// A rename by an administrator of a collection whose tag does not open here (garbled by the server): no ordinary tag
    /// is signed, the collection waits for an administrator to confirm it.
    /// </summary>
    [Fact]
    public async Task A_rename_without_a_valid_tag_signs_nothing_and_leaves_the_collection_to_confirm()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var bad = "v2.1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()),
            OnSync(json => { foreach (var c in Collections(json, d)) c["kindTag"] = bad; }));
        var sent = _last!;
        Assert.Contains(d, ov.Account.Orgs[org.Id].KindUnconfirmed);
        ov.Database.Groups().Single(x => x.Name == "Clienti").Rename("Clienti 2026");
        ov.Database.Save();
        var put = sent.Sent.Single(s => s.Method == "PUT" && s.Path.EndsWith("/collections/" + d, StringComparison.Ordinal));
        Assert.Null(JsonNode.Parse(put.Body)!["kindTag"]);
        var again = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Contains(d, again.Account.Orgs[org.Id].KindUnconfirmed);
        Assert.True(Reserved(again, "Clienti 2026"));
    }

    // ================================================================== F3: the server's word alone

    /// <summary>
    /// The server says reserved of ordinary Clienti, whose valid ordinary tag is the highest decision seen here: reserved for
    /// that reading, but the owner's Passwordkept does not tag it reserved for everyone, nor remembers it as reserved.
    /// </summary>
    [Fact]
    public async Task The_server_saying_reserved_alone_does_not_retag_a_validly_ordinary_collection()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        await Read("titolare@esempio.it", op);
        var ov = await Read("titolare@esempio.it", op, OnSync(json => { foreach (var c in Collections(json, d)) c["reserved"] = true; }));
        var sent = _last!;
        await ov.Retagging;
        var oi = ov.Account.Orgs[org.Id];
        Assert.True(Reserved(ov, "Clienti"));
        Assert.DoesNotContain(d, oi.KindToRetag);
        Assert.DoesNotContain(d, oi.KindUnconfirmed);
        Assert.DoesNotContain(sent.Sent, s => s.Path.EndsWith("/collection-kinds", StringComparison.Ordinal));
        Assert.DoesNotContain(d.ToString(), Part(store.Values.Single(), 2));
        Assert.Equal(new CollectionKind.Tag(false, 1), CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti", TagOf(d)));
        Assert.False(Reserved(await Read("titolare@esempio.it", op), "Clienti"));
    }

    // ================================================================== CR2: numbering on a computer without history

    /// <summary>
    /// Clienti made reserved by the owner (numbered 2, seen by Marco). On a new computer the server garbles its tag (same
    /// number) and says ordinary: the owner confirms it as ordinary there. The decision is numbered above the number the
    /// server shows (never 1): Marco takes it, the owner's decision is not lost.
    /// </summary>
    [Fact]
    public async Task A_decision_on_a_new_computer_counts_the_number_of_a_tag_that_does_not_open()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        Assert.True(Reserved(await Read("marco@esempio.it", mp), "Clienti"));
        var seq = CollectionKind.Seq(TagOf(d))!.Value;
        Assert.Equal(2, seq);
        var garbled = $"v2.{seq}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var fv = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()),
            OnSync(json => { foreach (var c in Collections(json, d)) { c["kindTag"] = garbled; c["reserved"] = false; } }));
        Assert.Contains(d, fv.Account.Orgs[org.Id].KindUnconfirmed);
        _server.Db(db =>
        {
            var c = db.Collections.Single(c => c.Id == d);
            c.KindTag = garbled;
            c.Reserved = false;
            return db.SaveChanges();
        });
        Assert.Equal(1, await fv.ConfirmOrdinaryAsync(org.Id, [d], []));
        Assert.Equal(new CollectionKind.Tag(false, seq + 1), CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti", TagOf(d)));
        Assert.False(Reserved(await Read("marco@esempio.it", mp), "Clienti"));
    }

    // ================================================================== CR3: the kinds made again after a failed reading

    /// <summary>
    /// Marco, on a new computer, is shown Banche ordinary with its old ordinary tag (taken: nothing else is known there).
    /// The next reading sees the reserved tag (the keys are checked, Banche remembered reserved) and then fails. A new item
    /// added to Banche in the archive still open gets the reserved key: the kinds are made again with what is remembered now.
    /// </summary>
    [Fact]
    public async Task A_reading_failing_after_the_check_of_the_keys_leaves_no_stale_kinds()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var oldOrdinary = await OldOrdinaryTag(owner, org, r);
        var store = new Dictionary<string, string>();
        var lying = true;
        var marco = await Account("marco@esempio.it", register: false, lie: (m, p, j) => lying && ShowOrdinary(r, oldOrdinary, hideItems: true)(m, p, j));
        var mv = new ServerVault(marco) { KeyCheck = Check(new OrgKeyPins(store)) };
        await mv.LoadAsync();
        Assert.False(Reserved(mv, "Banche"));
        // The kinds of this reading, made once (an item saved asks them).
        mv.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Cliente", "marco", "pw", "https://c.example.com", "");
        mv.Database.Save();
        lying = false;
        _server.FailNext("/api/accounts/revision-date");
        await Assert.ThrowsAnyAsync<Exception>(() => mv.LoadAsync());
        Assert.Contains(r.ToString(), Part(store.Values.Single(), 2));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    // ================================================================== CR5: remembered at once

    /// <summary>
    /// The owner makes reserved Vuota (empty) ordinary; the reading after it fails, and Passwordkept is started again. The
    /// decision was remembered at once: when the server then drops the tag, Vuota waits for a confirmation, and is not
    /// tagged reserved again by the owner's own Passwordkept (which would undo the decision).
    /// </summary>
    [Fact]
    public async Task An_ordinary_decision_is_remembered_even_when_the_reading_after_it_fails()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        var owner = await Account("titolare@esempio.it", register: false);
        owner.MadeHere = op.PinMadeHere;
        var ov = new ServerVault(owner) { KeyCheck = Check(op) };
        await ov.LoadAsync();
        var v = await new ServerAdmin(owner).CreateCollectionAsync(owner.Orgs[org.Id], "Vuota", reserved: true);
        await ov.LoadAsync();
        Assert.Contains(v + ":1", Part(store.Values.Single(), 8));
        _server.FailNext("/api/sync");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, v, false, []));
        Assert.Contains(v + ":2:o", Part(store.Values.Single(), 8));
        Assert.DoesNotContain(v.ToString(), Part(store.Values.Single(), 2));
        // Started again; the server drops the tag of Vuota.
        var again = await Read("titolare@esempio.it", op, OnSync(json => { foreach (var c in Collections(json, v)) c["kindTag"] = null; }));
        var sent = _last!;
        await again.Retagging;
        var oi = again.Account.Orgs[org.Id];
        Assert.DoesNotContain(v, oi.KindToRetag);
        Assert.Contains(v, oi.KindUnconfirmed);
        Assert.DoesNotContain(sent.Sent, s => s.Path.EndsWith("/collection-kinds", StringComparison.Ordinal) && s.Body.Contains(v.ToString()));
    }

    // ================================================================== CR6: each organization its own

    /// <summary>
    /// The owner is in two organizations. A collection of the first made reserved from here is remembered only in the pin of
    /// the first: the second neither remembers it nor holds a decision on it.
    /// </summary>
    [Fact]
    public async Task What_is_decided_in_one_organization_is_remembered_only_in_its_pin()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var second = Guid.NewGuid();
        _server.Db(db =>
        {
            var first = db.Organizations.Single(o => o.Id == org.Id);
            var mine = db.OrgUsers.Single(o => o.OrganizationId == org.Id && o.Email == "titolare@esempio.it");
            db.Organizations.Add(new Organization { Id = second, Name = "Seconda", BillingEmail = first.BillingEmail, PublicKey = first.PublicKey, PrivateKey = first.PrivateKey });
            db.OrgUsers.Add(new OrgUser { OrganizationId = second, UserId = mine.UserId, Email = mine.Email, Key = mine.Key, PqKey = mine.PqKey, Status = mine.Status, Type = mine.Type });
            return db.SaveChanges();
        });
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        var owner = await Account("titolare@esempio.it", register: false);
        owner.MadeHere = op.PinMadeHere;
        var ov = new ServerVault(owner) { KeyCheck = Check(op) };
        await ov.LoadAsync();
        Assert.Equal(2, owner.Orgs.Count);
        Assert.NotNull(owner.Orgs[second].ReservedKey);
        var other = await new ServerAdmin(owner).CreateCollectionAsync(owner.Orgs[second], "Altro", reserved: false);
        await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        var firstPin = store.Single(kv => kv.Key.EndsWith(org.Id.ToString(), StringComparison.Ordinal)).Value;
        var secondPin = store.Single(kv => kv.Key.EndsWith(second.ToString(), StringComparison.Ordinal)).Value;
        Assert.Contains(d.ToString(), Part(firstPin, 2));
        Assert.Contains(d + ":2", Part(firstPin, 8));
        Assert.DoesNotContain(d.ToString(), secondPin);
        Assert.DoesNotContain(other.ToString(), firstPin);
        Assert.Contains(other + ":1:o", Part(secondPin, 8));
        Assert.DoesNotContain(d, owner.Orgs[second].KindTop.Keys);
        Assert.DoesNotContain(d, owner.Orgs[second].PinnedReserved);
        Assert.DoesNotContain(other, owner.Orgs[org.Id].KindTop.Keys);
    }

    // ================================================================== pins of earlier versions

    /// <summary>
    /// A pin written before 0.3.44 (its own mark, a collection with an unknown number, a collection kept in its twelfth
    /// part): the keys, the recovery key and the collections it kept reserved are read as before; what it remembered of the
    /// kinds is not, and the pin is written again without it. Odd entries in a pin of this version never fail the reading
    /// and never make Banche, shown ordinary without a tag, ordinary.
    /// </summary>
    [Fact]
    public async Task A_pin_of_an_earlier_version_keeps_its_keys_and_starts_the_kinds_again()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var mp = new OrgKeyPins(store);
        await Read("marco@esempio.it", mp);
        var key = store.Keys.Single();
        var good = store[key];
        var parts = good.Split('|').ToList();
        while (parts.Count < 12) parts.Add("");
        parts[6] = "2";
        parts[8] = $"{r}:*,{d}:7:o";
        parts[11] = d.ToString();
        store[key] = string.Join("|", parts);
        var mv = await Read("marco@esempio.it", mp);
        Assert.True(Reserved(mv, "Banche"));
        Assert.False(Reserved(mv, "Clienti"));
        var now = store[key];
        Assert.Equal(good.Split('|')[..3], now.Split('|')[..3]);
        Assert.DoesNotContain("*", now);
        Assert.DoesNotContain(d + ":7", now);
        Assert.Equal("3", Part(now, 6));
        Assert.True(now.Split('|').Length <= 9);

        var p = good.Split('|');
        string[] entries = [r + ":0", r + ":-1", r + ":" + (CollectionKind.MaxSeq + 1), r + ":99999999999999999999", r + ":1:o:x", r + "::o", r + ":1:O",
            r + ": 1", r + ":+1", r + ":1e3", r + ":*", r + ":*:o", "garbage", ",,,", r + ":1," + r + ":5:o", r + ":5:o," + r + ":1", r + ":１"];
        var shapes = entries.Select(e => string.Join("|", p.Take(6)) + "|3||" + e).ToList();
        shapes.AddRange(["", "|", "||||||||||||||||||||", p[0], p[0] + "|" + p[1] + "|" + r + "|||||||||||" + new string(',', 10000)]);
        foreach (var s in shapes)
        {
            store[key] = s;
            ServerVault v;
            try { v = await Read("marco@esempio.it", mp, ShowOrdinary(r, null, hideItems: true)); }
            catch (ServerVault.KeysChangedException) { continue; }
            Assert.True(Reserved(v, "Banche"), s);
        }
    }

    // ================================================================== CR8: the server

    /// <summary>A collection made with the same person listed twice: made, the person in it once.</summary>
    [Fact]
    public async Task A_collection_listing_the_same_person_twice_is_made_with_the_person_once()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        var marco = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        var name = BwCrypto.Encrypt("Doppia", org.Key!);
        var body = $"{{\"name\":\"{name}\",\"users\":[{{\"id\":\"{marco}\"}},{{\"id\":\"{marco}\",\"manage\":true}},{{\"id\":\"{Guid.NewGuid()}\"}}]}}";
        var res = await http.PostAsync($"/api/organizations/{org.Id}/collections", new StringContent(body, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var id = Guid.Parse(JsonNode.Parse(await res.Content.ReadAsStringAsync())!["id"]!.ToString());
        var rows = _server.Db(db => db.CollectionUsers.Where(cu => cu.CollectionId == id).ToList());
        Assert.Single(rows, cu => cu.OrgUserId == marco);
        Assert.False(rows.Single(cu => cu.OrgUserId == marco).Manage);
        Assert.Equal(2, rows.Count);   // Marco and the owner who made it
    }

    /// <summary>The same chosen id in requests at once: one is made, every other one is told the id is taken.</summary>
    [Fact]
    public async Task A_chosen_id_taken_at_the_same_moment_is_told_as_taken()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        var name = BwCrypto.Encrypt("Stessa", org.Key!);
        var same = Guid.NewGuid();
        var tag = "v2.1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var answers = await Task.WhenAll(Enumerable.Range(0, 6).Select(async _ =>
        {
            var res = await http.PostAsync($"/api/organizations/{org.Id}/collections",
                new StringContent($"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{same}\"}}", Encoding.UTF8, "application/json"));
            return (res.StatusCode, Text: await res.Content.ReadAsStringAsync());
        }));
        Assert.Single(answers, x => x.StatusCode == HttpStatusCode.OK);
        Assert.All(answers.Where(x => x.StatusCode != HttpStatusCode.OK), x =>
        {
            Assert.Equal(HttpStatusCode.Conflict, x.StatusCode);
            Assert.Contains("This id is taken.", x.Text);
        });
    }
}
