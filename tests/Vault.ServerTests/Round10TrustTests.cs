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
/// The tags of the kinds of the collections, round 10: the rules made fewer. This computer remembers the highest decision
/// of each collection (of either kind) and never lowers or forgets it; a collection remembered as reserved is never
/// forgotten because it is missing; without a tag a collection is reserved, tagged so by an administrator's Passwordkept
/// when anything says reserved, else confirmed by an administrator. Each test is an attack of the earlier rounds or of
/// the review of the earlier rules: it must fail.
/// </summary>
public sealed class Round10TrustTests : IDisposable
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

    private static Func<string, string, JsonObject, bool> Hide(Guid r) => OnSync(json =>
    {
        var cols = json["collections"]!.AsArray();
        foreach (var c in cols.OfType<JsonObject>().Where(c => c["id"]!.ToString() == r.ToString()).ToList()) cols.Remove(c);
        var ciphers = json["ciphers"]!.AsArray();
        foreach (var c in ciphers.OfType<JsonObject>().Where(c => c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())).ToList()) ciphers.Remove(c);
    });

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

    private const int Readings = 3;

    /// <summary>The highest decisions remembered in a pin (its ninth part).</summary>
    private static string TopIn(Dictionary<string, string> store) => store.Values.Single().Split('|') is { Length: > 8 } p ? p[8] : "";

    private Task<ServerVault> Read(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie = null) => ReadAsync(email, pins, lie);

    private async Task<ServerVault> ReadAsync(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie)
    {
        var v = new ServerVault(await Account(email, register: false, lie: lie)) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        return v;
    }

    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    /// <summary>Banche made ordinary and reserved again by the owner: the ordinary tag of then, which the server keeps.</summary>
    private static async Task<string> OldOrdinaryTag(ServerAccount owner, OrgInfo org, Guid r, Func<Guid, string?> tagOf)
    {
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        var old = tagOf(r)!;
        await ov.SetCollectionReservedAsync(org.Id, r, true);
        return old;
    }

    /// <summary>A pin as 0.3.40 wrote it (numbers of times, not of tags): the ones of the tags start again.</summary>
    private static void AsVersion0340(Dictionary<string, string> store, Guid r)
    {
        foreach (var k in store.Keys.ToList())
        {
            var parts = store[k].Split('|').ToList();
            while (parts.Count < 9) parts.Add("");
            parts[6] = "1";
            parts[8] = r + ":1765432100000";
            store[k] = string.Join("|", parts.Take(9));
        }
    }

    // ================================================================== R10A, R10B

    /// <summary>
    /// R10A: Marco remembers Banche reserved (updated from 0.3.40, or having seen its reserved tag). The server hides Banche
    /// and its items for several readings, then shows it with an old ordinary tag: Banche stays reserved, a new item is
    /// never sealed with the organization key (a collection remembered as reserved is never forgotten for being missing).
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task R10A_hidden_for_several_readings_then_an_old_ordinary_tag_is_refused(bool upgradedFromOld)
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await Read("marco@esempio.it", marcoPins);
        var oldOrdinary = await OldOrdinaryTag(owner, org, r, TagOf);
        if (upgradedFromOld) AsVersion0340(store, r);
        else await Read("marco@esempio.it", marcoPins);   // sees the reserved tag
        for (var i = 0; i < Readings + 2; i++) await Read("marco@esempio.it", marcoPins, Hide(r));
        Assert.Contains(r.ToString(), PinnedIn(store));
        var mv = await Read("marco@esempio.it", marcoPins, ShowOrdinary(r, oldOrdinary, hideItems: true));
        Assert.True(Reserved(mv, "Banche"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>
    /// R10B: as R10A, then Banche is shown untagged and empty. Marco keeps it reserved; the owner's Passwordkept, remembering
    /// it reserved, tags it reserved by itself (never lists it to confirm as ordinary).
    /// </summary>
    [Fact]
    public async Task R10B_hidden_for_several_readings_then_shown_untagged_stays_reserved_and_is_tagged_reserved()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        var op = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", mp);
        await Read("titolare@esempio.it", op);
        for (var i = 0; i < Readings + 2; i++)
        {
            await Read("marco@esempio.it", mp, Hide(r));
            await Read("titolare@esempio.it", op, Hide(r));
        }
        var mv = await Read("marco@esempio.it", mp, ShowOrdinary(r, null, hideItems: true));
        Assert.True(Reserved(mv, "Banche"));
        var ov = await Read("titolare@esempio.it", op, ShowOrdinary(r, null, hideItems: true));
        await ov.Retagging;
        var oi = ov.Account.Orgs[org.Id];
        Assert.Contains(r, oi.KindToRetag);
        Assert.DoesNotContain(r, oi.KindUnconfirmed);
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        Assert.True(CollectionKind.Read(org.ReservedKey!, org.Id, r, "Banche", TagOf(r))!.Value.Reserved);
    }

    // ================================================================== rule 1: the highest decision, never lowered

    /// <summary>
    /// The number of the reserved tag remembered out of range (as a version that kept a number from the server could have
    /// written it): not dropped, an unknown number, reserved until a reserved tag is seen. The old ordinary tag is refused.
    /// </summary>
    [Fact]
    public async Task A_number_out_of_range_in_the_pin_is_kept_as_unknown_and_an_old_ordinary_tag_is_refused()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await Read("marco@esempio.it", marcoPins);
        var oldOrdinary = await OldOrdinaryTag(owner, org, r, TagOf);
        foreach (var k in store.Keys.ToList())
        {
            var parts = store[k].Split('|').ToList();
            while (parts.Count < 9) parts.Add("");
            parts[6] = "2";
            parts[8] = r + ":" + (CollectionKind.MaxSeq + 5);
            store[k] = string.Join("|", parts);
        }
        var mv = await Read("marco@esempio.it", marcoPins, ShowOrdinary(r, oldOrdinary, hideItems: true));
        Assert.True(Reserved(mv, "Banche"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
        Assert.Contains(r + ":*", TopIn(store));
    }

    /// <summary>
    /// A pin of 0.3.42 that remembers Banche reserved without a reserved tag seen since the update (its twelfth part): the
    /// same unknown number, kept through readings where Banche is missing; once its reserved tag is seen, that number, and
    /// an older ordinary tag is refused all the same.
    /// </summary>
    [Fact]
    public async Task A_collection_of_a_0342_pin_waiting_for_its_reserved_tag_is_never_forgotten()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        await Read("marco@esempio.it", marcoPins);
        var oldOrdinary = await OldOrdinaryTag(owner, org, r, TagOf);
        foreach (var k in store.Keys.ToList())
        {
            var parts = store[k].Split('|').ToList();
            while (parts.Count < 12) parts.Add("");
            parts[6] = "2";
            parts[8] = "";
            parts[9] = r + ":2";           // readings it was missing, as 0.3.42 counted them: no longer used
            parts[11] = r.ToString();
            store[k] = string.Join("|", parts);
        }
        for (var i = 0; i < Readings + 2; i++) await Read("marco@esempio.it", marcoPins, Hide(r));
        Assert.Contains(r + ":*", TopIn(store));
        Assert.True(Reserved(await Read("marco@esempio.it", marcoPins, ShowOrdinary(r, oldOrdinary, hideItems: true)), "Banche"));
        await Read("marco@esempio.it", marcoPins);
        var seen = CollectionKind.Seq(TagOf(r))!.Value;
        Assert.Contains(r + ":" + seen, TopIn(store));
        Assert.DoesNotContain(r + ":*", TopIn(store));
        var mv = await Read("marco@esempio.it", marcoPins, ShowOrdinary(r, oldOrdinary, hideItems: true));
        Assert.True(Reserved(mv, "Banche"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>
    /// An ordinary collection made reserved and ordinary again (Marco sees each decision): the server shows it with its
    /// first ordinary tag, older than the newest one seen here, and Banche's items in it, Banche hidden. Refused: an ordinary
    /// tag counts only when it is the highest decision seen (whatever was taken or lifted before).
    /// </summary>
    [Fact]
    public async Task An_older_ordinary_tag_of_a_collection_that_was_ordinary_all_along_is_refused()
    {
        var (owner, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var mp = new OrgKeyPins(store);
        await Read("marco@esempio.it", mp);
        var first = TagOf(d)!;
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        await Read("marco@esempio.it", mp);
        await ov.SetCollectionReservedAsync(org.Id, d, false, []);
        Assert.False(Reserved(await Read("marco@esempio.it", mp), "Clienti"));
        var item = ItemId("Banca esistente", org);
        var mv = await Read("marco@esempio.it", mp, OnSync(json =>
        {
            json["collections"]!.AsArray().Remove(Collections(json, r).Single());
            foreach (var c in Collections(json, d)) c["kindTag"] = first;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>())
                if (c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) c["collectionIds"] = new JsonArray(d.ToString());
        }));
        Assert.True(Reserved(mv, "Clienti"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Clienti", "Nuovo", org));
        Assert.Null(PasswordWithOrgKey(item, org));
        Assert.Contains(r.ToString(), PinnedIn(store));
    }

    /// <summary>
    /// The server garbles the tag of ordinary Clienti (renamed by the owner: its ordinary tag numbered 2) when the owner
    /// makes it reserved: the decision is numbered above the highest one seen on the owner's computer, of either kind
    /// (never from 1, below the ordinary tag). Marco, who saw the ordinary tag, refuses it once the reserved one was seen.
    /// </summary>
    [Fact]
    public async Task A_decision_taken_on_a_garbled_tag_is_numbered_above_the_ordinary_one_seen_before()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", op);
        ov.Database.Groups().Single(g => g.Name == "Clienti").Rename("Clienti 2026");
        ov.Database.Save();
        var ordinary = TagOf(d)!;
        Assert.Equal(2, CollectionKind.Seq(ordinary));
        await Read("titolare@esempio.it", op);
        await Read("marco@esempio.it", mp);
        var garbled = await Read("titolare@esempio.it", op, OnSync(json => { foreach (var c in Collections(json, d)) c["kindTag"] = "garbled"; }));
        await garbled.SetCollectionReservedAsync(org.Id, d, true);
        var made = CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti 2026", TagOf(d))!.Value;
        Assert.True(made.Reserved);
        Assert.True(made.Seq > 2, made.Seq.ToString());
        await Read("marco@esempio.it", mp);
        var mv = await Read("marco@esempio.it", mp, ShowOrdinary(d, ordinary, hideItems: false));
        Assert.True(Reserved(mv, "Clienti 2026"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Clienti 2026", "Nuovo", org));
    }

    /// <summary>
    /// The owner on a computer that never saw the ordinary tag of Clienti (numbered 2), its tag garbled: the reserved
    /// decision gets number 1 (nothing better is known there). Marco, who saw the ordinary tag 2, takes the reserved one as
    /// the highest all the same, and refuses the ordinary tag 2 handed out again.
    /// </summary>
    [Fact]
    public async Task A_reserved_decision_numbered_below_an_ordinary_one_seen_here_still_wins()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Clienti").Rename("Clienti 2026");
        ov.Database.Save();
        var ordinary = TagOf(d)!;
        Assert.False(Reserved(await Read("marco@esempio.it", mp), "Clienti 2026"));
        var fresh = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()),
            OnSync(json => { foreach (var c in Collections(json, d)) c["kindTag"] = "garbled"; }));
        await fresh.SetCollectionReservedAsync(org.Id, d, true);
        Assert.Equal(new CollectionKind.Tag(true, 1), CollectionKind.Read(org.ReservedKey!, org.Id, d, "Clienti 2026", TagOf(d)));
        Assert.True(Reserved(await Read("marco@esempio.it", mp), "Clienti 2026"));
        var mv = await Read("marco@esempio.it", mp, ShowOrdinary(d, ordinary, hideItems: false));
        Assert.True(Reserved(mv, "Clienti 2026"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Clienti 2026", "Nuovo", org));
    }

    /// <summary>
    /// A reserved decision numbered at or below an ordinary one seen here (made by a computer that did not know it, two
    /// decisions numbered alike): reserved wins, and the ordinary tag handed out again afterwards is refused.
    /// </summary>
    [Fact]
    public void A_reserved_decision_numbered_low_still_turns_the_highest_reserved()
    {
        CollectionKind.Tag O(long n) => new(false, n);
        CollectionKind.Tag R(long n) => new(true, n);
        var unknown = R(CollectionKind.Unknown);
        Assert.Equal(O(5), CollectionKind.Raise(null, O(5)));
        Assert.Equal(O(7), CollectionKind.Raise(O(5), O(7)));
        Assert.Equal(O(7), CollectionKind.Raise(O(7), O(5)));       // older ordinary: the highest stays
        Assert.Equal(R(7), CollectionKind.Raise(R(7), O(5)));
        Assert.Equal(R(7), CollectionKind.Raise(R(7), O(7)));       // same number: reserved wins
        Assert.Equal(R(5), CollectionKind.Raise(O(5), R(5)));
        Assert.Equal(R(5), CollectionKind.Raise(O(5), R(1)));       // reserved below an ordinary one: reserved
        Assert.Equal(R(9), CollectionKind.Raise(O(5), R(9)));
        Assert.Equal(unknown, CollectionKind.Raise(unknown, O(9)));    // unknown: only a reserved tag settles it
        Assert.Equal(R(2), CollectionKind.Raise(unknown, R(2)));
        Assert.Equal(CollectionKind.MaxSeq, CollectionKind.Next(CollectionKind.MaxSeq));
        Assert.Equal(1, CollectionKind.Next(0));
    }

    // ================================================================== rule 2: never forgotten for being missing

    /// <summary>
    /// The owner confirms a collection as ordinary with one click while Banche is hidden from Marco for several readings;
    /// Banche stays remembered and its old ordinary tag is refused when it shows up again.
    /// </summary>
    [Fact]
    public async Task One_click_of_an_administrator_while_a_reserved_collection_is_hidden_does_not_forget_it()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var mp = new OrgKeyPins(store);
        await Read("marco@esempio.it", mp);
        var oldOrdinary = await OldOrdinaryTag(owner, org, r, TagOf);
        await Read("marco@esempio.it", mp);
        var varie = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Varie", org.Key!) }))!["id"]!.ToString());
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        for (var i = 0; i < Readings; i++)
        {
            await Read("marco@esempio.it", mp, Hide(r));
            if (i == 1) Assert.Equal(1, await ov.ConfirmOrdinaryAsync(org.Id, [varie]));
        }
        Assert.Contains(r.ToString(), PinnedIn(store));
        var mv = await Read("marco@esempio.it", mp, ShowOrdinary(r, oldOrdinary, hideItems: true));
        Assert.True(Reserved(mv, "Banche"));
        Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova", org));
    }

    /// <summary>
    /// A pinned reserved collection hidden from the owner's computer: an untagged collection holding nothing reserved is not
    /// made reserved by it (no suspicion to raise): it waits to be confirmed, nothing is tagged by itself, and one click of
    /// the owner makes it ordinary for Marco too.
    /// </summary>
    [Fact]
    public async Task A_hidden_reserved_collection_never_makes_an_untagged_one_reserved_by_itself()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var varie = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new
        {
            name = BwCrypto.Encrypt("Varie", org.Key!),
            users = (await new ServerAdmin(owner).MembersAsync(org)).Select(m => new { id = m.Id }).ToArray(),
        }))!["id"]!.ToString());
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var mp = new OrgKeyPins(new Dictionary<string, string>());
        await Read("titolare@esempio.it", op);
        ServerVault ov = null!;
        for (var i = 0; i < Readings + 1; i++)
        {
            ov = await Read("titolare@esempio.it", op, Hide(r));
            await ov.Retagging;
        }
        var oi = ov.Account.Orgs[org.Id];
        Assert.Contains(varie, oi.KindUnconfirmed);
        Assert.DoesNotContain(varie, oi.KindToRetag);
        Assert.Null(TagOf(varie));
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(org.Id, [varie]));
        Assert.False(Reserved(await Read("marco@esempio.it", mp), "Varie"));
    }

    /// <summary>
    /// Banche deleted elsewhere: still remembered as reserved after many readings (nothing tells a deletion from a server
    /// hiding it). Deleted from this computer: no longer remembered, its number kept.
    /// </summary>
    [Fact]
    public async Task A_reserved_collection_deleted_elsewhere_stays_remembered_and_one_deleted_here_keeps_its_number()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        var ownerStore = new Dictionary<string, string>();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(ownerStore));
        var v = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs[org.Id], "Vuota", reserved: true);
        ov = await Read("titolare@esempio.it", new OrgKeyPins(ownerStore));
        Assert.Contains(v.ToString(), PinnedIn(ownerStore));
        ov.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        ov.Database.Save();
        await ov.LoadAsync();
        Assert.DoesNotContain(v.ToString(), PinnedIn(ownerStore));
        Assert.Contains(v + ":1", TopIn(ownerStore));

        await Read("marco@esempio.it", pins);
        DeleteCollection(r);
        for (var i = 0; i < Readings + 2; i++) await Read("marco@esempio.it", pins);
        Assert.Contains(r.ToString(), PinnedIn(store));
    }

    // ================================================================== rule 3: without a tag

    /// <summary>
    /// Banche hidden, its item listed in ordinary Clienti (valid ordinary tag, the highest seen): Clienti stays ordinary, the
    /// item keeps the reserved key when edited there; Banche stays remembered.
    /// </summary>
    [Fact]
    public async Task Reserved_items_listed_in_a_tagged_ordinary_collection_keep_the_reserved_key_and_leave_it_ordinary()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var mp = new OrgKeyPins(store);
        await Read("marco@esempio.it", mp);
        var item = ItemId("Banca esistente", org);
        var mv = await Read("marco@esempio.it", mp, OnSync(json =>
        {
            json["collections"]!.AsArray().Remove(Collections(json, r).Single());
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>())
            {
                c["reserved"] = false;
                if (c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())) c["collectionIds"] = new JsonArray(d.ToString());
            }
        }));
        Assert.False(Reserved(mv, "Clienti"));
        var e = mv.Database.Groups().Single(g => g.Name == "Clienti").Entries.Single(x => x.Title == "Banca esistente");
        await mv.EnsureFullAsync(e);
        e.Edit(ed => ed.Password = "pw-cambiata");
        mv.Database.Save();
        Assert.Null(PasswordWithOrgKey(item, org));
        Assert.Contains(r.ToString(), PinnedIn(store));
    }

    /// <summary>
    /// An administrator who cannot tag a collection waiting for a confirmation (its name does not open here, the tag holds
    /// it) is told so: nothing is skipped in silence, nothing sent.
    /// </summary>
    [Fact]
    public async Task Confirming_a_collection_whose_name_does_not_open_here_is_refused_not_skipped()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var varie = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Varie", org.Key!) }))!["id"]!.ToString());
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()),
            OnSync(json => { foreach (var c in Collections(json, varie)) c["name"] = BwCrypto.Encrypt("Varie", SymmetricKey.New()); }));
        var sent = _last!;
        var oi = ov.Account.Orgs[org.Id];
        Assert.Contains(varie, oi.KindUnconfirmed);
        Assert.False(oi.CanTagKind(varie, requireAdmin: true));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.ConfirmOrdinaryAsync(org.Id, [varie]));
        Assert.DoesNotContain(sent.Sent, s => s.Path.EndsWith("/collection-kinds", StringComparison.Ordinal) && s.Body.Contains(varie.ToString()));
        Assert.Null(TagOf(varie));
    }

    // ================================================================== the server

    /// <summary>Malformed bodies and requests at once on the collections never fail the server (500): a race is a 409.</summary>
    [Fact]
    public async Task Collections_changed_at_once_or_with_odd_bodies_never_fail_the_server()
    {
        var (owner, a, org, r, d) = await OrgWithBanche();
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(owner.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        var name = BwCrypto.Encrypt("X", org.Key!);
        var mac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        var tag = "v2.1." + mac;
        var members = await a.MembersAsync(org);
        var mid = members.First().Id; var mid2 = members.Last().Id;
        var fails = new List<string>();
        async Task<HttpStatusCode> Send(HttpMethod m, string path, string body)
        {
            var res = await http.SendAsync(new HttpRequestMessage(m, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
            if ((int)res.StatusCode >= 500) lock (fails) fails.Add($"{m} {path} {body[..Math.Min(body.Length, 160)]} -> {(int)res.StatusCode}");
            return res.StatusCode;
        }
        var users = $"[{{\"id\":\"{mid}\"}},{{\"id\":\"{mid}\",\"manage\":true}},{{\"id\":\"{mid2}\"}}]";
        var puts = new[]
        {
            $"{{\"name\":\"{name}\",\"users\":{users}}}", $"{{\"users\":{users},\"kindTag\":\"{tag}\"}}",
            $"{{\"reserved\":true,\"kindTag\":\"{tag}\",\"users\":[]}}", $"{{\"reserved\":\"x\",\"kindTag\":7}}",
            $"{{\"name\":5}}", $"{{\"name\":null,\"kindTag\":null}}", $"{{\"users\":{{}}}}", "[]", "null", "\"x\"",
        };
        foreach (var b in puts) { await Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{d}", b); await Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{r}", b); }
        var together = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{d}", $"{{\"users\":{users}}}")));
        Assert.All(together, s => Assert.True(s is HttpStatusCode.OK or HttpStatusCode.Conflict, s.ToString()));
        await Task.WhenAll(Enumerable.Range(0, 8).Select(i => Send(HttpMethod.Post, $"/api/pk/organizations/{org.Id}/collection-kinds",
            $"{{\"tags\":[{{\"id\":\"{d}\",\"kindTag\":\"v2.{i + 2}.{mac}\",\"previous\":null,\"kind\":\"reserved\"}}]}}")));
        var posts = new[]
        {
            $"{{\"name\":\"{name}\",\"users\":{users}}}", $"{{\"name\":\"{name}\",\"users\":{users},\"id\":\"{Guid.NewGuid()}\",\"kindTag\":\"{tag}\"}}",
            "[]", "null", "5", $"{{\"name\":\"{name}\",\"id\":\"{d}\"}}", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{Guid.NewGuid()}\",\"externalId\":5}}",
        };
        foreach (var b in posts) await Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", b);
        var same = Guid.NewGuid();
        var race = await Task.WhenAll(Enumerable.Range(0, 6).Select(_ => Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", $"{{\"name\":\"{name}\",\"kindTag\":\"{tag}\",\"id\":\"{same}\",\"users\":{users}}}")));
        Assert.Equal(1, race.Count(s => s == HttpStatusCode.OK));
        var kinds = new[] { "{}", "{\"tags\":5}", "{\"tags\":[5,null,\"x\"]}", $"{{\"tags\":[{{\"id\":\"{d}\",\"kindTag\":\"{tag}\",\"previous\":null,\"kind\":null}}]}}", "[]", "null" };
        foreach (var b in kinds) await Send(HttpMethod.Post, $"/api/pk/organizations/{org.Id}/collection-kinds", b);
        await Send(HttpMethod.Delete, $"/api/organizations/{org.Id}/collections/{Guid.NewGuid()}", "");
        Assert.Empty(fails);
    }
}
