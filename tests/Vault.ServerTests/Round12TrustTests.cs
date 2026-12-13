using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;
/// <summary>
/// The tags of the kinds of the collections, round 12. The server saying reserved alone never has an administrator's
/// Passwordkept sign a reserved tag, nor makes a rename drop an ordinary decision; a collection remembered as reserved
/// without a number is never made ordinary by an ordinary tag alone; a second organization listed by the server is left
/// out whole; what is tagged in the background is remembered like any decision made here. Each attack test must fail.
/// </summary>
public sealed class Round12TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes the answers of the server, and keeps what the client sent; <paramref name="before"/> sees each request first.</summary>
    private sealed class Lying(HttpMessageHandler inner, Func<string, string, JsonObject, bool> change, Action<string, string, string>? before = null) : DelegatingHandler(inner)
    {
        public readonly List<(string Method, string Path, string Body)> Sent = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            lock (Sent) Sent.Add((request.Method.Method, request.RequestUri!.AbsolutePath, body));
            before?.Invoke(request.Method.Method, request.RequestUri!.AbsolutePath, body);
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

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null,
        Action<string, string, string>? before = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        var handler = _last = new Lying(_server.Server.CreateHandler(), lie ?? ((_, _, _) => false), before);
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

    private string? AddAndReadWithOrgKey(ServerVault v, string group, string title, OrgInfo org)
    {
        var before = _server.Db(db => db.Ciphers.Select(c => c.Id).ToHashSet());
        v.Database.Groups().Single(g => g.Name == group).AddEntry(title, "marco", "pw-NUOVA-SEGRETA", "https://n.example.com", "");
        v.Database.Save();
        var made = _server.Db(db => db.Ciphers.ToList()).Single(c => !before.Contains(c.Id));
        return Try(JsonNode.Parse(made.Data)!["login"]!["password"]!.ToString(), org.Key!);
    }

    private string? TagOf(Guid col) => _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag);
    private void SetTag(Guid c, string? t) => _server.Db(db => { db.Collections.Single(x => x.Id == c).KindTag = t; return db.SaveChanges(); });
    private CollectionKind.Tag? Kind(OrgInfo org, Guid c, string name) => CollectionKind.Read(org.ReservedKey!, org.Id, c, name, TagOf(c));

    private static async Task WaitUntil(Func<bool> done)
    {
        for (var i = 0; i < 200 && !done(); i++) await Task.Delay(25);
        Assert.True(done());
    }

    private static string Part(string pin, int i) => pin.Split('|') is var p && p.Length > i ? p[i] : "";

    private static Func<string, string, JsonObject, bool> Sync(Guid r, Action<JsonObject> f) => OnSync(json =>
    {
        foreach (var c in Collections(json, r)) f(c);
    });

    private static Func<string, string, JsonObject, bool> Chain(params Func<string, string, JsonObject, bool>[] fs) => (m, p, j) =>
    {
        var any = false;
        foreach (var f in fs) any |= f(m, p, j);
        return any;
    };

    private static Func<string, string, JsonObject, bool> NoItemsIn(Guid r) => OnSync(json =>
    {
        var ciphers = json["ciphers"]!.AsArray();
        foreach (var c in ciphers.OfType<JsonObject>().Where(c => c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())).ToList()) ciphers.Remove(c);
    });

    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    private static IEnumerable<string> KindPosts(Lying sent) =>
        sent.Sent.Where(s => s.Path.EndsWith("/collection-kinds", StringComparison.Ordinal)).Select(s => s.Body);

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

    /// <summary>Banche made ordinary (2) and reserved again (3) by the owner: the ordinary tag of then, which the server keeps.</summary>
    private async Task<string> OldOrdinaryTag(ServerAccount owner, OrgInfo org, Guid r)
    {
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, []);
        var old = TagOf(r)!;
        await ov.SetCollectionReservedAsync(org.Id, r, true);
        return old;
    }

    /// <summary>The pin with the highest decision of <paramref name="c"/> taken out: remembered as reserved without a number.</summary>
    private static void ForgetNumber(Dictionary<string, string> store, Guid c)
    {
        var key = store.Keys.Single();
        var parts = store[key].Split('|');
        Assert.Contains(c.ToString(), parts[2]);
        parts[8] = string.Join(",", parts[8].Split(',', StringSplitOptions.RemoveEmptyEntries).Where(e => !e.StartsWith(c.ToString(), StringComparison.Ordinal)));
        store[key] = string.Join("|", parts);
    }

    // ================================================================== L1 (R12A)

    /// <summary>
    /// R12A: a pinned owner computer; the server says reserved of ordinary Clienti, with its tag or without it. Nothing is
    /// signed reserved for that: with its tag it stays ordinary (reserved for that reading only), without it it waits for
    /// an administrator.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task R12A_the_server_saying_reserved_alone_never_has_an_administrator_sign_a_reserved_tag(bool stripTag)
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) }.LoadAsync();
        var before = Kind(org, d, "Clienti");
        Assert.Equal(new CollectionKind.Tag(false, 1), before);
        if (stripTag) SetTag(d, null);
        var v = new ServerVault(await Account("titolare@esempio.it", register: false, lie: Sync(d, c => c["reserved"] = true))) { KeyCheck = Check(op) };
        var sent = _last!;
        await v.LoadAsync(); await v.Retagging;
        Assert.Empty(KindPosts(sent));
        var oi = v.Account.Orgs[org.Id];
        Assert.DoesNotContain(d, oi.KindToRetag);
        if (stripTag)
        {
            Assert.Null(TagOf(d));
            Assert.Contains(d, oi.KindUnconfirmed);
        }
        else Assert.Equal(before, Kind(org, d, "Clienti"));
        Assert.DoesNotContain(d.ToString(), Part(os.Values.Single(), 2));
        // Nothing new for it: an honest reading after it finds Clienti as before.
        if (!stripTag)
        {
            var honest = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) };
            await honest.LoadAsync();
            Assert.False(Reserved(honest, "Clienti"));
        }
    }

    /// <summary>The server says reserved and the collection lists an item sealed with the reserved key: that is reason enough.</summary>
    [Fact]
    public async Task A_reserved_item_listed_with_the_server_saying_reserved_is_still_tagged_reserved_by_itself()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        SetTag(r, null);
        var v = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await v.LoadAsync(); await v.Retagging;
        Assert.True(Kind(org, r, "Banche") is { Reserved: true });
    }

    // ================================================================== L2 = CR3 (R12D)

    /// <summary>
    /// R12D: the server says reserved of ordinary Clienti; the owner renames it. The rename keeps the ordinary decision, at
    /// its number: an honest reading afterwards finds Clienti 2026 ordinary, never dropped to "to confirm" or reserved.
    /// </summary>
    [Fact]
    public async Task R12D_a_rename_under_the_server_saying_reserved_keeps_the_ordinary_decision()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) }.LoadAsync();
        var v = new ServerVault(await Account("titolare@esempio.it", register: false, lie: Sync(d, c => c["reserved"] = true))) { KeyCheck = Check(op) };
        await v.LoadAsync(); await v.Retagging;
        var g = v.Database.Groups().Single(x => x.Name == "Clienti");
        Assert.True(v.CanRenameGroup(g));
        g.Rename("Clienti 2026");
        v.Database.Save();
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, d, "Clienti 2026"));
        var v2 = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) };
        await v2.LoadAsync(); await v2.Retagging;
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, d, "Clienti 2026"));
        Assert.False(Reserved(v2, "Clienti 2026"));
        Assert.DoesNotContain(d, v2.Account.Orgs[org.Id].KindUnconfirmed);
    }

    // ================================================================== CR1

    /// <summary>
    /// CR1: Marco remembers Banche reserved without a number (a sign of it, or an earlier version). The server hands out an
    /// old ordinary tag of Banche (valid, numbered 2), says ordinary and hides its items, twice: Banche stays reserved, the
    /// ordinary tag is never taken as its highest decision, and a new item there gets the reserved key.
    /// </summary>
    [Fact]
    public async Task CR1_a_collection_remembered_reserved_without_a_number_is_not_made_ordinary_by_an_old_ordinary_tag()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var ord2 = await OldOrdinaryTag(owner, org, r);
        var ms = new Dictionary<string, string>(); var mp = new OrgKeyPins(ms);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(mp) }.LoadAsync();
        ForgetNumber(ms, r);
        var replay = Chain(Sync(r, c => { c["reserved"] = false; c["kindTag"] = ord2; }), NoItemsIn(r));
        for (var i = 0; i < 2; i++)
        {
            var mv = new ServerVault(await Account("marco@esempio.it", register: false, lie: replay)) { KeyCheck = Check(mp) };
            await mv.LoadAsync();
            Assert.True(Reserved(mv, "Banche"));
            Assert.DoesNotContain(r, mv.Account.Orgs[org.Id].KindOrdinary);
            Assert.DoesNotContain(r + ":2:o", ms.Values.Single());
            Assert.Contains(r.ToString(), Part(ms.Values.Single(), 2));
            Assert.Null(AddAndReadWithOrgKey(mv, "Banche", "Banca nuova " + i, org));
        }
        // A reserved tag of it seen here gives it its number again (then the usual rules).
        var honest = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(mp) };
        await honest.LoadAsync();
        Assert.Contains(r + ":3", Part(ms.Values.Single(), 8));
        Assert.True(Reserved(honest, "Banche"));
    }

    /// <summary>
    /// CR1 on the owner's computer: remembered without a number, shown the old ordinary tag: tagged reserved by itself above
    /// it, and that decision is remembered at once (the number of the tag sent).
    /// </summary>
    [Fact]
    public async Task CR1_on_an_administrator_computer_it_is_tagged_reserved_above_the_tag_shown()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var ord2 = await OldOrdinaryTag(owner, org, r);
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) }.LoadAsync();
        ForgetNumber(os, r);
        SetTag(r, ord2);
        var acc = await Account("titolare@esempio.it", register: false, lie: Sync(r, c => c["reserved"] = false));
        acc.MadeHere = op.PinMadeHere;
        var sent = _last!;
        var v = new ServerVault(acc) { KeyCheck = Check(op) };
        await v.LoadAsync(); await v.Retagging;
        Assert.True(Reserved(v, "Banche"));
        var tag = Kind(org, r, "Banche");
        Assert.True(tag is { Reserved: true, Seq: > 2 }, tag + "");
        Assert.Single(KindPosts(sent));
        Assert.Contains($"{r}:{tag!.Value.Seq}", Part(os.Values.Single(), 8));
        Assert.DoesNotContain(r + ":2:o", os.Values.Single());
    }

    /// <summary>
    /// Remembered as reserved by a sign of it (a reserved item listed) while a valid ordinary tag is seen: the number of
    /// that tag is remembered as reserved, so the same tag handed out again never makes it ordinary.
    /// </summary>
    [Fact]
    public async Task CR1_remembered_by_a_sign_keeps_the_number_of_the_tag_seen()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        // Marco's computer: an item sealed with the reserved key listed in Clienti (ordinary(1)), the server says reserved.
        var reservedItem = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == org.Id).Id);
        _server.Db(db => { db.CollectionCiphers.Add(new CollectionCipher { CollectionId = d, CipherId = reservedItem }); return db.SaveChanges(); });
        var mv = new ServerVault(await Account("marco@esempio.it", register: false, lie: Sync(d, c => c["reserved"] = true))) { KeyCheck = Check(op) };
        await mv.LoadAsync();
        Assert.True(Reserved(mv, "Clienti"));
        Assert.Contains(d.ToString(), Part(os.Values.Single(), 2));
        Assert.Contains(d + ":1", Part(os.Values.Single(), 8));
        Assert.DoesNotContain(d + ":1:o", Part(os.Values.Single(), 8));
        // The item gone and the server saying ordinary, with the same tag: still reserved.
        _server.Db(db => { db.CollectionCiphers.Remove(db.CollectionCiphers.Single(cc => cc.CollectionId == d && cc.CipherId == reservedItem)); return db.SaveChanges(); });
        var again = new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(op) };
        await again.LoadAsync();
        Assert.True(Reserved(again, "Clienti"));
    }

    // ================================================================== one organization per server

    /// <summary>
    /// A Passwordkept server has one organization. The server lists a second one for the owner (its keys the same as the
    /// first): the client uses only the one pinned here and leaves the other out whole (no keys, no collections, no items,
    /// nothing pinned for it). Reserved Banche listed under the second one, said ordinary there with a valid ordinary tag
    /// made with its keys, is neither moved nor made ordinary: it is missing from this reading, still remembered reserved by
    /// the first, and nothing can be written into it. On a computer with nothing pinned, two organizations listed open the
    /// personal items only, with nothing pinned and no keys taken.
    /// </summary>
    [Fact]
    public async Task A_second_organization_listed_by_the_server_is_ignored_and_cannot_move_a_collection()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var second = Guid.NewGuid();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        async Task<ServerVault> Open(Func<string, string, JsonObject, bool>? lie = null, OrgKeyPins? pins = null)
        {
            pins ??= op;
            var acc = await Account("titolare@esempio.it", register: false, lie: lie);
            acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, "titolare@esempio.it");
            acc.MadeHere = pins.PinMadeHere;
            var v = new ServerVault(acc) { KeyCheck = Check(pins) };
            await v.LoadAsync(); await v.Retagging;
            return v;
        }
        var first = await Open();
        Assert.Contains(r.ToString(), Part(store.Values.Single(), 2));
        _server.Db(db =>
        {
            var o = db.Organizations.Single(x => x.Id == org.Id);
            var mine = db.OrgUsers.Single(x => x.OrganizationId == org.Id && x.Email == "titolare@esempio.it");
            db.Organizations.Add(new Organization { Id = second, Name = "Seconda", BillingEmail = o.BillingEmail, PublicKey = o.PublicKey, PrivateKey = o.PrivateKey });
            db.OrgUsers.Add(new OrgUser { OrganizationId = second, UserId = mine.UserId, Email = mine.Email, Key = mine.Key, PqKey = mine.PqKey, Status = mine.Status, Type = mine.Type });
            return db.SaveChanges();
        });

        // Both listed, honestly: only the pinned one is read.
        var both = await Open();
        Assert.Equal([org.Id], both.Account.Orgs.Keys);
        Assert.Contains(second, both.Account.IgnoredOrgs);
        Assert.False(both.Account.OrganizationNotChosen);
        Assert.True(Reserved(both, "Banche"));
        Assert.DoesNotContain(both.Database.Groups(), g => g.Name == "Seconda");
        Assert.Single(store);

        // Banche listed under the second one, ordinary there by a tag made with its keys, with its items.
        var forged = CollectionKind.Make(org.ReservedKey!, second, r, "Banche", false, 99);
        var move = OnSync(json =>
        {
            foreach (var c in Collections(json, r)) { c["organizationId"] = second.ToString(); c["reserved"] = false; c["kindTag"] = forged; }
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["collectionIds"] is JsonArray ids && ids.Any(x => x!.ToString() == r.ToString())))
                c["organizationId"] = second.ToString();
        });
        var v = await Open(move);
        var sent = _last!;
        Assert.Equal([org.Id], v.Account.Orgs.Keys);
        Assert.DoesNotContain(v.Database.Groups(), g => g.Name == "Banche" || g.Name == "Seconda");
        Assert.DoesNotContain(v.Database.Entries(), e => e.Title == "Banca esistente");
        Assert.Equal(0, v.Unreadable);
        Assert.Single(store);
        Assert.Contains(r.ToString(), Part(store.Values.Single(), 2));
        Assert.DoesNotContain(sent.Sent, s => s.Path.Contains(second.ToString(), StringComparison.Ordinal));
        // Read honestly again: Banche is back where it is, reserved.
        var honest = await Open();
        Assert.True(Reserved(honest, "Banche"));
        Assert.Equal(new CollectionKind.Tag(true, 1), Kind(org, r, "Banche"));

        // A computer with nothing pinned: neither organization is used, the personal items open.
        var fresh = new OrgKeyPins(new Dictionary<string, string>());
        var none = await Open(pins: fresh);
        Assert.Empty(none.Account.Orgs);
        Assert.True(none.Account.OrganizationNotChosen);
        Assert.True(none.Account.IgnoredOrgs.SetEquals([org.Id, second]));
        Assert.Empty(fresh.PinnedOrganizations(Url, "titolare@esempio.it"));
        Assert.DoesNotContain(none.Database.Groups(), g => g.Name == "Azienda" || g.Name == "Seconda");
        Assert.Equal(0, none.Unreadable);
    }

    // ================================================================== CR5

    /// <summary>
    /// CR5: making the organization fails on a row that is there already but is not one of the ids chosen by the client:
    /// told as a change made meanwhile, never "This id is taken.".
    /// </summary>
    [Fact]
    public async Task CR5_a_clash_that_is_not_a_chosen_id_is_told_as_changed_meanwhile()
    {
        await ServerAccount.RegisterAsync(Url, "titolare@esempio.it", Pw, null, _server.Invite("titolare@esempio.it"), _server.Server.CreateHandler());
        var owner = await Account("titolare@esempio.it", register: false, before: (m, p, body) =>
        {
            if (m != "POST" || p != "/api/organizations") return;
            var chosen = Guid.Parse(JsonNode.Parse(body)!["id"]!.ToString());
            // Another member row of the same organization and e-mail (a unique key), not an organization, collection or folder.
            _server.Db(db => { db.OrgUsers.Add(new OrgUser { OrganizationId = chosen, Email = "titolare@esempio.it" }); return db.SaveChanges(); });
        });
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti"));
        Assert.Equal(HttpStatusCode.Conflict, e.Status);
        Assert.Contains("changed meanwhile", e.Message);
        Assert.DoesNotContain("id is taken", e.Message);
        Assert.Equal(0, _server.Db(db => db.Organizations.Count()));
    }

    // ================================================================== CR6

    /// <summary>
    /// CR6: an ordinary decision noted as made here that is below the reserved decision remembered (it never became the
    /// highest) leaves the collection remembered as reserved; one above it takes it out.
    /// </summary>
    [Fact]
    public async Task CR6_only_an_ordinary_decision_that_became_the_highest_forgets_a_reserved_collection()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        var acc = await Account("titolare@esempio.it", register: false);
        var v = new ServerVault(acc) { KeyCheck = Check(op) };
        await v.LoadAsync();
        // Raised to reserved(5) on this computer (another window, say).
        var key = os.Keys.Single();
        var parts = os[key].Split('|');
        parts[8] = string.Join(",", parts[8].Split(',').Where(e => !e.StartsWith(r.ToString(), StringComparison.Ordinal)).Append(r + ":5"));
        os[key] = string.Join("|", parts);
        var note = typeof(ServerAccount).GetMethod("NoteOrdinaryHere", BindingFlags.NonPublic | BindingFlags.Instance)!;
        note.Invoke(acc, [org.Id, r, new CollectionKind.Tag(false, 2)]);
        op.PinMadeHere(acc);
        Assert.Contains(r.ToString(), Part(os[key], 2));
        Assert.Contains(r + ":5", Part(os[key], 8));
        Assert.DoesNotContain(r + ":5:o", Part(os[key], 8));
        note.Invoke(acc, [org.Id, r, new CollectionKind.Tag(false, 6)]);
        op.PinMadeHere(acc);
        Assert.DoesNotContain(r.ToString(), Part(os[key], 2));
        Assert.Contains(r + ":6:o", Part(os[key], 8));
    }

    // ================================================================== Info

    /// <summary>
    /// A collection tagged reserved in the background is remembered at once like any decision made here: its number is in
    /// the pin before the next reading, and noted as made here for the next check. Its highest decision known here being
    /// reserved, it is that same decision tagged again, at its number (no newer decision).
    /// </summary>
    [Fact]
    public async Task What_is_tagged_in_the_background_is_remembered_at_once()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var os = new Dictionary<string, string>(); var op = new OrgKeyPins(os);
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(op) }.LoadAsync();
        Assert.Contains(r + ":1", Part(os.Values.Single(), 8));
        SetTag(r, null);
        var acc = await Account("titolare@esempio.it", register: false);
        acc.MadeHere = op.PinMadeHere;
        var v = new ServerVault(acc) { KeyCheck = Check(op) };
        await v.LoadAsync(); await v.Retagging;
        Assert.Equal(new CollectionKind.Tag(true, 1), Kind(org, r, "Banche"));
        // Written to the pins on the thread of the test (posted, not waited for): there by the time that thread is free.
        await WaitUntil(() => Part(os.Values.Single(), 8).Contains(r + ":1", StringComparison.Ordinal));
        var here = (Dictionary<Guid, CollectionKind.Tag>)typeof(ServerAccount).GetMethod("KindTagsHereOf", BindingFlags.NonPublic | BindingFlags.Instance)!
            .Invoke(acc, [org.Id])!;
        Assert.Equal(new CollectionKind.Tag(true, 1), here[r]);
    }

    // ================================================================== R12E

    /// <summary>
    /// R12E: a member who can name collections gives Clienti an odd name. Shown with its parts trimmed, an empty part as a
    /// group without a name at its level (nothing moves to another level), never with a made-up "?", and never renamed by
    /// itself: the name and the tag on the server stay as they are.
    /// </summary>
    [Theory]
    [InlineData(" Clienti ", new[] { "Clienti" })]
    [InlineData("Clienti/", new[] { "Clienti", "" })]
    [InlineData("/Clienti", new[] { "", "Clienti" })]
    [InlineData("A//Clienti", new[] { "A", "", "Clienti" })]
    [InlineData("A/ /Clienti/ ", new[] { "A", "", "Clienti", "" })]
    public async Task R12E_odd_names_are_shown_without_question_marks_and_never_renamed_by_themselves(string odd, string[] shown)
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var sealedName = BwCrypto.Encrypt(odd, org.Key!);
        _server.Db(db => { db.Collections.Single(x => x.Id == d).Name = sealedName; return db.SaveChanges(); });
        var tagBefore = TagOf(d);
        var v = new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        var sent = _last!;
        await v.LoadAsync(); await v.Retagging;
        v.Database.Save();
        Assert.DoesNotContain(v.Database.Groups(), g => g.Name == "?");
        var orgGroup = v.Database.Groups().Single(g => g.Name == "Azienda");
        var g = orgGroup;
        foreach (var part in shown) g = g.Groups.Single(x => x.Name == part);
        Assert.DoesNotContain(sent.Sent, s => s.Method == "PUT" && s.Path.Contains("/collections/" + d, StringComparison.Ordinal));
        Assert.Equal(sealedName, _server.Db(db => db.Collections.Single(x => x.Id == d)).Name);
        Assert.Equal(tagBefore, TagOf(d));
        // Renamed by the owner: written as shown, trimmed, without "?".
        g.Rename("Clienti nuovi");
        v.Database.Save();
        var now = BwCrypto.DecryptString(_server.Db(db => db.Collections.Single(x => x.Id == d)).Name, org.Key!);
        Assert.Equal(string.Join("/", shown[..^1].Append("Clienti nuovi")), now);
        Assert.DoesNotContain("?", now);
    }
}
