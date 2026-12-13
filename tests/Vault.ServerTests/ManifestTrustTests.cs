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
/// The list of the collections of an organization (see OrgManifest), against a server that lies, possibly together with an
/// insider holding the organization key (never the reserved key): one list per organization, sealed with a key derived from
/// the reserved key, kept on each computer at the highest number seen. A collection is ordinary for whoever holds the
/// reserved key only when the list names it ordinary with its name of now; anything else is reserved. Keys refused are never
/// accepted with a click: the way back is to remove the server from the computer. The scenarios of the earlier rounds on the
/// tags of the kinds (rounds 7 to 15) that still mean something are here, against the list.
/// </summary>
public sealed class ManifestTrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes the answers of the server (and may act before a request goes), and keeps what the client sent.</summary>
    private sealed class Lying(HttpMessageHandler inner, Func<string, string, JsonObject, bool> change, Action<string, string, string>? before = null)
        : DelegatingHandler(inner)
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

    private static Func<ServerAccount, string?> Check(OrgKeyPins pins, List<KeysRefusal>? refusals = null) => a =>
    {
        if (pins.Check(Url, a) is not { } r) return null;
        refusals?.Add(r);
        return r.Kind + "";
    };

    private static string? Try(string sealedValue, SymmetricKey k)
    {
        try { return BwCrypto.DecryptString(sealedValue, k); } catch { return null; }
    }

    private static IEnumerable<JsonObject> Collections(JsonObject sync, Guid? only = null) =>
        sync["collections"]!.AsArray().OfType<JsonObject>().Where(c => only is null || c["id"]!.ToString() == only.ToString());

    private static JsonObject OrgOf(JsonObject sync) => sync["profile"]!["organizations"]!.AsArray().OfType<JsonObject>().Single();

    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    /// <summary>The key an item of the organization is sealed with now: "R" (reserved key), "K" (organization key), or null.</summary>
    private string? KeyOf(string title, OrgInfo org)
    {
        foreach (var c in _server.Db(db => db.Ciphers.Where(x => x.OrganizationId == org.Id).ToList()))
        {
            if (ItemKeys.Name(c.Data, org.ReservedKey!) == title) return "R";
            if (ItemKeys.Name(c.Data, org.Key!) == title) return "K";
        }
        return null;
    }

    private (string? Manifest, long Version) OnServer() => _server.Db(db => db.Organizations.Select(o => new { o.Manifest, o.ManifestVersion }).ToList()
        .Select(o => (o.Manifest, o.ManifestVersion)).Single());

    /// <summary>A list written as another administrator would: made from the one on the server, one above, kept in the chain.</summary>
    private void NextOnServer(OrgInfo org, Func<Dictionary<Guid, OrgManifest.Entry>, Dictionary<Guid, OrgManifest.Entry>>? change = null)
    {
        var (sealedNow, version) = OnServer();
        var now = OrgManifest.Open(org.ReservedKey!, org.Id, sealedNow)!;
        var entries = now.Collections.ToDictionary();
        if (change is not null) entries = change(entries);
        var next = new OrgManifest(org.Id, version + 1, entries, OrgManifest.Link(sealedNow!)).Seal(org.ReservedKey!);
        _server.Db(db =>
        {
            var o = db.Organizations.Single();
            o.Manifest = next;
            o.ManifestVersion = version + 1;
            db.ManifestHistory.Add(new ManifestHistory { OrganizationId = o.Id, Version = version + 1, Manifest = next });
            return db.SaveChanges();
        });
    }

    private void SetOnServer(string? manifest, long version) => _server.Db(db =>
    {
        var o = db.Organizations.Single();
        o.Manifest = manifest;
        o.ManifestVersion = version;
        return db.SaveChanges();
    });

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
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Cliente esistente", "tt", "pw-c", "https://c.example.com", "");
        ov.Database.Save();
        return (owner, a, await Reload(owner), r, d);
    }

    private async Task<ServerVault> Read(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie = null,
        Action<string, string, string>? before = null)
    {
        var acc = await Account(email, register: false, lie: lie, before: before);
        acc.MadeHere = pins.PinMadeHere;
        acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, email);
        acc.KeptManifestVersion = org => pins.KeptManifestVersion(Url, email, org);
        acc.ReadItemRecord = () => pins.ItemRecord(Url, email);
        acc.WriteItemRecord = r => pins.KeepItemRecord(Url, email, r);
        var v = new ServerVault(acc) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        return v;
    }

    /// <summary>Adds an item to a group from <paramref name="v"/> and saves it.</summary>
    private static void Add(ServerVault v, string group, string title)
    {
        v.Database.Groups().Single(g => g.Name == group).AddEntry(title, "u", "pw-NUOVA-SEGRETA", "https://n.example.com", "");
        v.Database.Save();
    }

    private HttpClient As(ServerAccount a)
    {
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(a.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        return http;
    }

    // ================================================================== the list itself

    [Fact]
    public void A_list_opens_only_with_its_reserved_key_for_its_organization_and_names_a_collection_ordinary_only_with_its_name()
    {
        var r = SymmetricKey.New();
        var k = SymmetricKey.New();
        var org = Guid.NewGuid();
        var c = Guid.NewGuid();
        var list = new OrgManifest(org, 7, new Dictionary<Guid, OrgManifest.Entry> { [c] = new(false, OrgManifest.NameHash("Clienti")) });
        var sealedValue = list.Seal(r);
        var opened = OrgManifest.Open(r, org, sealedValue)!;
        Assert.Equal(7, opened.Version);
        Assert.True(opened.IsOrdinary(c, "Clienti"));
        Assert.True(opened.IsOrdinary(c, " Clienti "));          // trimmed, as the name is kept
        Assert.False(opened.IsOrdinary(c, "Banche"));            // another name: not ordinary
        Assert.False(opened.IsOrdinary(Guid.NewGuid(), "Clienti"));
        Assert.Null(OrgManifest.Open(k, org, sealedValue));      // the organization key opens nothing
        Assert.Null(OrgManifest.Open(r, Guid.NewGuid(), sealedValue));   // another organization
        Assert.Null(OrgManifest.Open(r, org, BwCrypto.Encrypt("{\"type\":\"pk-org-manifest-v1\"}", r)));   // the reserved key itself is not the key of the list
        var flipped = sealedValue[..^6] + (sealedValue[^6] == 'A' ? 'B' : 'A') + sealedValue[^5..];
        Assert.Null(OrgManifest.Open(r, org, flipped));
        Assert.Null(OrgManifest.Open(r, org, "junk"));
        Assert.Null(OrgManifest.Open(r, org, null));
        // The server learns nothing of the names: the list is sealed whole.
        Assert.DoesNotContain(OrgManifest.NameHash("Clienti"), sealedValue);
    }

    // ================================================================== forging with the organization key only

    /// <summary>
    /// An insider holding the organization key, with the server: a list of their own (sealed with a key they know: the
    /// organization key, or one derived from it), numbered above, naming reserved Banche ordinary. It does not open: Marco keeps
    /// the list he has, Banche stays reserved, a new item there gets the reserved key. A computer with no list kept goes by no
    /// list at all: every collection reserved, nothing ordinary by the forged one.
    /// </summary>
    [Fact]
    public async Task A_list_forged_with_the_organization_key_is_never_taken()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        var forgedList = new OrgManifest(org.Id, 99, new Dictionary<Guid, OrgManifest.Entry> { [r] = new(false, OrgManifest.NameHash("Banche")) });
        foreach (var forged in new[] { forgedList.Seal(org.Key!), BwCrypto.Encrypt("{\"type\":\"pk-org-manifest-v1\",\"org\":\"" + org.Id + "\",\"version\":99,\"collections\":[]}", org.Key!) })
        {
            SetOnServer(forged, 99);
            _server.Db(db => { db.Collections.Single(c => c.Id == r).Reserved = false; return db.SaveChanges(); });
            var v = await Read("marco@esempio.it", pins);
            Assert.True(Reserved(v, "Banche"));
            Assert.Equal(2, v.Account.Orgs.Values.Single().Manifest!.Version);   // the list kept here
            Add(v, "Banche", "Banca nuova " + forged.Length);
            Assert.Equal("R", KeyOf("Banca nuova " + forged.Length, org));
            // A new computer: no list it can open, every collection reserved and waiting.
            var fresh = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
            Assert.True(Reserved(fresh, "Banche"));
            Assert.True(Reserved(fresh, "Clienti"));
            Assert.Null(fresh.Account.Orgs.Values.Single().Manifest);
        }
    }

    /// <summary>
    /// The server writes a list for someone who does not hold the reserved key: refused (only administrators holding it),
    /// and anything it stores itself is no list (see above). A member, or an administrator not handed the reserved key, never
    /// writes one.
    /// </summary>
    [Fact]
    public async Task Only_administrators_holding_the_reserved_key_write_the_list()
    {
        var (owner, a, org, r, _) = await OrgWithBanche();
        var marco = await Account("marco@esempio.it", register: false);
        var body = new StringContent($"{{\"expectedVersion\":3,\"version\":4,\"manifest\":\"{BwCrypto.Encrypt("x", org.Key!)}\"}}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.Forbidden, (await As(marco).PutAsync($"/api/pk/organizations/{org.Id}/manifest", body)).StatusCode);
        // An administrator without the reserved key (confirmed, then the copy holding it gone).
        await a.InviteAsync(org, ["anna@esempio.it"], 1, []);
        await Account("anna@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m, roleShown: true);
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "anna@esempio.it").PqKey = null; return db.SaveChanges(); });
        var anna = await Account("anna@esempio.it", register: false);
        body = new StringContent($"{{\"expectedVersion\":3,\"version\":4,\"manifest\":\"{BwCrypto.Encrypt("x", org.Key!)}\"}}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.Forbidden, (await As(anna).PutAsync($"/api/pk/organizations/{org.Id}/manifest", body)).StatusCode);
        var annaOrg = await Reload(anna);
        Assert.Null(annaOrg.ReservedKey);
        Assert.False(annaOrg.CanDecideKinds);
        var v = new ServerVault(anna); await v.LoadAsync();
        await Assert.ThrowsAsync<ServerRefusedException>(() => v.SetCollectionReservedAsync(org.Id, r, false));
        Assert.Equal(2, OnServer().Version);
    }

    // ================================================================== an older list handed out again

    /// <summary>
    /// Clienti made reserved (list 3) after it was ordinary (list 2). The server hands out list 2 again, under its own number
    /// 3, or 99, or a lower one, and says Clienti ordinary: Marco, who saw list 3, keeps it; Clienti stays reserved and a new
    /// item gets the reserved key. Several readings in a row (hidden, then the old one): the same. A computer that never saw
    /// list 3 takes list 2: the limit of a first use.
    /// </summary>
    [Fact]
    public async Task An_older_list_handed_out_again_is_never_taken_where_a_newer_one_was_seen()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        var old = OnServer();
        Assert.Equal(2, old.Version);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        Assert.Equal("R", KeyOf("Cliente esistente", org));
        await Read("marco@esempio.it", pins);   // sees list 3
        foreach (var number in new long[] { 3, 99, 1 })
        {
            SetOnServer(old.Manifest, number);
            _server.Db(db => { db.Collections.Single(c => c.Id == d).Reserved = false; return db.SaveChanges(); });
            // Hidden for two readings first, then the old one.
            var hide = OnSync(j => { OrgOf(j)["pkManifest"] = null; OrgOf(j)["pkManifestVersion"] = 0; });
            await Read("marco@esempio.it", pins, hide);
            await Read("marco@esempio.it", pins, hide);
            var v = await Read("marco@esempio.it", pins);
            Assert.True(Reserved(v, "Clienti"));
            Assert.Equal(3, v.Account.Orgs.Values.Single().Manifest!.Version);
            Add(v, "Clienti", "Nuovo " + number);
            Assert.Equal("R", KeyOf("Nuovo " + number, org));
        }
        var fresh = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.False(Reserved(fresh, "Clienti"));   // a first use trusts what it gets
    }

    /// <summary>
    /// The server hides list 3 (Clienti made reserved by the owner) from Anna, another administrator, and shows her list 2
    /// under the number 3: her next change of something else (a new collection) is refused, the list read not being the
    /// list it says, and nothing is written. Every computer that saw list 3 keeps Clienti reserved. A later explicit
    /// decision of Anna's on Clienti, made on the list as it is, is taken.
    /// </summary>
    [Fact]
    public async Task An_administrator_shown_an_old_list_never_undoes_a_reserved_decision_with_a_change_of_something_else()
    {
        var (owner, a, org, _, d) = await OrgWithBanche();
        await a.InviteAsync(org, ["anna@esempio.it"], 1, []);
        await Account("anna@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m, roleShown: true);
        var marcoPins = new OrgKeyPins(new Dictionary<string, string>());
        var annaPins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", marcoPins);
        await Read("anna@esempio.it", annaPins);
        var list2 = OnServer();
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        await Read("marco@esempio.it", marcoPins);
        // Anna is shown list 2, numbered 3.
        var stale = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync") { OrgOf(j)["pkManifest"] = list2.Manifest; OrgOf(j)["pkManifestVersion"] = 3; return true; }
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal)) { j["manifest"] = list2.Manifest; j["version"] = 3; return true; }
            return false;
        });
        var av = await Read("anna@esempio.it", annaPins, stale);
        // Clienti, listed ordinary there, holds an item sealed with the reserved key nobody decided here to unseal (made
        // reserved in list 3): reserved for Anna, waiting for a decision (round 18).
        Assert.True(Reserved(av, "Clienti"));
        Assert.True(av.Account.Orgs.Values.Single().ReservedItemsUnexpected);
        // The list read says another number than the one it holds: nothing is written (the collection is made, not listed).
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Fornitori", reserved: false));
        Assert.Equal(3, OnServer().Version);
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Clienti"));
        Add(mv, "Clienti", "Dopo la lista vecchia");
        Assert.Equal("R", KeyOf("Dopo la lista vecchia", org));
        // The owner's next change carries the reserved decision again.
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.True(Reserved(ov, "Clienti"));
        await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Contratti", reserved: false);
        var fresh = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.True(Reserved(fresh, "Clienti"));
        // A decision of Anna's on Clienti itself, knowing the list as it is: taken.
        av = await Read("anna@esempio.it", annaPins);
        await av.SetCollectionReservedAsync(org.Id, d, false);
        Assert.False(Reserved(await Read("marco@esempio.it", marcoPins), "Clienti"));
        _ = owner;
    }

    /// <summary>
    /// The server hides the list (none, or junk) from a computer that kept one: the copy kept here is gone by, at every
    /// reading; the server saying ordinary and hiding the items of reserved Banche changes nothing.
    /// </summary>
    [Fact]
    public async Task A_hidden_list_and_a_reserved_collection_told_ordinary_with_its_items_hidden_stay_as_kept()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        foreach (var hidden in new string?[] { null, "", "2.AAAA|BBBB|CCCC", "junk" })
        {
            var lie = OnSync(j =>
            {
                OrgOf(j)["pkManifest"] = hidden;
                OrgOf(j)["pkManifestVersion"] = 7;
                foreach (var c in Collections(j, r)) c["reserved"] = false;
                j["ciphers"] = new JsonArray(j["ciphers"]!.AsArray().OfType<JsonObject>()
                    .Where(c => !(c["collectionIds"] as JsonArray ?? []).Any(x => x!.ToString() == r.ToString())).Select(c => (JsonNode)c.DeepClone()).ToArray());
            });
            var v = await Read("marco@esempio.it", pins, lie);
            Assert.True(Reserved(v, "Banche"));
            Assert.False(Reserved(v, "Clienti"));
            Add(v, "Banche", "Banca " + hidden?.Length);
            Assert.Equal("R", KeyOf("Banca " + hidden?.Length, org));
        }
    }

    // ================================================================== collections the list does not name

    /// <summary>
    /// A collection made outside the list (by the server, a Bitwarden app, a member who cannot write the list), said
    /// ordinary: reserved for whoever holds the reserved key, waiting for an administrator (shown to confirm, with the kind
    /// it seems to have); what it holds stays sealed as it is (readable by the members without the reserved key); a new item
    /// gets the reserved key. Never ordinary by itself.
    /// </summary>
    [Fact]
    public async Task A_collection_the_list_does_not_name_is_reserved_and_waits_for_an_administrator()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var marcoMember = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        // Made by the server itself, with an item sealed with the organization key (as a Bitwarden app would).
        var x = Guid.NewGuid();
        _server.Db(db =>
        {
            db.Collections.Add(new Collection { Id = x, OrganizationId = org.Id, Name = BwCrypto.Encrypt("Fornitori", org.Key!) });
            db.CollectionUsers.Add(new CollectionUser { CollectionId = x, OrgUserId = marcoMember });
            return db.SaveChanges();
        });
        await owner.Api.PostAsync("api/ciphers/create", new { cipher = Client.LoginItem(org.Key!, "Fornitore", "u", "pw-f", org.Id), collectionIds = new[] { x } });
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var v = await Read("marco@esempio.it", pins);
        var mo = v.Account.Orgs.Values.Single();
        Assert.True(Reserved(v, "Fornitori"));
        Assert.Contains(x, mo.KindUnconfirmed);
        // What it holds stays as it is, also when edited.
        var item = v.Database.Entries().Single(e => e.Title == "Fornitore");
        item.Edit(ed => ed.Notes = "cambiata");
        v.Database.Save();
        Assert.Equal("K", KeyOf("Fornitore", org));
        Add(v, "Fornitori", "Fornitore nuovo");
        Assert.Equal("R", KeyOf("Fornitore nuovo", org));
        // Shown to the owner to confirm: it holds a reserved item now, so it seems reserved.
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var row = (await new ServerAdmin(ov.Account).CollectionsAsync(ov.Account.Orgs.Values.Single())).Single(c => c.Id == x);
        Assert.True(row.ToConfirm);
        Assert.True(row.SuggestedReserved);
        Assert.True(row.Reserved);
        // Never written into the list by itself.
        Assert.Equal(2, OnServer().Version);
        // The owner confirms it as normal: the reserved item listed leaves the reserved key, it is ordinary for everyone.
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        Assert.Equal("K", KeyOf("Fornitore nuovo", org));
        var after = await Read("marco@esempio.it", pins);
        Assert.False(Reserved(after, "Fornitori"));
        Assert.Equal(3, OnServer().Version);
    }

    /// <summary>
    /// The name swap: the server gives ordinary Clienti the sealed name of reserved Banche and the other way round. The list
    /// holds the names: the one now named Banche is named Clienti in the list (another name: reserved, to confirm), the one
    /// now named Clienti is listed reserved. Nothing ordinary, new items get the reserved key in both.
    /// </summary>
    [Fact]
    public async Task Names_swapped_by_the_server_make_nothing_ordinary()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        _server.Db(db =>
        {
            var b = db.Collections.Single(c => c.Id == r);
            var c2 = db.Collections.Single(c => c.Id == d);
            (b.Name, c2.Name) = (c2.Name, b.Name);
            b.Reserved = false; c2.Reserved = false;
            return db.SaveChanges();
        });
        var v = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(v, "Banche"));
        Assert.True(Reserved(v, "Clienti"));
        Assert.Contains(d, v.Account.Orgs.Values.Single().KindUnconfirmed);
        Add(v, "Banche", "Nel finto Banche");
        Add(v, "Clienti", "Nel finto Clienti");
        Assert.Equal("R", KeyOf("Nel finto Banche", org));
        Assert.Equal("R", KeyOf("Nel finto Clienti", org));
    }

    /// <summary>
    /// Renamed by someone who cannot write the list (a member who manages Clienti, a Bitwarden app, the server): reserved for
    /// whoever holds the reserved key, waiting for an administrator. Passwordkept itself does not send such a rename (it
    /// would leave the collection reserved for everyone). Renamed by an administrator holding the reserved key: the list
    /// first, then the name; it stays ordinary everywhere.
    /// </summary>
    [Fact]
    public async Task A_rename_by_someone_who_cannot_write_the_list_leaves_the_collection_reserved()
    {
        var (owner, a, org, _, d) = await OrgWithBanche();
        var marcoMember = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it");
        await a.SetCollectionPeopleAsync(org, d, [(marcoMember.Id, new CollectionAccess(d, false, false, Manage: true)),
            ((await a.MembersAsync(org)).Single(m => m.Email == "titolare@esempio.it").Id, new CollectionAccess(d, false, false, Manage: true))]);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var mv = await Read("marco@esempio.it", pins);
        var clienti = mv.Database.Groups().Single(g => g.Name == "Clienti");
        Assert.False(mv.CanRenameGroup(clienti));
        clienti.Rename("Clienti 2026");
        Assert.Throws<ServerSaveException>(() => mv.Database.Save());
        Assert.Equal("Clienti", BwCrypto.DecryptString(_server.Db(db => db.Collections.Single(c => c.Id == d).Name), org.Key!));
        // Renamed all the same, around Passwordkept: reserved, waiting.
        await (await Account("marco@esempio.it", register: false)).Api.PutAsync($"api/organizations/{org.Id}/collections/{d}", new { name = BwCrypto.Encrypt("Clienti 2026", org.Key!) });
        var after = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(after, "Clienti 2026"));
        Add(after, "Clienti 2026", "Dopo il nome");
        Assert.Equal("R", KeyOf("Dopo il nome", org));
        // Renamed back to its name and then by the owner from Passwordkept: ordinary for everyone.
        await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{d}", new { name = BwCrypto.Encrypt("Clienti", org.Key!) });
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.True(ov.CanRenameGroup(ov.Database.Groups().Single(g => g.Name == "Clienti")));
        ov.Database.Groups().Single(g => g.Name == "Clienti").Rename("Clienti 2027");
        ov.Database.Save();
        var renamed = await Read("marco@esempio.it", pins);
        Assert.False(Reserved(renamed, "Clienti 2027"));
        Assert.Equal(3, renamed.Account.Orgs.Values.Single().Manifest!.Version);
    }

    // ================================================================== two administrators at once, and the order of the steps

    /// <summary>
    /// The list is replaced only while it is still the one read (compare-and-set): another administrator writes it between
    /// the reading and the writing of the owner, who is told it changed meanwhile; nothing of Clienti was sealed with the
    /// reserved key (only after the list is written). Twenty writes at once over the same list: exactly one taken.
    /// </summary>
    [Fact]
    public async Task Two_administrators_at_once_one_is_told_and_nothing_is_sealed_before_the_list_is_written()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var once = true;
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), before: (m, p, _) =>
        {
            if (m != "PUT" || !p.EndsWith("/manifest", StringComparison.Ordinal) || !once) return;
            once = false;
            // Another administrator's list goes in first (made from the one there, one above).
            NextOnServer(org);
        });
        await Assert.ThrowsAsync<KindChangedMeanwhileException>(() => ov.SetCollectionReservedAsync(org.Id, d, true));
        Assert.Equal("K", KeyOf("Cliente esistente", org));
        Assert.False(_server.Db(db => db.Collections.Single(c => c.Id == d).Reserved));
        // Asked again: written over the list there now.
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        Assert.Equal("R", KeyOf("Cliente esistente", org));
        Assert.Equal(4, OnServer().Version);   // above the number the other administrator left

        var http = As(owner);
        var (sealedValue, version) = OnServer();
        var answers = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => http.PutAsync($"/api/pk/organizations/{org.Id}/manifest",
            new StringContent($"{{\"expectedVersion\":{version},\"version\":{version + 1},\"manifest\":\"{sealedValue}\"}}", Encoding.UTF8, "application/json"))));
        Assert.Equal(1, answers.Count(x => x.StatusCode == HttpStatusCode.OK));
        Assert.All(answers, x => Assert.True(x.StatusCode is HttpStatusCode.OK or HttpStatusCode.Conflict, x.StatusCode.ToString()));
    }

    /// <summary>
    /// The list written, the server refuses to change the flag of the collection afterwards: nothing is sealed again (asked
    /// again, the list is already right and the items follow). Made ordinary the same way: nothing leaves the reserved key
    /// until it all went through.
    /// </summary>
    [Fact]
    public async Task Items_are_sealed_again_only_after_everything_went_through()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        _server.FailNext($"/api/organizations/{org.Id}/collections/{d}");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, d, true));
        Assert.Equal("K", KeyOf("Cliente esistente", org));
        await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        Assert.Equal("R", KeyOf("Cliente esistente", org));
        _server.FailNext($"/api/organizations/{org.Id}/collections/{r}");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        Assert.Equal("R", KeyOf("Banca esistente", org));
    }

    // ================================================================== the first list, after the update

    /// <summary>
    /// An organization from before the list (made without Passwordkept: ordinary Clienti with an item, reserved Banche
    /// by the server's flag). Until a list exists, every collection is reserved for whoever holds the reserved key: what is
    /// there stays readable (the member without the reserved key reads Clienti's item), new items get the reserved key.
    /// The owner sees all of them to confirm, each with the kind it has now, confirms them as shown: list 1; Clienti is
    /// ordinary, the item added meanwhile leaves the reserved key; Banche is reserved.
    /// </summary>
    [Fact]
    public async Task The_first_list_is_made_by_an_administrator_confirming_every_collection_once()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var d = (await a.CollectionsAsync(org)).Single().Id;
        var r = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt("Banche", org.Key!), reserved = true }))!["id"]!.ToString());
        SetOnServer(null, 0);   // as before the list existed
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var oo = ov.Account.Orgs.Values.Single();
        Assert.Null(oo.Manifest);
        Assert.True(Reserved(ov, "Clienti"));
        Assert.True(Reserved(ov, "Banche"));
        Assert.True(oo.KindUnconfirmed.SetEquals([d, r]));
        Add(ov, "Clienti", "Aggiunto prima della conferma");
        Assert.Equal("R", KeyOf("Aggiunto prima della conferma", org));
        await ov.LoadAsync();
        oo = ov.Account.Orgs.Values.Single();
        var rows = await new ServerAdmin(ov.Account).CollectionsAsync(oo);
        Assert.All(rows, c => Assert.True(c.ToConfirm));
        // Banche by the server's flag; Clienti because it holds an item sealed with the reserved key now: the administrator
        // decides, the dialog listing that item as leaving the reserved key.
        Assert.True(rows.Single(c => c.Id == r).SuggestedReserved);
        Assert.True(rows.Single(c => c.Id == d).SuggestedReserved);
        Assert.Equal(2, await ov.ConfirmKindsAsync(org.Id, rows.ToDictionary(c => c.Id, c => c.Id == r)));
        Assert.Equal(1, OnServer().Version);
        Assert.Equal("K", KeyOf("Aggiunto prima della conferma", org));
        var again = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.False(Reserved(again, "Clienti"));
        Assert.True(Reserved(again, "Banche"));
        Assert.Empty(again.Account.Orgs.Values.Single().KindUnconfirmed);
    }

    /// <summary>A new organization made from Passwordkept has its list from the start: nothing to confirm.</summary>
    [Fact]
    public async Task A_new_organization_has_its_list_from_the_start()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var v = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Equal(1, v.Account.Orgs.Values.Single().Manifest!.Version);
        Assert.False(Reserved(v, "Clienti"));
        Assert.Empty(v.Account.Orgs.Values.Single().KindUnconfirmed);
    }

    // ================================================================== members without the reserved key

    /// <summary>
    /// A member without the reserved key (not handed it yet, or a Bitwarden app): the server's flag as before, the list
    /// neither read nor written; a collection of an organization with a list is not renamed from Passwordkept.
    /// </summary>
    [Fact]
    public async Task Members_without_the_reserved_key_go_by_the_server_as_before()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "marco@esempio.it").PqKey = null; return db.SaveChanges(); });
        var v = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var mo = v.Account.Orgs.Values.Single();
        Assert.Null(mo.ReservedKey);
        Assert.Null(mo.Manifest);
        Assert.True(mo.HasManifest);
        Assert.False(Reserved(v, "Clienti"));
        Assert.True(Reserved(v, "Banche"));   // by the server's flag
        Add(v, "Clienti", "Da chi non ha la chiave riservata");
        Assert.Equal("K", KeyOf("Da chi non ha la chiave riservata", org));
        Assert.False(v.CanRenameGroup(v.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.DoesNotContain(_last!.Sent, s => s.Path.EndsWith("/manifest", StringComparison.Ordinal));
        _ = r; _ = d;
    }

    // ================================================================== earlier scenarios against the list

    /// <summary>
    /// (L1) The server answers a creation with the id of reserved Banche: never listed (the id is known already), Banche
    /// stays listed reserved, and the person is told.
    /// </summary>
    [Fact]
    public async Task The_server_answering_a_creation_with_a_known_id_gets_nothing_listed()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        // One the list does not name, made elsewhere and seen here (it waits for a confirmation): never listed either.
        var x = Guid.NewGuid();
        _server.Db(db => { db.Collections.Add(new Collection { Id = x, OrganizationId = org.Id, Name = BwCrypto.Encrypt("Segreti", org.Key!), Reserved = true }); return db.SaveChanges(); });
        var answer = r;
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), lie: (m, p, j) =>
        {
            if (m != "POST" || !p.EndsWith("/collections", StringComparison.Ordinal)) return false;
            j["id"] = answer.ToString();
            return true;
        });
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Nuova", reserved: false));
        answer = x;
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Nuova 2", reserved: false));
        Assert.Equal(2, OnServer().Version);
        var v = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.True(v.Account.Orgs.Values.Single().Manifest!.IsListedReserved(r));
    }

    /// <summary>
    /// (R12A, R12D) The server says reserved of ordinary Clienti: the list decides for whoever holds the reserved key (the
    /// flag alone changes nothing, nothing is written by itself), and a rename by the owner keeps it ordinary.
    /// </summary>
    [Fact]
    public async Task The_server_saying_reserved_alone_changes_nothing_and_writes_nothing()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        _server.Db(db => { db.Collections.Single(c => c.Id == d).Reserved = true; return db.SaveChanges(); });
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.False(Reserved(ov, "Clienti"));
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT");
        ov.Database.Groups().Single(g => g.Name == "Clienti").Rename("Clienti 2026");
        ov.Database.Save();
        var v = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.False(Reserved(v, "Clienti 2026"));
        Assert.Equal(3, OnServer().Version);
        _ = org;
    }

    /// <summary>
    /// An administrator who is not in a collection (administrators not reaching every one) does not see its name, which the
    /// list holds: deciding its kind is refused, nothing is written.
    /// </summary>
    [Fact]
    public async Task Deciding_on_a_collection_this_administrator_is_not_in_is_refused()
    {
        var (owner, a, org, r, _) = await OrgWithBanche();
        await a.SetCollectionRulesAsync(org, onlyAdminsCreate: true, adminsSeeAll: false);
        await a.SetCollectionPeopleAsync(org, r, [((await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id, new CollectionAccess(r, false, false))]);
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(org.Id, r, false));
        Assert.Equal(0, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [r] = false }));
        Assert.Equal(2, OnServer().Version);
        _ = owner;
    }

    /// <summary>
    /// (CR2) Banche deleted elsewhere while named reserved: nothing breaks, the list keeps naming it. Deleted from here (empty):
    /// out of the list first. A collection holding items is not taken out of the list (the server refuses to delete it).
    /// </summary>
    [Fact]
    public async Task Deleting_a_collection_takes_it_out_of_the_list_only_when_it_goes()
    {
        var (owner, a, org, r, d) = await OrgWithBanche();
        var e = await a.CreateCollectionAsync(org, "Vuota", reserved: true);
        Assert.True((await Reload(owner)).Manifest!.IsListedReserved(e));
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        ov.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        ov.Database.Save();
        var after = await Reload(owner);
        Assert.False(after.Manifest!.Collections.ContainsKey(e));
        Assert.True(after.Manifest.IsListedReserved(r));
        // Clienti thrown in the recycle bin with its item (still in it on the server): the server refuses, the list stays.
        var again = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var version = OnServer().Version;
        again.Database.Groups().Single(g => g.Name == "Clienti").Delete();
        try { again.Database.Save(); } catch (ServerSaveException) { }
        Assert.Equal(version, OnServer().Version);
        Assert.True(_server.Db(db => db.Collections.Any(c => c.Id == d)));
        Assert.True((await Reload(owner)).Manifest!.IsOrdinary(d, "Clienti"));
    }

    // ================================================================== keys refused: never accepted with a click

    /// <summary>
    /// (R14A, R15A, R15B) The server relists the organization under another id (its keys the same: fingerprints match what
    /// the owner sees), or without the reserved key, or with keys of its own: refused at every reading, whatever is clicked,
    /// and what is kept here (the keys, the list) stays. The way back is explicit: this server removed from this computer
    /// (everything of this server and e-mail, nothing of another one); the next reading is a first one.
    /// </summary>
    [Theory]
    [InlineData("relisted")]
    [InlineData("without-reserved")]
    [InlineData("own-keys")]
    public async Task Changed_keys_are_never_accepted_and_removing_the_server_is_the_way_back(string how)
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var kept = store.ToDictionary();
        var marcoPq = Convert.FromBase64String(_server.Db(db => db.Users.Single(u => u.Email == "marco@esempio.it").PqPublicKey)!);
        store[OrgKeyPins.Prefix("https://altro.esempio.it", "marco@esempio.it") + Guid.NewGuid()] = "abcd|ef01";
        var lie = OnSync(j =>
        {
            var o = OrgOf(j);
            switch (how)
            {
                case "relisted":
                    var other = Guid.NewGuid().ToString();
                    o["id"] = other;
                    foreach (var c in Collections(j)) c["organizationId"] = other;
                    foreach (var c in j["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["organizationId"] is not null)) c["organizationId"] = other;
                    break;
                case "without-reserved":
                    o["pqKey"] = null;
                    break;
                default:
                    // Keys of the server's own, sealed for Marco's very public key.
                    var own = new byte[128];
                    System.Security.Cryptography.RandomNumberGenerator.Fill(own);
                    o["pqKey"] = PqCrypto.Seal(own, marcoPq);
                    o["key"] = null;
                    break;
            }
        });
        for (var i = 0; i < 3; i++)
        {
            var refusals = new List<KeysRefusal>();
            var acc = await Account("marco@esempio.it", register: false, lie: lie);
            acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, "marco@esempio.it");
            try { await new ServerVault(acc) { KeyCheck = Check(pins, refusals) }.LoadAsync(); }
            catch (ServerVault.KeysChangedException) { }
            Assert.Single(refusals);
            foreach (var (k, v) in kept) Assert.Equal(v, store[k]);
        }
        // Nothing on KeysRefusal or OrgKeyPins accepts a new organization (the only acceptance left is a first reserved key).
        Assert.DoesNotContain(typeof(OrgKeyPins).GetMethods(), m => m.Name.Contains("AcceptNew", StringComparison.Ordinal));
        Assert.Null(typeof(KeysRefusal).GetProperty("OrgPin"));
        // Removed from this computer: only this server and e-mail.
        Assert.True(pins.Forget(Url, "marco@esempio.it"));
        Assert.Single(store);
        // Read honestly again: a first use, the keys and the list taken again.
        var fresh = await Read("marco@esempio.it", pins);
        Assert.True(fresh.Account.Orgs.Values.Single().Manifest!.IsListedReserved(r));
        Assert.Equal(2, store.Count);
        _ = org;
    }

    /// <summary>A reserved key or a recovery key changed: refused at every reading too; nothing accepts it.</summary>
    [Fact]
    public async Task A_changed_reserved_key_is_refused_at_every_reading()
    {
        await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var id = store.Keys.Single();
        var parts = store[id].Split('|');
        parts[1] = "0123456789abcdef0123456789abcdef";
        store[id] = string.Join("|", parts);
        for (var i = 0; i < 2; i++)
        {
            var refusals = new List<KeysRefusal>();
            await Assert.ThrowsAsync<ServerVault.KeysChangedException>(async () =>
            {
                var acc = await Account("marco@esempio.it", register: false);
                await new ServerVault(acc) { KeyCheck = Check(pins, refusals) }.LoadAsync();
            });
            Assert.Equal(KeysChange.ReservedKey, refusals.Single().Kind);
            Assert.Null(refusals.Single().ReservedPin);
        }
    }

    /// <summary>
    /// Junk where the pin keeps the list (a list that does not open, a number that does not read or is too high, an encoding
    /// that is not one): no list kept, the keys read as they are, never an exception; the list of the server is taken.
    /// </summary>
    [Theory]
    [InlineData("{K}|{R}||||7|bm90IGEgbGlzdA==")]
    [InlineData("{K}|{R}||||x|%%%")]
    [InlineData("{K}|{R}||||99999999999999999|")]
    [InlineData("{K}|{R}||||5|%%%")]
    [InlineData("{K}|{R}")]
    public async Task Junk_where_the_pin_keeps_the_list_is_no_list(string shape)
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var id = store.Keys.Single();
        var parts = store[id].Split('|');
        store[id] = shape.Replace("{K}", parts[0]).Replace("{R}", parts[1]);
        var refusals = new List<KeysRefusal>();
        var acc = await Account("marco@esempio.it", register: false);
        var v = new ServerVault(acc) { KeyCheck = Check(pins, refusals) };
        await v.LoadAsync();
        Assert.Empty(refusals);
        Assert.False(Reserved(v, "Clienti"));
        Assert.True(Reserved(v, "Banche"));
        Assert.Equal(2, store[id].Split('|')[5] is var n && n.Length > 0 ? long.Parse(n) : 0);
        _ = org; _ = r;
    }

    // ================================================================== the server never fails, and keeps what it must

    /// <summary>Bodies of every shape on the list and on the collections, and requests at once: never a 5xx.</summary>
    [Fact]
    public async Task The_list_and_the_collections_never_fail_the_server()
    {
        var (owner, a, org, r, d) = await OrgWithBanche();
        var http = As(owner);
        var fails = new List<string>();
        async Task<HttpStatusCode> Send(HttpMethod m, string path, string body)
        {
            var res = await http.SendAsync(new HttpRequestMessage(m, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
            if ((int)res.StatusCode >= 500) lock (fails) fails.Add($"{m} {path} {body[..Math.Min(body.Length, 160)]} -> {(int)res.StatusCode}");
            return res.StatusCode;
        }
        var sealedValue = BwCrypto.Encrypt("x", org.Key!);
        var path = $"/api/pk/organizations/{org.Id}/manifest";
        var bodies = new[]
        {
            "{}", "[]", "null", "5", "\"x\"", "{\"expectedVersion\":\"3\",\"version\":4,\"manifest\":\"" + sealedValue + "\"}",
            "{\"expectedVersion\":3,\"version\":3,\"manifest\":\"" + sealedValue + "\"}", "{\"expectedVersion\":-1,\"version\":4,\"manifest\":\"" + sealedValue + "\"}",
            "{\"expectedVersion\":3,\"version\":1e30,\"manifest\":\"" + sealedValue + "\"}", "{\"expectedVersion\":3,\"version\":4,\"manifest\":5}",
            "{\"expectedVersion\":3,\"version\":4,\"manifest\":\"not sealed\"}", "{\"expectedVersion\":3,\"version\":4,\"manifest\":null}",
            "{\"expectedVersion\":3,\"version\":99999999999999999999,\"manifest\":\"" + sealedValue + "\"}",
            "{\"expectedVersion\":3,\"expectedVersion\":3,\"version\":4,\"manifest\":\"" + sealedValue + "\"}",
            "{\"expectedVersion\":3,\"version\":4,\"manifest\":\"" + new string('A', 5_000_000) + "\"}",
        };
        foreach (var b in bodies) Assert.NotEqual(HttpStatusCode.OK, await Send(HttpMethod.Put, path, b));
        await Send(HttpMethod.Get, path, "");
        await Send(HttpMethod.Put, $"/api/pk/organizations/{Guid.NewGuid()}/manifest", bodies[5]);
        Assert.Equal(2, OnServer().Version);
        var name = BwCrypto.Encrypt("X", org.Key!);
        var members = await a.MembersAsync(org);
        var users = $"[{{\"id\":\"{members.First().Id}\"}},{{\"id\":\"{members.First().Id}\",\"manage\":true}},{{\"id\":\"{members.Last().Id}\"}}]";
        foreach (var b in new[] { $"{{\"name\":\"{name}\",\"users\":{users}}}", "{\"reserved\":\"x\"}", "{\"name\":5}", "{\"users\":{}}", "[]", "null", "\"x\"",
                     $"{{\"name\":\"{name}\",\"kindTag\":\"v2.1.x\",\"previous\":5}}" })
        {
            await Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{d}", b);
            await Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{r}", b);
            await Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", b);
        }
        // An id chosen by the client is taken only when free (the tag of earlier versions is ignored); one taken, or of the
        // organization, is refused; one that does not read too.
        var chosen = Guid.NewGuid();
        var made = await http.PostAsync($"/api/organizations/{org.Id}/collections", new StringContent($"{{\"name\":\"{name}\",\"id\":\"{chosen}\",\"kindTag\":\"v2.1.x\"}}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, made.StatusCode);
        Assert.Equal(chosen.ToString(), JsonNode.Parse(await made.Content.ReadAsStringAsync())!["id"]!.ToString());
        foreach (var taken in new[] { chosen, r, org.Id })
            Assert.Equal(HttpStatusCode.Conflict, await Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", $"{{\"name\":\"{name}\",\"id\":\"{taken}\"}}"));
        foreach (var bad in new[] { "\"x\"", "\"00000000-0000-0000-0000-000000000000\"" })
            Assert.Equal(HttpStatusCode.BadRequest, await Send(HttpMethod.Post, $"/api/organizations/{org.Id}/collections", $"{{\"name\":\"{name}\",\"id\":{bad}}}"));
        Assert.False((await http.PostAsync($"/api/pk/organizations/{org.Id}/collection-kinds", new StringContent("{}", Encoding.UTF8, "application/json"))).IsSuccessStatusCode);
        var together = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Send(HttpMethod.Put, $"/api/organizations/{org.Id}/collections/{d}", $"{{\"users\":{users}}}")));
        Assert.All(together, s => Assert.True(s is HttpStatusCode.OK or HttpStatusCode.Conflict, s.ToString()));
        await Send(HttpMethod.Delete, $"/api/organizations/{org.Id}/collections/{Guid.NewGuid()}", "");
        Assert.Empty(fails);
    }

    /// <summary>The columns of the list are added to a database of an earlier version; the list reads as none until written.</summary>
    [Fact]
    public async Task The_columns_of_the_list_are_added_to_an_old_database()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        SetOnServer(null, 0);
        _server.Db(db => db.Database.ExecuteSqlRaw("ALTER TABLE \"Organizations\" DROP COLUMN \"Manifest\""));
        _server.Db(db => db.Database.ExecuteSqlRaw("ALTER TABLE \"Organizations\" DROP COLUMN \"ManifestVersion\""));
        _server.Db(db => { Schema.Ensure(db); return 0; });
        Assert.True(_server.Db(db => Schema.ColumnExists(db, "Organizations", "Manifest")));
        Assert.Equal((null, 0L), OnServer());
        var v = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Single(v.Account.Orgs.Values.Single().KindUnconfirmed);
    }

    // ================================================================== kept from the earlier rounds, unchanged in intent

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

    /// <summary>A collection made with the same person listed twice: made, the person in it once.</summary>
    [Fact]
    public async Task A_collection_listing_the_same_person_twice_is_made_with_the_person_once()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var marco = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        var name = BwCrypto.Encrypt("Doppia", org.Key!);
        var body = $"{{\"name\":\"{name}\",\"users\":[{{\"id\":\"{marco}\"}},{{\"id\":\"{marco}\",\"manage\":true}},{{\"id\":\"{Guid.NewGuid()}\"}}]}}";
        var res = await As(owner).PostAsync($"/api/organizations/{org.Id}/collections", new StringContent(body, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var id = Guid.Parse(JsonNode.Parse(await res.Content.ReadAsStringAsync())!["id"]!.ToString());
        var rows = _server.Db(db => db.CollectionUsers.Where(cu => cu.CollectionId == id).ToList());
        Assert.Single(rows, cu => cu.OrgUserId == marco);
        Assert.False(rows.Single(cu => cu.OrgUserId == marco).Manage);
        Assert.Equal(2, rows.Count);
    }

    /// <summary>
    /// A Passwordkept server has one organization. A second one listed for the owner (its keys the same) is left out whole;
    /// reserved Banche listed under it is neither moved nor made ordinary. With nothing pinned, two organizations listed open
    /// the personal items only.
    /// </summary>
    [Fact]
    public async Task A_second_organization_listed_by_the_server_is_ignored_and_cannot_move_a_collection()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var second = Guid.NewGuid();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        await Read("titolare@esempio.it", op);
        _server.Db(db =>
        {
            var o = db.Organizations.Single(x => x.Id == org.Id);
            var mine = db.OrgUsers.Single(x => x.OrganizationId == org.Id && x.Email == "titolare@esempio.it");
            db.Organizations.Add(new Organization { Id = second, Name = "Seconda", BillingEmail = o.BillingEmail, PublicKey = o.PublicKey, PrivateKey = o.PrivateKey });
            db.OrgUsers.Add(new OrgUser { OrganizationId = second, UserId = mine.UserId, Email = mine.Email, Key = mine.Key, PqKey = mine.PqKey, Status = mine.Status, Type = mine.Type });
            return db.SaveChanges();
        });
        var both = await Read("titolare@esempio.it", op);
        Assert.Equal([org.Id], both.Account.Orgs.Keys);
        Assert.True(Reserved(both, "Banche"));
        Assert.Single(store);
        // Banche listed under the second one, ordinary there by a list made with its (same) keys.
        var forged = new OrgManifest(second, 50, new Dictionary<Guid, OrgManifest.Entry> { [r] = new(false, OrgManifest.NameHash("Banche")) }).Seal(org.ReservedKey!);
        var move = OnSync(json =>
        {
            foreach (var c in Collections(json, r)) { c["organizationId"] = second.ToString(); c["reserved"] = false; }
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>().Where(o => o["id"]!.ToString() == second.ToString()))
                { o["pkManifest"] = forged; o["pkManifestVersion"] = 50; }
        });
        var v = await Read("titolare@esempio.it", op, move);
        Assert.Equal([org.Id], v.Account.Orgs.Keys);
        Assert.DoesNotContain(v.Database.Groups(), g => g.Name == "Banche" || g.Name == "Seconda");
        Assert.Single(store);
        var none = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Empty(none.Account.Orgs);
        Assert.True(none.Account.OrganizationNotChosen);
    }

    /// <summary>The server hides the organization pinned here and lists two others: refused, with nothing to compare nor accept.</summary>
    [Fact]
    public async Task The_pinned_organization_hidden_behind_two_others_is_refused()
    {
        await OrgWithBanche();
        var store = new Dictionary<string, string>(); var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var hide = OnSync(json =>
        {
            var orgs = json["profile"]!["organizations"]!.AsArray();
            var real = (JsonObject)orgs.OfType<JsonObject>().Single().DeepClone();
            orgs.Clear();
            foreach (var g in new[] { Guid.NewGuid(), Guid.NewGuid() })
            {
                var o = (JsonObject)real.DeepClone();
                o["id"] = g.ToString();
                orgs.Add(o);
            }
            json["ciphers"] = new JsonArray();
            json["collections"] = new JsonArray();
        });
        var acc = await Account("marco@esempio.it", register: false, lie: hide);
        acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, "marco@esempio.it");
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(acc) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.OrgKey, refusals.Single().Kind);
        Assert.Null(refusals.Single().OrgFingerprint);
        Assert.Single(store);
        var none = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), hide);
        Assert.True(none.Account.OrganizationNotChosen);
    }

    /// <summary>
    /// Odd names (as the Bitwarden apps may write them) read as those apps show them, never with "?", never renamed by
    /// themselves; a group without a name, and one inside it, read back where they belong.
    /// </summary>
    [Theory]
    [InlineData(" Clienti ", new[] { "Clienti" })]
    [InlineData("Clienti/", new[] { "Clienti" })]
    [InlineData("A//Clienti", new[] { "A", "Clienti" })]
    [InlineData("A/ /Clienti/ ", new[] { "A", "Clienti" })]
    public async Task Odd_names_are_shown_as_the_apps_show_them_and_never_renamed_by_themselves(string odd, string[] shown)
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var sealedName = BwCrypto.Encrypt(odd, org.Key!);
        _server.Db(db => { db.Collections.Single(x => x.Id == d).Name = sealedName; return db.SaveChanges(); });
        var v = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var sent = _last!;
        v.Database.Save();
        Assert.DoesNotContain(v.Database.Groups(), g => g.Name == "?");
        var g = v.Database.Groups().Single(g => g.Name == "Azienda");
        foreach (var part in shown) g = g.Groups.Single(x => x.Name == part);
        Assert.DoesNotContain(sent.Sent, s => s.Method == "PUT");
        Assert.Equal(sealedName, _server.Db(db => db.Collections.Single(x => x.Id == d)).Name);
        g.Rename("Clienti nuovi");
        v.Database.Save();
        var now = BwCrypto.DecryptString(_server.Db(db => db.Collections.Single(x => x.Id == d)).Name, org.Key!);
        Assert.Equal(string.Join("/", shown[..^1].Append("Clienti nuovi")), now);
    }

    [Fact]
    public async Task A_group_without_a_name_stays_and_a_group_inside_it_reads_one_level_up()
    {
        await OrgWithBanche();
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var v = await Read("titolare@esempio.it", op);
        v.Database.Groups().Single(g => g.Name == "Azienda").AddGroup("").AddGroup("Dentro").AddEntry("Nella raccolta", "u", "p", "", "");
        v.Database.Root.AddGroup("").AddGroup("Sotto").AddEntry("Personale", "u", "p", "", "");
        v.Database.Save();
        var again = await Read("titolare@esempio.it", op);
        var sent = _last!;
        var orgAgain = again.Database.Groups().Single(g => g.Name == "Azienda");
        Assert.Single(orgAgain.Groups, g => g.Name == "");
        Assert.Contains(orgAgain.Groups.Single(g => g.Name == "Dentro").Entries, e => e.Title == "Nella raccolta");
        Assert.Contains(again.Database.Root.Groups.Single(g => g.Name == "Sotto").Entries, e => e.Title == "Personale");
        again.Database.Save();
        Assert.DoesNotContain(sent.Sent, s => s.Method is "PUT" or "POST" && (s.Path.Contains("/collections", StringComparison.Ordinal) || s.Path.Contains("/folders", StringComparison.Ordinal)));
    }

    // ================================================================== round 16: numbers, chain, ids, half-way changes

    /// <summary>Anna (another administrator) and a collection Fornitori (only Marco in it); everybody has read list 2.</summary>
    private async Task<(ServerAccount Owner, ServerAdmin A, OrgInfo Org, Guid X, OrgKeyPins MarcoPins, OrgKeyPins AnnaPins, OrgKeyPins OwnerPins)> WithAnnaAndFornitori()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        await a.InviteAsync(org, ["anna@esempio.it"], 1, []);
        await Account("anna@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m, roleShown: true);
        var marcoMember = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        var x = Guid.NewGuid();
        _server.Db(db =>
        {
            db.Collections.Add(new Collection { Id = x, OrganizationId = org.Id, Name = BwCrypto.Encrypt("Fornitori", org.Key!) });
            db.CollectionUsers.Add(new CollectionUser { CollectionId = x, OrgUserId = marcoMember });
            return db.SaveChanges();
        });
        var marco = new OrgKeyPins(new Dictionary<string, string>());
        var anna = new OrgKeyPins(new Dictionary<string, string>());
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", marco);
        await Read("anna@esempio.it", anna);
        await Read("titolare@esempio.it", ownerPins);
        return (owner, a, org, x, marco, anna, ownerPins);
    }

    /// <summary>
    /// (M1, audit) The owner decides Fornitori reserved (list 3). The server shows Anna list 2 under the true number 3: her
    /// decision is refused (the list read is not the one the number says), nothing is written; Marco and the owner keep
    /// Fornitori reserved, a new item there gets the reserved key.
    /// </summary>
    [Fact]
    public async Task A_list_shown_under_another_number_is_never_built_on()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var list2 = OnServer();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true }));
        var v3 = OnServer();
        Assert.True(Reserved(await Read("marco@esempio.it", marcoPins), "Fornitori"));
        var stale = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync") { OrgOf(j)["pkManifest"] = list2.Manifest; OrgOf(j)["pkManifestVersion"] = v3.Version; return true; }
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal)) { j["manifest"] = list2.Manifest; j["version"] = v3.Version; return true; }
            return false;
        });
        var av = await Read("anna@esempio.it", annaPins, stale);
        Assert.Contains(x, av.Account.Orgs.Values.Single().KindUnconfirmed);
        var refused = await Assert.ThrowsAsync<ServerRefusedException>(() => av.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        Assert.IsNotType<KindChangedMeanwhileException>(refused);
        Assert.Equal(v3, OnServer());
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Fornitori"));
        Add(mv, "Fornitori", "Segreto dopo");
        Assert.Equal("R", KeyOf("Segreto dopo", org));
        Assert.True(Reserved(await Read("titolare@esempio.it", ownerPins), "Fornitori"));
    }

    /// <summary>
    /// (M1, CR6) The server forks for real: it takes list 3 back (list 2 again, with its own number) and lets Anna, shown
    /// it, write another list 3 making Fornitori ordinary, then a list 4 on it. Marco and the owner, who kept the first list
    /// 3, see another list with the same number, then a newer one with no chain from theirs: Fornitori stays reserved (held),
    /// a new item gets the reserved key, the owner is warned and finds it to confirm, suggested reserved (it holds an item
    /// sealed with the reserved key). The owner confirms it reserved: written over the server's list, the fork is over on
    /// the owner's computer, and Marco keeps it reserved.
    /// </summary>
    [Fact]
    public async Task A_fork_of_the_server_keeps_every_reserved_decision_and_is_said()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var list2 = OnServer();
        var ov = await Read("titolare@esempio.it", ownerPins);
        await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true });
        var mv = await Read("marco@esempio.it", marcoPins);
        Add(mv, "Fornitori", "Segreto prima");
        Assert.Equal("R", KeyOf("Segreto prima", org));
        // Taken back by the server: list 2 again. Anna decides on what she is shown.
        SetOnServer(list2.Manifest, list2.Version);
        var av = await Read("anna@esempio.it", annaPins);
        Assert.Equal(1, await av.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        Assert.Equal(3, OnServer().Version);
        // Same number, another list.
        mv = await Read("marco@esempio.it", marcoPins);
        var mo = mv.Account.Orgs.Values.Single();
        Assert.True(Reserved(mv, "Fornitori"));
        Assert.True(mo.ManifestForked);
        Assert.True(mo.Manifest!.IsHeld(x));
        Add(mv, "Fornitori", "Segreto durante");
        Assert.Equal("R", KeyOf("Segreto durante", org));
        // A newer one on Anna's branch: no chain from the list kept here.
        av = await Read("anna@esempio.it", annaPins);
        await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Nuova di Anna", reserved: false);
        Assert.Equal(4, OnServer().Version);
        mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Fornitori"));
        Assert.True(mv.Account.Orgs.Values.Single().Manifest!.IsHeld(x));
        Add(mv, "Fornitori", "Segreto dopo");
        Assert.Equal("R", KeyOf("Segreto dopo", org));
        // The owner: warned, Fornitori to confirm, suggested reserved.
        ov = await Read("titolare@esempio.it", ownerPins);
        var oo = ov.Account.Orgs.Values.Single();
        Assert.True(oo.ManifestForked);
        Assert.True(Reserved(ov, "Fornitori"));
        var row = (await new ServerAdmin(ov.Account).CollectionsAsync(oo)).Single(c => c.Id == x);
        Assert.True(row.ToConfirm);
        Assert.True(row.SuggestedReserved);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true }));
        Assert.Equal(5, OnServer().Version);
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.False(ov.Account.Orgs.Values.Single().ManifestForked);
        Assert.DoesNotContain(x, ov.Account.Orgs.Values.Single().KindUnconfirmed);
        Assert.True(Reserved(await Read("marco@esempio.it", marcoPins), "Fornitori"));
    }

    /// <summary>
    /// (M1) A newer list that makes a collection kept reserved here ordinary is taken only with its chain: the owner makes
    /// Banche ordinary (list 3, made from list 2). Marco, who kept list 2, is given list 3 without the chain (or with a link
    /// broken, or a link missing): Banche stays reserved, held, and he is warned. With the chain: Banche is ordinary.
    /// </summary>
    [Theory]
    [InlineData("none")]
    [InlineData("broken")]
    [InlineData("gap")]
    [InlineData("first")]
    public async Task A_reserved_collection_turns_ordinary_only_through_an_unbroken_chain(string how)
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList());
        NextOnServer(org);   // list 4 too, from another administrator
        var lie = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m != "GET" || !p.EndsWith("/manifest", StringComparison.Ordinal) || j["chain"] is not JsonArray chain) return false;
            switch (how)
            {
                case "none": j.Remove("chain"); break;
                case "broken":
                    var mid = OrgManifest.Open(org.ReservedKey!, org.Id, chain[1]!["manifest"]!.ToString())!;
                    chain[1]!["manifest"] = new OrgManifest(org.Id, mid.Version, mid.Collections, new string('a', 64)).Seal(org.ReservedKey!);
                    break;
                case "gap": chain.RemoveAt(1); break;
                case "first": chain.RemoveAt(0); break;
            }
            return true;
        });
        var v = await Read("marco@esempio.it", pins, lie);
        Assert.True(Reserved(v, "Banche"));
        Assert.True(v.Account.Orgs.Values.Single().ManifestForked);
        Assert.True(v.Account.Orgs.Values.Single().Manifest!.IsHeld(r));
        Add(v, "Banche", "Nuova " + how);
        Assert.Equal("R", KeyOf("Nuova " + how, org));
        // Held: stays so through a later list with a sound chain (only a decision from this computer ends it).
        v = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(v, "Banche"));
        // A computer that kept list 2 and gets the whole chain: ordinary.
        var other = new OrgKeyPins(new Dictionary<string, string>());
        SetOnServerKeepingHistory(2);
        await Read("marco@esempio.it", other);
        SetOnServerKeepingHistory(4);
        var w = await Read("marco@esempio.it", other);
        Assert.False(Reserved(w, "Banche"));
        Assert.False(w.Account.Orgs.Values.Single().ManifestForked);
    }

    /// <summary>The server's current list set back to the one it kept with <paramref name="version"/> (the chain stays as it is).</summary>
    private void SetOnServerKeepingHistory(long version) => _server.Db(db =>
    {
        var o = db.Organizations.Single();
        o.Manifest = db.ManifestHistory.Single(h => h.OrganizationId == o.Id && h.Version == version).Manifest;
        o.ManifestVersion = version;
        return db.SaveChanges();
    });

    /// <summary>
    /// The chain itself: from the list kept, each link opening, numbered one after the other, naming the one before, ending
    /// on the list given. Anything else does not hold.
    /// </summary>
    [Fact]
    public void A_chain_holds_only_link_by_link_from_the_list_kept_to_the_one_given()
    {
        var r = SymmetricKey.New();
        var org = Guid.NewGuid();
        var lists = new List<string>();
        string? prev = null;
        for (var i = 1; i <= 4; i++)
        {
            var s = new OrgManifest(org, i, new Dictionary<Guid, OrgManifest.Entry>(), prev).Seal(r);
            lists.Add(s);
            prev = OrgManifest.Link(s);
        }
        Assert.True(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, lists, lists[3]));
        Assert.True(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[1]), 2, lists[1..], lists[3]));
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, null, lists[3]));
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, [lists[0], lists[1], lists[3]], lists[3]));    // a gap
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, lists[1..], lists[3]));                       // not from the one kept
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, lists[..3], lists[3]));                       // not to the one given
        // (CR1) Lists written after the one given (read before the chain was asked for): it stops there.
        Assert.True(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, lists, lists[2]));
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, lists, lists[0]));
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 2, lists, lists[3]));                            // numbers off
        Assert.False(OrgManifest.ChainHolds(SymmetricKey.New(), org, OrgManifest.Link(lists[0]), 1, lists, lists[3]));             // another key
        var forged = new OrgManifest(org, 3, new Dictionary<Guid, OrgManifest.Entry>(), new string('b', 64)).Seal(r);
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, [lists[0], lists[1], forged, lists[3]], lists[3]));
        var tooLong = Enumerable.Repeat(lists[0], OrgManifest.HistoryKept + 2).ToList();
        Assert.False(OrgManifest.ChainHolds(r, org, OrgManifest.Link(lists[0]), 1, tooLong, lists[0]));
    }

    /// <summary>
    /// (CR6, round 17) Another list with the same number: one by one, a collection is reserved when either names it so, and
    /// held when they disagree; one only the other names is taken when reserved, held when ordinary (a decision of the other
    /// branch). The very same list changes nothing; the fork taken in once changes nothing the next time (nothing sealed
    /// again); the same decisions sealed again are no fork, and the server's copy is taken.
    /// </summary>
    [Fact]
    public void The_same_number_with_another_list_is_a_fork_and_reserved_wins_one_by_one()
    {
        var r = SymmetricKey.New();
        var org = Guid.NewGuid();
        Guid a = Guid.NewGuid(), b = Guid.NewGuid(), c = Guid.NewGuid(), d = Guid.NewGuid();
        var kept = new OrgManifest(org, 5, new Dictionary<Guid, OrgManifest.Entry>
            { [a] = new(true, OrgManifest.NameHash("A"), 3), [b] = new(false, OrgManifest.NameHash("B"), 2), [d] = new(false, OrgManifest.NameHash("D"), 1) });
        var keptSealed = kept.Seal(r);
        var other = new OrgManifest(org, 5, new Dictionary<Guid, OrgManifest.Entry>
            { [a] = new(false, OrgManifest.NameHash("A"), 5), [b] = new(true, OrgManifest.NameHash("B"), 5), [c] = new(false, OrgManifest.NameHash("C"), 5),
              [d] = new(false, OrgManifest.NameHash("D"), 1) });
        var now = OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), other, other.Seal(r), chainHolds: false, out var link, out var forked);
        Assert.True(forked);
        Assert.Equal(OrgManifest.Link(keptSealed), link);
        Assert.True(now.IsListedReserved(a) && now.IsHeld(a));
        Assert.True(now.IsListedReserved(b) && now.IsHeld(b));
        Assert.True(now.IsListedReserved(c) && now.IsHeld(c));
        Assert.True(now.IsOrdinary(d, "D"));
        Assert.Same(kept, OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), kept, keptSealed, false, out _, out var same));
        Assert.False(same);
        // Taken in once: the same fork again changes nothing (CR7).
        var otherSealed = other.Seal(r);
        Assert.Same(now, OrgManifest.Advance(now, OrgManifest.Link(keptSealed), other, otherSealed, false, out var again, out var forkedAgain));
        Assert.False(forkedAgain);
        Assert.Equal(OrgManifest.Link(keptSealed), again);
        // The very decisions sealed again (as 0.3.48 kept a list): the server's copy, no fork.
        var resealed = kept.Seal(r);
        var copy = OrgManifest.Open(r, org, resealed)!;
        Assert.Same(copy, OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), copy, resealed, false, out var copyLink, out var copyForked));
        Assert.False(copyForked);
        Assert.Equal(OrgManifest.Link(resealed), copyLink);
        // Held, sealed here and opened again: still held.
        Assert.True(OrgManifest.Open(r, org, now.Seal(r))!.IsHeld(a));
    }

    /// <summary>
    /// (M1c, audit) The server answers Anna's new collection with the id of reserved Banche 2 (hidden from her) and renames
    /// Banche 2 with the name she sent: nothing is listed (the id is not the one chosen), the server's list stays as it was,
    /// Marco and the owner keep Banche 2 reserved, a new item there gets the reserved key.
    /// </summary>
    [Fact]
    public async Task The_server_answering_with_another_id_than_the_one_chosen_gets_nothing_listed()
    {
        var (_, _, org, _, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var marcoMember = _server.Db(db => db.OrgUsers.Single(m => m.Email == "marco@esempio.it").Id);
        var ov = await Read("titolare@esempio.it", ownerPins);
        var b2 = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Banche2", reserved: true);
        _server.Db(db => { db.CollectionUsers.Add(new CollectionUser { CollectionId = b2, OrgUserId = marcoMember }); return db.SaveChanges(); });
        var v3 = OnServer();
        var mv0 = await Read("marco@esempio.it", marcoPins);
        Add(mv0, "Banche2", "Segreto prima");
        Guid? created = null;
        var lie = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync")
            {
                foreach (var c in Collections(j, b2).ToList()) j["collections"]!.AsArray().Remove(c);
                j["ciphers"] = new JsonArray(j["ciphers"]!.AsArray().OfType<JsonObject>()
                    .Where(c => !(c["collectionIds"] as JsonArray ?? []).Any(x => x!.ToString() == b2.ToString())).Select(c => (JsonNode)c.DeepClone()).ToArray());
                return true;
            }
            if (m == "POST" && p.EndsWith("/collections", StringComparison.Ordinal)) { created = Guid.Parse(j["id"]!.ToString()); j["id"] = b2.ToString(); return true; }
            return false;
        });
        var av = await Read("anna@esempio.it", annaPins, lie);
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Nuova", reserved: false));
        Assert.Equal(v3, OnServer());
        _server.Db(db =>
        {
            var n = db.Collections.Single(c => c.Id == created);
            db.Collections.Single(c => c.Id == b2).Name = n.Name;
            db.Collections.Remove(n);
            return db.SaveChanges();
        });
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Nuova"));
        Add(mv, "Nuova", "Segreto dopo");
        Assert.Equal("R", KeyOf("Segreto dopo", org));
        Assert.Equal("R", KeyOf("Segreto prima", org));
        Assert.True(Reserved(await Read("titolare@esempio.it", ownerPins), "Nuova"));
    }

    /// <summary>
    /// (M1c) The server takes back the list naming reserved Banche 2 (list 2 again, its own number) and answers Anna's new
    /// collection with the id of Banche 2: Anna lists nothing (not the id she chose), and Marco, who never saw Banche 2
    /// listed, does not find it ordinary by a list of Anna's.
    /// </summary>
    [Fact]
    public async Task A_collection_is_listed_only_under_the_id_chosen_for_it()
    {
        var (_, _, org, _, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var list2 = OnServer();
        var marcoMember = _server.Db(db => db.OrgUsers.Single(m => m.Email == "marco@esempio.it").Id);
        var ov = await Read("titolare@esempio.it", ownerPins);
        var b2 = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Banche2", reserved: true);
        _server.Db(db => { db.CollectionUsers.Add(new CollectionUser { CollectionId = b2, OrgUserId = marcoMember }); return db.SaveChanges(); });
        ov = await Read("titolare@esempio.it", ownerPins);
        Add(ov, "Banche2", "Segreto del titolare");
        SetOnServer(list2.Manifest, list2.Version);
        var lie = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync")
            {
                foreach (var c in Collections(j, b2).ToList()) j["collections"]!.AsArray().Remove(c);
                return true;
            }
            if (m == "POST" && p.EndsWith("/collections", StringComparison.Ordinal)) { j["id"] = b2.ToString(); return true; }
            return false;
        });
        var av = await Read("anna@esempio.it", annaPins, lie);
        // Not known to Anna: kept as made (not made again), never listed.
        Assert.Equal(b2, await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Nuova", reserved: false));
        Assert.Equal(list2, OnServer());
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Banche2"));
        Add(mv, "Banche2", "Segreto di Marco");
        Assert.Equal("R", KeyOf("Segreto di Marco", org));
    }

    /// <summary>
    /// (M1a) An administrator who kept list 3 is shown list 2 again (taken back by the server, its own number): a change is
    /// refused, nothing written, and the list kept stays 3.
    /// </summary>
    [Fact]
    public async Task A_list_older_than_the_one_kept_is_never_built_on()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var list2 = OnServer();
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, d, true);
        ov = await Read("titolare@esempio.it", ownerPins);
        SetOnServer(list2.Manifest, list2.Version);
        var refused = await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Altra", reserved: false));
        Assert.IsNotType<KindChangedMeanwhileException>(refused);
        Assert.Equal(list2, OnServer());
        Assert.Equal(3, (await Read("titolare@esempio.it", ownerPins)).Account.Orgs.Values.Single().Manifest!.Version);
        // A list on the server that does not open: refused too.
        SetOnServer(BwCrypto.Encrypt("x", org.Key!), 3);
        ov = await Read("titolare@esempio.it", ownerPins);
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(org.Id, d, false));
        _ = owner;
    }

    /// <summary>
    /// (CR4, history bound) The server takes a list only with the number after the one it replaces, never a jump, and keeps
    /// only the last lists: a computer that kept one older than those finds no chain, and keeps what it knows reserved.
    /// </summary>
    [Fact]
    public async Task The_server_takes_only_the_next_number_and_keeps_the_last_lists()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var http = As(owner);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);   // keeps list 2, Banche reserved
        var (sealedNow, version) = OnServer();
        var list = OrgManifest.Open(org.ReservedKey!, org.Id, sealedNow)!;
        async Task<HttpStatusCode> Put(long expected, long next, string value) => (await http.PutAsync($"/api/pk/organizations/{org.Id}/manifest",
            new StringContent($"{{\"expectedVersion\":{expected},\"version\":{next},\"manifest\":\"{value}\"}}", Encoding.UTF8, "application/json"))).StatusCode;
        // Refused as "changed meanwhile": a client numbering from another list reads again.
        Assert.Equal(HttpStatusCode.Conflict, await Put(version, version + 2, sealedNow!));
        Assert.Equal(HttpStatusCode.Conflict, await Put(version, version, sealedNow!));
        Assert.Equal(version, OnServer().Version);
        // Banche made ordinary, then many lists after it.
        var entries = list.Collections.ToDictionary();
        entries[r] = entries[r] with { Reserved = false, NameHash = OrgManifest.NameHash("Banche"), Since = version + 1 };
        var prev = sealedNow!;
        for (var n = version + 1; n <= version + OrgManifest.HistoryKept + 5; n++)
        {
            var next = new OrgManifest(org.Id, n, entries, OrgManifest.Link(prev)).Seal(org.ReservedKey!);
            Assert.Equal(HttpStatusCode.OK, await Put(n - 1, n, next));
            prev = next;
        }
        var kept = _server.Db(db => db.ManifestHistory.Where(h => h.OrganizationId == org.Id).Select(h => h.Version).ToList());
        Assert.True(kept.Count <= OrgManifest.HistoryKept + 1, kept.Count.ToString());
        Assert.DoesNotContain(version, kept);
        var v = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(v, "Banche"));
        Assert.True(v.Account.Orgs.Values.Single().ManifestForked);
    }

    /// <summary>
    /// (CR1) A decision stopped half way (the list written, the server's flag refused): the Company page finds the
    /// collection to complete, and completing it sets the flag and seals the items as the list says, both ways. A flag the
    /// server turns ordinary by itself while the list says reserved is completed as reserved: nothing leaves the reserved key.
    /// </summary>
    [Fact]
    public async Task A_decision_stopped_half_way_is_completed_from_the_Company_page()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Empty(ov.KindsToComplete(org.Id));
        _server.FailNext($"/api/organizations/{org.Id}/collections/{d}");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, d, true));
        await ov.LoadAsync();
        Assert.Equal(new Dictionary<Guid, bool> { [d] = true }, ov.KindsToComplete(org.Id));
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id));
        Assert.True(_server.Db(db => db.Collections.Single(c => c.Id == d).Reserved));
        Assert.Equal("R", KeyOf("Cliente esistente", org));
        Assert.Empty(ov.KindsToComplete(org.Id));
        // Made ordinary, stopped after the flag: the item still sealed with the reserved key is completed, as shown.
        var leaving = ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList();
        _server.FailNext($"/api/organizations/{org.Id}/collections/{r}");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, r, false, leaving));
        await ov.LoadAsync();
        Assert.Equal(new Dictionary<Guid, bool> { [r] = false }, ov.KindsToComplete(org.Id));
        Assert.Equal("R", KeyOf("Banca esistente", org));
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        Assert.Equal("K", KeyOf("Banca esistente", org));
        Assert.Empty(ov.KindsToComplete(org.Id));
        // The server turns reserved Clienti ordinary by itself: completed as reserved, the items stay sealed with it.
        _server.Db(db => { db.Collections.Single(c => c.Id == d).Reserved = false; return db.SaveChanges(); });
        await ov.LoadAsync();
        Assert.Equal(new Dictionary<Guid, bool> { [d] = true }, ov.KindsToComplete(org.Id));
        await ov.CompleteKindsAsync(org.Id);
        Assert.True(_server.Db(db => db.Collections.Single(c => c.Id == d).Reserved));
        Assert.Equal("R", KeyOf("Cliente esistente", org));
    }

    /// <summary>(CR2) The server refusing the deletion of a collection: it stays in the list with its kind.</summary>
    [Fact]
    public async Task A_collection_the_server_does_not_delete_stays_in_the_list()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var e = await a.CreateCollectionAsync(org, "Vuota", reserved: true);
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var version = OnServer().Version;
        _server.FailNext($"/api/organizations/{org.Id}/collections/{e}");
        ov.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        try { ov.Database.Save(); } catch (ServerSaveException) { }
        Assert.Equal(version, OnServer().Version);
        Assert.True((await Reload(owner)).Manifest!.IsListedReserved(e));
        Assert.True(_server.Db(db => db.Collections.Any(c => c.Id == e)));
    }

    /// <summary>(CR5) A decision that changes nothing (the same kind, the same name) writes nothing.</summary>
    [Fact]
    public async Task A_decision_that_changes_nothing_writes_nothing()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var before = OnServer();
        await ov.SetCollectionReservedAsync(org.Id, r, true);
        await ov.SetCollectionReservedAsync(org.Id, d, false);
        Assert.Equal(before, OnServer());
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT" && s.Path.EndsWith("/manifest", StringComparison.Ordinal));
    }

    /// <summary>
    /// (CR8, CR9) An administrator not in a collection makes it reserved in the list (its name does not matter for that;
    /// the server's flag, of a collection this administrator does not reach, stays as it is); making it ordinary needs the
    /// name. Confirming several where some no longer wait: the number confirmed is the real one.
    /// </summary>
    [Fact]
    public async Task Making_a_collection_reserved_needs_no_name_and_the_count_confirmed_is_the_real_one()
    {
        var (_, a, org, r, d) = await OrgWithBanche();
        await a.SetCollectionRulesAsync(org, onlyAdminsCreate: true, adminsSeeAll: false);
        var x = Guid.NewGuid();
        _server.Db(db => { db.Collections.Add(new Collection { Id = x, OrganizationId = org.Id, Name = BwCrypto.Encrypt("Altrui", org.Key!) }); return db.SaveChanges(); });
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.False(ov.Account.Orgs.Values.Single().CollectionNames.ContainsKey(x));
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        Assert.True((await Reload(ov.Account)).Manifest!.IsListedReserved(x));
        Assert.True((await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()))).Account.Orgs.Values.Single().Manifest!.IsListedReserved(x));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(org.Id, x, false));
        // Two asked, one waiting: one confirmed.
        var y = Guid.NewGuid();
        var ownerMember = _server.Db(db => db.OrgUsers.Single(m => m.Email == "titolare@esempio.it").Id);
        _server.Db(db =>
        {
            db.Collections.Add(new Collection { Id = y, OrganizationId = org.Id, Name = BwCrypto.Encrypt("Da confermare", org.Key!) });
            db.CollectionUsers.Add(new CollectionUser { CollectionId = y, OrgUserId = ownerMember, Manage = true });
            return db.SaveChanges();
        });
        await ov.LoadAsync();
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [y] = true, [d] = true }));
        Assert.Equal(0, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [y] = false }));
        _ = r;
    }

    /// <summary>(audit) Every shape of request on the list, by everyone: never a 5xx, never taken, the list as it was.</summary>
    [Fact]
    public async Task Requests_of_every_shape_on_the_list_are_refused_without_failing()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var marco = await Account("marco@esempio.it", register: false);
        var other = await Account("altro@esempio.it");
        var before = OnServer();
        var sv = before.Manifest!;
        var bodies = new[] {
            "", "null", "[]", "{}", "\"x\"", "{\"expectedVersion\":\"2\",\"version\":3,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":-1,\"version\":3,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":2,\"version\":1e30,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":2,\"version\":9223372036854775807,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":null}",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":123}",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":\"junk\"}",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":\"2.\" }",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":\"2." + new string('A', 4_100_000) + "\"}",
            "{\"expectedVersion\":2,\"version\":3,\"manifest\":[1]}",
            "{\"expectedVersion\":2.5,\"version\":3,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":2,\"version\":2,\"manifest\":\"" + sv + "\"}",
            "{\"expectedVersion\":2,\"version\":4,\"manifest\":\"" + sv + "\"}",
            "{{{",
        };
        var wrong = new List<string>();
        foreach (var (who, acc) in new[] { ("owner", owner), ("marco", marco), ("other", other) })
        {
            var http = As(acc);
            foreach (var target in new[] { org.Id, Guid.NewGuid() })
            {
                foreach (var q in new[] { "", "?since=1", "?since=0", "?since=-5", "?since=x", "?since=99999999999999999999", "?since=1&since=2" })
                {
                    var g = await http.GetAsync($"/api/pk/organizations/{target}/manifest{q}");
                    if ((int)g.StatusCode >= 500) wrong.Add($"GET {who} {q} {(int)g.StatusCode}");
                }
                var i = 0;
                foreach (var b in bodies)
                {
                    var r = await http.PutAsync($"/api/pk/organizations/{target}/manifest", new StringContent(b, Encoding.UTF8, "application/json"));
                    if ((int)r.StatusCode >= 500 || r.IsSuccessStatusCode) wrong.Add($"PUT {who} body#{i} {(int)r.StatusCode}");
                    i++;
                }
                var d = await http.DeleteAsync($"/api/pk/organizations/{target}/manifest");
                if ((int)d.StatusCode >= 500 || d.IsSuccessStatusCode) wrong.Add($"DELETE {who} {(int)d.StatusCode}");
            }
        }
        Assert.Empty(wrong);
        Assert.Equal(before, OnServer());
    }

    // ================================================================== round 17

    /// <summary>
    /// (F1, round 17) A fork bridged by an edit: the owner makes Fornitori reserved (list 4a) and Marco saves a secret there
    /// with the reserved key. The server shows Anna list 3 again and she writes another list 4 (4b, Fornitori still ordinary),
    /// then it puts 4a back but keeps showing Anna 4b. Anna's next change reads 4a (same number, another list): it is taken
    /// in as a fork, Fornitori reserved and held, and her list 5 names 4a as the one it replaces. Marco and the owner, whose
    /// chain from 4a to 5 holds, keep Fornitori reserved: a new item gets the reserved key, nothing is to complete as
    /// ordinary, and the secret stays sealed with the reserved key.
    /// </summary>
    [Fact]
    public async Task A_fork_bridged_by_an_edit_never_makes_a_reserved_collection_ordinary()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        Assert.Equal(3, OnServer().Version);
        await Read("marco@esempio.it", marcoPins);
        await Read("anna@esempio.it", annaPins);
        ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        var v4a = OnServer();
        Assert.Equal(4, v4a.Version);
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Fornitori"));
        Add(mv, "Fornitori", "Segreto riservato");
        Assert.Equal("R", KeyOf("Segreto riservato", org));
        SetOnServerKeepingHistory(3);
        var av = await Read("anna@esempio.it", annaPins);
        await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Altra di Anna", reserved: false);
        var v4b = OnServer();
        Assert.Equal(4, v4b.Version);
        Assert.NotEqual(v4a.Manifest, v4b.Manifest);
        _server.Db(db =>
        {
            var o = db.Organizations.Single();
            o.Manifest = v4a.Manifest; o.ManifestVersion = 4;
            db.ManifestHistory.Single(h => h.OrganizationId == o.Id && h.Version == 4).Manifest = v4a.Manifest!;
            return db.SaveChanges();
        });
        var syncShowsB = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync") { OrgOf(j)["pkManifest"] = v4b.Manifest; OrgOf(j)["pkManifestVersion"] = 4; return true; }
            return false;
        });
        av = await Read("anna@esempio.it", annaPins, syncShowsB);
        await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Terza di Anna", reserved: false);
        var v5 = OnServer();
        var opened = OrgManifest.Open(org.ReservedKey!, org.Id, v5.Manifest)!;
        Assert.Equal(5, opened.Version);
        Assert.Equal(OrgManifest.Link(v4a.Manifest!), opened.Prev);
        // Writer side: the fork taken in, Fornitori reserved and held in the list written.
        Assert.True(opened.IsListedReserved(x));
        Assert.True(opened.IsHeld(x));
        Assert.False(opened.IsOrdinary(x, "Fornitori"));
        mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Fornitori"));
        Add(mv, "Fornitori", "Segreto dopo");
        Assert.Equal("R", KeyOf("Segreto dopo", org));
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.True(Reserved(ov, "Fornitori"));
        Assert.False(ov.KindsToComplete(org.Id).TryGetValue(x, out var kind) && !kind);
        await ov.CompleteKindsAsync(org.Id, ov.ItemsLeavingReserved(org.Id, x).Select(i => i.Id).ToList());
        Assert.Equal("R", KeyOf("Segreto riservato", org));
        Assert.Equal("R", KeyOf("Segreto dopo", org));
    }

    /// <summary>
    /// (F1, reader side) Even through an unbroken chain, a collection kept reserved here turns ordinary only by a decision
    /// newer than the list kept; one not named here only by such a decision too (with or without a chain).
    /// </summary>
    [Fact]
    public void A_decision_carried_over_from_another_branch_is_held_even_through_a_chain()
    {
        var r = SymmetricKey.New();
        var org = Guid.NewGuid();
        Guid a = Guid.NewGuid(), u = Guid.NewGuid(), w = Guid.NewGuid();
        var kept = new OrgManifest(org, 4, new Dictionary<Guid, OrgManifest.Entry> { [a] = new(true, OrgManifest.NameHash("A"), 4) });
        var keptSealed = kept.Seal(r);
        var old = new OrgManifest(org, 5, new Dictionary<Guid, OrgManifest.Entry>
            { [a] = new(false, OrgManifest.NameHash("A"), 3), [u] = new(false, OrgManifest.NameHash("U"), 2), [w] = new(false, OrgManifest.NameHash("W"), 5) },
            OrgManifest.Link(keptSealed));
        var now = OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), old, old.Seal(r), chainHolds: true, out _, out var forked);
        Assert.True(forked);
        Assert.True(now.IsListedReserved(a) && now.IsHeld(a));
        Assert.True(now.IsListedReserved(u) && now.IsHeld(u));
        Assert.True(now.IsOrdinary(w, "W"));
        var newer = new OrgManifest(org, 5, new Dictionary<Guid, OrgManifest.Entry> { [a] = new(false, OrgManifest.NameHash("A"), 5) }, OrgManifest.Link(keptSealed));
        var taken = OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), newer, newer.Seal(r), chainHolds: true, out _, out var f2);
        Assert.False(f2);
        Assert.True(taken.IsOrdinary(a, "A"));
        Assert.False(OrgManifest.Advance(kept, OrgManifest.Link(keptSealed), newer, newer.Seal(r), chainHolds: false, out _, out _).IsOrdinary(a, "A"));
    }

    /// <summary>
    /// (Round 17) Twenty writes of the same next list at once: one is taken, the others are told to read again, never an
    /// error of the server. The chain is given only to members who hold the reserved key.
    /// </summary>
    [Fact]
    public async Task Concurrent_writes_of_the_list_never_fail_on_the_server_and_the_chain_goes_to_holders_only()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var http = As(owner);
        var (sealedNow, version) = OnServer();
        var list = OrgManifest.Open(org.ReservedKey!, org.Id, sealedNow)!;
        var next = new OrgManifest(org.Id, version + 1, list.Collections, OrgManifest.Link(sealedNow!)).Seal(org.ReservedKey!);
        var tasks = Enumerable.Range(0, 20).Select(_ => http.PutAsync($"/api/pk/organizations/{org.Id}/manifest",
            new StringContent($"{{\"expectedVersion\":{version},\"version\":{version + 1},\"manifest\":\"{next}\"}}", Encoding.UTF8, "application/json"))).ToList();
        var codes = (await Task.WhenAll(tasks)).Select(r => r.StatusCode).ToList();
        Assert.Equal(1, codes.Count(c => c == HttpStatusCode.OK));
        Assert.All(codes, c => Assert.True(c is HttpStatusCode.OK or HttpStatusCode.Conflict, c.ToString()));
        var marco = await Account("marco@esempio.it", register: false);
        async Task<bool> HasChain() => (await (await As(marco).GetAsync($"/api/pk/organizations/{org.Id}/manifest?since=1")).Content.ReadAsStringAsync()).Contains("\"chain\"");
        Assert.True(await HasChain());
        _server.Db(db => { db.OrgUsers.Single(m => m.Email == "marco@esempio.it").PqKey = null; return db.SaveChanges(); });
        Assert.False(await HasChain());
    }

    /// <summary>
    /// (F2) An administrator who holds only the organization key (as with a Bitwarden app) cannot hand themselves a
    /// post-quantum copy, nor one to anyone else, nor confirm someone with one: never a writer of the list of collections,
    /// whose junk would jam it. The owner goes on changing the list.
    /// </summary>
    [Fact]
    public async Task An_administrator_holding_only_the_organization_key_cannot_jam_the_list()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        await a.InviteAsync(org, ["ins@esempio.it"], 1, []);
        var ins = await Account("ins@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m, roleShown: true);
        var insId = _server.Db(db => { var ou = db.OrgUsers.Single(m => m.Email == "ins@esempio.it"); ou.PqKey = null; db.SaveChanges(); return ou.Id; });
        var marcoId = _server.Db(db => { var ou = db.OrgUsers.Single(m => m.Email == "marco@esempio.it"); ou.PqKey = null; db.SaveChanges(); return ou.Id; });
        var http = As(ins);
        var (pub, _) = PqCrypto.NewKeyPair();
        var junkKeys = "{\"pqKey\":\"" + PqCrypto.Seal(new byte[32], pub) + "\"}";
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsync($"/api/pk/organizations/{org.Id}/users/{insId}/pq-key",
            new StringContent(junkKeys, Encoding.UTF8, "application/json"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsync($"/api/pk/organizations/{org.Id}/users/{marcoId}/pq-key",
            new StringContent(junkKeys, Encoding.UTF8, "application/json"))).StatusCode);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(m => m.Id == insId).PqKey));
        var (_, version) = OnServer();
        var junk = BwCrypto.Encrypt("junk", org.Key!);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsync($"/api/pk/organizations/{org.Id}/manifest",
            new StringContent($"{{\"expectedVersion\":{version},\"version\":{version + 1},\"manifest\":\"{junk}\"}}", Encoding.UTF8, "application/json"))).StatusCode);
        Assert.Equal(version, OnServer().Version);
        // Confirming someone with a post-quantum copy: refused too.
        await a.InviteAsync(org, ["altro@esempio.it"], 2, []);
        await Account("altro@esempio.it");
        var altro = _server.Db(db => db.OrgUsers.Single(m => m.Email == "altro@esempio.it").Id);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PostAsync($"/api/organizations/{org.Id}/users/{altro}/confirm",
            new StringContent(junkKeys, Encoding.UTF8, "application/json"))).StatusCode);
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Dopo", reserved: false);
        Assert.Equal(version + 1, OnServer().Version);
        _ = owner;
    }

    /// <summary>
    /// (F2, the way back) The server gives a list that does not open (junk put there by whoever runs it): a change is
    /// refused, the owner is told, and writes a new list over it from the one kept on the computer, after the question.
    /// Reserved Banche stays reserved, a new item there gets the reserved key, and changes go on.
    /// </summary>
    [Fact]
    public async Task A_list_that_does_not_open_is_written_over_by_an_administrator_holding_the_reserved_key()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var (_, version) = OnServer();
        var junk = BwCrypto.Encrypt("junk", org.Key!);
        _server.Db(db =>
        {
            var o = db.Organizations.Single();
            o.Manifest = junk; o.ManifestVersion = version + 1;
            db.ManifestHistory.Add(new ManifestHistory { OrganizationId = o.Id, Version = version + 1, Manifest = junk });
            return db.SaveChanges();
        });
        ov = await Read("titolare@esempio.it", pins);
        var oo = ov.Account.Orgs.Values.Single();
        Assert.True(oo.ManifestUnreadable);
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(ov.Account).CreateCollectionAsync(oo, "Prima", reserved: false));
        await ov.ReplaceUnreadableManifestAsync(org.Id);
        var (sealedNow, now) = OnServer();
        Assert.Equal(version + 2, now);
        var list = OrgManifest.Open(org.ReservedKey!, org.Id, sealedNow)!;
        Assert.Equal(OrgManifest.Link(junk), list.Prev);
        Assert.True(list.IsListedReserved(r));
        Assert.False(ov.Account.Orgs.Values.Single().ManifestUnreadable);
        // Not again over a list that opens.
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.ReplaceUnreadableManifestAsync(org.Id));
        ov = await Read("titolare@esempio.it", pins);
        Assert.True(Reserved(ov, "Banche"));
        Add(ov, "Banche", "Dopo la riscrittura");
        Assert.Equal("R", KeyOf("Dopo la riscrittura", org));
        await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Dopo", reserved: false);
        Assert.Equal(version + 3, OnServer().Version);
    }

    /// <summary>(F2) The lists the server keeps behind the last one are bounded in size too, not only in number.</summary>
    [Fact]
    public async Task The_lists_kept_on_the_server_are_bounded_in_size()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var http = As(owner);
        var big = BwCrypto.Encrypt(new string('x', 2_900_000), org.Key!);
        Assert.True(big.Length < OrgManifest.MaxSealedLength);
        var (_, version) = OnServer();
        for (var n = version + 1; n <= version + 25; n++)
            Assert.Equal(HttpStatusCode.OK, (await http.PutAsync($"/api/pk/organizations/{org.Id}/manifest",
                new StringContent($"{{\"expectedVersion\":{n - 1},\"version\":{n},\"manifest\":\"{big}\"}}", Encoding.UTF8, "application/json"))).StatusCode);
        var sizes = _server.Db(db => db.ManifestHistory.Where(h => h.OrganizationId == org.Id).Select(h => h.Manifest.Length).ToList());
        Assert.True(sizes.Sum(s => (long)s) <= 64L * 1024 * 1024, sizes.Sum(s => (long)s).ToString());
        Assert.True(sizes.Count < 25);
        Assert.Contains(version + 25, _server.Db(db => db.ManifestHistory.Where(h => h.OrganizationId == org.Id).Select(h => h.Version).ToList()));
    }

    /// <summary>
    /// (CR1) The chain is asked for after the reading: another administrator wrote a newer list meanwhile. The chain to the
    /// list read still holds (it stops there): Banche, made ordinary with it, is ordinary, no fork said.
    /// </summary>
    [Fact]
    public async Task A_list_written_between_the_reading_and_the_chain_is_no_fork()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList());
        var written = false;
        var v = await Read("marco@esempio.it", pins, before: (m, p, _) =>
        {
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal) && !written) { written = true; NextOnServer(org); }
        });
        Assert.True(written);
        Assert.False(Reserved(v, "Banche"));
        Assert.False(v.Account.Orgs.Values.Single().ManifestForked);
    }

    /// <summary>
    /// (CR4) The chain cannot be read (the connection lost, no answer in time): the reading goes on, Banche stays reserved.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_chain_that_cannot_be_read_never_stops_the_reading(bool timeout)
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("marco@esempio.it", pins);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        await ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList());
        var v = await Read("marco@esempio.it", pins, before: (m, p, _) =>
        {
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal))
                throw timeout ? new TaskCanceledException("timeout") : new HttpRequestException("lost");
        });
        Assert.True(Reserved(v, "Banche"));
        Add(v, "Banche", "Senza catena");
        Assert.Equal("R", KeyOf("Senza catena", org));
    }

    /// <summary>
    /// (CR2) A server that does not take the id chosen (as before 0.3.49): the collection is kept under the id it made,
    /// never made again, never listed: waiting for an administrator to confirm it.
    /// </summary>
    [Fact]
    public async Task A_server_ignoring_the_id_chosen_never_gets_a_collection_twice()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var before = OnServer();
        Guid? made = null;
        var v = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "POST" || !p.EndsWith($"/organizations/{org.Id}/collections", StringComparison.Ordinal)) return false;
            // The server makes it under an id of its own.
            var chosen = Guid.Parse(j["id"]!.ToString());
            made = Guid.NewGuid();
            _server.Db(db =>
            {
                var c = db.Collections.Single(x => x.Id == chosen);
                db.Collections.Add(new Collection { Id = made.Value, OrganizationId = c.OrganizationId, Name = c.Name });
                foreach (var cu in db.CollectionUsers.Where(x => x.CollectionId == chosen).ToList())
                {
                    db.CollectionUsers.Add(new CollectionUser { CollectionId = made.Value, OrgUserId = cu.OrgUserId, ReadOnly = cu.ReadOnly, HidePasswords = cu.HidePasswords, Manage = cu.Manage });
                    db.CollectionUsers.Remove(cu);
                }
                db.Collections.Remove(c);
                return db.SaveChanges();
            });
            j["id"] = made.Value.ToString();
            return true;
        });
        v.Database.Groups().Single(g => g.Name == "Azienda").AddGroup("Nuova").AddEntry("Nella nuova", "u", "p", "", "");
        v.Database.Save();
        v.Database.Save();
        await v.LoadAsync();
        v.Database.Save();
        Assert.NotNull(made);
        Assert.Equal(1, _server.Db(db => db.Collections.Count(c => c.OrganizationId == org.Id && c.Name != null && c.Id == made)));
        Assert.Equal(1, _last!.Sent.Count(s => s.Method == "POST" && s.Path.EndsWith("/collections", StringComparison.Ordinal)));
        Assert.Equal(before, OnServer());
        Assert.Contains(made!.Value, v.Account.Orgs.Values.Single().KindUnconfirmed);
    }

    /// <summary>
    /// (CR5) A fork leaves Fornitori held on the owner's computer; an unrelated change (a new collection) keeps it held in
    /// the list written, to confirm, and the warning stays until the owner decides on it.
    /// </summary>
    [Fact]
    public async Task An_unrelated_change_keeps_a_held_collection_held()
    {
        var (_, _, org, x, _, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var list2 = OnServer();
        var ov = await Read("titolare@esempio.it", ownerPins);
        await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true });
        SetOnServer(list2.Manifest, list2.Version);
        var av = await Read("anna@esempio.it", annaPins);
        Assert.Equal(1, await av.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.True(ov.Account.Orgs.Values.Single().Manifest!.IsHeld(x));
        await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Altra", reserved: false);
        var written = OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!;
        Assert.True(written.IsListedReserved(x) && written.IsHeld(x));
        ov = await Read("titolare@esempio.it", ownerPins);
        var oo = ov.Account.Orgs.Values.Single();
        Assert.Contains(x, oo.KindUnconfirmed);
        Assert.True(oo.ManifestForked);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true }));
        Assert.False(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.IsHeld(x));
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.False(ov.Account.Orgs.Values.Single().ManifestForked);
    }

    /// <summary>(CR6) A collection held for one that this user does not reach is not said: nothing to do there.</summary>
    [Fact]
    public void A_held_collection_out_of_reach_is_not_said()
    {
        var org = Guid.NewGuid();
        Guid reached = Guid.NewGuid(), away = Guid.NewGuid();
        var info = new OrgInfo { Id = org, ReservedKey = SymmetricKey.New() };
        info.Manifest = new OrgManifest(org, 3, new Dictionary<Guid, OrgManifest.Entry> { [away] = new(true, OrgManifest.UnknownName, 2, Held: true) });
        info.CollectionsReserved = new Dictionary<Guid, bool> { [reached] = false };
        info.Classify();
        Assert.False(info.ManifestForked);
        info.CollectionsReserved = new Dictionary<Guid, bool> { [reached] = false, [away] = true };
        info.Classify();
        Assert.True(info.ManifestForked);
        Assert.Contains(away, info.KindUnconfirmed);
    }

    /// <summary>
    /// (CR7) A fork taken in once is not sealed and saved again at every reading: the next reading writes nothing.
    /// </summary>
    [Fact]
    public async Task A_fork_taken_in_writes_nothing_more_at_the_next_readings()
    {
        var (_, _, org, x, _, annaPins, _) = await WithAnnaAndFornitori();
        var store = new Dictionary<string, string>();
        var items = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store, items: items);
        await Read("marco@esempio.it", marcoPins);
        var list2 = OnServer();
        var owner = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await owner.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = true });
        await Read("marco@esempio.it", marcoPins);
        SetOnServer(list2.Manifest, list2.Version);
        var av = await Read("anna@esempio.it", annaPins);
        await av.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false });
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(mv.Account.Orgs.Values.Single().Manifest!.IsHeld(x));
        var saved = store.ToDictionary();
        var writes = 0;
        var counting = new OrgKeyPins(store, () => writes++, items);
        mv = await Read("marco@esempio.it", counting);
        mv = await Read("marco@esempio.it", counting);
        Assert.Equal(0, writes);
        Assert.Equal(saved, store);
        Assert.True(Reserved(mv, "Fornitori"));
    }

    /// <summary>
    /// (CR9) "Completa" finishes what it lists, or says why not: Banche made ordinary, the server's flag not set (the
    /// network failed). Completed without letting its items go: said, with the name; completed with them: done.
    /// </summary>
    [Fact]
    public async Task Complete_finishes_or_says_why_not()
    {
        var (owner, _, org, r, _) = await OrgWithBanche();
        var fail = true;
        var acc = await Account("titolare@esempio.it", register: false, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith($"/collections/{r}", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        var v = new ServerVault(acc);
        await v.LoadAsync();
        await Assert.ThrowsAsync<HttpRequestException>(() => v.SetCollectionReservedAsync(org.Id, r, false, v.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        fail = false;
        await v.LoadAsync();
        Assert.Equal(new Dictionary<Guid, bool> { [r] = false }, v.KindsToComplete(org.Id));
        // Nothing shown: nothing unsealed, the item left for later (a neutral note, round 18), the server's flag set.
        Assert.Equal(1, await v.CompleteKindsAsync(org.Id, []));
        Assert.Equal(["Banche"], v.CompleteLeftForLater);
        Assert.Equal("R", KeyOf("Banca esistente", org));
        Assert.Equal(1, await v.CompleteKindsAsync(org.Id, v.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        Assert.Empty(v.KindsToComplete(org.Id));
        Assert.Equal("K", KeyOf("Banca esistente", org));
        _ = owner;
    }

    /// <summary>
    /// (CR9) Made reserved half way (the server's flag not set): "Completa" seals the items as it says, and nothing is
    /// left to complete.
    /// </summary>
    [Fact]
    public async Task Complete_seals_what_it_lists_as_reserved()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var fail = true;
        var acc = await Account("titolare@esempio.it", register: false, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith($"/collections/{d}", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        var v = new ServerVault(acc);
        await v.LoadAsync();
        await Assert.ThrowsAsync<HttpRequestException>(() => v.SetCollectionReservedAsync(org.Id, d, true));
        fail = false;
        await v.LoadAsync();
        Assert.Equal(new Dictionary<Guid, bool> { [d] = true }, v.KindsToComplete(org.Id));
        Assert.Equal(1, await v.CompleteKindsAsync(org.Id));
        Assert.Empty(v.KindsToComplete(org.Id));
        Assert.Equal("R", KeyOf("Cliente esistente", org));
    }

    /// <summary>
    /// (Round 17) A collection deleted from here whose removal from the list failed is taken out of it at the next reading.
    /// </summary>
    [Fact]
    public async Task A_collection_deleted_is_taken_out_of_the_list_at_the_next_reading_when_that_failed()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var fail = false;
        var v = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith("/manifest", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        var id = await new ServerAdmin(v.Account).CreateCollectionAsync(v.Account.Orgs.Values.Single(), "Vuota", reserved: false);
        await v.LoadAsync();
        Assert.True(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(id));
        fail = true;
        v.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        v.Database.Save();
        Assert.Equal(0, _server.Db(db => db.Collections.Count(c => c.Id == id)));
        Assert.True(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(id));
        fail = false;
        await v.LoadAsync();
        Assert.False(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(id));
    }

    /// <summary>
    /// A pin under the address as typed (written by a test build before 0.4) is no pin: no list kept, and the keys the server
    /// gives are a first sight, never a refusal.
    /// </summary>
    [Fact]
    public async Task A_pin_under_the_address_as_typed_is_not_there()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        const string typedUrl = "LOCALHOST";
        var typed = $"{typedUrl.ToLowerInvariant()}|marco@esempio.it|";
        Assert.NotEqual(OrgKeyPins.Prefix(typedUrl, "marco@esempio.it"), typed);
        var store = new Dictionary<string, string> { [typed + org.Id] = "other-key|other-reserved|||" + "|7|" + Convert.ToBase64String(Encoding.UTF8.GetBytes("x")) };
        var pins = new OrgKeyPins(store);
        Assert.Equal(0, pins.KeptManifestVersion(typedUrl, "marco@esempio.it", org.Id));
        var acc = await Account("marco@esempio.it", register: false);
        acc.PinnedOrganizations = () => pins.PinnedOrganizations(typedUrl, "marco@esempio.it");
        acc.KeptManifestVersion = o => pins.KeptManifestVersion(typedUrl, "marco@esempio.it", o);
        var v = new ServerVault(acc) { KeyCheck = a => pins.Check(typedUrl, a)?.Kind.ToString() };
        await v.LoadAsync();
        Assert.Contains(v.Database.Entries(), e => e.Title == "Cliente esistente");
        Assert.NotEqual("other-key", store[OrgKeyPins.Prefix(typedUrl, "marco@esempio.it") + org.Id].Split('|')[0]);
    }

    // ================================================================== round 18

    /// <summary>The key of an item by its title, from the database: "R", "K" or null (see <see cref="KeyOf"/>), and its id.</summary>
    private Guid IdOf(string title, OrgInfo org) => _server.Db(db => db.Ciphers.Where(x => x.OrganizationId == org.Id).ToList())
        .Single(c => (ItemKeys.Name(c.Data, org.ReservedKey!) ?? ItemKeys.Name(c.Data, org.Key!)) == title).Id;

    /// <summary>
    /// (F1) The server freezes an administrator's view at a list where Fornitori was ordinary, after the owner made it
    /// reserved and Marco put a secret there: no decision of this computer's covers that secret, so "Completa" offers
    /// nothing and unseals nothing; Fornitori is reserved for her, waiting, and what she adds there is sealed with the
    /// reserved key.
    /// </summary>
    [Fact]
    public async Task A_frozen_view_of_an_administrator_never_unseals_a_reserved_item_with_Complete()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        var v3 = OnServer();
        await Read("marco@esempio.it", marcoPins);
        await Read("anna@esempio.it", annaPins);
        ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        var mv = await Read("marco@esempio.it", marcoPins);
        Add(mv, "Fornitori", "Segreto riservato");
        Assert.Equal("R", KeyOf("Segreto riservato", org));
        var frozen = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync") { OrgOf(j)["pkManifest"] = v3.Manifest; OrgOf(j)["pkManifestVersion"] = 3; foreach (var c in Collections(j, x)) c["reserved"] = false; return true; }
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal)) { j["manifest"] = v3.Manifest; j["version"] = 3; j.Remove("chain"); return true; }
            return false;
        });
        var av = await Read("anna@esempio.it", annaPins, frozen);
        var ao = av.Account.Orgs.Values.Single();
        Assert.Empty(av.KindsToComplete(org.Id));
        Assert.Empty(av.ItemsToComplete(org.Id));
        Assert.Equal(0, await av.CompleteKindsAsync(org.Id, av.ItemsLeavingReserved(org.Id, x).Select(i => i.Id).ToList()));
        Assert.Equal("R", KeyOf("Segreto riservato", org));
        Assert.True(Reserved(av, "Fornitori"));
        Assert.True(ao.KindUnconfirmed.Contains(x) && ao.ReservedItemsUnexpected);
        Add(av, "Fornitori", "Nuovo di Anna");
        Assert.Equal("R", KeyOf("Nuovo di Anna", org));
    }

    /// <summary>
    /// (F1) No stale view: the server lists the reserved item of Banche only in Clienti (ordinary). Nothing to complete,
    /// nothing unsealed; Clienti waits for an administrator, with the reason said.
    /// </summary>
    [Fact]
    public async Task A_reserved_item_the_server_moves_into_an_ordinary_collection_is_never_unsealed_by_Complete()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("titolare@esempio.it", pins);
        var move = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m != "GET" || p != "/api/sync") return false;
            foreach (var c in j["ciphers"]!.AsArray().OfType<JsonObject>())
                if ((c["collectionIds"] as JsonArray ?? []).Any(y => y!.ToString() == r.ToString())) c["collectionIds"] = new JsonArray(d.ToString());
            return true;
        });
        var ov = await Read("titolare@esempio.it", pins, move);
        Assert.Empty(ov.KindsToComplete(org.Id));
        Assert.Equal(0, await ov.CompleteKindsAsync(org.Id, ov.ItemsLeavingReserved(org.Id, d).Select(i => i.Id).ToList()));
        Assert.Equal("R", KeyOf("Banca esistente", org));
        var oo = ov.Account.Orgs.Values.Single();
        Assert.True(oo.KindUnconfirmed.Contains(d) && oo.ReservedItemsUnexpected && oo.CollectionsHoldingReserved.Contains(d));
        Assert.True(Reserved(ov, "Clienti"));
        // Not said to a member who cannot decide (nothing to do there), and nothing changes for him.
        var mv = await Read("marco@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), move);
        Assert.False(mv.Account.Orgs.Values.Single().ReservedItemsUnexpected);
    }

    /// <summary>
    /// (F1) A decision stopped half way is remembered with the keys on the computer that made it: completed from there after
    /// the archive was locked and opened again, only on the items shown; another computer of the same administrator is
    /// offered nothing and holds the collection waiting.
    /// </summary>
    [Fact]
    public async Task A_decision_stopped_half_way_is_completed_only_from_the_computer_that_made_it()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        var fail = true;
        var ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith($"/collections/{r}", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        var shown = ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList();
        await Assert.ThrowsAsync<HttpRequestException>(() => ov.SetCollectionReservedAsync(org.Id, r, false, shown));
        fail = false;
        static string Decisions(Dictionary<string, string> st) => string.Join(";", st.Values.Select(v => v.Split('|').ElementAtOrDefault(8) ?? ""));
        Assert.Contains(r.ToString("N"), Decisions(store));
        // Another computer: nothing to complete, Banche waiting for a decision (it holds an item nobody decided there to unseal).
        var other = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Empty(other.KindsToComplete(org.Id));
        Assert.True(other.Account.Orgs.Values.Single().KindUnconfirmed.Contains(r));
        // The computer that made it, opened again: the decision is there, with the very items shown.
        var again = await Read("titolare@esempio.it", pins);
        Assert.Equal(new Dictionary<Guid, bool> { [r] = false }, again.KindsToComplete(org.Id));
        Assert.Equal(shown, again.ItemsToComplete(org.Id).Select(i => i.Id).ToList());
        Assert.Equal(1, await again.CompleteKindsAsync(org.Id, again.ItemsToComplete(org.Id).Select(i => i.Id).ToList()));
        Assert.Equal("K", KeyOf("Banca esistente", org));
        Assert.Empty(again.KindsToComplete(org.Id));
        // Finished: forgotten (nothing left to watch for an ordinary decision).
        Assert.DoesNotContain(r.ToString("N"), Decisions(store));
    }

    /// <summary>
    /// (CR7, round 19 CR9) "Completa" reports on what it showed: a reserved item the server lists in the collection that no
    /// decision made here recorded, there already when the question was asked, is left alone with a hint that it needs a
    /// confirmation of its own (not "appeared after the question"); the items shown leave the reserved key.
    /// </summary>
    [Fact]
    public async Task Complete_leaves_undecided_items_present_at_the_question_for_their_own_confirmation()
    {
        var (owner, a, org, r, _) = await OrgWithBanche();
        var archivio = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var ov0 = new ServerVault(owner); await ov0.LoadAsync();
        Add(ov0, "Archivio", "Vecchio archivio");
        Assert.Equal("R", KeyOf("Vecchio archivio", org));
        var vecchio = IdOf("Vecchio archivio", org);
        var fail = true;
        var lie = false;
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins, lie: (m, p, j) =>
        {
            if (!lie || m != "GET" || p != "/api/sync") return false;
            foreach (var c in j["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]!.ToString() == vecchio.ToString()))
                c["collectionIds"] = new JsonArray(r.ToString());
            return true;
        }, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith($"/collections/{r}", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        await Assert.ThrowsAsync<HttpRequestException>(() => ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        fail = false;
        await ov.LoadAsync();
        var shown = ov.ItemsToComplete(org.Id);
        Assert.Equal(["Banca esistente"], shown.Select(i => i.Title));
        // The server lists Vecchio archivio in Banche from now on: never among the items to complete, not even when asked for.
        lie = true;
        await ov.LoadAsync();
        Assert.Equal(["Banca esistente"], ov.ItemsToComplete(org.Id).Select(i => i.Title));
        Assert.Contains(ov.ItemsLeavingReserved(org.Id, r), i => i.Title == "Vecchio archivio");
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        Assert.Empty(ov.CompleteLeftForLater);
        Assert.Equal(["Banche"], ov.CompleteNeedsOwnConfirmation);
        Assert.Equal("K", KeyOf("Banca esistente", org));
        Assert.Equal("R", KeyOf("Vecchio archivio", org));
        Assert.True(ov.Account.Orgs.Values.Single().KindUnconfirmed.Contains(r));
        _ = archivio;
    }

    /// <summary>
    /// (Round 19 CR9) An item the server lists in the collection only after the question is left for a later decision (the
    /// neutral note "appeared after the question"), never with the hint about items that were there before.
    /// </summary>
    [Fact]
    public async Task Complete_leaves_items_listed_after_the_question_for_later()
    {
        var (owner, a, org, r, _) = await OrgWithBanche();
        await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var ov0 = new ServerVault(owner); await ov0.LoadAsync();
        Add(ov0, "Archivio", "Vecchio archivio");
        var vecchio = IdOf("Vecchio archivio", org);
        var fail = true;
        var lie = false;
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins, lie: (m, p, j) =>
        {
            if (!lie || m != "GET" || p != "/api/sync") return false;
            foreach (var c in j["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]!.ToString() == vecchio.ToString()))
                c["collectionIds"] = new JsonArray(r.ToString());
            return true;
        }, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p.EndsWith($"/collections/{r}", StringComparison.Ordinal)) throw new HttpRequestException("lost");
        });
        await Assert.ThrowsAsync<HttpRequestException>(() => ov.SetCollectionReservedAsync(org.Id, r, false, ov.ItemsLeavingReserved(org.Id, r).Select(i => i.Id).ToList()));
        fail = false;
        await ov.LoadAsync();
        // The question: Banca esistente only. The server lists Vecchio archivio in Banche only afterwards.
        var shown = ov.ItemsToComplete(org.Id);
        Assert.Equal(["Banca esistente"], shown.Select(i => i.Title));
        lie = true;
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id, shown.Select(i => i.Id).ToList()));
        Assert.Equal(["Banche"], ov.CompleteLeftForLater);
        Assert.Empty(ov.CompleteNeedsOwnConfirmation);
        Assert.Equal("K", KeyOf("Banca esistente", org));
        Assert.Equal("R", KeyOf("Vecchio archivio", org));
    }

    /// <summary>
    /// (F1) An administrator offline since Fornitori was ordinary writes a new list over an unreadable one: lists were made
    /// in between that this computer never saw, so every collection its list names ordinary is written held. Fornitori,
    /// made reserved meanwhile, stays reserved everywhere, also on a computer that never kept a list.
    /// </summary>
    [Fact]
    public async Task A_list_written_over_an_unreadable_one_from_an_old_list_holds_what_it_names_ordinary()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        await Read("marco@esempio.it", marcoPins);
        await Read("anna@esempio.it", annaPins);
        ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        var mv = await Read("marco@esempio.it", marcoPins);
        Add(mv, "Fornitori", "Segreto riservato");
        var junk = BwCrypto.Encrypt("junk", org.Key!);
        _server.Db(db =>
        {
            var o = db.Organizations.Single();
            o.Manifest = junk; o.ManifestVersion = 5;
            db.ManifestHistory.Add(new ManifestHistory { OrganizationId = o.Id, Version = 5, Manifest = junk });
            db.Collections.Single(c => c.Id == x).Reserved = false;
            return db.SaveChanges();
        });
        var av = await Read("anna@esempio.it", annaPins);
        Assert.True(av.Account.Orgs.Values.Single().ManifestUnreadable);
        await av.ReplaceUnreadableManifestAsync(org.Id);
        var (s6, v6) = OnServer();
        var l6 = OrgManifest.Open(org.ReservedKey!, org.Id, s6)!;
        Assert.Equal(6, v6);
        Assert.False(l6.IsOrdinary(x, "Fornitori"));
        Assert.True(l6.IsHeld(x));
        av = await Read("anna@esempio.it", annaPins);
        Assert.True(Reserved(av, "Fornitori"));
        Assert.Empty(av.KindsToComplete(org.Id));
        Assert.True(Reserved(await Read("marco@esempio.it", marcoPins), "Fornitori"));
        Assert.True(Reserved(await Read("titolare@esempio.it", ownerPins), "Fornitori"));
        Assert.True(Reserved(await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>())), "Fornitori"));
        Assert.Equal("R", KeyOf("Segreto riservato", org));
    }

    /// <summary>(F) Malformed hand-overs of the post-quantum keys and odd numbers asked for the chain: never a failure of the server, never taken.</summary>
    [Fact]
    public async Task Malformed_hand_overs_and_chain_numbers_never_fail_the_server()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var marco = await Account("marco@esempio.it", register: false);
        var members = await a.MembersAsync(org);
        var (pub, _) = PqCrypto.NewKeyPair();
        var good = PqCrypto.Seal(new byte[32], pub);
        var bodies = new[] { "", "null", "{}", "[]", "{\"pqKey\":null}", "{\"pqKey\":123}", "{\"pqKey\":\"junk\"}", "{\"pqKey\":\"" + good + "\"}", "{\"pqKey\":[\"x\"]}", "{{" };
        foreach (var acc in new[] { owner, marco })
            foreach (var target in members.Select(m => m.Id).Append(Guid.NewGuid()))
                foreach (var b in bodies)
                {
                    var r1 = await As(acc).PutAsync($"/api/pk/organizations/{org.Id}/users/{target}/pq-key", new StringContent(b, Encoding.UTF8, "application/json"));
                    Assert.True((int)r1.StatusCode is >= 400 and < 500, $"pq-key {(int)r1.StatusCode} {b}");
                    var r2 = await As(acc).PostAsync($"/api/organizations/{org.Id}/users/{target}/confirm", new StringContent(b.Replace("pqKey", "key"), Encoding.UTF8, "application/json"));
                    Assert.True((int)r2.StatusCode < 500, $"confirm {(int)r2.StatusCode}");
                }
        foreach (var q in new[] { "0", "-1", "99999999999999999999", "1&since=2", "abc", "", "9223372036854775807", "2" })
            Assert.Equal(HttpStatusCode.OK, (await As(owner).GetAsync($"/api/pk/organizations/{org.Id}/manifest?since={q}")).StatusCode);
    }

    /// <summary>
    /// (L2) A hold written into the server's list (an administrator took a fork in) reaches every computer, also one that
    /// never saw the fork; a later ordinary decision of an administrator, made knowing the hold, is taken everywhere.
    /// </summary>
    [Fact]
    public async Task A_hold_in_the_servers_list_is_let_go_by_a_later_decision_made_knowing_it()
    {
        var (_, _, org, x, marcoPins, annaPins, ownerPins) = await WithAnnaAndFornitori();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        await Read("marco@esempio.it", marcoPins);
        await Read("anna@esempio.it", annaPins);
        ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        var v4a = OnServer();
        await Read("marco@esempio.it", marcoPins);
        SetOnServerKeepingHistory(3);
        var av = await Read("anna@esempio.it", annaPins);
        await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Altra di Anna", reserved: false);
        var v4b = OnServer();
        _server.Db(db =>
        {
            var o = db.Organizations.Single();
            o.Manifest = v4a.Manifest; o.ManifestVersion = 4;
            db.ManifestHistory.Single(h => h.OrganizationId == o.Id && h.Version == 4).Manifest = v4a.Manifest!;
            return db.SaveChanges();
        });
        var syncShowsB = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m == "GET" && p == "/api/sync") { OrgOf(j)["pkManifest"] = v4b.Manifest; OrgOf(j)["pkManifestVersion"] = 4; return true; }
            return false;
        });
        av = await Read("anna@esempio.it", annaPins, syncShowsB);
        await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Terza di Anna", reserved: false);
        var mv = await Read("marco@esempio.it", marcoPins);
        var freshMarco = new OrgKeyPins(new Dictionary<string, string>());
        var fv = await Read("marco@esempio.it", freshMarco);
        Assert.True(mv.Account.Orgs.Values.Single().Manifest!.IsHeld(x));
        Assert.True(fv.Account.Orgs.Values.Single().Manifest!.IsHeld(x));
        ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Contains(x, ov.Account.Orgs.Values.Single().KindUnconfirmed);
        await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }, ov.ItemsLeavingReserved(org.Id, x).Select(i => i.Id).ToList());
        Assert.False(Reserved(await Read("marco@esempio.it", marcoPins), "Fornitori"));
        Assert.False(Reserved(await Read("marco@esempio.it", freshMarco), "Fornitori"));
        Assert.False(Reserved(await Read("anna@esempio.it", annaPins), "Fornitori"));
    }

    /// <summary>
    /// (L2, CR2) The rules of a newer list for what is held or left out, one by one: a hold made only on this computer is
    /// never let go; one in the server's list the chain starts from is let go by a newer decision through the chain; a
    /// collection kept reserved and left out stays held, unless the chain holds and the server no longer lists it; one known
    /// reserved here once and named ordinary again is held.
    /// </summary>
    [Fact]
    public void Holds_and_collections_left_out_follow_the_chain_and_what_was_known_here()
    {
        var org = Guid.NewGuid();
        var x = Guid.NewGuid();
        var y = Guid.NewGuid();
        var kept = new OrgManifest(org, 5, new Dictionary<Guid, OrgManifest.Entry> { [x] = new(true, OrgManifest.UnknownName, 4, Held: true), [y] = new(true, OrgManifest.UnknownName, 2) });
        var next = new OrgManifest(org, 6, new Dictionary<Guid, OrgManifest.Entry> { [x] = new(false, OrgManifest.NameHash("X"), 6), [y] = new(true, OrgManifest.UnknownName, 2) });
        var sealedNext = next.Seal(SymmetricKey.New());
        // Held only here: stays held, whatever the chain.
        Assert.True(OrgManifest.Advance(kept, "l", next, sealedNext, true, out _, out _).IsHeld(x));
        Assert.True(OrgManifest.Advance(kept, "l", next, sealedNext, true, out _, out _, heldOnServer: new HashSet<Guid>()).IsHeld(x));
        // Held in the server's list the chain starts from: let go through the chain by the newer decision, never without it.
        Assert.True(OrgManifest.Advance(kept, "l", next, sealedNext, true, out _, out _, heldOnServer: new HashSet<Guid> { x }).IsOrdinary(x, "X"));
        Assert.True(OrgManifest.Advance(kept, "l", next, sealedNext, false, out _, out _, heldOnServer: new HashSet<Guid> { x }).IsHeld(x));
        var old = new OrgManifest(org, 6, new Dictionary<Guid, OrgManifest.Entry> { [x] = new(false, OrgManifest.NameHash("X"), 5), [y] = new(true, OrgManifest.UnknownName, 2) });
        Assert.True(OrgManifest.Advance(kept, "l", old, old.Seal(SymmetricKey.New()), true, out _, out _, heldOnServer: new HashSet<Guid> { x }).IsHeld(x));
        // Y left out: held without a chain, or while the server still lists it; dropped with the chain once deleted.
        var without = new OrgManifest(org, 6, new Dictionary<Guid, OrgManifest.Entry> { [x] = new(true, OrgManifest.UnknownName, 4) });
        var sw = without.Seal(SymmetricKey.New());
        Assert.True(OrgManifest.Advance(kept, "l", without, sw, false, out _, out _, present: new HashSet<Guid>()).IsHeld(y));
        Assert.True(OrgManifest.Advance(kept, "l", without, sw, true, out _, out _, present: new HashSet<Guid> { y }).IsHeld(y));
        Assert.True(OrgManifest.Advance(kept, "l", without, sw, true, out _, out _).IsHeld(y));
        var dropped = OrgManifest.Advance(kept, "l", without, sw, true, out _, out _, present: new HashSet<Guid>());
        Assert.False(dropped.Collections.ContainsKey(y));
        // Named again, ordinary, by a newer decision: held, the collection having been reserved here once.
        var again = new OrgManifest(org, 7, new Dictionary<Guid, OrgManifest.Entry> { [x] = new(true, OrgManifest.UnknownName, 4), [y] = new(false, OrgManifest.NameHash("Y"), 7) });
        var back = OrgManifest.Advance(dropped, "l", again, again.Seal(SymmetricKey.New()), true, out _, out _, everReserved: new HashSet<Guid> { y });
        Assert.True(back.IsHeld(y));
        Assert.False(back.IsOrdinary(y, "Y"));
        Assert.True(OrgManifest.Advance(dropped, "l", again, again.Seal(SymmetricKey.New()), true, out _, out _).IsOrdinary(y, "Y"));
    }

    /// <summary>
    /// (CR2) Through the computers: a newer list (a valid chain) leaves out Banche while the server still lists it: kept
    /// reserved, held; a later list naming it ordinary again never makes it ordinary here.
    /// </summary>
    [Fact]
    public async Task A_reserved_collection_left_out_by_a_newer_list_and_named_ordinary_again_stays_reserved()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        Assert.True(Reserved(await Read("marco@esempio.it", pins), "Banche"));
        NextOnServer(org, e => { e.Remove(r); return e; });
        var mv = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(mv, "Banche"));
        Assert.True(mv.Account.Orgs.Values.Single().Manifest!.IsHeld(r));
        var (_, v) = OnServer();
        NextOnServer(org, e => { e[r] = new OrgManifest.Entry(false, OrgManifest.NameHash("Banche"), v + 1); return e; });
        mv = await Read("marco@esempio.it", pins);
        Assert.True(Reserved(mv, "Banche"));
        Add(mv, "Banche", "Dopo");
        Assert.Equal("R", KeyOf("Dopo", org));
    }

    /// <summary>
    /// (CR1) The chain of lists cannot be asked for (the connection fails): the reading goes by the list kept, unchanged,
    /// nothing held nor pinned because of it, and a change of the list is refused ("riprova"); once it can be read, the newer
    /// list is taken as usual.
    /// </summary>
    [Fact]
    public async Task A_chain_that_cannot_be_read_holds_nothing_and_refuses_changes_until_it_can()
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        // 1: every reading of the list fails; 2: all but the first (the list itself read, the chain not).
        var down = 0;
        var gets = 0;
        Func<string, string, JsonObject, bool> none = (_, _, _) => false;
        Action<string, string, string> net = (m, p, _) =>
        {
            if (m != "GET" || !p.EndsWith("/manifest", StringComparison.Ordinal)) return;
            if (down == 1 || (down == 2 && ++gets > 1)) throw new HttpRequestException("lost");
        };
        await Read("titolare@esempio.it", pins, none, net);
        var saved = store.ToDictionary();
        var (_, v) = OnServer();
        NextOnServer(org, e => { e[r] = new OrgManifest.Entry(false, OrgManifest.NameHash("Banche"), v + 1); return e; });
        down = 1;
        var ov = await Read("titolare@esempio.it", pins, none, net);
        var oo = ov.Account.Orgs.Values.Single();
        Assert.True(oo.ManifestChainUnknown);
        Assert.False(oo.ManifestForked);
        Assert.False(oo.Manifest!.IsHeld(r));
        Assert.Equal(v, oo.Manifest.Version);
        Assert.True(Reserved(ov, "Banche"));
        Assert.Equal(saved, store);
        down = 2;
        await Assert.ThrowsAsync<ManifestChainUnavailableException>(() => ov.SetCollectionReservedAsync(org.Id, d, true));
        Assert.Equal(v + 1, OnServer().Version);
        down = 0;
        ov = await Read("titolare@esempio.it", pins, none, net);
        // Taken through the chain (Banche still holds Banca, sealed with the reserved key and not unsealed by anyone here:
        // reserved for this administrator, waiting, see round 18 F1).
        oo = ov.Account.Orgs.Values.Single();
        Assert.True(oo.Manifest!.IsOrdinary(r, "Banche"));
        Assert.Equal(v + 1, oo.Manifest.Version);
        Assert.False(oo.ManifestForked);
    }

    /// <summary>
    /// (CR4) Two requests making the first reserved key at once: one is taken, the other told it was made meanwhile (409);
    /// a client told so drops its own key and goes on without one, waiting for the hand-over.
    /// </summary>
    [Fact]
    public async Task Two_first_reserved_keys_made_at_once_one_is_taken_and_the_other_told()
    {
        var (owner, _, org, _, _) = await OrgWithBanche();
        var ownerId = _server.Db(db => { foreach (var ou in db.OrgUsers) ou.PqKey = null; db.SaveChanges(); return db.OrgUsers.Single(m => m.Email == "titolare@esempio.it").Id; });
        var (pub, _) = PqCrypto.NewKeyPair();
        var answers = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => As(owner).PutAsync($"/api/pk/organizations/{org.Id}/users/{ownerId}/pq-key",
            new StringContent("{\"pqKey\":\"" + PqCrypto.Seal(new byte[32], pub) + "\"}", Encoding.UTF8, "application/json"))));
        Assert.Equal(1, answers.Count(x => x.StatusCode == HttpStatusCode.OK));
        Assert.Equal(7, answers.Count(x => x.StatusCode == HttpStatusCode.Conflict));
        // The client: someone else's key lands just before its own goes.
        _server.Db(db => { foreach (var ou in db.OrgUsers) ou.PqKey = null; return db.SaveChanges(); });
        var marcoId = _server.Db(db => db.OrgUsers.Single(m => m.Email == "marco@esempio.it").Id);
        var acc = await Account("titolare@esempio.it", register: false, before: (m, p, _) =>
        {
            if (m == "PUT" && p.EndsWith("/pq-key", StringComparison.Ordinal))
                _server.Db(db => { db.OrgUsers.Single(o => o.Id == marcoId).PqKey = PqCrypto.Seal(new byte[32], pub); return db.SaveChanges(); });
        });
        var v = new ServerVault(acc);
        await v.LoadAsync();
        Assert.Null(acc.Orgs.Values.Single().ReservedKey);
        Assert.Empty(acc.TakeReservedKeyNotice());
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Id == ownerId).PqKey));
    }

    /// <summary>(CR8) An organization not (or no longer) among the account's: refused with a message, never a crash of the page.</summary>
    [Fact]
    public async Task An_organization_not_among_the_accounts_is_refused_with_a_message()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var other = Guid.NewGuid();
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.ReplaceUnreadableManifestAsync(other));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(other, r, false));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.ConfirmKindsAsync(other, new Dictionary<Guid, bool> { [r] = false }));
        Assert.Equal(0, await ov.CompleteKindsAsync(other));
        Assert.Empty(ov.ItemsToComplete(other));
        _ = org;
    }


    // ================================================================== round 19

    private string? NameOfCipher(Guid id, SymmetricKey k) => _server.Db(db => db.Ciphers.Where(x => x.Id == id).Select(x => x.Data).ToList())
        .Select(d => ItemKeys.Name(d, k)).SingleOrDefault();

    /// <summary>An owner with reserved Fornitori holding "Fornitore A" (sealed with the reserved key), next to Banche.</summary>
    private async Task<(OrgInfo Org, Guid Fornitori, Guid FornitoreA, Guid Bank, JsonObject BankFull, OrgKeyPins Pins)> WithFornitoreA()
    {
        await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var f = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Fornitori", reserved: true);
        ov = await Read("titolare@esempio.it", pins);
        Add(ov, "Fornitori", "Fornitore A");
        var org = ov.Account.Orgs.Values.Single();
        Assert.Equal("R", KeyOf("Fornitore A", org));
        var i1 = IdOf("Fornitore A", org);
        var bank = IdOf("Banca esistente", org);
        var bankFull = JsonNode.Parse(await (await As(ov.Account).GetAsync($"/api/pk/ciphers/{bank}")).Content.ReadAsStringAsync())!.AsObject();
        return (org, f, i1, bank, bankFull, pins);
    }

    /// <summary>The server's answer for <paramref name="target"/> made into the sealed content of <paramref name="other"/> (id, collections and date kept).</summary>
    private static void Swap(JsonObject target, JsonObject other)
    {
        var id = target["id"]?.DeepClone();
        var cols = target["collectionIds"]?.DeepClone();
        var rev = target["revisionDate"]?.DeepClone();
        foreach (var k in target.Select(x => x.Key).ToList()) target.Remove(k);
        foreach (var (k, v) in other) target[k] = v?.DeepClone();
        target["id"] = id;
        target["collectionIds"] = cols;
        target["revisionDate"] = rev;
    }

    /// <summary>
    /// (H1, audit 19) The owner makes Fornitori ordinary, shown [Fornitore A]. At the reading inside the decision the server
    /// gives, under Fornitore A's id, the sealed content of "Banca esistente" (reserved Banche), in the list and whole, hiding the
    /// real one: it is not sealed again with the organization key (another item than the one shown), said by the title shown.
    /// </summary>
    [Fact]
    public async Task Content_swapped_under_a_decided_item_is_never_unsealed()
    {
        var (org, f, i1, bank, bankFull, pins) = await WithFornitoreA();
        var armed = false;
        var lie = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            // The whole item too, so that what is listed and what is fetched agree with each other.
            if (armed && m == "GET" && p == $"/api/pk/ciphers/{i1}")
            {
                Swap(j, bankFull);
                return true;
            }
            if (!armed || m != "GET" || p != "/api/sync") return false;
            var ciphers = j["ciphers"]!.AsArray();
            var b = ciphers.OfType<JsonObject>().Single(c => c["id"]!.ToString() == bank.ToString());
            var target = ciphers.OfType<JsonObject>().Single(c => c["id"]!.ToString() == i1.ToString());
            Swap(target, b);
            ciphers.Remove(b);
            return true;
        });
        var ov = await Read("titolare@esempio.it", pins, lie, (m, p, _) => { if (m == "PUT" && p.EndsWith("/manifest", StringComparison.Ordinal)) armed = true; });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        Assert.Equal(["Fornitore A"], leaving.Select(i => i.Title));
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT" && s.Path == $"/api/ciphers/{i1}");
        Assert.Equal("Fornitore A", NameOfCipher(i1, org.ReservedKey!));
        Assert.Null(NameOfCipher(i1, org.Key!));
        Assert.Equal("Banca esistente", NameOfCipher(bank, org.ReservedKey!));
        Assert.Equal(["Fornitore A"], ov.NotUnsealedChanged);
    }

    /// <summary>
    /// (H1, audit 19) Fornitore A moved from reserved Fornitori into ordinary Clienti: the sync is honest, only the whole item
    /// fetched for the new seal is the content of "Banca esistente". Refused (another item than the one listed): nothing is
    /// sealed with the organization key.
    /// </summary>
    [Fact]
    public async Task A_whole_item_swapped_when_moved_out_of_a_reserved_collection_is_refused()
    {
        var (org, _, i1, _, bankFull, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || p != $"/api/pk/ciphers/{i1}") return false;
            Swap(j, bankFull);
            return true;
        });
        var e = ov.Database.Entries().Single(x => x.Title == "Fornitore A");
        e.MoveTo(ov.Database.Groups().Single(g => g.Name == "Clienti"));
        var error = Assert.Throws<ServerSaveException>(() => ov.Database.Save());
        Assert.Contains("another item", error.Message);
        Assert.Equal("Fornitore A", NameOfCipher(i1, org.ReservedKey!));
        Assert.Null(NameOfCipher(i1, org.Key!));
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT" && s.Path == $"/api/ciphers/{i1}");
    }

    /// <summary>
    /// (H1, audit 19) Opening an item of a reserved collection: the whole item must be the one listed (same item key, name and
    /// kind). Another reserved item's content under its id is refused, never shown under the title listed.
    /// </summary>
    [Fact]
    public async Task Opening_a_reserved_item_refuses_the_content_of_another_one()
    {
        var (_, _, i1, _, bankFull, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || p != $"/api/pk/ciphers/{i1}") return false;
            Swap(j, bankFull);
            return true;
        });
        var e = ov.Database.Entries().Single(x => x.Title == "Fornitore A");
        var error = await Assert.ThrowsAsync<ServerRefusedException>(() => ov.EnsureFullAsync(e));
        Assert.Equal(System.Net.HttpStatusCode.Conflict, error.Status);
        Assert.NotEqual("pw-old", e.Password);
        Assert.True(ov.Rights(e)!.NeedsFetch);
    }

    /// <summary>
    /// (H1, audit 19) A decision made here stopped before the items were sealed again (the network failed); at the next
    /// session the server swaps the content of "Banca esistente" under Fornitore A's id. "Completa" goes by the fingerprints
    /// the decision recorded (kept with the pins): Fornitore A is no longer what was decided, nothing is unsealed, and it
    /// waits for a confirmation of its own.
    /// </summary>
    [Fact]
    public async Task Complete_never_unseals_content_swapped_after_the_decision()
    {
        var (org, f, i1, bank, _, pins) = await WithFornitoreA();
        var fail = true;
        var ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p == $"/api/ciphers/{i1}") throw new HttpRequestException("lost");
        });
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            ov.SetCollectionReservedAsync(org.Id, f, false, ov.ItemsLeavingReserved(org.Id, f).Select(i => i.Id).ToList()));
        fail = false;
        Assert.Equal("R", KeyOf("Fornitore A", org));
        var swap = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m != "GET" || p != "/api/sync") return false;
            var ciphers = j["ciphers"]!.AsArray();
            var b = ciphers.OfType<JsonObject>().Single(c => c["id"]!.ToString() == bank.ToString());
            Swap(ciphers.OfType<JsonObject>().Single(c => c["id"]!.ToString() == i1.ToString()), b);
            ciphers.Remove(b);
            return true;
        });
        // A new session on this computer: the decision comes from the pins.
        ov = await Read("titolare@esempio.it", pins, swap);
        Assert.Empty(ov.ItemsToComplete(org.Id));
        await ov.CompleteKindsAsync(org.Id);
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT" && s.Path == $"/api/ciphers/{i1}");
        Assert.Equal("Fornitore A", NameOfCipher(i1, org.ReservedKey!));
        Assert.Null(NameOfCipher(i1, org.Key!));
        Assert.True(ov.Account.Orgs.Values.Single().KindUnconfirmed.Contains(f));
        // Without the swap, the decision is completed as recorded.
        ov = await Read("titolare@esempio.it", pins);
        Assert.Equal(["Fornitore A"], ov.ItemsToComplete(org.Id).Select(i => i.Title));
    }

    /// <summary>
    /// (H1, round 19) Two reserved items with the same name and kind, both without an item key: "Fornitore A" in Fornitori and
    /// one in Banche with other secrets. Fornitori made ordinary: once the list is written, the server gives under the first
    /// one's id the whole content of the other, listed and fetched (its name, kind and key are the same). The content fetched when the decision was
    /// taken no longer matches: nothing is sealed with the organization key.
    /// </summary>
    [Fact]
    public async Task Secrets_of_another_item_with_the_same_name_and_kind_are_never_unsealed()
    {
        var (org, f, i1, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Fornitore A", "altro", "pw-BANCA-SEGRETA", "https://b.example.com", "");
        ov.Database.Save();
        var twin = _server.Db(db => db.Ciphers.Where(x => x.OrganizationId == org.Id).ToList())
            .Single(c => c.Id != i1 && ItemKeys.Name(c.Data, org.ReservedKey!) == "Fornitore A").Id;
        var twinFull = JsonNode.Parse(await (await As(ov.Account).GetAsync($"/api/pk/ciphers/{twin}")).Content.ReadAsStringAsync())!.AsObject();
        var armed = false;
        ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (!armed || m != "GET") return false;
            if (p == $"/api/pk/ciphers/{i1}")
            {
                Swap(j, twinFull);
                return true;
            }
            if (p != "/api/sync") return false;
            // Listed whole (as an ordinary item would be) with the other one's secrets.
            var target = j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == i1.ToString());
            Swap(target, twinFull);
            target["reserved"] = false;
            return true;
        }, (m, p, _) => { if (m == "PUT" && p.EndsWith("/manifest", StringComparison.Ordinal)) armed = true; });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        Assert.Equal(["Fornitore A"], leaving.Select(i => i.Title));
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.DoesNotContain(_last!.Sent, s => s.Method == "PUT" && s.Path == $"/api/ciphers/{i1}");
        Assert.Equal("Fornitore A", NameOfCipher(i1, org.ReservedKey!));
        Assert.Null(NameOfCipher(i1, org.Key!));
        Assert.Null(NameOfCipher(twin, org.Key!));
        // (F2, round 21; 0.4.1) Given under its id with the other one's item key: two items with one key, both shown as suspect
        // (a copy made by a Bitwarden app is the same), neither leaves its key without the person looking at it.
        var twins = ov.Database.Entries().Where(e => e.Title == "Fornitore A").ToList();
        Assert.Equal(2, twins.Count);
        Assert.All(twins, e => Assert.Equal(SuspectReason.SharedKey, ov.Rights(e)!.Suspect));
        Assert.Equal(0, ov.Unreadable);
    }

    /// <summary>
    /// (H1, audit 19) The decision records a fingerprint per item, kept with the pins and read back; an earlier pin without
    /// fingerprints still reads.
    /// </summary>
    [Fact]
    public async Task Decisions_keep_the_fingerprints_of_their_items_in_the_pins()
    {
        var (org, f, i1, _, _, _) = await WithFornitoreA();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        var fail = true;
        var ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (fail && m == "PUT" && p == $"/api/ciphers/{i1}") throw new HttpRequestException("lost");
        });
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            ov.SetCollectionReservedAsync(org.Id, f, false, ov.ItemsLeavingReserved(org.Id, f).Select(i => i.Id).ToList()));
        var d = ov.Account.KindDecisions(org.Id)!.Single(x => x.Collection == f);
        Assert.Equal([i1], d.Items);
        Assert.Matches("^[0-9a-f]{32}$", d.Prints![i1]);
        Assert.Matches("^[0-9a-f]{32}$", d.Contents![i1]);
        Assert.Contains($"{i1:N}~{d.Prints[i1]}~{d.Contents[i1]}", store.Values.Single(v => v.Contains($"{f:N}:", StringComparison.Ordinal)));
        fail = false;
        var again = await Read("titolare@esempio.it", pins);
        Assert.Equal(d.Prints[i1], again.Account.KindDecisions(org.Id)!.Single(x => x.Collection == f).Prints![i1]);
        Assert.Equal(d.Contents[i1], again.Account.KindDecisions(org.Id)!.Single(x => x.Collection == f).Contents![i1]);
        // Written by 0.3.51 (no fingerprint): read, the item kept.
        var key = store.Keys.Single(k => store[k].Contains($"{f:N}:", StringComparison.Ordinal));
        store[key] = store[key].Replace($"{i1:N}~{d.Prints[i1]}~{d.Contents[i1]}", $"{i1:N}", StringComparison.Ordinal);
        again = await Read("titolare@esempio.it", new OrgKeyPins(store));
        var old = again.Account.KindDecisions(org.Id)!.Single(x => x.Collection == f);
        Assert.Equal([i1], old.Items);
        Assert.Null(old.Prints);
        Assert.Equal(1, await again.CompleteKindsAsync(org.Id));
        Assert.Equal("K", KeyOf("Fornitore A", org));
    }

    /// <summary>
    /// (Audit 19) Two first reserved keys made at once: one is kept, the others told "made meanwhile"; nothing the manifest
    /// endpoints are given ends in a failure of the server.
    /// </summary>
    [Fact]
    public async Task One_first_reserved_key_only_and_no_server_failure_on_odd_lists()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var me = (await a.MembersAsync(org)).Single(m => m.Email == "titolare@esempio.it").Id;
        _server.Db(db => { foreach (var o in db.OrgUsers) o.PqKey = null; return db.SaveChanges(); });
        var (pub, _) = PqCrypto.NewKeyPair();
        var body = "{\"pqKey\":\"" + PqCrypto.Seal(new byte[32], pub) + "\"}";
        var answers = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => As(owner).PutAsync($"/api/pk/organizations/{org.Id}/users/{me}/pq-key",
            new StringContent(body, Encoding.UTF8, "application/json"))));
        Assert.Equal(1, answers.Count(r => r.IsSuccessStatusCode));
        Assert.All(answers.Where(r => !r.IsSuccessStatusCode), r => Assert.Equal(System.Net.HttpStatusCode.Conflict, r.StatusCode));
        Assert.Equal(1, _server.Db(db => db.OrgUsers.Count(o => o.PqKey != null)));
        foreach (var b in new[] { "", "null", "[]", "{}", "{\"expectedVersion\":\"1\",\"version\":2,\"manifest\":\"x\"}",
                     "{\"expectedVersion\":-1,\"version\":0,\"manifest\":\"2.a|b|c\"}",
                     "{\"expectedVersion\":9223372036854775807,\"version\":-9223372036854775808,\"manifest\":\"2.a|b|c\"}",
                     "{\"expectedVersion\":1e3,\"version\":1001,\"manifest\":\"2.a|b|c\"}", "{\"expectedVersion\":0,\"version\":1,\"manifest\":null}",
                     "{\"expectedVersion\":0,\"version\":1,\"manifest\":[1]}", "{\"expectedVersion\":true}", "\"str\"", "{{" })
        {
            var r = await As(owner).PutAsync($"/api/pk/organizations/{org.Id}/manifest", new StringContent(b, Encoding.UTF8, "application/json"));
            Assert.False(r.IsSuccessStatusCode, b);
            Assert.True((int)r.StatusCode < 500, b);
        }
        foreach (var q in new[] { "1", "%00", "1.0", "+1", "0x1", "1%20", "1,2" })
            Assert.True((int)(await As(owner).GetAsync($"/api/pk/organizations/{org.Id}/manifest?since={q}")).StatusCode < 500, q);
    }

    /// <summary>A reading of Marco where every request for a list of collections fails (the chain cannot be asked for).</summary>
    private async Task<ServerVault> ReadWithoutChain(string email, OrgKeyPins pins)
    {
        var acc = await Account(email, register: false, before: (m, p, _) =>
        {
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal)) throw new HttpRequestException("down");
        });
        acc.MadeHere = pins.PinMadeHere;
        acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, email);
        acc.KeptManifestVersion = o => pins.KeptManifestVersion(Url, email, o);
        var v = new ServerVault(acc) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        return v;
    }

    /// <summary>
    /// (L1, audit 19) Marco keeps list 3 (Fornitori ordinary); the owner makes it reserved (list 4). The server gives list 4
    /// (it opens with the reserved key) but the chain cannot be read: Fornitori is reserved for Marco all the same (in memory
    /// only: the pins keep list 3, nothing held), and a new item there gets the reserved key.
    /// </summary>
    [Fact]
    public async Task A_chain_that_cannot_be_read_still_takes_what_a_newer_list_makes_reserved()
    {
        var (_, _, org, x, marcoPins, _, ownerPins) = await WithAnnaAndFornitori();
        var ov = await Read("titolare@esempio.it", ownerPins);
        Assert.Equal(1, await ov.ConfirmKindsAsync(org.Id, new Dictionary<Guid, bool> { [x] = false }));
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.False(Reserved(mv, "Fornitori"));
        var kept = marcoPins.KeptManifestVersion(Url, "marco@esempio.it", org.Id);
        ov = await Read("titolare@esempio.it", ownerPins);
        await ov.SetCollectionReservedAsync(org.Id, x, true);
        Assert.True(OnServer().Version > kept);
        var v = await ReadWithoutChain("marco@esempio.it", marcoPins);
        var mo = v.Account.Orgs.Values.Single();
        Assert.True(mo.ManifestChainUnknown);
        Assert.Equal(kept, mo.Manifest!.Version);
        Assert.False(mo.Manifest.IsHeld(x));
        Assert.False(mo.ManifestForked);
        Assert.True(Reserved(v, "Fornitori"));
        Assert.Equal(kept, marcoPins.KeptManifestVersion(Url, "marco@esempio.it", org.Id));
        Add(v, "Fornitori", "Nuovo durante il blocco");
        Assert.Equal("R", KeyOf("Nuovo durante il blocco", org));
    }

    /// <summary>
    /// (CR4, round 19) The chain cannot be read and Anna made a new collection, ordinary, after the list Marco keeps: it is
    /// ordinary for Marco (a collection never named nor known reserved here turns ordinary with a newer decision, chain or
    /// not), never reserved waiting for an administrator.
    /// </summary>
    [Fact]
    public async Task A_chain_that_cannot_be_read_takes_new_ordinary_collections_of_a_newer_list()
    {
        var (_, a, org, _, marcoPins, annaPins, _) = await WithAnnaAndFornitori();
        var kept = marcoPins.KeptManifestVersion(Url, "marco@esempio.it", org.Id);
        var av = await Read("anna@esempio.it", annaPins);
        var nuova = await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Nuova", reserved: false);
        var marcoMember = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        _server.Db(db => { db.CollectionUsers.Add(new CollectionUser { CollectionId = nuova, OrgUserId = marcoMember }); return db.SaveChanges(); });
        Assert.True(OnServer().Version > kept);
        var v = await ReadWithoutChain("marco@esempio.it", marcoPins);
        var mo = v.Account.Orgs.Values.Single();
        Assert.True(mo.ManifestChainUnknown);
        Assert.False(Reserved(v, "Nuova"));
        Assert.Contains(nuova, mo.KindOrdinary);
        Assert.DoesNotContain(nuova, mo.KindUnconfirmed);
        Assert.Equal(kept, marcoPins.KeptManifestVersion(Url, "marco@esempio.it", org.Id));
    }

    /// <summary>(L1, CR4, round 19) What a newer list is taken for when the chain cannot be read: only tighter, plus collections new to this computer.</summary>
    [Fact]
    public void A_newer_list_without_its_chain_only_tightens()
    {
        Guid x = Guid.NewGuid(), y = Guid.NewGuid(), z = Guid.NewGuid(), w = Guid.NewGuid(), once = Guid.NewGuid(), held = Guid.NewGuid();
        var org = Guid.NewGuid();
        var kept = new OrgManifest(org, 3, new Dictionary<Guid, OrgManifest.Entry>
        {
            [x] = new(false, "x", 2), [y] = new(true, "y", 3), [held] = new(true, "h", 1, Held: true),
        });
        var next = new OrgManifest(org, 6, new Dictionary<Guid, OrgManifest.Entry>
        {
            [x] = new(true, "x", 5), [y] = new(false, "y", 6), [z] = new(false, "z", 5), [w] = new(false, "w", 2), [once] = new(false, "o", 6),
            [held] = new(false, "h", 6),
        });
        var t = OrgManifest.TightenedBy(kept, next, new HashSet<Guid> { once });
        Assert.Equal(3, t.Version);
        Assert.True(t.IsListedReserved(x));
        Assert.False(t.IsHeld(x));
        Assert.True(t.IsListedReserved(y));
        Assert.True(t.IsHeld(held));
        Assert.True(t.IsOrdinary(z, null) || t.Collections[z] is { Reserved: false });
        Assert.False(t.Collections.ContainsKey(w));
        Assert.False(t.Collections.ContainsKey(once));
        Assert.Same(kept, OrgManifest.TightenedBy(kept, kept));
    }

    /// <summary>
    /// (CR3, round 19) The copy kept for working without the server holds a list newer than the one pinned (read while the
    /// chain could not be): opened without the server, nothing is held nor pinned because of it.
    /// </summary>
    [Fact]
    public async Task The_copy_without_the_server_pins_no_holds()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var (_, version) = OnServer();
        NextOnServer(org, e => { e[r] = new OrgManifest.Entry(false, OrgManifest.NameHash("Banche"), version + 1); return e; });
        var mv = await ReadWithoutChain("marco@esempio.it", pins);
        var saved = store.ToDictionary();
        var copy = mv.OfflineCopy();
        var off = await ServerVault.OpenOfflineAsync(copy, Url, "marco@esempio.it", Pw, "device-marco@esempio.it", "Test",
            handler: _server.Server.CreateHandler(), keyCheck: Check(pins), pinnedOrganizations: () => pins.PinnedOrganizations(Url, "marco@esempio.it"));
        var oo = off.Account.Orgs.Values.Single();
        Assert.True(oo.ManifestChainUnknown);
        Assert.False(oo.Manifest!.IsHeld(r));
        Assert.False(oo.ManifestForked);
        Assert.Equal(version, oo.Manifest.Version);
        Assert.Equal(saved, store);
    }

    /// <summary>
    /// (CR1, round 19) Another administrator made Clienti reserved (the list says so) and stopped half way: the server's flag
    /// not set, its item still sealed with the organization key. "Completa" here finishes it towards the reserved key (never
    /// a leak), whoever decided.
    /// </summary>
    [Fact]
    public async Task Complete_finishes_a_reserved_decision_made_elsewhere()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("titolare@esempio.it", pins);
        var (_, version) = OnServer();
        NextOnServer(org, e => { e[d] = new OrgManifest.Entry(true, OrgManifest.NameHash("Clienti"), version + 1); return e; });
        var ov = await Read("titolare@esempio.it", pins);
        Assert.True(Reserved(ov, "Clienti"));
        Assert.Equal("K", KeyOf("Cliente esistente", org));
        Assert.Equal(new Dictionary<Guid, bool> { [d] = true }, ov.KindsToComplete(org.Id));
        Assert.Empty(ov.ItemsToComplete(org.Id));
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id));
        Assert.Equal("R", KeyOf("Cliente esistente", org));
        Assert.True(_server.Db(db => db.Collections.Single(c => c.Id == d).Reserved));
        Assert.Empty(ov.KindsToComplete(org.Id));
    }

    /// <summary>
    /// (CR6, round 19) A collection deleted by another administrator is held by a computer far behind (a broken chain): the
    /// next list written from there leaves it out (the server no longer has it), never names it again for everyone.
    /// </summary>
    [Fact]
    public async Task A_held_collection_the_server_no_longer_has_is_not_written_back()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var temp = await a.CreateCollectionAsync(org, "Temporanea", reserved: true);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await Read("titolare@esempio.it", pins);
        // Deleted by another administrator, and taken out of the list by them.
        Assert.True((await As(owner).DeleteAsync($"/api/organizations/{org.Id}/collections/{temp}")).IsSuccessStatusCode);
        NextOnServer(org, e => { e.Remove(temp); return e; });
        // The chain is not given (broken): Temporanea, kept reserved here, is held.
        var noChain = (Func<string, string, JsonObject, bool>)((m, p, j) =>
        {
            if (m != "GET" || !p.EndsWith("/manifest", StringComparison.Ordinal) || j["chain"] is null) return false;
            j["chain"] = new JsonArray();
            return true;
        });
        var ov = await Read("titolare@esempio.it", pins, noChain);
        Assert.True(ov.Account.Orgs.Values.Single().Manifest!.IsHeld(temp));
        await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Altra", reserved: false);
        var written = OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!;
        Assert.False(written.Collections.ContainsKey(temp));
    }

    /// <summary>
    /// (CR2, round 19) A collection deleted from here while the chain of lists cannot be read: the save goes through, the
    /// collection stays queued to leave the list, readings meanwhile never fail because of it, and it leaves the list once
    /// the chain can be read.
    /// </summary>
    [Fact]
    public async Task Deleting_a_collection_while_the_chain_cannot_be_read_queues_it_and_never_breaks_a_reading()
    {
        var (_, a, org, _, d) = await OrgWithBanche();
        var vuota = await a.CreateCollectionAsync(org, "Vuota", reserved: true);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        // Each reading of a list of collections, in order: true fails (the connection lost), false goes; none left: goes.
        var plan = new Queue<bool>();
        var ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (m == "GET" && p.EndsWith("/manifest", StringComparison.Ordinal) && plan.TryDequeue(out var fail) && fail) throw new HttpRequestException("down");
        });
        var (_, version) = OnServer();
        NextOnServer(org, e => { e[d] = e[d] with { Since = e[d].Since }; return e; });
        // The reading: the chain fails.
        plan = new Queue<bool>([true]);
        await ov.LoadAsync();
        Assert.True(ov.Account.Orgs.Values.Single().ManifestChainUnknown);
        // The save: the list read, its chain not (nothing written on a guess): the deletion goes through, the change of the
        // list is queued.
        plan = new Queue<bool>([false, true]);
        ov.Database.Groups().Single(g => g.Name == "Vuota").Delete();
        ov.Database.Save();
        Assert.Equal(0, _server.Db(db => db.Collections.Count(c => c.Id == vuota)));
        Assert.True(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(vuota));
        // A reading while it still fails (the chain of the reading, then the queued change): never the end of the reading.
        plan = new Queue<bool>([true, false, true]);
        await ov.LoadAsync();
        Assert.True(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(vuota));
        plan = new Queue<bool>();
        await ov.LoadAsync();
        Assert.False(OrgManifest.Open(org.ReservedKey!, org.Id, OnServer().Manifest)!.Collections.ContainsKey(vuota));
        Assert.True(OnServer().Version > version + 1);
    }

    // ================================================================== round 20: an item key for every item

    private string? PasswordOfCipher(Guid id, SymmetricKey k) => _server.Db(db => db.Ciphers.Where(x => x.Id == id).Select(x => x.Data).ToList())
        .Select(d => ItemKeys.Password(d, k)).SingleOrDefault();

    /// <summary>The sealed login and notes of <paramref name="other"/> put into <paramref name="target"/>, which keeps its own name, kind and key.</summary>
    private static void Graft(JsonObject target, JsonObject other)
    {
        target["login"] = other["login"]?.DeepClone();
        target["notes"] = other["notes"]?.DeepClone();
        target["fields"] = null;
        target["passwordHistory"] = null;
    }

    /// <summary>
    /// An item written as an older Passwordkept or another app writes it: without a key of its own, every value sealed with
    /// <paramref name="owner"/> (the user key, the organization key or the reserved key), with a hidden field and an old password
    /// of its own (none of them in another item).
    /// </summary>
    private async Task<Guid> Keyless(ServerAccount a, SymmetricKey owner, string title, string password, Guid? org = null, Guid? collection = null)
    {
        string E(string v) => BwCrypto.Encrypt(v, owner);
        var cipher = new JsonObject
        {
            ["type"] = 1, ["organizationId"] = org?.ToString(), ["name"] = E(title), ["notes"] = null, ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new JsonObject
            {
                ["username"] = E("utente"), ["password"] = E(password),
                ["uris"] = new JsonArray(new JsonObject { ["uri"] = E("https://vecchio.example.com"), ["match"] = null }),
            },
            ["fields"] = new JsonArray(new JsonObject { ["type"] = 1, ["name"] = E("PIN"), ["value"] = E("2468 " + title), ["linkedId"] = null }),
            ["passwordHistory"] = new JsonArray(new JsonObject { ["password"] = E("pw-ancora-prima " + title), ["lastUsedDate"] = "2026-01-01T00:00:00Z" }),
        };
        var r = org is null
            ? await As(a).PostAsync("/api/ciphers", new StringContent(cipher.ToJsonString(), Encoding.UTF8, "application/json"))
            : await As(a).PostAsync("/api/ciphers/create", new StringContent(new JsonObject { ["cipher"] = cipher, ["collectionIds"] = new JsonArray(collection!.Value.ToString()) }.ToJsonString(), Encoding.UTF8, "application/json"));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        return Guid.Parse(JsonNode.Parse(await r.Content.ReadAsStringAsync())!["id"]!.ToString());
    }

    /// <summary>
    /// (H1, audit 20) From the first reading the server puts into "Fornitore A" (reserved Fornitori) the sealed login of "Banca
    /// esistente" (reserved Banche), in the whole fetch or already in the list (as if ordinary). Both have a key of their own:
    /// the grafted values do not open with Fornitore A's key, the item is not opened, and when Fornitori is made ordinary
    /// nothing of the bank reaches the organization key. Without the graft, Fornitore A leaves with its own password.
    /// </summary>
    [Theory]
    [InlineData("fetch")]
    [InlineData("sync")]
    [InlineData("none")]
    public async Task Values_grafted_from_another_item_never_leave_the_reserved_key(string mode)
    {
        var (org, f, i1, bank, bankFull, pins) = await WithFornitoreA();
        Assert.True(_server.Db(db => db.Ciphers.Where(c => c.OrganizationId == org.Id).ToList()).All(c => ItemKeys.HasKey(c.Data)));
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || mode == "none") return false;
            if (p == $"/api/pk/ciphers/{i1}") { Graft(j, bankFull); return true; }
            if (p != "/api/sync") return false;
            var t = j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == i1.ToString());
            if (mode == "sync") { Graft(t, bankFull); t["reserved"] = false; }
            return true;
        });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.NotEqual("pw-old", PasswordOfCipher(i1, org.Key!));
        Assert.Equal("pw-old", PasswordOfCipher(bank, org.ReservedKey!));
        Assert.Null(PasswordOfCipher(bank, org.Key!));
        if (mode == "none") Assert.Equal("pw-NUOVA-SEGRETA", PasswordOfCipher(i1, org.Key!));
        else Assert.Null(NameOfCipher(i1, org.Key!));
    }

    /// <summary>(H1, audit 20) The same graft in the whole fetch, and Fornitore A moved by hand into ordinary Clienti: refused, nothing of the bank leaves.</summary>
    [Fact]
    public async Task Values_grafted_from_another_item_never_leave_with_a_move()
    {
        var (org, _, i1, _, bankFull, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || p != $"/api/pk/ciphers/{i1}") return false;
            Graft(j, bankFull);
            return true;
        });
        var e = ov.Database.Entries().Single(x => x.Title == "Fornitore A");
        var outcome = await ov.MoveAsync([e], ov.Database.Groups().Single(g => g.Name == "Clienti"));
        Assert.Empty(outcome.Moved);
        Assert.NotEqual("pw-old", PasswordOfCipher(i1, org.Key!));
        Assert.Null(NameOfCipher(i1, org.Key!));
        Assert.Equal("Fornitore A", NameOfCipher(i1, org.ReservedKey!));
    }

    /// <summary>
    /// (H1, audit 20) One item made ordinary; from the first reading the server packs the sealed passwords of every other
    /// reserved item into hidden fields of it. They do not open with its key: the item is not opened, nothing is unsealed.
    /// </summary>
    [Fact]
    public async Task Secrets_of_every_reserved_item_packed_into_one_item_never_leave()
    {
        var (org, f, i1, _, bankFull, pins) = await WithFornitoreA();
        var ov0 = await Read("titolare@esempio.it", pins);
        ov0.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca due", "x", "pw-DUE-SEGRETA", "https://c.example.com", "");
        ov0.Database.Save();
        var b2 = IdOf("Banca due", org);
        var b2Full = JsonNode.Parse(await (await As(ov0.Account).GetAsync($"/api/pk/ciphers/{b2}")).Content.ReadAsStringAsync())!.AsObject();
        JsonArray Fields() => new(
            new JsonObject { ["type"] = 1, ["name"] = null, ["value"] = bankFull["login"]!["password"]!.DeepClone(), ["linkedId"] = null },
            new JsonObject { ["type"] = 1, ["name"] = null, ["value"] = b2Full["login"]!["password"]!.DeepClone(), ["linkedId"] = null });
        void Pack(JsonObject t) { t["fields"] = Fields(); t["passwordHistory"] = null; }
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET") return false;
            if (p == $"/api/pk/ciphers/{i1}") { Pack(j); return true; }
            if (p == "/api/sync") { Pack(j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == i1.ToString())); return true; }
            return false;
        });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        var data = _server.Db(db => db.Ciphers.Where(x => x.Id == i1).Select(x => x.Data).ToList()).Single();
        var vals = (JsonNode.Parse(data)!["fields"] as JsonArray ?? []).OfType<JsonObject>().Select(x => ItemKeys.Open(data, _ => x["value"], org.Key!)).ToList();
        Assert.DoesNotContain("pw-old", vals);
        Assert.DoesNotContain("pw-DUE-SEGRETA", vals);
        Assert.Null(NameOfCipher(i1, org.Key!));
    }

    /// <summary>
    /// (H1, audit 20) A personal item moved into ordinary Clienti, into which the server put, from the first reading, the sealed
    /// password of another personal item as a hidden field. Both have a key of their own: the item does not open, it is never
    /// shared, nothing of the other reaches the organization key.
    /// </summary>
    [Fact]
    public async Task A_personal_item_with_values_of_another_is_never_shared()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov0 = await Read("titolare@esempio.it", pins);
        ov0.Database.Root.AddEntry("Wi-Fi ufficio", "", "wifi-pw", "", "");
        ov0.Database.Root.AddEntry("Home banking personale", "me", "pw-PERSONALE-SEGRETA", "https://p.example.com", "");
        ov0.Database.Save();
        var uk = ov0.Account.UserKey;
        var all = _server.Db(db => db.Ciphers.Where(x => x.OrganizationId == null).ToList());
        var wifi = all.Single(c => ItemKeys.Name(c.Data, uk) == "Wi-Fi ufficio").Id;
        var priv = all.Single(c => ItemKeys.Name(c.Data, uk) == "Home banking personale");
        var privPw = JsonNode.Parse(priv.Data)!["login"]!["password"]!.ToString();
        var ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || p != "/api/sync") return false;
            var t = j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == wifi.ToString());
            t["fields"] = new JsonArray(new JsonObject { ["type"] = 1, ["name"] = null, ["value"] = privPw, ["linkedId"] = null });
            return true;
        });
        Assert.DoesNotContain(ov.Database.Entries(), x => x.Title == "Wi-Fi ufficio");
        Assert.Equal(1, ov.Unreadable);
        var data = _server.Db(db => db.Ciphers.Where(x => x.Id == wifi).ToList()).Single();
        Assert.Null(data.OrganizationId);
        Assert.Null(ItemKeys.Name(data.Data, org.Key!));
    }

    /// <summary>
    /// (H1) A reserved item written without a key of its own: shown before with every field that leaves (names, old passwords,
    /// hidden fields). Made ordinary, it first gets a key of its own within the reserved key, then only that key is sealed again
    /// with the organization key: the same item key in both writes, the values never sealed with the organization key itself.
    /// </summary>
    [Fact]
    public async Task A_reserved_item_without_a_key_gets_one_before_it_leaves_the_reserved_key()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, org.ReservedKey!, "Vecchio fornitore", "pw-VECCHIO", org.Id, f);
        ov = await Read("titolare@esempio.it", pins);
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        var details = await ov.PrepareLeavingAsync(leaving);
        Assert.True(details.Single(d => d.Title == "Fornitore A").OwnKey);
        var old = details.Single(d => d.Title == "Vecchio fornitore");
        Assert.False(old.OwnKey);
        Assert.Equal(["UserName", "Password", "URL"], old.Fields);
        Assert.Equal(["PIN"], old.CustomFields);
        Assert.Equal((1, 1), (old.History, old.Hidden));
        var before = _last!.Sent.Count;
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        var keys = _last.Sent.Skip(before).Where(s => s.Method == "PUT" && s.Path == $"/api/ciphers/{legacy}")
            .Select(s => JsonNode.Parse(s.Body)!["key"]!.ToString()).ToList();
        Assert.Equal(2, keys.Count);
        Assert.Equal(BwCrypto.Decrypt(keys[0], org.ReservedKey!), BwCrypto.Decrypt(keys[1], org.Key!));
        Assert.Equal("pw-VECCHIO", PasswordOfCipher(legacy, org.Key!));
        Assert.True(ItemKeys.HasKey(_server.Db(db => db.Ciphers.Single(c => c.Id == legacy)).Data));
    }

    /// <summary>
    /// (H1) A personal item without a key of its own moved into ordinary Clienti: listed with its fields first, then it gets a
    /// key of its own still sealed with the user key, and is shared with that key sealed with the organization key.
    /// </summary>
    [Fact]
    public async Task A_personal_item_without_a_key_gets_one_before_it_is_shared()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, ov.Account.UserKey, "Wi-Fi vecchio", "pw-WIFI");
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        Assert.Empty(ov.LeavingToCheck([ov.Database.Entries().Single(x => x.Title == "Cliente esistente")], ov.Database.Groups().Single(g => g.Name == "Banche")));
        var keyless = ov.LeavingToCheck([e], clienti);
        Assert.Equal(["Wi-Fi vecchio"], keyless.Select(k => k.Title));
        var details = await ov.PrepareLeavingAsync(keyless);
        Assert.Contains("PIN", details.Single().CustomFields!);
        var before = _last!.Sent.Count;
        var outcome = await ov.MoveAsync([e], clienti);
        Assert.Single(outcome.Moved);
        var sent = _last.Sent.Skip(before).ToList();
        var put = sent.FindIndex(s => s.Method == "PUT" && s.Path == $"/api/ciphers/{legacy}");
        var share = sent.FindIndex(s => s.Method == "PUT" && s.Path == "/api/ciphers/share");
        Assert.True(put >= 0 && share > put);
        var personalKey = BwCrypto.Decrypt(JsonNode.Parse(sent[put].Body)!["key"]!.ToString(), ov.Account.UserKey);
        var sharedKey = BwCrypto.Decrypt(JsonNode.Parse(sent[share].Body)!["ciphers"]![0]!["key"]!.ToString(), org.Key!);
        Assert.Equal(personalKey, sharedKey);
        Assert.Equal("pw-WIFI", PasswordOfCipher(legacy, org.Key!));
    }

    /// <summary>
    /// (H1) Shown as leaving, then changed on the server before the move (another password, still without a key of its own):
    /// not what was shown, it is not shared.
    /// </summary>
    [Fact]
    public async Task A_personal_item_changed_since_it_was_shown_is_not_shared()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, ov.Account.UserKey, "Wi-Fi vecchio", "pw-WIFI");
        ov = await Read("titolare@esempio.it", pins);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        await ov.PrepareLeavingAsync(ov.LeavingToCheck([ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio")], clienti));
        _server.Db(db =>
        {
            var c = db.Ciphers.Single(x => x.Id == legacy);
            var d = JsonNode.Parse(c.Data)!;
            d["login"]!["password"] = BwCrypto.Encrypt("pw-ALTRA", ov.Account.UserKey);
            c.Data = d.ToJsonString();
            return db.SaveChanges();
        });
        await ov.LoadAsync();
        var outcome = await ov.MoveAsync([ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio")], ov.Database.Groups().Single(g => g.Name == "Clienti"));
        Assert.Empty(outcome.Moved);
        Assert.Null(_server.Db(db => db.Ciphers.Single(c => c.Id == legacy)).OrganizationId);
        Assert.Null(PasswordOfCipher(legacy, org.Key!));
    }

    /// <summary>
    /// (H1) Items without a key of their own get one in the background, at most 20 at a time, through the update of the item:
    /// nothing fetched, nothing logged as opened, every value as it was.
    /// </summary>
    [Fact]
    public async Task The_first_conversion_gives_every_item_its_key_at_once_without_opening_anything()
    {
        var acc = await Account("solo@esempio.it");
        const int n = 2 * ServerVault.ConvertBatch + 10;
        for (var i = 0; i < n; i++) await Keyless(acc, acc.UserKey, $"Vecchio {i}", $"pw-{i}");
        var deleted = await Keyless(acc, acc.UserKey, "Nel cestino", "pw-CESTINO");
        Assert.True((await As(acc).PutAsync($"/api/ciphers/{deleted}/delete", null)).IsSuccessStatusCode);
        var before = new ServerVault(acc);
        await before.LoadAsync();
        var shown = before.Database.Entries().ToDictionary(e => e.Title, e => (e.UserName, e.Password, e.Url, e.Notes));
        var v = new ServerVault(acc);
        await v.LoadAsync();
        var sent = _last!.Sent.Count;
        var progress = new List<(int Done, int Total)>();
        v.Converting += (d, t) => progress.Add((d, t));
        Assert.False(v.FirstConversionDone);
        Assert.Equal(n + 1, await v.ConvertKeylessAsync());
        Assert.True(v.FirstConversionDone);
        Assert.True(progress.Count >= 3);
        Assert.Equal((n + 1, n + 1), progress[^1]);
        Assert.DoesNotContain(_last.Sent.Skip(sent), s => s.Method == "GET" && s.Path.StartsWith("/api/pk/ciphers/", StringComparison.Ordinal));
        var all = _server.Db(db => db.Ciphers.ToList());
        Assert.All(all, c => Assert.True(ItemKeys.HasKey(c.Data)));
        Assert.Equal(Enumerable.Range(0, n).Select(i => $"pw-{i}").Append("pw-CESTINO").Order(), all.Select(c => ItemKeys.Password(c.Data, acc.UserKey)!).Order());
        Assert.NotNull(all.Single(c => c.Id == deleted).DeletedDate);
        Assert.Equal(0, _server.Db(db => db.Events.Count(x => x.Type == Vault.Server.Services.EventTypes.ItemFetched)));
        // Read again at the next check; nothing left to do.
        Assert.True(await v.ChangedOnServerAsync());
        await v.LoadAsync();
        Assert.Equal(0, await v.ConvertKeylessAsync());
        var again = new ServerVault(acc);
        await again.LoadAsync();
        Assert.Equal(shown, again.Database.Entries().ToDictionary(e => e.Title, e => (e.UserName, e.Password, e.Url, e.Notes)));
    }

    /// <summary>
    /// The first conversion stopped half way (a write refused) is not done: the next reading goes on from
    /// there, and only once it goes through to the end it is remembered, for this account, on this computer. What it
    /// converted is taken as it was (nothing remembered); an item that arrives without a key after it is converted at the
    /// next reading too, and keeps being shown with everything it holds before it leaves its key.
    /// </summary>
    [Fact]
    public async Task The_first_conversion_resumes_after_an_interruption_runs_once_and_later_items_stay_checked()
    {
        await OrgWithBanche();
        var items = new Dictionary<string, string>();
        var pins = new OrgKeyPins(new Dictionary<string, string>(), null, items);
        var ov = await Read("titolare@esempio.it", pins);
        var uk = ov.Account.UserKey;
        var ids = new List<Guid>();
        for (var i = 0; i < ServerVault.ConvertBatch + 5; i++) ids.Add(await Keyless(ov.Account, uk, $"Vecchio {i}", $"pw-{i}"));
        var puts = 0;
        // The fifth write refused (changed meanwhile, the network gone): the conversion stops there.
        ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (m == "PUT" && p.StartsWith("/api/ciphers/", StringComparison.Ordinal) && ++puts == 5) _server.FailNext(p);
        });
        Assert.Equal(4, await ov.ConvertKeylessAsync());
        Assert.False(ov.FirstConversionDone);
        Assert.Equal(4, ids.Count(id => ItemKeys.HasKey(DataOf(id))));
        ov = await Read("titolare@esempio.it", pins);
        Assert.False(ov.FirstConversionDone);
        Assert.Equal(ids.Count - 4, await ov.ConvertKeylessAsync());
        Assert.True(ov.FirstConversionDone);
        Assert.All(ids, id => Assert.True(ItemKeys.HasKey(DataOf(id))));
        // Remembered here: another session of this account on this computer does not do it again.
        ov = await Read("titolare@esempio.it", pins);
        Assert.True(ov.FirstConversionDone);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var old = ov.Database.Entries().Single(x => x.Title == "Vecchio 0");
        Assert.Empty(ov.LeavingToCheck([old], clienti));
        // Arrived without a key afterwards (an app that does not keep item keys): converted at the next reading, still shown.
        var later = await Keyless(ov.Account, uk, "Arrivato dopo", "pw-DOPO");
        await ov.LoadAsync();
        Assert.Equal(1, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(later)));
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Arrivato dopo");
        clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var d = (await ov.PrepareLeavingAsync(ov.LeavingToCheck([e], clienti))).Single();
        Assert.False(d.OwnKey);
        Assert.True(d.KeyGivenHere);
        Assert.Equal(["UserName", "Password", "URL"], d.Fields);
        Assert.Equal(["PIN"], d.CustomFields);
        // Another computer (nothing remembered there): its first conversion has nothing left to do.
        var fresh = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Equal(0, await fresh.ConvertKeylessAsync());
        Assert.True(fresh.FirstConversionDone);
    }

    /// <summary>
    /// Organization items: ordinary ones and reserved ones already opened here get their key within the key they have (the
    /// organization key, the reserved key: a reserved item stays reserved); a reserved one not opened is never fetched for this
    /// and keeps waiting; one this user cannot change is left to whoever can. Every item opens with the same content.
    /// </summary>
    [Fact]
    public async Task The_conversion_covers_organization_items_within_their_key()
    {
        var (_, _, org, banche, clienti) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        org = ov.Account.Orgs.Values.Single();
        var ordinary = await Keyless(ov.Account, org.Key!, "Vecchio cliente", "pw-CLIENTE", org.Id, clienti);
        var opened = await Keyless(ov.Account, org.ReservedKey!, "Vecchia banca aperta", "pw-APERTA", org.Id, banche);
        var closed = await Keyless(ov.Account, org.ReservedKey!, "Vecchia banca chiusa", "pw-CHIUSA", org.Id, banche);
        var readOnly = await Keyless(ov.Account, org.Key!, "Solo lettura", "pw-LETTURA", org.Id, clienti);
        // One this user may not change (as the server says): left alone.
        ov = await Read("titolare@esempio.it", pins, OnSync(j =>
        {
            foreach (var c in j["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]!.ToString() == readOnly.ToString())) c["edit"] = false;
        }));
        await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == "Vecchia banca aperta"));
        var fetched = _server.Db(db => db.Events.Count(x => x.Type == Vault.Server.Services.EventTypes.ItemFetched));
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        Assert.Equal(fetched, _server.Db(db => db.Events.Count(x => x.Type == Vault.Server.Services.EventTypes.ItemFetched)));
        Assert.True(ItemKeys.HasKey(DataOf(ordinary)) && ItemKeys.HasKey(DataOf(opened)));
        Assert.False(ItemKeys.HasKey(DataOf(closed)));
        Assert.False(ItemKeys.HasKey(DataOf(readOnly)));
        Assert.True(ov.FirstConversionDone);
        Assert.Equal("pw-CLIENTE", PasswordOfCipher(ordinary, org.Key!));
        Assert.Equal("pw-APERTA", PasswordOfCipher(opened, org.ReservedKey!));
        Assert.Null(PasswordOfCipher(opened, org.Key!));
        Assert.Equal("pw-CHIUSA", PasswordOfCipher(closed, org.ReservedKey!));
        // Opened later: converted at the next reading, still reserved.
        ov = await Read("titolare@esempio.it", pins);
        await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == "Vecchia banca chiusa"));
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(readOnly)));
        Assert.Equal("pw-CHIUSA", PasswordOfCipher(closed, org.ReservedKey!));
        Assert.Null(PasswordOfCipher(closed, org.Key!));
        Assert.Equal("R", KeyOf("Vecchia banca chiusa", org));
    }

    /// <summary>
    /// (H1) Two reserved items without a key of their own, opened once and so given a key of their own: from then on the
    /// server can no longer put the login of one into the other (the item does not open), nothing of it is unsealed.
    /// </summary>
    [Fact]
    public async Task Once_given_a_key_an_old_item_can_no_longer_hold_values_of_another()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        var banche = ov.Account.Orgs.Values.Single().CollectionNames.Single(c => c.Value == "Banche").Key;
        var legacy = await Keyless(ov.Account, org.ReservedKey!, "Vecchio fornitore", "pw-VECCHIO", org.Id, f);
        var legacyBank = await Keyless(ov.Account, org.ReservedKey!, "Vecchia banca", "pw-VECCHIA-BANCA", org.Id, banche);
        ov = await Read("titolare@esempio.it", pins);
        // Opened here: given a key of its own by the conversion after the reading.
        foreach (var t in new[] { "Vecchio fornitore", "Vecchia banca" }) await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == t));
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        var bankNow = JsonNode.Parse(DataOf(legacyBank))!.AsObject();
        Assert.True(ItemKeys.HasKey(bankNow.ToJsonString()));
        ov = await Read("titolare@esempio.it", pins, (m, p, j) =>
        {
            if (m != "GET" || p != $"/api/pk/ciphers/{legacy}") return false;
            Graft(j, bankNow);
            return true;
        });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.Null(PasswordOfCipher(legacy, org.Key!));
        Assert.Equal("pw-VECCHIO", PasswordOfCipher(legacy, org.ReservedKey!));
        Assert.Contains("Vecchio fornitore", ov.NotUnsealedChanged);
    }

    /// <summary>Every count of items opened, as after an hour.</summary>
    private void ClearViews()
    {
        ClearDecisionViews();
        var audit = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Vault.Server.Services.Audit>(_server.Services);
        ((System.Collections.IDictionary)typeof(Vault.Server.Services.Audit).GetField("_views", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(audit)!).Clear();
    }

    private void ClearDecisionViews()
    {
        var audit = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Vault.Server.Services.Audit>(_server.Services);
        ((System.Collections.IDictionary)typeof(Vault.Server.Services.Audit).GetField("_decisionViews", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(audit)!).Clear();
    }

    /// <summary>
    /// (CR1, round 20) Making ordinary a collection of 8 reserved items (more than the server's limit of items opened in a
    /// minute, 5 in the tests): each item is fetched once, as fetched to decide (counted apart), never refused half way and
    /// never said changed; every item leaves the reserved key.
    /// </summary>
    [Fact]
    public async Task A_decision_on_many_items_fetches_each_once_and_is_never_stopped_by_the_limit_of_items_opened()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        for (var i = 2; i <= 8; i++) ov.Database.Groups().Single(g => g.Name == "Fornitori").AddEntry($"Fornitore {i}", "u", $"pw-{i}", "", "");
        ov.Database.Save();
        ov = await Read("titolare@esempio.it", pins);
        var before = _last!.Sent.Count;
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        Assert.Equal(8, leaving.Count);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.Empty(ov.NotUnsealedChanged);
        Assert.Equal(8, _last.Sent.Skip(before).Count(s => s.Method == "GET" && s.Path.StartsWith("/api/pk/ciphers/", StringComparison.Ordinal)));
        Assert.All(leaving, i => Assert.Equal("K", KeyOf(i.Title, org)));
    }

    /// <summary>
    /// (CR1, round 20) 13 reserved items, one more than the limit of items fetched to decide in a minute (12 in the tests): the
    /// decision stops before anything is written (TooManyOpensException, the list of collections untouched, nothing said
    /// changed). Tried again once the limit allows it, only the item missing is fetched, and the decision goes through.
    /// </summary>
    [Fact]
    public async Task Too_many_items_opened_stops_a_decision_before_anything_is_written_and_it_resumes()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        // More than the limit of every item opened (5 in the tests) and the allowance of decisions over it (12) together.
        for (var i = 2; i <= 18; i++) ov.Database.Groups().Single(g => g.Name == "Fornitori").AddEntry($"Fornitore {i}", "u", $"pw-{i}", "", "");
        ov.Database.Save();
        ov = await Read("titolare@esempio.it", pins);
        var version = OnServer().Version;
        var start = _last!.Sent.Count;
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await Assert.ThrowsAsync<TooManyOpensException>(() => ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList()));
        Assert.Equal(version, OnServer().Version);
        Assert.Empty(ov.NotUnsealedChanged);
        Assert.All(leaving, i => Assert.Equal("R", KeyOf(i.Title, org)));
        var first = _last!.Sent.Skip(start).Where(s => s.Method == "GET" && s.Path.StartsWith("/api/pk/ciphers/", StringComparison.Ordinal)).Select(s => s.Path).ToList();
        ClearDecisionViews();
        var before = _last!.Sent.Count;
        leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        // Only the ones not fetched before (the last one tried then was refused): each item fetched once in all.
        var second = _last.Sent.Skip(before).Where(s => s.Method == "GET" && s.Path.StartsWith("/api/pk/ciphers/", StringComparison.Ordinal)).Select(s => s.Path).ToList();
        Assert.Equal(18, first.Count - 1 + second.Count);
        Assert.Equal(18, first.Concat(second).Distinct().Count());
        Assert.Empty(ov.NotUnsealedChanged);
        Assert.All(leaving, i => Assert.Equal("K", KeyOf(i.Title, org)));
    }

    /// <summary>A decision on Fornitori made ordinary, stopped once the list is written (the server's flag refused): "Completa" left to do.</summary>
    private async Task<(OrgInfo Org, Guid Fornitori, ServerVault Owner, OrgKeyPins Pins)> DecisionHalfWay()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        _server.FailNext($"/api/organizations/{org.Id}/collections/{f}");
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, f, false, ov.ItemsLeavingReserved(org.Id, f).Select(i => i.Id).ToList()));
        await ov.LoadAsync();
        Assert.Equal("R", KeyOf("Fornitore A", org));
        Assert.True(ov.KindsToComplete(org.Id).ContainsKey(f));
        return (org, f, ov, pins);
    }

    /// <summary>
    /// (CR2, round 20) After the decision, Fornitore A is changed (its password, by the person): the same item, holding
    /// something else. "Completa" takes it out of the decision, said once, instead of failing at every try: it stays reserved,
    /// waiting for a decision of its own, and nothing is left to complete.
    /// </summary>
    [Fact]
    public async Task An_item_changed_after_the_decision_leaves_the_decision_instead_of_blocking_Completa()
    {
        var (org, f, ov, _) = await DecisionHalfWay();
        var e = ov.Database.Entries().Single(x => x.Title == "Fornitore A");
        await ov.EnsureFullAsync(e);
        ov.Database.Entries().Single(x => x.Title == "Fornitore A").Edit(ed => ed.Password = "pw-CAMBIATA-DOPO");
        ov.Database.Save();
        Assert.Equal("R", KeyOf("Fornitore A", org));
        var items = ov.ItemsToComplete(org.Id);
        Assert.Equal(["Fornitore A"], items.Select(i => i.Title));
        await ov.CompleteKindsAsync(org.Id, items.Select(i => i.Id).ToList());
        Assert.Equal(["Fornitore A"], ov.ChangedSinceDecision);
        Assert.Equal("R", KeyOf("Fornitore A", org));
        Assert.Null(PasswordOfCipher(IdOf("Fornitore A", org), org.Key!));
        Assert.Empty(ov.KindsToComplete(org.Id));
        Assert.Empty(ov.ItemsToComplete(org.Id));
    }

    /// <summary>
    /// (CR3, round 20) A decision left to complete, and the chain of lists cannot be read now: what is kept here may be older
    /// than a decision of another administrator, so "Completa" is not offered in either direction and refused ("try again").
    /// </summary>
    [Fact]
    public async Task Completa_is_neither_offered_nor_done_while_the_chain_of_lists_cannot_be_read()
    {
        var (org, f, ov, _) = await DecisionHalfWay();
        ov.Account.Orgs.Values.Single().ManifestChainUnknown = true;
        Assert.Empty(ov.KindsToComplete(org.Id));
        Assert.Empty(ov.ItemsToComplete(org.Id));
        await Assert.ThrowsAsync<ManifestChainUnavailableException>(() => ov.CompleteKindsAsync(org.Id));
        Assert.Equal("R", KeyOf("Fornitore A", org));
        ov.Account.Orgs.Values.Single().ManifestChainUnknown = false;
        Assert.True(ov.KindsToComplete(org.Id).ContainsKey(f));
    }

    /// <summary>
    /// (CR5, round 20) The hand-over of the reserved key, with bodies and ids of every shape, by an owner and by a member: never
    /// a server error. Fifteen hand-overs to the same member at once: exactly one goes through.
    /// </summary>
    [Fact]
    public async Task The_hand_over_of_the_reserved_key_never_fails_and_goes_through_once()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        var marco = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Id;
        var marcoAcc = await Account("marco@esempio.it", register: false);
        var (pub, _) = PqCrypto.NewKeyPair();
        var good = "{\"pqKey\":\"" + PqCrypto.Seal(new byte[32], pub) + "\"}";
        var bodies = new[] { "", "null", "{}", "[]", "\"x\"", "{\"pqKey\":null}", "{\"pqKey\":1}", "{\"pqKey\":\"\"}", "{\"pqKey\":[\"a\"]}", "{{", good };
        var ids = new[] { marco.ToString(), Guid.Empty.ToString(), Guid.NewGuid().ToString() };
        var orgs = new[] { org.Id.ToString(), Guid.NewGuid().ToString() };
        foreach (var who in new[] { owner, marcoAcc })
            foreach (var o in orgs) foreach (var id in ids) foreach (var b in bodies)
            {
                var r = await As(who).PutAsync($"/api/pk/organizations/{o}/users/{id}/pq-key", new StringContent(b, Encoding.UTF8, "application/json"));
                Assert.True((int)r.StatusCode < 500, $"{o}/{id} {b}: {(int)r.StatusCode}");
            }
        _server.Db(db => { db.OrgUsers.Single(o => o.Id == marco).PqKey = null; return db.SaveChanges(); });
        var answers = await Task.WhenAll(Enumerable.Range(0, 15).Select(_ =>
            As(owner).PutAsync($"/api/pk/organizations/{org.Id}/users/{marco}/pq-key", new StringContent(good, Encoding.UTF8, "application/json"))));
        Assert.Equal(1, answers.Count(r => r.IsSuccessStatusCode));
        Assert.All(answers, r => Assert.True((int)r.StatusCode < 500));
    }

    // ================================================================== round 21: item keys remembered on this computer

    private string DataOf(Guid id) => _server.Db(db => db.Ciphers.Single(c => c.Id == id).Data);

    /// <summary>What the server keeps for an item, written in its place as a server that lies would (its key column too).</summary>
    private void SetData(Guid id, string data) => _server.Db(db =>
    {
        var c = db.Ciphers.Single(c => c.Id == id);
        c.Data = data;
        c.Key = JsonNode.Parse(data)?["key"]?.ToString() is { Length: > 0 } k ? k : null;
        c.RevisionDate = DateTime.UtcNow;
        return db.SaveChanges();
    });

    /// <summary>
    /// (F1, audit 21 and 22) Two personal items without a key of their own; the server puts the login and fields of "Home
    /// banking" into "Wi-Fi vecchio" (before the first reading, or, once both got a key of their own here, into the old copy
    /// without one). Whatever its key now and whatever this computer remembers, "Wi-Fi vecchio" never leaves without being
    /// shown, and what it shows names "Home banking" for each secret found in both; confirmed, it leaves (the person decided).
    /// The old copy without a key is opened like any item without one, marked as such, never an alarm.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AUDIT21_background_conversion_launders_graft_then_share(bool downgradeAfterKeyed)
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        // The first conversion done (nothing to convert): what arrives without a key from now on is remembered as such.
        Assert.Equal(0, await ov.ConvertKeylessAsync());
        Assert.True(ov.FirstConversionDone);
        var uk = ov.Account.UserKey;
        var wifi = await Keyless(ov.Account, uk, "Wi-Fi vecchio", "pw-WIFI");
        var bank = await Keyless(ov.Account, uk, "Home banking", "pw-PERSONALE-SEGRETA");
        var oldWifi = DataOf(wifi);
        var oldBank = DataOf(bank);
        string Grafted()
        {
            var w = JsonNode.Parse(oldWifi)!.AsObject();
            var b = JsonNode.Parse(oldBank)!.AsObject();
            w["login"] = b["login"]!.DeepClone();
            w["fields"] = b["fields"]!.DeepClone();
            return w.ToJsonString();
        }
        void SameAsBank(LeavingItem d)
        {
            Assert.Contains(new SameSecret("Password", "Home banking", false), d.Same!);
            Assert.Contains(new SameSecret("Field:PIN", "Home banking", false), d.Same!);
        }
        if (downgradeAfterKeyed)
        {
            ov = await Read("titolare@esempio.it", pins);
            Assert.Equal(2, await ov.ConvertKeylessAsync());
            Assert.True(ItemKeys.HasKey(DataOf(wifi)) && ItemKeys.HasKey(DataOf(bank)));
            SetData(wifi, Grafted());
            ov = await Read("titolare@esempio.it", pins);
            Assert.Equal(0, ov.Unreadable);
            Assert.Contains(ov.Database.Entries(), x => x.Title == "Wi-Fi vecchio");
            // This computer and another one (nothing remembered): never moved without being shown, the bank named.
            foreach (var v in new[] { ov, await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>())) })
            {
                var e1 = v.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
                var cl = v.Database.Groups().Single(g => g.Name == "Clienti");
                Assert.Empty((await v.MoveAsync([e1], cl)).Moved);
                Assert.Null(PasswordOfCipher(wifi, org.Key!));
                var d = (await v.PrepareLeavingAsync(v.LeavingToCheck([e1], cl))).Single();
                Assert.False(d.OwnKey);
                SameAsBank(d);
                v.ForgetShownLeaving([d.Id]);
            }
            return;
        }
        SetData(wifi, Grafted());
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        Assert.Equal(["Wi-Fi vecchio"], ov.LeavingToCheck([e], clienti).Select(k => k.Title));
        // Never shared without being shown first.
        var outcome = await ov.MoveAsync([e], clienti);
        Assert.Empty(outcome.Moved);
        Assert.Null(PasswordOfCipher(wifi, org.Key!));
        // Given a key of its own after the reading: still shown, with every field and the bank named.
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(wifi)));
        ov = await Read("titolare@esempio.it", pins);
        e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var kl = ov.LeavingToCheck([e], clienti);
        Assert.Equal(["Wi-Fi vecchio"], kl.Select(k => k.Title));
        outcome = await ov.MoveAsync([e], clienti);
        Assert.Empty(outcome.Moved);
        Assert.Null(PasswordOfCipher(wifi, org.Key!));
        var details = (await ov.PrepareLeavingAsync(kl)).Single();
        Assert.False(details.OwnKey);
        Assert.True(details.KeyGivenHere);
        Assert.Contains("Password", details.Fields!);
        Assert.Contains("PIN", details.CustomFields!);
        SameAsBank(details);
        // Shown and confirmed: it leaves (what the person saw).
        outcome = await ov.MoveAsync([ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio")], ov.Database.Groups().Single(g => g.Name == "Clienti"));
        Assert.Single(outcome.Moved);
        // Out of the user key now: nothing in common with a personal item any more, a later move is like any other.
        Assert.Empty(ov.LeavingToCheck([ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio")], ov.Database.Groups().Single(g => g.Name == "Banche")));
    }

    /// <summary>
    /// (F1, audit 21 and 22) Two reserved items without a key of their own, given one here; the server then gives the old copy
    /// of one without a key, with the login of the other. Opened like any item without one; with the other one opened on this
    /// computer, its password is named before the collection is made ordinary, and the decision is never taken on it without
    /// that question: nothing of the other reaches the organization key.
    /// </summary>
    [Fact]
    public async Task AUDIT21_reserved_downgrade_then_conversion_then_made_ordinary()
    {
        var (_, _, _, banche, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var f = await new ServerAdmin(ov.Account).CreateCollectionAsync(ov.Account.Orgs.Values.Single(), "Fornitori", reserved: true);
        ov = await Read("titolare@esempio.it", pins);
        var org = ov.Account.Orgs.Values.Single();
        var forn = await Keyless(ov.Account, org.ReservedKey!, "Vecchio fornitore", "pw-VECCHIO", org.Id, f);
        var bnk = await Keyless(ov.Account, org.ReservedKey!, "Vecchia banca", "pw-BANCA-RISERVATA", org.Id, banche);
        var oldF = DataOf(forn);
        var oldB = DataOf(bnk);
        ov = await Read("titolare@esempio.it", pins);
        foreach (var t in new[] { "Vecchio fornitore", "Vecchia banca" }) await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == t));
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(forn)) && ItemKeys.HasKey(DataOf(bnk)));
        var w = JsonNode.Parse(oldF)!.AsObject();
        w["login"] = JsonNode.Parse(oldB)!["login"]!.DeepClone();
        SetData(forn, w.ToJsonString());
        ov = await Read("titolare@esempio.it", pins);
        Assert.Contains(ov.Database.Entries(), x => x.Title == "Vecchio fornitore");
        await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == "Vecchia banca"));
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        Assert.Contains(leaving, i => i.Id == forn);
        var d = (await ov.PrepareLeavingAsync(leaving)).Single(x => x.Id == forn);
        Assert.Contains(new SameSecret("Password", "Vecchia banca", true), d.Same!);
        // The question not confirmed: no decision on it.
        ov.ForgetShownLeaving(leaving.Select(i => i.Id));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList()));
        Assert.Null(PasswordOfCipher(forn, org.Key!));
        Assert.Equal(w.ToJsonString(), DataOf(forn));
        Assert.Equal("pw-BANCA-RISERVATA", PasswordOfCipher(bnk, org.ReservedKey!));
        Assert.True(Reserved(ov, "Fornitori"));
    }

    /// <summary>
    /// (F2, audit 21; 0.4.1) The record of "Banca" given under the id of "Wi-Fi" too (one item key under two ids): both shown
    /// as suspect, nothing shared without a look. And the name of an item given as one of its own sealed values (its user
    /// name): shown as suspect, it never leaves its key without a look.
    /// </summary>
    [Fact]
    public async Task AUDIT21_item_key_substitution_and_reuse()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        ov.Database.Root.AddEntry("Wi-Fi", "", "wifi-pw", "", "");
        ov.Database.Root.AddEntry("Banca", "me", "pw-PERSONALE-SEGRETA", "https://p.example.com", "");
        ov.Database.Save();
        var uk = ov.Account.UserKey;
        var all = _server.Db(db => db.Ciphers.Where(x => x.OrganizationId == null).ToList());
        var wifi = all.Single(c => ItemKeys.Name(c.Data, uk) == "Wi-Fi").Id;
        var bank = all.Single(c => ItemKeys.Name(c.Data, uk) == "Banca").Id;
        var wd = DataOf(wifi);
        var bd = JsonNode.Parse(DataOf(bank))!.AsObject();
        SetData(wifi, bd.ToJsonString());
        ov = await Read("titolare@esempio.it", pins);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var both = ov.Database.Entries().Where(x => x.Title == "Banca").ToList();
        Assert.Equal(2, both.Count);
        Assert.All(both, e => Assert.Equal(SuspectReason.SharedKey, ov.Rights(e)!.Suspect));
        Assert.Equal(0, ov.Unreadable);
        Assert.Equal(2, ov.LeavingToCheck(both, clienti).Count);
        Assert.Empty((await ov.MoveAsync(both, clienti)).Moved);
        // Its name given as its user name (the same item key): shown as suspect, the others read.
        SetData(wifi, wd);
        var sw = (JsonObject)bd.DeepClone();
        sw["name"] = bd["login"]!["username"]!.DeepClone();
        SetData(bank, sw.ToJsonString());
        ov = await Read("titolare@esempio.it", pins);
        Assert.Equal(0, ov.Unreadable);
        Assert.Contains(ov.Database.Entries(), x => x.Title == "Wi-Fi");
        var me = ov.Database.Entries().Single(x => x.Title == "me");
        Assert.Equal(SuspectReason.SealedName, ov.Rights(me)!.Suspect);
        clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        Assert.Single(ov.LeavingToCheck([me], clienti));
        Assert.Empty((await ov.MoveAsync([me], clienti)).Moved);
        Assert.Null(PasswordOfCipher(wifi, org.Key!));
        Assert.Null(PasswordOfCipher(bank, org.Key!));
    }

    /// <summary>
    /// (CR2, round 21) A reserved item without a key of its own, recorded by a decision waiting to be completed: never given a
    /// key by the conversion (its fingerprint must stay what the decision recorded), and "Completa" makes it ordinary. One
    /// arrived there afterwards, not recorded, gets its key within the reserved key and stays reserved.
    /// </summary>
    [Fact]
    public async Task Items_recorded_by_a_decision_under_way_get_no_key()
    {
        var (org, f, _, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, org.ReservedKey!, "Vecchio fornitore", "pw-VECCHIO", org.Id, f);
        ov = await Read("titolare@esempio.it", pins);
        _server.FailNext($"/api/organizations/{org.Id}/collections/{f}");
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.PrepareLeavingAsync(leaving);
        await Assert.ThrowsAnyAsync<Exception>(() => ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList()));
        // One more there, not recorded by the decision: in a collection with a decision under way all the same.
        var later = await Keyless(ov.Account, org.ReservedKey!, "Arrivato dopo", "pw-DOPO", org.Id, f);
        ClearViews();
        // Another session on this computer: what was shown is gone, the decision recorded with the pins is not.
        ov = await Read("titolare@esempio.it", pins);
        foreach (var title in new[] { "Vecchio fornitore", "Arrivato dopo" }) await ov.EnsureFullAsync(ov.Database.Entries().Single(x => x.Title == title));
        Assert.Equal(1, await ov.ConvertKeylessAsync());
        Assert.False(ItemKeys.HasKey(DataOf(legacy)));
        Assert.True(ItemKeys.HasKey(DataOf(later)));
        Assert.Equal("pw-DOPO", PasswordOfCipher(later, org.ReservedKey!));
        Assert.Contains(ov.ItemsToComplete(org.Id), i => i.Id == legacy);
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id));
        Assert.Equal("pw-VECCHIO", PasswordOfCipher(legacy, org.Key!));
    }

    /// <summary>
    /// (CR3, round 21) Made ordinary, a reserved item without a key of its own gets one within the reserved key, then is sealed
    /// again with the organization key: the second write fails. The other items go on (said by title), the item is still the
    /// one the decision recorded (same content, the key given here), and "Completa" makes it ordinary.
    /// </summary>
    [Fact]
    public async Task An_item_whose_second_write_fails_stays_in_its_decision_and_the_others_go_on()
    {
        var (org, f, i1, _, _, pins) = await WithFornitoreA();
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, org.ReservedKey!, "Vecchio fornitore", "pw-VECCHIO", org.Id, f);
        var path = $"/api/ciphers/{legacy}";
        var puts = 0;
        ov = await Read("titolare@esempio.it", pins, before: (m, p, _) =>
        {
            if (m == "PUT" && p == path && ++puts == 2) _server.FailNext(path);
        });
        var leaving = ov.ItemsLeavingReserved(org.Id, f);
        await ov.PrepareLeavingAsync(leaving);
        await ov.SetCollectionReservedAsync(org.Id, f, false, leaving.Select(i => i.Id).ToList());
        Assert.Equal(["Vecchio fornitore"], ov.RekeyFailed);
        Assert.Equal("pw-NUOVA-SEGRETA", PasswordOfCipher(i1, org.Key!));
        Assert.True(ItemKeys.HasKey(DataOf(legacy)));
        Assert.Equal("pw-VECCHIO", PasswordOfCipher(legacy, org.ReservedKey!));
        Assert.Null(PasswordOfCipher(legacy, org.Key!));
        ov = await Read("titolare@esempio.it", pins);
        Assert.Equal(["Vecchio fornitore"], ov.ItemsToComplete(org.Id).Select(i => i.Title));
        Assert.Equal(1, await ov.CompleteKindsAsync(org.Id, [legacy]));
        Assert.Equal("pw-VECCHIO", PasswordOfCipher(legacy, org.Key!));
        Assert.Empty(ov.ChangedSinceDecision);
    }

    /// <summary>
    /// (CR5, round 21) Keys given after a reading are read again at the next check (the date read with the archive is never
    /// moved by them). Something else changed on the server first: no key given, the change read at the next check.
    /// </summary>
    [Fact]
    public async Task Keys_given_in_the_background_never_hide_a_change_made_elsewhere()
    {
        var acc = await Account("solo@esempio.it");
        for (var i = 0; i < 3; i++) await Keyless(acc, acc.UserKey, $"Vecchio {i}", $"pw-{i}");
        var v = new ServerVault(acc);
        await v.LoadAsync();
        Assert.Equal(3, await v.ConvertKeylessAsync());
        Assert.True(await v.ChangedOnServerAsync());
        // Another device changes something before the keys are given: nothing given, the change still to be read.
        await Keyless(acc, acc.UserKey, "Vecchio 3", "pw-3");
        await v.LoadAsync();
        await Task.Delay(5);
        var other = await Account("solo@esempio.it", register: false);
        var ov = new ServerVault(other);
        await ov.LoadAsync();
        ov.Database.Root.AddEntry("Nuovo altrove", "u", "p", "", "");
        ov.Database.Save();
        Assert.Equal(0, await v.ConvertKeylessAsync());
        Assert.True(await v.ChangedOnServerAsync());
    }

    /// <summary>
    /// (CR6, round 21) The question on an item leaving its key not confirmed: what was shown is forgotten, a move without asking
    /// again is refused. An item with a key of its own shown before and changed since moves like any other.
    /// </summary>
    [Fact]
    public async Task What_was_shown_is_forgotten_when_the_question_is_not_confirmed()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, ov.Account.UserKey, "Wi-Fi vecchio", "pw-WIFI");
        ov.Database.Root.AddEntry("Con chiave", "u", "pw-K", "", "");
        ov.Database.Save();
        ov = await Read("titolare@esempio.it", pins);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var keyed = ov.Database.Entries().Single(x => x.Title == "Con chiave");
        var keyedId = _server.Db(db => db.Ciphers.Where(c => c.OrganizationId == null).ToList()).Single(c => ItemKeys.Name(c.Data, ov.Account.UserKey) == "Con chiave").Id;
        var shown = await ov.PrepareLeavingAsync([.. ov.LeavingToCheck([e], clienti), (keyedId, "Con chiave")]);
        Assert.Equal(2, shown.Count);
        ov.ForgetShownLeaving(shown.Select(s => s.Id));
        Assert.Empty((await ov.MoveAsync([e], clienti)).Moved);
        Assert.Null(PasswordOfCipher(legacy, org.Key!));
        // The one with a key of its own, shown, then changed from another computer: moved all the same.
        await ov.PrepareLeavingAsync([(keyedId, "Con chiave")]);
        var other = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        other.Database.Entries().Single(x => x.Title == "Con chiave").Edit(x => x.Password = "pw-K2");
        other.Database.Save();
        await ov.LoadAsync();
        Assert.Single((await ov.MoveAsync([ov.Database.Entries().Single(x => x.Title == "Con chiave")], ov.Database.Groups().Single(g => g.Name == "Clienti"))).Moved);
        Assert.Equal("pw-K2", PasswordOfCipher(keyedId, org.Key!));
        _ = keyed;
    }

    /// <summary>
    /// (CR7, round 21) What is shown of an item without a key of its own comes from everything it holds: one-time code,
    /// passkeys, extra fields empty or linked or without a name, and anything else as "Other".
    /// </summary>
    [Fact]
    public async Task Everything_an_item_holds_is_shown_before_it_leaves()
    {
        var (_, _, _, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var uk = ov.Account.UserKey;
        string E(string v) => BwCrypto.Encrypt(v, uk);
        var cipher = new JsonObject
        {
            ["type"] = 1, ["name"] = E("Pieno"), ["notes"] = E("una nota"), ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new JsonObject
            {
                ["username"] = null, ["password"] = E("pw"), ["totp"] = E("otpauth://totp/x?secret=ABC"),
                ["fido2Credentials"] = new JsonArray(new JsonObject { ["credentialId"] = E("id"), ["keyValue"] = E("k") }),
                ["nuovo"] = E("qualcosa"),
            },
            ["fields"] = new JsonArray(
                new JsonObject { ["type"] = 0, ["name"] = E("Vuoto"), ["value"] = null, ["linkedId"] = null },
                new JsonObject { ["type"] = 3, ["name"] = E("Collegato"), ["value"] = null, ["linkedId"] = 100 },
                new JsonObject { ["type"] = 1, ["name"] = null, ["value"] = E("segreto"), ["linkedId"] = null }),
            ["altro"] = new JsonObject { ["x"] = E("nascosto") },
        };
        var r = await As(ov.Account).PostAsync("/api/ciphers", new StringContent(cipher.ToJsonString(), Encoding.UTF8, "application/json"));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Pieno");
        var d = (await ov.PrepareLeavingAsync(ov.LeavingToCheck([e], ov.Database.Groups().Single(g => g.Name == "Clienti")))).Single();
        Assert.Equal(["Password", "OTP", "Passkey", "Notes", "Other"], d.Fields);
        Assert.Equal(["Vuoto", "Collegato", ""], d.CustomFields);
        Assert.Equal(1, d.Hidden);
    }

    /// <summary>
    /// (F3, round 21) A personal item without a key of its own put into a collection by changing its folder (the editor): it
    /// leaves only after being shown, as with a move.
    /// </summary>
    [Fact]
    public async Task A_personal_item_put_into_the_organization_from_the_editor_leaves_only_after_being_shown()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, ov.Account.UserKey, "Wi-Fi vecchio", "pw-WIFI");
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        e.MoveTo(ov.Database.Groups().Single(g => g.Name == "Clienti"));
        Assert.ThrowsAny<Exception>(() => ov.Database.Save());
        Assert.Null(_server.Db(db => db.Ciphers.Single(c => c.Id == legacy)).OrganizationId);
        Assert.Null(PasswordOfCipher(legacy, org.Key!));
        ov = await Read("titolare@esempio.it", pins);
        e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        await ov.PrepareLeavingAsync(ov.LeavingToCheck([e], clienti));
        e.MoveTo(clienti);
        ov.Database.Save();
        Assert.Equal("pw-WIFI", PasswordOfCipher(legacy, org.Key!));
    }

    /// <summary>
    /// (F4, round 21) Fetched "to decide": only an owner or administrator holding the reserved key, only an item of a reserved
    /// collection. Counted first with every item opened, then against the allowance of decisions, the limit said in the log;
    /// each limit reached is reported on its own.
    /// </summary>
    [Fact]
    public async Task Fetching_to_decide_is_only_for_reserved_items_and_administrators_holding_the_reserved_key()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        await a.InviteAsync(org, ["anna@esempio.it"], 1, []);
        await Account("anna@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "anna@esempio.it").PqKey = null; return db.SaveChanges(); });
        var anna = await Account("anna@esempio.it", register: false);
        var marco = await Account("marco@esempio.it", register: false);
        var bank = IdOf("Banca esistente", org);
        var cli = IdOf("Cliente esistente", org);
        async Task<int> G(ServerAccount who, string q) => (int)(await As(who).GetAsync("/api/pk/ciphers/" + q)).StatusCode;
        Assert.Equal(403, await G(marco, bank + "?decision=1"));
        Assert.Equal(403, await G(anna, bank + "?decision=1"));
        Assert.Equal(403, await G(owner, cli + "?decision=1"));
        for (var i = 0; i < 5; i++) Assert.Equal(200, await G(owner, bank.ToString()));
        Assert.Equal(429, await G(owner, bank.ToString()));
        for (var i = 0; i < 12; i++) Assert.Equal(200, await G(owner, bank + "?decision=1"));
        Assert.Equal(429, await G(owner, bank + "?decision=1"));
        var details = _server.Db(db => db.Events.Where(e => e.Type == Vault.Server.Services.EventTypes.ItemFetched && e.Detail != null).Select(e => e.Detail!).ToList());
        Assert.Equal(12, details.Count(d => d.Contains("quota per le decisioni", StringComparison.Ordinal)));
        var alerts = _server.Db(db => db.Events.Where(e => e.Type == Vault.Server.Services.EventTypes.BulkAccessAlert).Select(e => e.Detail!).ToList());
        Assert.Equal(2, alerts.Count);
        Assert.Contains(alerts, x => x.StartsWith("limite normale", StringComparison.Ordinal));
        Assert.Contains(alerts, x => x.StartsWith("limite per le decisioni", StringComparison.Ordinal));
    }

    /// <summary>The record of the item keys opens only with the key of its account, and a damaged one is none.</summary>
    [Fact]
    public void The_record_of_item_keys_is_bound_to_its_account()
    {
        var k1 = ItemKeyRecord.KeyOf(SymmetricKey.New());
        var k2 = ItemKeyRecord.KeyOf(SymmetricKey.New());
        var r = new ItemKeyRecord { FirstDone = true };
        var b = Guid.NewGuid();
        r.WasKeyless[b] = new string('a', 32);
        var text = r.Format(k1);
        var back = ItemKeyRecord.Parse(text, k1);
        Assert.True(back.FirstDone);
        Assert.Equal(new string('a', 32), back.WasKeyless[b]);
        foreach (var bad in new[] { ItemKeyRecord.Parse(text, k2), ItemKeyRecord.Parse(text.Replace("|1|", "|0|"), k1),
                     ItemKeyRecord.Parse(text.Replace("pk-item-record-v2", "pk-item-record-v1"), k1),
                     ItemKeyRecord.Parse(text[..^2] + (text[^2] == '0' ? "1" : "0") + text[^1], k1), ItemKeyRecord.Parse("junk", k1) })
        {
            Assert.False(bad.FirstDone);
            Assert.Empty(bad.WasKeyless);
        }
    }

    // ================================================================== round 22: secrets compared before an item leaves its key

    /// <summary>
    /// (F1, audit 22) The server puts the password of "Home banking" into "Wi-Fi vecchio" after this computer saw both (both
    /// without a key of their own), consistently; "Wi-Fi vecchio" gets a key of its own here. From another computer (nothing
    /// remembered there, the item with a key of its own): never moved without being shown, and the question names "Home
    /// banking". Confirmed, it leaves: the person decided.
    /// </summary>
    [Fact]
    public async Task ROUND22_a_graft_converted_here_is_named_from_another_computer()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var uk = ov.Account.UserKey;
        var wifi = await Keyless(ov.Account, uk, "Wi-Fi vecchio", "pw-WIFI");
        var bank = await Keyless(ov.Account, uk, "Home banking", "pw-PERSONALE-SEGRETA");
        await ov.LoadAsync(convert: false);
        var w = JsonNode.Parse(DataOf(wifi))!.AsObject();
        w["login"]!["password"] = JsonNode.Parse(DataOf(bank))!["login"]!["password"]!.DeepClone();
        SetData(wifi, w.ToJsonString());
        await ov.LoadAsync(convert: false);
        Assert.Equal(2, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(wifi)));
        var other = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var e = other.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var clienti = other.Database.Groups().Single(g => g.Name == "Clienti");
        var toCheck = other.LeavingToCheck([e], clienti);
        Assert.Equal(["Wi-Fi vecchio"], toCheck.Select(x => x.Title));
        Assert.Empty((await other.MoveAsync([e], clienti)).Moved);
        Assert.Null(PasswordOfCipher(wifi, org.Key!));
        var d = (await other.PrepareLeavingAsync(toCheck)).Single();
        Assert.True(d.OwnKey);
        Assert.True(d.NeedsLook);
        Assert.Equal([new SameSecret("Password", "Home banking", false)], d.Same);
        Assert.Single((await other.MoveAsync([other.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio")], other.Database.Groups().Single(g => g.Name == "Clienti"))).Moved);
    }

    /// <summary>
    /// (F1, audit 22) Items with a key of their own: one whose password is also in another personal item is asked about by
    /// name; two with the same password going together are not (nothing stays behind); one with nothing in common moves without
    /// a question.
    /// </summary>
    [Fact]
    public async Task ROUND22_a_password_also_in_an_item_that_stays_is_named_whatever_the_key()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        ov.Database.Root.AddEntry("Posta B", "b", "pw-RIUSATA", "", "");
        ov.Database.Root.AddEntry("Home banking", "h", "pw-RIUSATA", "", "");
        ov.Database.Root.AddEntry("Da solo", "s", "pw-UNICA", "", "");
        ov.Database.Save();
        ov = await Read("titolare@esempio.it", pins);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        IReadOnlyList<Vault.Core.Model.VaultEntry> E(params string[] t) => t.Select(x => ov.Database.Entries().Single(y => y.Title == x)).ToList();
        Assert.Empty(ov.LeavingToCheck(E("Da solo"), clienti));
        var alone = await ov.PrepareLeavingAsync(ov.LeavingToCheck(E("Posta B"), clienti));
        Assert.Equal([new SameSecret("Password", "Home banking", false)], alone.Single().Same);
        var together = await ov.PrepareLeavingAsync(ov.LeavingToCheck(E("Posta B", "Home banking"), clienti));
        Assert.All(together, x => Assert.False(x.NeedsLook));
        Assert.Equal(3, (await ov.MoveAsync(E("Posta B", "Home banking", "Da solo"), clienti)).Moved.Count);
        Assert.Equal("pw-UNICA", PasswordOfCipher(_server.Db(db => db.Ciphers.ToList()).Single(c => ItemKeys.Name(c.Data, org.Key!) == "Da solo").Id, org.Key!));
    }

    /// <summary>
    /// (F2, audit 22; 0.4.1) Its name given as its password: written another way (a space in the base64, which a lenient
    /// reader takes), or in the list of a reserved collection (no secrets there to compare with). Real items are written so too
    /// (a licence key as the title): shown, marked suspect once its secrets are known, and never moved out of its key without
    /// the person looking at it.
    /// </summary>
    [Theory]
    [InlineData("space")]
    [InlineData("partial")]
    public async Task ROUND22_a_name_that_is_the_password_is_refused(string mode)
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov0 = await Read("titolare@esempio.it", pins);
        if (mode == "space") ov0.Database.Root.AddEntry("Banca", "me", "pw-SEGRETA", "https://p.example.com", "");
        else ov0.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "me", "pw-SEGRETA", "https://p.example.com", "");
        ov0.Database.Save();
        var id = mode == "space" ? _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == null).Id) : IdOf("Banca", org);
        var pw = JsonNode.Parse(DataOf(id))!["login"]!["password"]!.ToString();
        bool Lie(string m, string p, JsonObject j)
        {
            var t = (m, p) == ("GET", "/api/sync") ? j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == id.ToString())
                : (m, p) == ("GET", $"/api/pk/ciphers/{id}") ? j : null;
            if (t is null) return false;
            t["name"] = mode == "space" ? pw[..6] + " " + pw[6..] : pw;
            return true;
        }
        var ov = await Read("titolare@esempio.it", pins, Lie);
        Assert.Equal(0, ov.Unreadable);
        var e = ov.Database.Entries().Single(x => x.Title == "pw-SEGRETA");
        if (mode == "partial")
        {
            Assert.True(ov.Rights(e)!.NeedsFetch);
            await ov.EnsureFullAsync(e);
            e = ov.Database.Entries().Single(x => x.Title == "pw-SEGRETA");
        }
        Assert.Equal(SuspectReason.NameIsSecret, ov.Rights(e)!.Suspect);
        Assert.Empty((await ov.MoveAsync([e], ov.Database.Groups().Single(g => g.Name == "Clienti"))).Moved);
        Assert.Null(PasswordOfCipher(id, org.Key!));
    }

    /// <summary>
    /// (F3, audit 22; 0.4.1) Inside an item with a key of its own the server swaps the user name and the password and gives
    /// the old password as the site address too (or the password itself as the address): shown as suspect (real items have an
    /// address as their user name too), never moved out of its key without a look. A swap alone cannot be told from an item
    /// written that way.
    /// </summary>
    [Theory]
    [InlineData("swap")]
    [InlineData("password")]
    public async Task ROUND22_a_site_address_that_is_a_secret_is_refused(string mode)
    {
        await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov0 = await Read("titolare@esempio.it", pins);
        ov0.Database.Root.AddEntry("Banca", "mario.rossi", "pw-SEGRETA", "https://p.example.com", "nota");
        ov0.Database.Save();
        var id = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == null).Id);
        var ov = await Read("titolare@esempio.it", pins, OnSync(j =>
        {
            var l = j["ciphers"]!.AsArray().OfType<JsonObject>().Single(c => c["id"]!.ToString() == id.ToString())["login"]!.AsObject();
            if (mode == "swap")
            {
                var u = l["username"]!.DeepClone();
                l["username"] = l["password"]!.DeepClone();
                l["password"] = u;
            }
            ((JsonObject)l["uris"]![0]!)["uri"] = (mode == "swap" ? l["username"] : l["password"])!.DeepClone();
        }));
        Assert.Equal(0, ov.Unreadable);
        var e = ov.Database.Entries().Single(x => x.Title == "Banca");
        Assert.Equal(SuspectReason.AddressIsSecret, ov.Rights(e)!.Suspect);
        Assert.Empty((await ov.MoveAsync([e], ov.Database.Groups().Single(g => g.Name == "Clienti"))).Moved);
        Assert.DoesNotContain(_server.Db(db => db.Ciphers.ToList()), c => c.OrganizationId != null && c.Id == id);
    }

    /// <summary>
    /// (CR1, round 22) The write that gives an item its key fails: the first conversion is not done, nothing remembered;
    /// the next reading does it, with the item as it was.
    /// </summary>
    [Fact]
    public async Task ROUND22_a_key_not_written_leaves_the_first_conversion_to_the_next_reading()
    {
        var acc = await Account("solo@esempio.it");
        var legacy = await Keyless(acc, acc.UserKey, "Vecchio", "pw-V");
        var items = new Dictionary<string, string>();
        var pins = new OrgKeyPins(new Dictionary<string, string>(), null, items);
        var v = await Read("solo@esempio.it", pins);
        _server.FailNext($"/api/ciphers/{legacy}");
        Assert.Equal(0, await v.ConvertKeylessAsync());
        Assert.False(ItemKeys.HasKey(DataOf(legacy)));
        Assert.False(v.FirstConversionDone);
        v = await Read("solo@esempio.it", pins);
        Assert.False(v.FirstConversionDone);
        Assert.Equal(1, await v.ConvertKeylessAsync());
        Assert.True(v.FirstConversionDone);
        Assert.Equal("pw-V", ItemKeys.Password(DataOf(legacy), acc.UserKey));
        v = await Read("solo@esempio.it", pins);
        Assert.True(v.FirstConversionDone);
    }

    /// <summary>
    /// (CR2, round 22) A Bitwarden app saves an item that had a key of its own without it (as apps do that do not keep item
    /// keys): opened, marked as without a key of its own, no alarm; before it leaves it is shown with every field. And the
    /// server tells the Bitwarden apps to keep item keys.
    /// </summary>
    [Fact]
    public async Task ROUND22_an_item_saved_without_its_key_by_another_app_is_opened_and_shown_before_leaving()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        ov.Database.Root.AddEntry("Posta", "p", "pw-POSTA", "https://posta.example.com", "");
        ov.Database.Save();
        ov = await Read("titolare@esempio.it", pins);
        var uk = ov.Account.UserKey;
        var id = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == null).Id);
        Assert.True(ItemKeys.HasKey(DataOf(id)));
        string E(string v) => BwCrypto.Encrypt(v, uk);
        SetData(id, new JsonObject
        {
            ["type"] = 1, ["name"] = E("Posta"), ["notes"] = null, ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new JsonObject { ["username"] = E("p"), ["password"] = E("pw-POSTA-2"), ["uris"] = new JsonArray(new JsonObject { ["uri"] = E("https://posta.example.com"), ["match"] = null }) },
        }.ToJsonString());
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Posta");
        Assert.Equal("pw-POSTA-2", e.Password);
        Assert.Equal(0, ov.Unreadable);
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        var d = (await ov.PrepareLeavingAsync(ov.LeavingToCheck([e], clienti))).Single();
        Assert.False(d.OwnKey);
        Assert.Equal(["UserName", "Password", "URL"], d.Fields);
        Assert.Single((await ov.MoveAsync([e], clienti)).Moved);
        Assert.Equal("pw-POSTA-2", PasswordOfCipher(id, org.Key!));
        var config = JsonNode.Parse(await (await _server.CreateClient().GetAsync("/api/config")).Content.ReadAsStringAsync())!;
        Assert.True((bool)config["featureStates"]!["cipher-key-encryption"]!);
        Assert.True((bool)config["featureStates"]!["enableCipherKeyEncryption"]!);
    }

    /// <summary>
    /// (CR3, round 22) Another device changes an item while a key is given to it in the background: the write is refused, and
    /// the date of the server is left as read, so the change is read at the next check.
    /// </summary>
    [Fact]
    public async Task ROUND22_a_refused_key_never_hides_a_change_made_elsewhere()
    {
        var acc = await Account("solo@esempio.it");
        var legacy = await Keyless(acc, acc.UserKey, "Vecchio", "pw-V");
        var userId = acc.UserId;
        var v = await Read("solo@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), before: (m, p, _) =>
        {
            if (m != "PUT" || p != $"/api/ciphers/{legacy}") return;
            // Changed meanwhile on another device: the item and the account have a newer date.
            _server.Db(db =>
            {
                db.Ciphers.Single(c => c.Id == legacy).RevisionDate = DateTime.UtcNow.AddSeconds(5);
                db.Users.Single(u => u.Id == userId).AccountRevisionDate = DateTime.UtcNow.AddSeconds(5);
                return db.SaveChanges();
            });
        });
        Assert.False(await v.ChangedOnServerAsync());
        Assert.Equal(0, await v.ConvertKeylessAsync());
        Assert.False(ItemKeys.HasKey(DataOf(legacy)));
        Assert.True(await v.ChangedOnServerAsync());
    }

    /// <summary>
    /// (CR4, round 22) An item without a key of its own changed here gets one with the change: remembered as given here, so it
    /// is still shown with every field before it leaves its key.
    /// </summary>
    [Fact]
    public async Task ROUND22_a_key_given_with_a_change_is_remembered()
    {
        await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var legacy = await Keyless(ov.Account, ov.Account.UserKey, "Wi-Fi vecchio", "pw-WIFI");
        ov = await Read("titolare@esempio.it", pins);
        ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio").Edit(x => x.Notes = "una nota");
        ov.Database.Save();
        Assert.True(ItemKeys.HasKey(DataOf(legacy)));
        ov = await Read("titolare@esempio.it", pins);
        var e = ov.Database.Entries().Single(x => x.Title == "Wi-Fi vecchio");
        var d = (await ov.PrepareLeavingAsync(ov.LeavingToCheck([e], ov.Database.Groups().Single(g => g.Name == "Clienti")))).Single();
        Assert.True(d.KeyGivenHere);
        Assert.Contains("Notes", d.Fields!);
    }

    /// <summary>
    /// (CR8, round 22) Opened from the copy on this computer: the record kept here is wired before the archive is built, so
    /// the first conversion done is known there too.
    /// </summary>
    [Fact]
    public async Task ROUND22_the_copy_on_the_computer_is_built_with_the_record()
    {
        var acc = await Account("solo@esempio.it");
        _server.Db(db => { db.Options.Add(new ServerOption { Name = "offline-users", Value = acc.UserId.ToString() }); return db.SaveChanges(); });
        await Keyless(acc, acc.UserKey, "Posta", "pw-POSTA");
        var pins = new OrgKeyPins(new Dictionary<string, string>(), null, new Dictionary<string, string>());
        var v = await Read("solo@esempio.it", pins);
        Assert.Equal(1, await v.ConvertKeylessAsync());
        string? copy = null;
        var plain = new ServerVault(await Account("solo@esempio.it", register: false)) { OfflineCopyChanged = t => copy = t };
        await plain.Account.ReadSettingsAsync();
        await plain.LoadAsync();
        Assert.NotNull(copy);
        var off = await ServerVault.OpenOfflineAsync(copy!, Url, "solo@esempio.it", Pw, "device-solo@esempio.it", "Test", handler: _server.Server.CreateHandler(),
            configure: a =>
            {
                a.ReadItemRecord = () => pins.ItemRecord(Url, "solo@esempio.it");
                a.WriteItemRecord = r => pins.KeepItemRecord(Url, "solo@esempio.it", r);
            });
        Assert.True(off.FirstConversionDone);
        Assert.Equal("pw-POSTA", off.Database.Entries().Single(x => x.Title == "Posta").Password);
        var bare = await ServerVault.OpenOfflineAsync(copy!, Url, "solo@esempio.it", Pw, "device-solo@esempio.it", "Test", handler: _server.Server.CreateHandler());
        Assert.False(bare.FirstConversionDone);
    }

    // ================================================================== 0.4.1: items that look odd are shown, never hidden

    /// <summary>An item posted as another app (or an older Passwordkept) writes it, as given.</summary>
    private async Task<Guid> Posted(ServerAccount a, JsonObject cipher)
    {
        var r = await As(a).PostAsync("/api/ciphers", new StringContent(cipher.ToJsonString(), Encoding.UTF8, "application/json"));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        return Guid.Parse(JsonNode.Parse(await r.Content.ReadAsStringAsync())!["id"]!.ToString());
    }

    /// <summary>A copy as the Bitwarden apps make it ("Clona"): the same item key and the same sealed values, under a new id.</summary>
    private async Task<Guid> BitwardenClone(ServerAccount a, Guid id)
    {
        var copy = JsonNode.Parse(DataOf(id))!.AsObject();
        Assert.True(copy["key"]?.ToString() is { Length: > 0 });
        copy.Remove("id");
        return await Posted(a, copy);
    }

    /// <summary>
    /// Items as real archives hold them (imported from KeePass or 1Password by an older Passwordkept, without a key of their
    /// own): the title is also the notes, the title is the licence key kept as the password, the address is the user name
    /// ("192.168.0.1"); and two items with one item key, as a copy made in Bitwarden. Every one is shown after a reading and
    /// after the one-time conversion, nothing counted as unreadable; the ones that look odd are marked with why, and none of
    /// them leaves its key without the person looking at it first.
    /// </summary>
    [Fact]
    public async Task Genuine_items_that_look_odd_are_shown_and_never_leave_their_key_without_a_look()
    {
        var (_, _, org, _, _) = await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        var acc = ov.Account;
        string E(string v) => BwCrypto.Encrypt(v, acc.UserKey);
        JsonObject Login(string title, string user, string password, string? uri = null, string? notes = null) => new()
        {
            ["type"] = 1, ["name"] = E(title), ["notes"] = notes is null ? null : E(notes), ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new JsonObject
            {
                ["username"] = user.Length > 0 ? E(user) : null, ["password"] = E(password),
                ["uris"] = uri is null ? null : new JsonArray(new JsonObject { ["uri"] = E(uri), ["match"] = null }),
            },
        };
        var router = await Posted(acc, Login("Router ufficio", "admin", "pw-router", "https://192.168.1.1", notes: "Router ufficio"));
        var licence = await Posted(acc, Login("ABCD-EFGH-1234-5678", "", "ABCD-EFGH-1234-5678", notes: "Licenza Office 2019"));
        var sw = await Posted(acc, Login("Switch piano terra", "192.168.0.1", "pw-switch", "192.168.0.1"));
        ov.Database.Root.AddEntry("Posta", "p", "pw-POSTA", "https://posta.example.com", "");
        ov.Database.Save();
        var posta = _server.Db(db => db.Ciphers.ToList()).Single(c => ItemKeys.Name(c.Data, acc.UserKey) == "Posta").Id;
        var clone = await BitwardenClone(acc, posta);

        string? Why(ServerVault v, string title) => v.Rights(v.Database.Entries().Single(x => x.Title == title))!.Suspect;
        void Shown(ServerVault v)
        {
            Assert.Equal(0, v.Unreadable);
            Assert.Empty(v.UnreadableItems);
            Assert.Null(Why(v, "Router ufficio"));
            Assert.Equal(SuspectReason.NameIsSecret, Why(v, "ABCD-EFGH-1234-5678"));
            Assert.Equal(SuspectReason.AddressIsSecret, Why(v, "Switch piano terra"));
            var copies = v.Database.Entries().Where(x => x.Title == "Posta").ToList();
            Assert.Equal(2, copies.Count);
            Assert.All(copies, e => Assert.Equal(SuspectReason.SharedKey, v.Rights(e)!.Suspect));
        }
        ov = await Read("titolare@esempio.it", pins);
        Shown(ov);
        // The one-time conversion gives the three without a key one: still all shown, the same reasons.
        Assert.Equal(3, await ov.ConvertKeylessAsync());
        Assert.True(ItemKeys.HasKey(DataOf(licence)) && ItemKeys.HasKey(DataOf(sw)) && ItemKeys.HasKey(DataOf(router)));
        ov = await Read("titolare@esempio.it", pins);
        Shown(ov);

        // Never into the organization without a look, whatever their key now.
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        List<Vault.Core.Model.VaultEntry> odd = [.. ov.Database.Entries().Where(x => x.Title is "ABCD-EFGH-1234-5678" or "Switch piano terra"), ov.Database.Entries().First(x => x.Title == "Posta")];
        Assert.Equal(3, ov.LeavingToCheck(odd, clienti).Count);
        Assert.Empty((await ov.MoveAsync(odd, clienti)).Moved);
        Assert.DoesNotContain(_server.Db(db => db.Ciphers.ToList()), c => c.OrganizationId != null && (c.Id == licence || c.Id == sw || c.Id == posta || c.Id == clone));
        // Looked at: each is asked about with why, then moves.
        var details = await ov.PrepareLeavingAsync(ov.LeavingToCheck(odd, clienti));
        Assert.All(details, d => Assert.True(d.NeedsLook && d.Suspect is not null && d.Fields is not null));
        Assert.Equal(3, (await ov.MoveAsync(odd, clienti)).Moved.Count);
        Assert.Equal("ABCD-EFGH-1234-5678", PasswordOfCipher(licence, org.Key!));
        // The copy that moved got a key of its own first: the one that stays personal does not open with what reached the organization.
        var moved = _server.Db(db => db.Ciphers.ToList()).Single(c => c.OrganizationId != null && (c.Id == posta || c.Id == clone));
        var stayed = moved.Id == posta ? clone : posta;
        Assert.Equal("pw-POSTA", PasswordOfCipher(moved.Id, org.Key!));
        Assert.Null(PasswordOfCipher(stayed, org.Key!));
        Assert.Equal("pw-POSTA", PasswordOfCipher(stayed, acc.UserKey));
        Assert.NotEqual(ItemKeys.ValuesKey(DataOf(stayed), acc.UserKey)!.Bytes, ItemKeys.ValuesKey(moved.Data, org.Key!)!.Bytes);
    }

    /// <summary>
    /// Two items with one item key (a copy made in Bitwarden): the one changed here gets a key of its own with the change,
    /// and from the next reading neither looks odd any more.
    /// </summary>
    [Fact]
    public async Task A_copy_with_the_key_of_another_gets_its_own_when_changed()
    {
        await OrgWithBanche();
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var ov = await Read("titolare@esempio.it", pins);
        ov.Database.Root.AddEntry("Posta", "p", "pw-POSTA", "https://posta.example.com", "");
        ov.Database.Save();
        var uk = ov.Account.UserKey;
        var posta = _server.Db(db => db.Ciphers.ToList()).Single(c => ItemKeys.Name(c.Data, uk) == "Posta").Id;
        var clone = await BitwardenClone(ov.Account, posta);
        ov = await Read("titolare@esempio.it", pins);
        var one = ov.Database.Entries().First(x => x.Title == "Posta");
        Assert.Equal(SuspectReason.SharedKey, ov.Rights(one)!.Suspect);
        one.Edit(x => x.Notes = "copia");
        ov.Database.Save();
        Assert.NotEqual(ItemKeys.ValuesKey(DataOf(posta), uk)!.Bytes, ItemKeys.ValuesKey(DataOf(clone), uk)!.Bytes);
        ov = await Read("titolare@esempio.it", pins);
        var both = ov.Database.Entries().Where(x => x.Title == "Posta").ToList();
        Assert.Equal(2, both.Count);
        Assert.All(both, e => Assert.Null(ov.Rights(e)!.Suspect));
        Assert.Contains(both, e => e.Notes == "copia");
    }

    /// <summary>
    /// An item that truly does not open (sealed with a key this account does not have) is the only one left out: listed with
    /// its id and why, the rest read; said once in the error log, without any title.
    /// </summary>
    [Fact]
    public async Task Items_that_do_not_open_are_listed_with_why_and_logged_once()
    {
        var acc = await Account("solo@esempio.it");
        var stranger = SymmetricKey.New();
        var lost = await Posted(acc, new JsonObject
        {
            ["type"] = 1, ["name"] = BwCrypto.Encrypt("Di qualcun altro", stranger), ["favorite"] = false, ["reprompt"] = 0,
            ["login"] = new JsonObject { ["password"] = BwCrypto.Encrypt("pw-altrui", stranger) },
        });
        await Keyless(acc, acc.UserKey, "Posta", "pw-POSTA");
        var log = new List<string>();
        var v = new ServerVault(acc) { ErrorLogged = e => log.Add(e.Message) };
        await v.LoadAsync();
        await v.LoadAsync();
        Assert.Equal([new UnreadableItem(lost, UnreadableReason.CannotOpen)], v.UnreadableItems);
        Assert.Equal(1, v.Unreadable);
        Assert.Single(v.Database.Entries(), e => e.Title == "Posta");
        Assert.Equal([$"Item {lost} not opened (CannotOpen)"], log);
    }
}
