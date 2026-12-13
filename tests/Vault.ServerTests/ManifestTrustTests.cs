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
            var name = JsonNode.Parse(c.Data)!["name"]!.ToString();
            if (Try(name, org.ReservedKey!) == title) return "R";
            if (Try(name, org.Key!) == title) return "K";
        }
        return null;
    }

    private (string? Manifest, long Version) OnServer() => _server.Db(db => db.Organizations.Select(o => new { o.Manifest, o.ManifestVersion }).ToList()
        .Select(o => (o.Manifest, o.ManifestVersion)).Single());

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
    /// under the number 3: her next change of something else (a new collection) is written as list 4 over list 2, Clienti
    /// ordinary in it by its old decision. Every computer that saw list 3 keeps Clienti reserved (the decision it knows is
    /// newer than the one list 4 carries for Clienti) and a new item there gets the reserved key; the owner's next change
    /// writes it back. A later explicit decision of Anna's on Clienti is taken. A computer that never saw list 3 takes list
    /// 4 as it is: the limit of a first use.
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
        Assert.False(Reserved(av, "Clienti"));
        var fornitori = await new ServerAdmin(av.Account).CreateCollectionAsync(av.Account.Orgs.Values.Single(), "Fornitori", reserved: false);
        Assert.Equal(4, OnServer().Version);
        var mv = await Read("marco@esempio.it", marcoPins);
        Assert.True(Reserved(mv, "Clienti"));
        Assert.True(mv.Account.Orgs.Values.Single().Manifest!.IsOrdinary(fornitori, "Fornitori"));   // the rest of list 4 is taken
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
            // Another administrator's list goes in first.
            _server.Db(db => { db.Organizations.Single().ManifestVersion++; return db.SaveChanges(); });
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
            new StringContent($"{{\"expectedVersion\":{version},\"version\":{version + 1 + i},\"manifest\":\"{sealedValue}\"}}", Encoding.UTF8, "application/json"))));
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
    /// The pins of earlier versions (the kinds remembered as tags, numbers, collections; a "?" of an accepted organization;
    /// junk in the list's parts): the keys are read as before, nothing of the kinds is, a junk list is no list, never an
    /// exception. A "?" pin is refused like changed keys (there is no acceptance any more).
    /// </summary>
    [Theory]
    [InlineData("{K}|{R}|{C}|||||3||{C}:4:o|{C}")]
    [InlineData("{K}|{R}|{C}")]
    [InlineData("{K}|{R}|||||||||7|bm90IGEgbGlzdA==")]
    [InlineData("{K}|{R}|||||||||x|%%%")]
    [InlineData("{K}|{R}|||||||||99999999999999999|")]
    [InlineData("?|{K}|{R}")]
    public async Task Pins_of_earlier_versions_keep_their_keys_and_nothing_of_the_kinds(string shape)
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await Read("marco@esempio.it", pins);
        var id = store.Keys.Single();
        var parts = store[id].Split('|');
        store[id] = shape.Replace("{K}", parts[0]).Replace("{R}", parts[1]).Replace("{C}", d.ToString());
        var refusals = new List<KeysRefusal>();
        var acc = await Account("marco@esempio.it", register: false);
        var v = new ServerVault(acc) { KeyCheck = Check(pins, refusals) };
        if (shape.StartsWith('?'))
        {
            await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => v.LoadAsync());
            Assert.Equal(KeysChange.OrgKey, refusals.Single().Kind);
            return;
        }
        await v.LoadAsync();
        Assert.Empty(refusals);
        Assert.False(Reserved(v, "Clienti"));
        Assert.True(Reserved(v, "Banche"));
        Assert.Equal(2, store[id].Split('|')[10] is var n && n.Length > 0 ? long.Parse(n) : 0);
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
        // The id and the tag of earlier versions are no longer taken: the server chooses the id.
        var chosen = Guid.NewGuid();
        var made = await http.PostAsync($"/api/organizations/{org.Id}/collections", new StringContent($"{{\"name\":\"{name}\",\"id\":\"{chosen}\",\"kindTag\":\"v2.1.x\"}}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, made.StatusCode);
        Assert.NotEqual(chosen.ToString(), JsonNode.Parse(await made.Content.ReadAsStringAsync())!["id"]!.ToString());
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
}
