using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;

namespace Vault.ServerTests;
/// <summary>
/// Round 14: an organization accepted after a check is bound to the keys compared; the organization pinned here hidden
/// while others are listed is refused; two decisions on a kind at once are never both kept, and a number made up by
/// someone else never blocks an administrator; items are sealed again only after the decision is taken, and leave the
/// reserved key only when the collection is ordinary as read; a pin of 0.3.44 or 0.3.45 keeps its reserved collections;
/// what is tagged in the background is pinned on organizations read whole; odd names read as the Bitwarden apps show them.
/// Each test must fail without its fix.
/// </summary>
public sealed class Round14TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    private const string Mac = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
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

    private string? TagOf(Guid col) => _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag);
    private CollectionKind.Tag? Kind(OrgInfo org, Guid c, string name) => CollectionKind.Read(org.ReservedKey!, org.Id, c, name, TagOf(c));
    private void SetTag(Guid c, string? t) => _server.Db(db => { db.Collections.Single(x => x.Id == c).KindTag = t; return db.SaveChanges(); });
    private static string Part(string pin, int i) => pin.Split('|') is var p && p.Length > i ? p[i] : "";
    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    private Guid ItemId(string title, OrgInfo org) =>
        _server.Db(db => db.Ciphers.ToList()).Single(c => c.OrganizationId == org.Id
            && (Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.ReservedKey!) == title || Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.Key!) == title)).Id;

    private string? PasswordWith(Guid item, SymmetricKey k) =>
        Try(JsonNode.Parse(_server.Db(db => db.Ciphers.Single(c => c.Id == item)).Data)!["login"]!["password"]!.ToString(), k);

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

    private async Task<ServerVault> Read(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie = null)
    {
        var acc = await Account(email, register: false, lie: lie);
        acc.MadeHere = pins.PinMadeHere;
        acc.PinnedOrganizations = () => pins.PinnedOrganizations(Url, email);
        var v = new ServerVault(acc) { KeyCheck = Check(pins) };
        await v.LoadAsync(); await v.Retagging;
        return v;
    }

    private HttpClient As(ServerAccount a)
    {
        var access = (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(a.Api)!;
        var http = _server.CreateClient();
        http.DefaultRequestHeaders.Authorization = new("Bearer", access);
        return http;
    }

    // ================================================================== F1: an accepted organization is bound to the keys compared

    /// <summary>Keys of the server's own (K', R') for <paramref name="org"/>, sealed for Marco, with two collections tagged with them.</summary>
    private static (Func<string, string, JsonObject, bool> Lie, SymmetricKey K, SymmetricKey R) OwnKeys(Guid org, byte[] marcoPub)
    {
        var kS = new byte[64]; System.Security.Cryptography.RandomNumberGenerator.Fill(kS);
        var rS = new byte[64]; System.Security.Cryptography.RandomNumberGenerator.Fill(rS);
        var k2 = new SymmetricKey(kS); var r2 = new SymmetricKey(rS);
        var lie = OnSync(json =>
        {
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>())
            {
                o["id"] = org.ToString(); o["pqKey"] = PqCrypto.Seal([.. kS, .. rS], marcoPub); o.Remove("key");
                o.Remove("pkRecoveryPublicKey"); o.Remove("pkRecoveryPublicKeyCheck"); o.Remove("pkRecoveryKey");
            }
            var cols = json["collections"]!.AsArray();
            var tmpl = (JsonObject)cols.OfType<JsonObject>().First().DeepClone();
            cols.Clear();
            JsonObject Col(Guid id, string name, bool reserved)
            {
                var c = (JsonObject)tmpl.DeepClone();
                c["id"] = id.ToString(); c["organizationId"] = org.ToString(); c["name"] = BwCrypto.Encrypt(name, k2);
                c["reserved"] = reserved; c["kindTag"] = CollectionKind.Make(r2, org, id, name, reserved, 1);
                return c;
            }
            cols.Add(Col(Guid.NewGuid(), "Banche", true)); cols.Add(Col(Guid.NewGuid(), "Clienti", false));
            json["ciphers"] = new JsonArray();
        });
        return (lie, k2, r2);
    }

    /// <summary>
    /// R14-A: the server relists the real organization under a new id (its fingerprints are the ones the owner sees), the
    /// member accepts after comparing them, and at the next reading the server gives keys of its own for that id: refused
    /// again, never pinned, nothing written with them. The real keys under that id are taken.
    /// </summary>
    [Fact]
    public async Task R14A_an_organization_accepted_under_a_new_id_is_bound_to_the_keys_compared()
    {
        var (_, _, a, _, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>(); var pins = new OrgKeyPins(store);
        var marco = await Read("marco@esempio.it", pins);
        var marcoPub = marco.Account.PqPublicKey!;
        var b = Guid.NewGuid();
        var relisted = OnSync(json =>
        {
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>()) o["id"] = b.ToString();
            foreach (var c in Collections(json)) c["organizationId"] = b.ToString();
            json["ciphers"] = new JsonArray();
        });
        var refusals = new List<KeysRefusal>();
        var v1 = new ServerVault(await Account("marco@esempio.it", register: false, lie: relisted)) { KeyCheck = Check(pins, refusals) };
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => v1.LoadAsync());
        var refusal = refusals.Single();
        Assert.Equal(KeysChange.OrgKey, refusal.Kind);
        Assert.Equal(a.KeyFingerprint, refusal.OrgFingerprint);
        Assert.Equal(a.ReservedKeyFingerprint, refusal.ReservedFingerprint);
        pins.AcceptNewOrganization(Url, "marco@esempio.it", b, refusal.OrgPin!, refusal.ReservedPin);
        // One organization per server: the pin of the one before is forgotten.
        Assert.Equal([OrgKeyPins.Prefix(Url, "marco@esempio.it") + b], store.Keys);

        var (own, k2, r2) = OwnKeys(b, marcoPub);
        var acc2 = await Account("marco@esempio.it", register: false, lie: own);
        var sent = _last!;
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(acc2) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.OrgKey, refusals.Single().Kind);
        Assert.Equal(ServerAccount.OrgFingerprint(k2), refusals.Single().OrgFingerprint);
        Assert.Equal(ServerAccount.ReservedFingerprint(r2), refusals.Single().ReservedFingerprint);
        Assert.StartsWith("?|", store.Values.Single());
        Assert.DoesNotContain(sent.Sent, s => s.Method is "POST" or "PUT" && s.Path.Contains("cipher", StringComparison.Ordinal));

        // The keys compared, under that id: taken and pinned.
        var v3 = new ServerVault(await Account("marco@esempio.it", register: false, lie: relisted)) { KeyCheck = Check(pins) };
        await v3.LoadAsync();
        Assert.Equal(v3.Account.OrgKeyFingerprints()[b].Key, Part(store.Values.Single(), 0));
        Assert.Equal(v3.Account.OrgKeyFingerprints()[b].Reserved, Part(store.Values.Single(), 1));
    }

    /// <summary>
    /// R14-A, the same id: the keys pinned for the organization differ (made again), the member accepts the keys shown, and the
    /// server then gives keys of its own for that id: refused again (never forgotten into a first use). A "?" alone, written
    /// by an earlier version, is bound to nothing: refused too.
    /// </summary>
    [Fact]
    public async Task R14A_an_organization_accepted_under_the_same_id_is_bound_to_the_keys_compared()
    {
        var (_, _, a, _, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>(); var pins = new OrgKeyPins(store);
        var marco = await Read("marco@esempio.it", pins);
        var marcoPub = marco.Account.PqPublicKey!;
        var id = store.Keys.Single();
        store[id] = "0000|" + Part(store[id], 1);
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() =>
            new ServerVault(marco.Account) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        var refusal = refusals.Single();
        Assert.Equal(a.KeyFingerprint, refusal.OrgFingerprint);
        pins.AcceptNewOrganization(Url, "marco@esempio.it", a.Id, refusal.OrgPin!, refusal.ReservedPin);
        Assert.StartsWith("?|", store[id]);

        var (own, _, _) = OwnKeys(a.Id, marcoPub);
        var acc2 = await Account("marco@esempio.it", register: false, lie: own);
        var sent = _last!;
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(acc2) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.OrgKey, refusals.Single().Kind);
        Assert.StartsWith("?|", store[id]);
        Assert.DoesNotContain(sent.Sent, s => s.Method is "POST" or "PUT" && s.Path.Contains("cipher", StringComparison.Ordinal));
        // An accepted reserved key missing now is refused too (it was part of what was compared).
        var noReserved = OnSync(json =>
        {
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>()) o.Remove("pqKey");
        });
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(async () =>
            await new ServerVault(await Account("marco@esempio.it", register: false, lie: noReserved)) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.OrgKey, refusals.Single().Kind);

        // A "?" alone (an earlier version): nothing compared, refused.
        store[id] = "?";
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(marco.Account) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.NotNull(refusals.Single().OrgPin);
        // The real keys: taken.
        pins.AcceptNewOrganization(Url, "marco@esempio.it", a.Id, refusal.OrgPin!, refusal.ReservedPin);
        await new ServerVault(marco.Account) { KeyCheck = Check(pins) }.LoadAsync();
        Assert.Equal(refusal.OrgPin, Part(store[id], 0));
    }

    // ================================================================== CR9: the pinned organization hidden, others listed

    /// <summary>
    /// The server hides the organization pinned here and lists two others: refused as a changed organization (the archive
    /// is not opened), never only the notice for a computer with nothing pinned; nothing to compare, so nothing to accept.
    /// </summary>
    [Fact]
    public async Task CR9_the_pinned_organization_hidden_behind_two_others_is_refused()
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
        Assert.Null(refusals.Single().OrgPin);
        Assert.Single(store);

        // Nothing pinned (a new computer): the notice, the personal items open.
        var fresh = new OrgKeyPins(new Dictionary<string, string>());
        var none = await Read("marco@esempio.it", fresh, hide);
        Assert.True(none.Account.OrganizationNotChosen);
    }

    // ================================================================== CR4/F3: one decision per number, atomically

    /// <summary>
    /// R14-F: tags of every shape and number, with and without a name, a flag, a stored tag that is junk: never a 5xx. Twenty
    /// decisions sent at once on the same tag at the same next number: exactly one taken. A name sent with a decision that
    /// changes the flag is no rename: at the same number, refused.
    /// </summary>
    [Fact]
    public async Task R14F_kind_numbers_never_fail_and_one_decision_per_number_is_taken()
    {
        var (owner, _, a, banche, clienti) = await OrgWithBanche();
        var http = As(owner);
        var fails = new List<string>();
        async Task<int> Put(Guid col, string body)
        {
            var res = await http.PutAsync($"/api/organizations/{a.Id}/collections/{col}", new StringContent(body, Encoding.UTF8, "application/json"));
            if ((int)res.StatusCode >= 500) lock (fails) fails.Add(body[..Math.Min(80, body.Length)] + " -> " + (int)res.StatusCode);
            return (int)res.StatusCode;
        }
        foreach (var n in new[] { "0", "1", "01", "999999999999999", "1000000000000", "9223372036854775807", "-1", "1e3", " 5", "５" })
            foreach (var v in new[] { "v1.", "v2." })
                foreach (var withName in new[] { false, true })
                    foreach (var reserved in new[] { "", ",\"reserved\":true", ",\"reserved\":false", ",\"reserved\":\"x\"", ",\"previous\":5", ",\"previous\":null" })
                        await Put(clienti, $"{{\"kindTag\":\"{v}{n}.{Mac}\"{(withName ? ",\"name\":\"" + BwCrypto.Encrypt("Clienti", a.Key!) + "\"" : "")}{reserved}}}");
        foreach (var g in new[] { "v2.x.y", "", "v2..", "v2.99999999999999999999." + Mac, new string('9', 5000) })
        {
            SetTag(banche, g);
            await Put(banche, $"{{\"kindTag\":\"v2.5.{Mac}\"}}");
        }
        Assert.Empty(fails);

        SetTag(clienti, $"v2.10.{Mac}");
        string Distinct(int i) => Convert.ToBase64String(BitConverter.GetBytes((long)i).Concat(new byte[24]).ToArray());
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Put(clienti, $"{{\"kindTag\":\"v2.11.{Distinct(i)}\"}}")));
        Assert.Equal(1, results.Count(r => r == 200));
        Assert.Equal(19, results.Count(r => r == 409));
        // The same with "previous": one taken.
        var now = TagOf(clienti);
        results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Put(clienti, $"{{\"kindTag\":\"v2.12.{Distinct(100 + i)}\",\"previous\":\"{now}\"}}")));
        Assert.Equal(1, results.Count(r => r == 200));
        Assert.Equal(19, results.Count(r => r == 409));
        // A name with a change of the flag, at the same number: no rename, refused.
        now = TagOf(clienti);
        Assert.Equal(409, await Put(clienti, $"{{\"kindTag\":\"v2.12.{Distinct(999)}\",\"reserved\":true,\"name\":\"{BwCrypto.Encrypt("Clienti", a.Key!)}\"}}"));
        Assert.Equal(now, TagOf(clienti));
        Assert.False(_server.Db(db => db.Collections.Single(c => c.Id == clienti)).Reserved);
        Assert.Empty(fails);
    }

    // ================================================================== CR8/F4: a number made up by someone else

    /// <summary>
    /// R14-B: a member (creation not limited) makes a collection with a tag numbered at the top, that does not open. The
    /// owner decides on it in one step, either way: the server takes a decision made on the very tag it holds, whatever its
    /// number. Without "previous" a stored number beyond any sane bound counts as none.
    /// </summary>
    [Fact]
    public async Task R14B_a_junk_number_at_the_top_never_blocks_an_administrator()
    {
        var (owner, _, a, _, _) = await OrgWithBanche();
        _server.Db(db => { db.Organizations.Single().LimitCollectionCreation = false; return db.SaveChanges(); });
        var marco = await Account("marco@esempio.it", register: false);
        await new ServerVault(marco).LoadAsync();
        var http = As(marco);
        var junkTop = "v2.1000000000000." + Mac;
        async Task<Guid> Make(string name, string? tag = null)
        {
            var junk = tag ?? junkTop;
            var x = Guid.NewGuid();
            var res = await http.PostAsync($"/api/organizations/{a.Id}/collections", new StringContent(
                $"{{\"id\":\"{x}\",\"name\":\"{BwCrypto.Encrypt(name, marco.Orgs[a.Id].Key!)}\",\"kindTag\":\"{junk}\"}}", Encoding.UTF8, "application/json"));
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            _server.Db(db =>
            {
                var ou = db.OrgUsers.Single(o => o.OrganizationId == a.Id && o.Email == "titolare@esempio.it");
                if (!db.CollectionUsers.Any(c => c.CollectionId == x && c.OrgUserId == ou.Id)) db.CollectionUsers.Add(new Vault.Server.Data.CollectionUser { CollectionId = x, OrgUserId = ou.Id, Manage = true });
                return db.SaveChanges();
            });
            return x;
        }
        var x1 = await Make("Fornitori");
        var x2 = await Make("Contratti");
        // A made-up number within the sane bound, far above what the owner's Passwordkept counts (see OrgInfo.RawAhead):
        // taken only because the decision names the tag it was made on.
        var x3 = await Make("Archivio", "v2.500000000." + Mac);
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Contains(x1, ov.Account.Orgs[a.Id].KindUnconfirmed);
        await ov.SetCollectionReservedAsync(a.Id, x1, true);
        Assert.True(Kind(a, x1, "Fornitori") is { Reserved: true });
        Assert.True(Reserved(ov, "Fornitori"));
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(a.Id, [x2]));
        Assert.True(Kind(a, x2, "Contratti") is { Reserved: false });
        Assert.False(Reserved(ov, "Contratti"));
        await ov.SetCollectionReservedAsync(a.Id, x3, true);
        Assert.True(Kind(a, x3, "Archivio") is { Reserved: true, Seq: < 500000000 });

        // Without "previous" (an earlier Passwordkept, the batch of one): a number beyond any sane bound counts as none.
        SetTag(x1, junkTop);
        var owners = As(owner);
        var res = await owners.PutAsync($"/api/organizations/{a.Id}/collections/{x1}",
            new StringContent($"{{\"kindTag\":\"{CollectionKind.Make(a.ReservedKey!, a.Id, x1, "Fornitori", true, 7)}\"}}", Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal(new CollectionKind.Tag(true, 7), Kind(a, x1, "Fornitori"));
    }

    // ================================================================== CR6: the batch and the numbers of a reserved tag made by itself

    /// <summary>
    /// The batch of tags takes, without "previous", only a number above the one kept, like the PUT. A collection tagged
    /// reserved by itself whose tag now holds a number that does not open, above the reserved decision known here: tagged as a
    /// new decision above that number (counted as for any decision), not at the number known here.
    /// </summary>
    [Fact]
    public async Task CR6_the_batch_checks_numbers_and_a_tag_made_by_itself_counts_a_number_that_does_not_open()
    {
        var (owner, _, a, banche, clienti) = await OrgWithBanche();
        var store = new Dictionary<string, string>(); var pins = new OrgKeyPins(store);
        await Read("titolare@esempio.it", pins);
        Assert.Contains(banche + ":1", Part(store.Values.Single(), 8));
        var kept = TagOf(clienti)!;
        var answer = await owner.Api.PostAsync($"api/pk/organizations/{a.Id}/collection-kinds",
            new { tags = new[] { new { id = clienti, kindTag = CollectionKind.Make(a.ReservedKey!, a.Id, clienti, "Clienti", true, 1) } } });
        Assert.Equal(0, (int)answer!["tagged"]!);
        Assert.Equal(kept, TagOf(clienti));

        SetTag(banche, "v2.50." + Mac);
        var v = await Read("titolare@esempio.it", pins);
        Assert.Equal(new CollectionKind.Tag(true, 51), Kind(a, banche, "Banche"));
        Assert.True(Reserved(v, "Banche"));
    }

    // ================================================================== CR3/F2: the decision first, then the items

    /// <summary>
    /// R14-C: two computers of the owner; one makes Clienti ordinary again (a newer decision), the other, on its reading of
    /// before, makes it reserved: refused, and nothing of Clienti was sealed with the reserved key (the item is read with the
    /// organization key, as the collection is ordinary).
    /// </summary>
    [Fact]
    public async Task R14C_a_refused_decision_seals_nothing_with_the_reserved_key()
    {
        var (owner, _, a, _, clienti) = await OrgWithBanche();
        var cv = new ServerVault(owner); await cv.LoadAsync();
        cv.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Cliente", "u", "pw-CLIENTE", "https://c.example.com", "");
        cv.Database.Save();
        var v1 = new ServerVault(await Account("titolare@esempio.it", register: false)); await v1.LoadAsync();
        var v2 = new ServerVault(await Account("titolare@esempio.it", register: false)); await v2.LoadAsync();
        await v2.SetCollectionReservedAsync(a.Id, clienti, false, []);
        await Assert.ThrowsAsync<KindChangedMeanwhileException>(() => v1.SetCollectionReservedAsync(a.Id, clienti, true));
        var item = ItemId("Cliente", a);
        Assert.Equal("pw-CLIENTE", PasswordWith(item, a.Key!));
        Assert.False(_server.Db(db => db.Collections.Single(c => c.Id == clienti)).Reserved);
        // Made reserved for real afterwards: sealed with the reserved key.
        await v1.SetCollectionReservedAsync(a.Id, clienti, true);
        Assert.Null(PasswordWith(item, a.Key!));
        Assert.Equal("pw-CLIENTE", PasswordWith(item, a.ReservedKey!));
    }

    /// <summary>
    /// Made ordinary, but read again still reserved (the server keeps saying reserved): nothing leaves the reserved key.
    /// </summary>
    [Fact]
    public async Task CR3_items_leave_the_reserved_key_only_when_the_collection_reads_ordinary()
    {
        var (owner, _, a, banche, _) = await OrgWithBanche();
        var item = ItemId("Banca esistente", a);
        Assert.Null(PasswordWith(item, a.Key!));
        var stillReserved = OnSync(json => { foreach (var c in Collections(json, banche)) c["reserved"] = true; });
        var v = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()), stillReserved);
        await v.SetCollectionReservedAsync(a.Id, banche, false, [item]);
        Assert.True(Reserved(v, "Banche"));
        Assert.Null(PasswordWith(item, a.Key!));
    }

    // ================================================================== CR1: confirmed as normal, said reserved by the server

    /// <summary>
    /// A collection the server alone says reserved, confirmed as normal: the server is told it is not reserved any more (with
    /// the tag), and it is ordinary for everyone holding the reserved key, the owner included.
    /// </summary>
    [Fact]
    public async Task CR1_confirming_as_normal_one_the_server_says_reserved_clears_the_flag()
    {
        var (owner, _, a, _, _) = await OrgWithBanche();
        var x = Guid.Parse((await owner.Api.PostAsync($"api/organizations/{a.Id}/collections",
            new { name = BwCrypto.Encrypt("Contratti", a.Key!), reserved = true }))!["id"]!.ToString());
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        Assert.Contains(x, ov.Account.Orgs[a.Id].KindUnconfirmed);
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(a.Id, [x]));
        Assert.False(_server.Db(db => db.Collections.Single(c => c.Id == x)).Reserved);
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(a, x, "Contratti"));
        Assert.False(Reserved(ov, "Contratti"));
        Assert.False(Reserved(await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>())), "Contratti"));
    }

    // ================================================================== CR2: pins of 0.3.44 and 0.3.45

    /// <summary>
    /// A pin written by 0.3.44 or 0.3.45 remembers Banche and Clienti reserved without a number (no mark: those versions
    /// marked a pin only with a number). The server shows an old valid ordinary tag of Banche (a decision of long ago): Banche
    /// stays reserved here. Clienti, ordinary by its valid tag, stays reserved here too, but is never tagged reserved by
    /// itself (it may be listed there by older rules, and would turn reserved for everyone): it waits for an administrator,
    /// whose decision ends that. Pins of earlier versions with parts of their own are not read, as before.
    /// </summary>
    [Fact]
    public async Task CR2_a_pin_of_0_3_44_keeps_its_reserved_collections()
    {
        var (_, _, a, banche, clienti) = await OrgWithBanche();
        var store = new Dictionary<string, string>(); var op = new OrgKeyPins(store);
        await Read("titolare@esempio.it", op);
        var key = store.Keys.Single();
        var good = store[key].Split('|');
        store[key] = string.Join("|", good[0], good[1], banche + "," + clienti);
        var clientiTag = TagOf(clienti);
        var old = CollectionKind.Make(a.ReservedKey!, a.Id, banche, "Banche", false, 5);
        var replay = OnSync(json => { foreach (var c in Collections(json, banche)) { c["reserved"] = false; c["kindTag"] = old; } });
        var v = await Read("titolare@esempio.it", op, replay);
        var sent = _last!;
        Assert.True(Reserved(v, "Banche"));
        Assert.True(Reserved(v, "Clienti"));
        Assert.Contains(clienti, v.Account.Orgs[a.Id].KindUnconfirmed);
        Assert.DoesNotContain(sent.Sent, s => s.Path.Contains("collection-kinds", StringComparison.Ordinal) && s.Body.Contains(clienti.ToString(), StringComparison.Ordinal));
        Assert.Equal(clientiTag, TagOf(clienti));
        Assert.Contains(clienti.ToString(), Part(store[key], 9));
        Assert.Equal("3", Part(store[key], 6));
        // Read again (the pin now of this version): still so, still not tagged.
        var again = await Read("titolare@esempio.it", op);
        Assert.True(Reserved(again, "Clienti"));
        Assert.Equal(clientiTag, TagOf(clienti));
        // The administrator confirms it as normal: ordinary from now on, no longer remembered.
        Assert.Equal(1, await again.ConfirmOrdinaryAsync(a.Id, [clienti]));
        Assert.False(Reserved(again, "Clienti"));
        Assert.DoesNotContain(clienti.ToString(), Part(store[key], 9));
        Assert.False(Reserved(await Read("titolare@esempio.it", op), "Clienti"));

        // A member with such a pin: reserved too; with a pin of 0.3.43 or before (parts of its own), not read.
        var ms = new Dictionary<string, string>(); var mp = new OrgKeyPins(ms);
        await Read("marco@esempio.it", mp);
        var mk = ms.Keys.Single();
        var mine = ms[mk].Split('|');
        ms[mk] = string.Join("|", mine[0], mine[1], clienti.ToString(), "", "");
        Assert.True(Reserved(await Read("marco@esempio.it", mp), "Clienti"));
        ms[mk] = string.Join("|", mine[0], mine[1], clienti.ToString(), "", "", Guid.NewGuid().ToString());
        Assert.False(Reserved(await Read("marco@esempio.it", mp), "Clienti"));
    }

    // ================================================================== CR7/F5: pinned on organizations read whole

    /// <summary>
    /// What was tagged in the background is written to the pins (no thread of an interface) while a reading replaces the
    /// organizations: never on organizations half read. The writing looks at the organizations slowly; the reading waits.
    /// </summary>
    [Fact]
    public async Task F5_background_pins_never_see_organizations_half_read()
    {
        var (_, _, a, banche, _) = await OrgWithBanche();
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var v = await Read("titolare@esempio.it", op);
        var errors = new ConcurrentQueue<Exception>();
        v.ErrorLogged = errors.Enqueue;
        var inside = new ManualResetEventSlim();
        v.Account.MadeHere = acc =>
        {
            foreach (var o in acc.Orgs)
            {
                inside.Set();
                Thread.Sleep(300);
            }
            op.PinMadeHere(acc);
        };
        var note = Task.Run(() => (Task)typeof(ServerVault).GetMethod("NoteRetaggedAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
            .Invoke(v, [a.Id, new List<(Guid, CollectionKind.Tag)> { (banche, new CollectionKind.Tag(true, 3)) }, null])!);
        var reading = Task.Run(async () => { inside.Wait(); await v.LoadAsync(); });
        await Task.WhenAll(note, reading);
        Assert.Empty(errors);
    }

    // ================================================================== CR10: odd names

    /// <summary>
    /// Names with slashes at the ends or doubled (as the Bitwarden apps may write them) read as those apps show them, without
    /// groups without a name, and are never renamed by themselves; a collection named "" at the top reads back as itself.
    /// </summary>
    [Fact]
    public async Task CR10_odd_names_never_grow_groups_without_a_name()
    {
        var (owner, _, a, _, _) = await OrgWithBanche();
        foreach (var name in new[] { "/Fornitori//Esteri/", "" })
            await owner.Api.PostAsync($"api/organizations/{a.Id}/collections", new { name = BwCrypto.Encrypt(name, a.Key!) });
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var v = await Read("titolare@esempio.it", op);
        var org = v.Database.Groups().Single(g => g.Name == "Azienda");
        var esteri = org.Groups.Single(g => g.Name == "Fornitori").Groups.Single(g => g.Name == "Esteri");
        Assert.Empty(esteri.Groups);
        Assert.Single(org.Groups, g => g.Name == "");
        Assert.DoesNotContain(v.Database.Groups(), g => g.Name == "" && g.Parent?.Name != "Azienda");
        org.Groups.Single(g => g.Name == "").AddEntry("Senza nome", "u", "p", "", "");
        v.Database.Root.AddGroup("").AddEntry("Personale", "u", "p", "", "");
        v.Database.Save();
        var again = await Read("titolare@esempio.it", op);
        var sent = _last!;
        Assert.Contains(again.Database.Groups().Single(g => g.Name == "Azienda").Groups.Single(g => g.Name == "").Entries, e => e.Title == "Senza nome");
        Assert.Contains(again.Database.Root.Groups.Single(g => g.Name == "").Entries, e => e.Title == "Personale");
        again.Database.Save();
        Assert.DoesNotContain(sent.Sent, s => s.Method is "PUT" or "POST" && (s.Path.Contains("/collections", StringComparison.Ordinal) || s.Path.Contains("/folders", StringComparison.Ordinal)));
    }
}
