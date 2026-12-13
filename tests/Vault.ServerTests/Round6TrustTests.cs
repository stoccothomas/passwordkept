using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies, possibly with one insider holding the organization key: the round 5 cases again, and a folder with the
/// id of the organization, offline personal groups matched by name to collections, a reserved collection told ordinary from
/// its first reading, a reserved key first seen after the organization key, a recovery key first seen on a second
/// administrator's computer, post-quantum keys for a member removed elsewhere.
/// </summary>
public sealed class Round6TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea scelta dal titolare 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes any JSON answer (GET, PUT, POST): method + path + json.</summary>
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

    private sealed class Capture(HttpMessageHandler inner, List<(string Path, string Body)> seen) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Content is not null) seen.Add((request.RequestUri!.AbsolutePath, await request.Content.ReadAsStringAsync(ct)));
            return await base.SendAsync(request, ct);
        }
    }

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null,
        List<(string, string)>? seen = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
        if (seen is not null) handler = new Capture(handler, seen);
        return await ServerAccount.SignInAsync(Url, email, Pw, "device-" + email, "Test", handler);
    }

    private static Func<string, string, JsonObject, bool> OnGet(Func<string, JsonObject, bool> f) => (m, p, j) => m == "GET" && f(p, j);

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }

    private static byte[] PqSeedOf(ServerAccount a) =>
        (byte[])typeof(ServerAccount).GetProperty("PqSeed", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(a)!;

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

    // ================================================================== N1 re-test

    [Fact]
    public async Task N1_duplicate_cipher_decoy_never_written()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var clienti = (await a.CollectionsAsync(org)).Single().Id;
        await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca-SEGRETA", "https://banca.example.com", "n");
        v.Database.Save();
        var bancaId = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId != null).Id);
        var before = _server.Db(x => x.Ciphers.Single(c => c.Id == bancaId)).Data;
        var full = (await owner.Api.GetAsync($"api/pk/ciphers/{bancaId}"))!;
        var orgKey = org.Key!;
        var real = (JsonObject)full.DeepClone();
        real["collectionIds"] = new JsonArray(clienti.ToString()); real["reserved"] = false; real["edit"] = true;
        var decoy = (JsonObject)real.DeepClone();
        decoy["key"] = null; decoy["name"] = BwCrypto.Encrypt("Banca", orgKey); decoy["notes"] = null;
        decoy["login"] = new JsonObject { ["username"] = BwCrypto.Encrypt("tt", orgKey), ["password"] = BwCrypto.Encrypt("x", orgKey) };
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            var list = json["ciphers"]!.AsArray();
            foreach (var c in list.OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()).ToList()) list.Remove(c);
            list.Add(real.DeepClone()); list.Add(decoy.DeepClone());
            return true;
        }));
        var lv = new ServerVault(liar) { KeyCheck = Check(pins) };
        await lv.LoadAsync();
        Assert.True(lv.Unreadable >= 2);
        lv.Database.Root.AddEntry("Posta", "tt", "pw-posta", "https://posta.example.com", "");
        try { lv.Database.Save(); } catch (ServerSaveException) { }
        Assert.DoesNotContain(seen, p => p.Item1.Contains(bancaId.ToString(), StringComparison.Ordinal));
        Assert.Equal(before, _server.Db(x => x.Ciphers.Single(c => c.Id == bancaId)).Data);
    }

    // ================================================================== N2 re-test

    [Fact]
    public async Task N2_duplicate_collection_new_item_never_sealed_with_org_key()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var orgKey = org.Key!;
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        var liar = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            var cols = json["collections"]!.AsArray();
            var realCol = cols.OfType<JsonObject>().Single(c => c["id"]?.ToString() == r.ToString());
            var fake = (JsonObject)realCol.DeepClone();
            fake["reserved"] = false;
            fake["name"] = BwCrypto.Encrypt("Banche​", orgKey);
            cols.Insert(0, fake);
            // and a sole ordinary copy variant: also mark the real one ordinary
            realCol["reserved"] = false;
            return true;
        }));
        var lv = new ServerVault(liar) { KeyCheck = Check(pins) };
        await lv.LoadAsync();
        Assert.DoesNotContain(lv.Database.Groups(), g => g.Name.StartsWith("Banche", StringComparison.Ordinal));
        // Variant: single copy told ordinary while pinned: stays reserved.
        var liar2 = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        }));
        var refusals = new List<KeysRefusal>();
        var lv2 = new ServerVault(liar2) { KeyCheck = Check(pins, refusals) };
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => lv2.LoadAsync());
        Assert.Equal(KeysChange.ReservedCollection, refusals.Single().Kind);
    }

    // ================================================================== N3 re-test

    [Fact]
    public async Task N3_removed_admin_relisted_gets_nothing()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["anna@esempio.it"], 1, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("anna@esempio.it");
        var store = new Dictionary<string, string>();
        var admin = new ServerAdmin(owner, new MemberKeyPins(store));
        var annaRow = (await admin.MembersAsync(org)).Single(x => x.Email == "anna@esempio.it");
        await admin.ConfirmAsync(org, annaRow, roleShown: true);
        var row = (JsonObject)(await owner.Api.GetAsync($"api/organizations/{org.Id}/users"))!["data"]!.AsArray()
            .OfType<JsonObject>().Single(m => m["email"]?.ToString() == "anna@esempio.it").DeepClone();
        await admin.RemoveMemberAsync(org, annaRow);
        Assert.Empty(store);
        row["hasRecoveryKey"] = false; row["status"] = 2; row["type"] = 1; row["hasPqKey"] = false;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: OnGet((path, json) =>
        {
            if (!path.EndsWith("/users", StringComparison.Ordinal) || json["data"] is not JsonArray list) return false;
            if (!list.OfType<JsonObject>().Any(m => m["email"]?.ToString() == "anna@esempio.it")) list.Add(row.DeepClone());
            return true;
        }));
        var o = await Reload(liar);
        var la = new ServerAdmin(liar, new MemberKeyPins(store));
        await la.SetRecoveryPolicyAsync(o, 1);
        o = await Reload(liar);
        Assert.Equal(0, await la.CompletePqKeysAsync(o));
        Assert.DoesNotContain(seen, x => x.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal) || x.Item1.EndsWith("/pq-key", StringComparison.Ordinal));
        // Even a legit owner confirmed with role shown: recovery key only through the explicit hand-over.
        Assert.True(la.AwaitsCheck(o, (await la.MembersAsync(o)).Single(m => m.Email == "anna@esempio.it")));
    }

    // ================================================================== N4 re-test: made here = pinned; swap refused

    [Fact]
    public async Task N4_recovery_key_made_here_pinned_and_swap_refused()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        owner.MadeHere = pins.PinMadeHere;
        await new ServerVault(owner) { KeyCheck = Check(pins) }.LoadAsync();
        var org = owner.Orgs.Values.Single();
        await new ServerAdmin(owner).SetRecoveryPolicyAsync(org, 2);
        Assert.Equal(5, store.Values.Single().Split('|').Length);   // made here: "1" at the end
        var (pub2, seed2) = PqCrypto.NewKeyPair();
        var check2 = BwCrypto.Encrypt(SHA256.HashData(pub2), org.Key!);
        var ownerPq = owner.PqPublicKey!;
        var liar = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>())
            {
                o["pkRecoveryPublicKey"] = Convert.ToBase64String(pub2); o["pkRecoveryPublicKeyCheck"] = check2;
                o["pkRecoveryKey"] = PqCrypto.Seal(seed2, ownerPq);
            }
            return true;
        }));
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(liar) { KeyCheck = Check(pins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.RecoveryKey, refusals.Single().Kind);
        // Hidden: never made again.
        var hider = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>()) { o.Remove("pkRecoveryPublicKey"); o.Remove("pkRecoveryKey"); }
            return true;
        }));
        await new ServerVault(hider) { KeyCheck = Check(pins) }.LoadAsync();
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(hider).SetRecoveryPolicyAsync(hider.Orgs.Values.Single(), 1));
    }

    // ================================================================== N5 re-test

    [Fact]
    public async Task N5_unreserve_unseals_only_the_confirmed_list()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r1 = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var r2 = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.example.com", "n");
        v.Database.Save();
        var bancaId = _server.Db(db => db.CollectionCiphers.Single(cc => cc.CollectionId == r2).CipherId);
        var liar = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()))
                c["collectionIds"] = new JsonArray(r1.ToString());
            return true;
        }));
        var lv = new ServerVault(liar) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await lv.LoadAsync();
        var listed = lv.ItemsLeavingReserved(org.Id, r1);
        Assert.Contains(listed, i => i.Title == "Banca");   // shown to the person
        await lv.SetCollectionReservedAsync(org.Id, r1, false, unseal: []);   // person did not accept it (list empty)
        var name = JsonNode.Parse(_server.Db(x => x.Ciphers.Single(c => c.Id == bancaId)).Data)!["name"]!.ToString();
        Assert.Null(Try(name, org.Key!));
    }

    // ================================================================== N6 re-test

    [Fact]
    public async Task N6_legacy_pin_never_takes_swapped_email()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["marco@esempio.it", "lucia@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var marco = await Account("marco@esempio.it");
        var lucia = await Account("lucia@esempio.it");
        var store = new Dictionary<string, string>();
        var pins = new MemberKeyPins(store);
        var admin = new ServerAdmin(owner, pins);
        foreach (var m in (await admin.MembersAsync(org)).Where(m => m.Status == 1)) await admin.ConfirmAsync(org, m);
        await admin.SetRecoveryPolicyAsync(await Reload(owner), 1);
        await marco.SetRecoveryAsync(await Reload(marco), true);
        await lucia.SetRecoveryAsync(await Reload(lucia), true);
        foreach (var k in store.Keys.ToList()) store[k] = store[k].Split('|')[0] + "|2";
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: OnGet((path, json) =>
        {
            if (path.EndsWith("/users", StringComparison.Ordinal) && json["data"] is JsonArray list)
            {
                list.OfType<JsonObject>().Single(m => m["email"]?.ToString() == "marco@esempio.it").Remove("email");
                foreach (var m in list.OfType<JsonObject>().Where(m => m["email"]?.ToString() == "lucia@esempio.it")) { m["email"] = "marco@esempio.it"; m["name"] = "Marco"; }
                return true;
            }
            if (path.Contains("/recovery/users/", StringComparison.Ordinal)) { json["email"] = "marco@esempio.it"; return true; }
            return false;
        }));
        var o = await Reload(liar);
        var la = new ServerAdmin(liar, pins);
        var shownAsMarco = (await la.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        await Assert.ThrowsAsync<RecoveryCheckException>(() => la.RecoverAsync(o, shownAsMarco, Temp));
        Assert.DoesNotContain(seen, s => s.Item1.Contains("/recovery/users/", StringComparison.Ordinal));
    }

    // ================================================================== N8 re-test (answers to PUT and full item)

    [Fact]
    public async Task N8_put_answer_with_org_key_copy_is_refused_and_not_taken()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-1", "https://banca.example.com", "n");
        v.Database.Save();
        var bancaId = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId != null).Id);
        var orgKey = org.Key!;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (m, path, json) =>
        {
            if (m != "PUT" || path != $"/api/ciphers/{bancaId}") return false;
            json["key"] = null; json["name"] = BwCrypto.Encrypt("Banca", orgKey);
            json["login"] = new JsonObject { ["username"] = BwCrypto.Encrypt("tt", orgKey), ["password"] = BwCrypto.Encrypt("x", orgKey) };
            json["notes"] = null;
            return true;
        });
        var lv = new ServerVault(liar) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await lv.LoadAsync();
        var e = lv.Database.Entries().Single(x => x.Title == "Banca");
        await lv.EnsureFullAsync(e);
        e.Edit(ed => ed.Password = "pw-2-SEGRETA");
        await Assert.ThrowsAsync<ServerSaveException>(() => lv.PushAsync(lv.Database));
        e.Edit(ed => ed.Password = "pw-3-SEGRETA");
        try { await lv.PushAsync(lv.Database); } catch (ServerSaveException) { }
        foreach (var put in seen.Where(p => p.Item1 == $"/api/ciphers/{bancaId}"))
            Assert.Null(Try(JsonNode.Parse(put.Item2)!["login"]!["password"]!.ToString(), orgKey));
    }

    [Fact]
    public async Task Malformed_ids_are_skipped()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        await Reload(owner);
        var liar = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            json["ciphers"]!.AsArray().Add(new JsonObject { ["id"] = "zzz", ["name"] = "2.x|y|z" });
            json["ciphers"]!.AsArray().Add(new JsonObject { ["id"] = 5, ["name"] = 3 });
            json["collections"]!.AsArray().Add(new JsonObject { ["id"] = "bad", ["organizationId"] = "bad" });
            json["folders"]!.AsArray().Add(new JsonObject { ["id"] = "bad" });
            json["profile"]!["organizations"]!.AsArray().Add(new JsonObject { ["id"] = "bad" });
            return true;
        }));
        await new ServerVault(liar).LoadAsync();
    }

    // ================================================================== NEW-5: a second administrator's first sight of the recovery key

    [Fact]
    public async Task A_recovery_key_first_seen_on_a_second_administrators_computer_is_not_compared_until_read_with_whoever_turned_recovery_on()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["anna@esempio.it"], 1, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var anna = await Account("anna@esempio.it");
        var admin = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        foreach (var m in (await admin.MembersAsync(org)).Where(m => m.Status == 1)) await admin.ConfirmAsync(org, m, roleShown: true);
        var annaStore = new Dictionary<string, string>();
        var annaPins = new OrgKeyPins(annaStore);
        await new ServerVault(anna) { KeyCheck = Check(annaPins) }.LoadAsync();
        // The owner turns recovery on: made on the owner's computer, compared there by definition.
        var ownerPins = new OrgKeyPins(new Dictionary<string, string>());
        owner.MadeHere = ownerPins.PinMadeHere;
        await new ServerVault(owner) { KeyCheck = Check(ownerPins) }.LoadAsync();
        await admin.SetRecoveryPolicyAsync(owner.Orgs.Values.Single(), 2);
        await new ServerVault(owner) { KeyCheck = Check(ownerPins) }.LoadAsync();
        var ownerOrg = owner.Orgs.Values.Single();
        Assert.True(ownerOrg.RecoveryCompared);
        var real = ServerAccount.Fingerprint(ownerOrg.RecoveryPublicKey!);

        // Server + insider (K): a key pair of their own, its check sealed with K, its seed sealed for Anna.
        var (pub2, seed2) = PqCrypto.NewKeyPair();
        var check2 = BwCrypto.Encrypt(SHA256.HashData(pub2), org.Key!);
        var annaPq = anna.PqPublicKey!;
        var swap = OnGet((path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>())
            {
                o["pkRecoveryPublicKey"] = Convert.ToBase64String(pub2); o["pkRecoveryPublicKeyCheck"] = check2;
                if (prof["email"]?.ToString() == "anna@esempio.it") o["pkRecoveryKey"] = PqCrypto.Seal(seed2, annaPq);
            }
            return true;
        });
        var annaL = await Account("anna@esempio.it", register: false, lie: swap);
        await new ServerVault(annaL) { KeyCheck = Check(annaPins) }.LoadAsync();
        var annaOrg = annaL.Orgs.Values.Single();
        Assert.NotNull(annaOrg.RecoverySeed);
        // First seen here: received, not compared. Read with whoever turned recovery on, it is not the same.
        Assert.False(annaOrg.RecoveryCompared);
        Assert.NotEqual(real, ServerAccount.Fingerprint(PqCrypto.PublicKeyOf(annaOrg.RecoverySeed!)));
        // The owner's computer refuses the forged key outright.
        var refusals = new List<KeysRefusal>();
        var ownerL = await Account("titolare@esempio.it", register: false, lie: swap);
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(ownerL) { KeyCheck = Check(ownerPins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.RecoveryKey, refusals.Single().Kind);
        // Confirming the comparison is remembered only for the key pinned, and stays.
        Assert.False(annaPins.ConfirmRecoveryCompared(Url, "anna@esempio.it", org.Id, ownerOrg.RecoveryPublicKey!));
        Assert.True(annaPins.ConfirmRecoveryCompared(Url, "anna@esempio.it", org.Id, pub2));
        await new ServerVault(await Account("anna@esempio.it", register: false, lie: swap)) { KeyCheck = Check(annaPins) }.LoadAsync();
        Assert.EndsWith("|1", annaStore.Values.Single());
    }

    // ================================================================== NEW-3: a reserved collection first seen as ordinary

    [Fact]
    public async Task A_reserved_collection_made_later_and_told_ordinary_is_reserved_when_it_lists_an_item_sealed_with_the_reserved_key()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var cols = await a.CollectionsAsync(org);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var marcoStore = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(marcoStore);
        await new ServerVault(await Account("marco@esempio.it", register: false)) { KeyCheck = Check(marcoPins) }.LoadAsync();
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var marcoMember = (await a.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it");
        await a.SetCollectionPeopleAsync(org, r, [(marcoMember.Id, new CollectionAccess(r, false, false))]);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        v.Database.Save();
        var marco = await Account("marco@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        }));
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins) };
        await mv.LoadAsync();
        var banche = mv.Database.Groups().Single(g => g.Name == "Banche");
        Assert.True(mv.IsReservedGroup(banche));
        Assert.Contains(r.ToString(), marcoStore.Values.Single(), StringComparison.Ordinal);   // and pinned
        banche.AddEntry("Banca nuova", "marco", "pw-NUOVA-SEGRETA", "https://n.example.com", "");
        mv.Database.Save();
        var made = _server.Db(db => db.Ciphers.ToList()).Where(c => _server.Db(db => db.CollectionCiphers.Any(cc => cc.CollectionId == r && cc.CipherId == c.Id))).ToList();
        Assert.Equal(2, made.Count);
        Assert.All(made, c => Assert.Null(Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), org.Key!)));
        // Pinned: the server hiding the item afterwards does not turn it ordinary.
        var hider = await Account("marco@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            json["ciphers"] = new JsonArray();
            return true;
        }));
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(hider) { KeyCheck = Check(marcoPins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.ReservedCollection, refusals.Single().Kind);
    }

    // ================================================================== NEW-1: folder id = organization id

    [Fact]
    public async Task A_folder_listed_with_the_organization_id_is_left_out_and_its_subfolders_stay_personal()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Root.AddGroup("Privato").AddEntry("Diario", "me", "pw-diario", "", "");
        v.Database.Save();
        var folderId = _server.Db(db => db.Folders.Single().Id);
        var liar = await Account("titolare@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var f in json["folders"]!.AsArray().OfType<JsonObject>()) f["id"] = org.Id.ToString();
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["folderId"]?.ToString() == folderId.ToString()))
                c["folderId"] = org.Id.ToString();
            return true;
        }));
        var lv = new ServerVault(liar) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await lv.LoadAsync();
        // The folder is left out (its item at the top), the organization stays.
        Assert.DoesNotContain(lv.Database.Groups(), g => g.Name == "Privato");
        Assert.Equal(lv.Database.Root.Uuid, lv.Database.Entries().Single(e => e.Title == "Diario").Group.Uuid);
        Assert.True(lv.IsOrganizationGroup(lv.Database.Groups().Single(g => g.Name == "Azienda")));
        var conti = lv.Database.Root.AddGroup("Privato").AddGroup("Conti");
        conti.AddEntry("Conto personale", "me", "pw-PERSONALE-SEGRETA", "https://bank.example.com", "");
        try { lv.Database.Save(); } catch (ServerSaveException) { }
        Assert.DoesNotContain(_server.Db(db => db.Ciphers.ToList()), c => c.OrganizationId == org.Id);
    }

    [Fact]
    public async Task Only_the_group_made_for_the_organization_is_the_organization_not_another_with_its_id()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var v = new ServerVault(owner); await v.LoadAsync();
        // A group carrying the organization's id (as a lying reading or a joined copy could make): personal all the same.
        var other = v.Database.Root.AddGroup("Privato");
        other.Element.Element("UUID")!.Value = Convert.ToBase64String(org.Id.ToByteArray());
        Assert.False(v.IsOrganizationGroup(other));
        Assert.False(v.IsOrgGroup(other));
        var inside = other.AddGroup("Conti");
        Assert.False(v.IsOrgGroup(inside));
        inside.AddEntry("Conto personale", "me", "pw-PERSONALE-SEGRETA", "https://bank.example.com", "");
        try { v.Database.Save(); } catch (ServerSaveException) { }
        Assert.DoesNotContain(_server.Db(db => db.Ciphers.ToList()), c => c.OrganizationId == org.Id);
        Assert.True(v.IsOrganizationGroup(v.Database.Root.Groups.Single(g => g.Name == "Azienda")));
    }

    [Fact]
    public async Task A_plain_member_cannot_move_personal_items_into_a_folder_listed_with_the_organization_id()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var cols = await a.CollectionsAsync(org);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var marco0 = await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        await a.SetCollectionRulesAsync(org, onlyAdminsCreate: false, adminsSeeAll: true);
        var v = new ServerVault(marco0); await v.LoadAsync();
        v.Database.Root.AddGroup("Privato").AddEntry("Vuoto", "", "", "", "");
        v.Database.Root.AddEntry("Conto personale", "me", "pw-PERSONALE-SEGRETA", "https://bank.example.com", "");
        v.Database.Save();
        var folderId = _server.Db(db => db.Folders.Single().Id);
        var marco = await Account("marco@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var f in json["folders"]!.AsArray().OfType<JsonObject>()) f["id"] = org.Id.ToString();
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["folderId"]?.ToString() == folderId.ToString()))
                c["folderId"] = org.Id.ToString();
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>()) o["limitCollectionCreation"] = false;
            return true;
        }));
        var lv = new ServerVault(marco) { KeyCheck = Check(new OrgKeyPins(new Dictionary<string, string>())) };
        await lv.LoadAsync();
        var conti = lv.Database.Root.AddGroup("Privato").AddGroup("Conti");
        try { lv.Database.Save(); } catch (ServerSaveException) { }
        conti = lv.Database.Groups().Single(g => g.Name == "Conti");
        await lv.MoveAsync([lv.Database.Entries().Single(e => e.Title == "Conto personale")], conti);
        Assert.DoesNotContain(_server.Db(db => db.Ciphers.ToList()), c => c.OrganizationId == org.Id);
    }

    // ================================================================== NEW-4: a reserved key first seen after the organization key

    [Fact]
    public async Task A_reserved_key_first_seen_after_the_organization_key_is_refused_with_its_fingerprint_until_compared()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var cols = await a.CollectionsAsync(org);
        await a.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var marco0 = await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var store = new Dictionary<string, string>();
        var marcoPins = new OrgKeyPins(store);
        Func<string, string, JsonObject, bool> rsaOnlyLie = OnGet((path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>()) o.Remove("pqKey");
            return true;
        });
        var rsaOnly = await Account("marco@esempio.it", register: false, lie: rsaOnlyLie);
        await new ServerVault(rsaOnly) { KeyCheck = Check(marcoPins) }.LoadAsync();
        Assert.Null(rsaOnly.Orgs.Values.Single().ReservedKey);
        // Server + insider (K) give Marco a reserved key of their own: refused, with its fingerprint (not the real one).
        var evil = SymmetricKey.New();
        var sealedEvil = PqCrypto.Seal([.. org.Key!.Bytes, .. evil.Bytes], marco0.PqPublicKey!);
        var marco = await Account("marco@esempio.it", register: false, lie: OnGet((path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>()) o["pqKey"] = sealedEvil;
            return true;
        }));
        var refusals = new List<KeysRefusal>();
        var mv = new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) };
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => mv.LoadAsync());
        var refusal = refusals.Single();
        Assert.Equal(KeysChange.NewReservedKey, refusal.Kind);
        Assert.Equal(ServerAccount.ReservedFingerprint(evil), refusal.ReservedFingerprint);
        Assert.NotEqual(org.ReservedKeyFingerprint, refusal.ReservedFingerprint);
        Assert.Matches("^[0-9A-F]{4}(-[0-9A-F]{4}){5}$", refusal.ReservedFingerprint!);
        Assert.DoesNotContain(_server.Db(db => db.CollectionCiphers.ToList()), cc => cc.CollectionId == r);
        // The real one: the same fingerprint the administrator sees; accepted, then the server's own is a change never accepted.
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(marco0) { KeyCheck = Check(marcoPins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.NewReservedKey, refusals.Single().Kind);
        Assert.Equal(org.ReservedKeyFingerprint, refusals.Single().ReservedFingerprint);
        marcoPins.AcceptReservedKey(Url, "marco@esempio.it", org.Id, refusals.Single().ReservedPin!);
        await new ServerVault(marco0) { KeyCheck = Check(marcoPins) }.LoadAsync();
        refusals.Clear();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(marco) { KeyCheck = Check(marcoPins, refusals) }.LoadAsync());
        Assert.Equal(KeysChange.ReservedKey, refusals.Single().Kind);
    }

    [Fact]
    public async Task A_reserved_key_made_on_this_computer_is_pinned_and_not_asked_about()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        // An organization of before the reserved keys: the owner's copy without them.
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "titolare@esempio.it").PqKey = null; return db.SaveChanges(); });
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        var again = await Account("titolare@esempio.it", register: false);
        again.MadeHere = pins.PinMadeHere;
        await new ServerVault(again) { KeyCheck = Check(pins) }.LoadAsync();
        var made = again.Orgs.Values.Single().ReservedKey;
        Assert.NotNull(made);
        Assert.NotEqual("", store.Values.Single().Split('|')[1]);
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
    }

    // ================================================================== NEW-2: offline groups joined by name

    [Fact]
    public async Task Offline_items_of_a_personal_folder_are_never_joined_by_name_into_an_organization()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        await a.CreateCollectionAsync(org, "Banche", reserved: false);
        _server.Db(db => { db.Options.Add(new Vault.Server.Data.ServerOption { Name = "offline-users", Value = owner.UserId.ToString() }); return db.SaveChanges(); });
        await owner.ReadSettingsAsync();
        string? copy = null;
        var v = new ServerVault(owner) { OfflineCopyChanged = t => copy = t };
        await v.LoadAsync();
        v.Database.Root.AddGroup("Privato").AddGroup("Banche").AddEntry("Esistente", "me", "pw-x", "", "");
        v.Database.Save();
        await v.LoadAsync();
        Assert.NotNull(copy);
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        HttpMessageHandler h = new Lying(_server.Server.CreateHandler(), OnGet((path, json) =>
        {
            if (path != "/api/sync") return false;
            json["folders"] = new JsonArray();
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["folderId"] = null;
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>()) o["name"] = "Privato";
            return true;
        }));
        var off = await ServerVault.OpenOfflineAsync(copy!, Url, "titolare@esempio.it", Pw, "device-titolare@esempio.it", "Test", handler: h, keyCheck: Check(pins));
        off.OfflineCopyChanged = t => copy = t;
        Assert.True(off.IsOrganizationGroup(off.Database.Groups().Single(g => g.Name == "Azienda")));   // the copy's own group
        var banche = off.Database.Groups().Single(g => g.Name == "Banche" && g.Parent!.Name == "Privato");
        Assert.False(off.IsOrgGroup(banche));
        banche.AddEntry("Conto personale", "me", "pw-OFFLINE-PERSONALE", "https://bank.example.com", "");
        off.Database.Save();
        try { await off.SyncAfterOfflineAsync(); } catch (ServerSaveException) { }
        var all = _server.Db(db => db.Ciphers.ToList());
        Assert.DoesNotContain(all, c => c.OrganizationId == org.Id && Try(JsonNode.Parse(c.Data)!["login"]!["password"]!.ToString(), org.Key!) == "pw-OFFLINE-PERSONALE");
        // Made again as a personal item, in a personal folder.
        var mine = Assert.Single(all, c => c.OrganizationId is null && Try(JsonNode.Parse(c.Data)!["name"]!.ToString(), owner.UserKey) == "Conto personale");
        Assert.NotNull(_server.Db(db => db.CipherUserData.Single(d => d.CipherId == mine.Id).FolderId));
    }

    // ================================================================== L2, L4: post-quantum keys by themselves

    [Fact]
    public async Task Post_quantum_keys_go_by_themselves_once_never_again_to_a_member_removed_elsewhere_and_listed_again()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["anna@esempio.it", "marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("anna@esempio.it");
        await Account("marco@esempio.it");
        // Another administrator's computer confirmed both (pinned, keys given).
        var storeB = new Dictionary<string, string>();
        var adminB = new ServerAdmin(owner, new MemberKeyPins(storeB));
        foreach (var m in (await adminB.MembersAsync(org)).Where(m => m.Status == 1)) await adminB.ConfirmAsync(org, m);
        var annaRow = (await adminB.MembersAsync(org)).Single(x => x.Email == "anna@esempio.it");
        var marcoUser = (await adminB.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it").UserId!.Value;
        var annaPin = storeB.Keys.Single(k => !k.EndsWith(marcoUser.ToString(), StringComparison.Ordinal));
        var marcoPin = storeB.Keys.Single(k => k.EndsWith(marcoUser.ToString(), StringComparison.Ordinal));
        // L4: the address as the program uses it.
        Assert.All(storeB.Keys, k => Assert.StartsWith(OrgKeyPins.Prefix(Url, owner.Email), k, StringComparison.Ordinal));
        Assert.All(storeB.Values, v => Assert.EndsWith("|pq", v));
        var row = (JsonObject)(await owner.Api.GetAsync($"api/organizations/{org.Id}/users"))!["data"]!.AsArray()
            .OfType<JsonObject>().Single(m => m["email"]?.ToString() == "anna@esempio.it").DeepClone();
        // Removed from the first administrator's computer (B still pins her), then listed again without keys.
        await new ServerAdmin(owner).RemoveMemberAsync(org, annaRow);
        row["hasPqKey"] = false; row["status"] = 2;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: OnGet((path, json) =>
        {
            if (!path.EndsWith("/users", StringComparison.Ordinal) || json["data"] is not JsonArray list) return false;
            if (!list.OfType<JsonObject>().Any(m => m["email"]?.ToString() == "anna@esempio.it")) list.Add(row.DeepClone());
            return true;
        }));
        var o = await Reload(liar);
        var lb = new ServerAdmin(liar, new MemberKeyPins(storeB));
        Assert.Equal(0, await lb.CompletePqKeysAsync(o));
        Assert.DoesNotContain(seen, x => x.Item1.EndsWith("/pq-key", StringComparison.Ordinal));
        Assert.True(lb.AwaitsCheck(o, (await lb.MembersAsync(o)).Single(m => m.Email == "anna@esempio.it")));
        Assert.EndsWith("|pq", storeB[annaPin]);
        // Keys checked here and never given from here (confirmed before the reserved key existed, say): given once.
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "marco@esempio.it").PqKey = null; return db.SaveChanges(); });
        storeB[marcoPin] = storeB[marcoPin][..^"pq".Length] + "-";
        Assert.Equal(1, await lb.CompletePqKeysAsync(o));
        Assert.EndsWith("|pq", storeB[marcoPin]);
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "marco@esempio.it").PqKey = null; return db.SaveChanges(); });
        Assert.Equal(0, await lb.CompletePqKeysAsync(o));
    }
}
