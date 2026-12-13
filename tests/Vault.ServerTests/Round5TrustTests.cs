using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies, possibly with one insider holding the organization key: items or collections listed twice are
/// left out, an item seen reserved stays reserved, the recovery key never goes by itself and is pinned on this computer,
/// a removed member is forgotten, pins of earlier versions never take an e-mail from the server, unreserving unseals only
/// the items the person saw, a full item must be the one listed.
/// </summary>
public sealed class Round5TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea scelta dal titolare 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes what the server answers to a GET (a server that lies).</summary>
    private sealed class Lying(HttpMessageHandler inner, Func<string, JsonObject, bool> change) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var answer = await base.SendAsync(request, ct);
            if (request.Method != HttpMethod.Get || !answer.IsSuccessStatusCode) return answer;
            var text = await answer.Content.ReadAsStringAsync(ct);
            if (JsonNode.Parse(text) is not JsonObject json || !change(request.RequestUri!.AbsolutePath, json)) return answer;
            answer.Content = new StringContent(json.ToJsonString(), Encoding.UTF8, "application/json");
            return answer;
        }
    }

    /// <summary>Keeps what is sent to the server.</summary>
    private sealed class Capture(HttpMessageHandler inner, List<(string Path, string Body)> seen) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Content is not null) seen.Add((request.RequestUri!.AbsolutePath, await request.Content.ReadAsStringAsync(ct)));
            return await base.SendAsync(request, ct);
        }
    }

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, JsonObject, bool>? lie = null,
        List<(string, string)>? seen = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
        if (seen is not null) handler = new Capture(handler, seen);
        return await ServerAccount.SignInAsync(Url, email, Pw, "device-" + email, "Test", handler);
    }

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }

    /// <summary>The key check of the program, refusals kept for the test to look at.</summary>
    private static Func<ServerAccount, string?> Check(OrgKeyPins pins, List<KeysRefusal>? refusals = null) => a =>
    {
        if (pins.Check(Url, a) is not { } r) return null;
        refusals?.Add(r);
        return r.Kind + " " + r.OrgId;
    };

    /// <summary>An organization with an ordinary collection and a reserved one holding one item ("Banca").</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, Guid Ordinary, Guid Reserved, Guid Banca)> ReservedBanca()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var clienti = (await a.CollectionsAsync(org)).Single().Id;
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca-SEGRETA", "https://banca.example.com", "n");
        v.Database.Save();
        var bancaId = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId != null).Id);
        return (owner, await Reload(owner), clienti, r, bancaId);
    }

    private string ServerPassword(Guid id) => _server.Db(x => x.Ciphers.Single(c => c.Id == id)).Data;

    // ------------------------------------------------------------------ N1: an item listed twice

    [Fact]
    public async Task An_item_listed_twice_is_unreadable_with_every_copy_and_never_written()
    {
        var (owner, org, clienti, _, bancaId) = await ReservedBanca();
        var full = (await owner.Api.GetAsync($"api/pk/ciphers/{bancaId}"))!;
        var orgKey = org.Key!;   // the insider's knowledge
        var real = (JsonObject)full.DeepClone();
        real["collectionIds"] = new JsonArray(clienti.ToString()); real["reserved"] = false; real["edit"] = true;
        var decoy = (JsonObject)real.DeepClone();
        // A key of its own (round 21: a copy without one of an item seen with one is never opened), sealed with the organization key.
        var decoyKey = SymmetricKey.New();
        decoy["key"] = BwCrypto.Encrypt(decoyKey.Bytes, orgKey);
        decoy["name"] = BwCrypto.Encrypt("Banca", decoyKey);
        decoy["notes"] = null;
        decoy["login"] = new JsonObject { ["username"] = BwCrypto.Encrypt("tt", decoyKey), ["password"] = BwCrypto.Encrypt("x", decoyKey) };
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            var list = json["ciphers"]!.AsArray();
            foreach (var c in list.OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()).ToList()) list.Remove(c);
            list.Add(real.DeepClone()); list.Add(decoy.DeepClone());
            return true;
        });
        var lv = new ServerVault(liar) { KeyCheck = Check(pins) };
        await lv.LoadAsync();
        Assert.Equal(2, lv.Unreadable);
        Assert.DoesNotContain(lv.Database.Entries(), e => e.Title == "Banca");
        lv.Database.Root.AddEntry("Posta", "tt", "pw-posta", "https://posta.example.com", "");
        lv.Database.Save();
        Assert.DoesNotContain(seen, p => p.Item1.Contains(bancaId.ToString(), StringComparison.Ordinal));
        Assert.Equal("pw-banca-SEGRETA", ItemKeys.Password(ServerPassword(bancaId), org.ReservedKey!));
    }

    [Fact]
    public async Task An_item_seen_reserved_stays_reserved_when_a_later_reading_gives_a_copy_sealed_with_the_organization_key()
    {
        var (owner, org, clienti, _, bancaId) = await ReservedBanca();
        var orgKey = org.Key!;
        var full = (await owner.Api.GetAsync($"api/pk/ciphers/{bancaId}"))!;
        var decoy = (JsonObject)full.DeepClone();
        decoy["collectionIds"] = new JsonArray(clienti.ToString()); decoy["reserved"] = false; decoy["edit"] = true;
        // A key of its own (round 21: a copy without one of an item seen with one is never opened), sealed with the organization key.
        var decoyKey = SymmetricKey.New();
        decoy["key"] = BwCrypto.Encrypt(decoyKey.Bytes, orgKey);
        decoy["name"] = BwCrypto.Encrypt("Banca", decoyKey);
        decoy["notes"] = null;
        decoy["login"] = new JsonObject { ["username"] = BwCrypto.Encrypt("tt", decoyKey), ["password"] = BwCrypto.Encrypt("x", decoyKey) };
        var swap = false;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (path != "/api/sync" || !swap) return false;
            var list = json["ciphers"]!.AsArray();
            foreach (var c in list.OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()).ToList()) list.Remove(c);
            list.Add(decoy.DeepClone());
            return true;
        });
        var lv = new ServerVault(liar);
        await lv.LoadAsync();   // the real item, sealed with the reserved key
        swap = true;
        await lv.LoadAsync();   // only the copy sealed with the organization key
        var e = lv.Database.Entries().Single(x => x.Title == "Banca");
        e.Edit(ed => ed.Password = "NEW-secret");
        lv.Database.Save();
        var put = JsonNode.Parse(seen.Last(p => p.Item1 == $"/api/ciphers/{bancaId}").Item2)!;
        Assert.Null(ItemKeys.Password(put.ToJsonString(), orgKey));
        Assert.Equal("NEW-secret", ItemKeys.Password(ServerPassword(bancaId), org.ReservedKey!));
    }

    // ------------------------------------------------------------------ N2: a collection listed twice

    [Fact]
    public async Task A_collection_listed_twice_is_left_out_and_nothing_is_sealed_for_it_with_the_organization_key()
    {
        var (owner, org, _, r, bancaId) = await ReservedBanca();
        var orgKey = org.Key!;
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        await new ServerVault(await Account("titolare@esempio.it", register: false)) { KeyCheck = Check(pins) }.LoadAsync();
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            var cols = json["collections"]!.AsArray();
            var fake = (JsonObject)cols.OfType<JsonObject>().Single(c => c["id"]?.ToString() == r.ToString()).DeepClone();
            fake["reserved"] = false;
            fake["name"] = BwCrypto.Encrypt("Banche​", orgKey);
            cols.Insert(0, fake);
            return true;
        });
        var lv = new ServerVault(liar) { KeyCheck = Check(pins) };
        await lv.LoadAsync();
        Assert.DoesNotContain(lv.Database.Groups(), g => g.Name.StartsWith("Banche", StringComparison.Ordinal));
        Assert.False(liar.Orgs.Values.Single().CollectionsReserved.ContainsKey(r));
        // Still named reserved by the list of collections kept on this computer: what is in it keeps the reserved key.
        Assert.True(liar.Orgs.Values.Single().Manifest!.IsListedReserved(r));
        var banca = lv.Database.Entries().Single(x => x.Title == "Banca");
        await lv.EnsureFullAsync(banca);
        lv.Database.Entries().Single(x => x.Title == "Banca").Edit(ed => ed.Notes = "changed");
        try { lv.Database.Save(); } catch (ServerSaveException) { }   // outside any collection shown: refused, never re-sealed
        Assert.Equal("pw-banca-SEGRETA", ItemKeys.Password(ServerPassword(bancaId), org.ReservedKey!));
    }

    [Fact]
    public async Task An_organization_or_folder_listed_twice_and_ids_that_do_not_read_are_left_out_without_ending_the_reading()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        await Reload(owner);
        var twiceOrg = false;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            var cols = json["collections"]!.AsArray();
            var bad = (JsonObject)cols.OfType<JsonObject>().First().DeepClone();
            bad["id"] = "not-an-id"; bad["organizationId"] = "nor-this";
            cols.Add(bad);
            json["folders"] = new JsonArray(new JsonObject { ["id"] = "nope", ["name"] = "x" });
            if (twiceOrg)
            {
                var orgs = json["profile"]!["organizations"]!.AsArray();
                orgs.Add(orgs[0]!.DeepClone());
            }
            return true;
        });
        var lv = new ServerVault(liar);
        await lv.LoadAsync();
        Assert.Single(liar.Orgs);
        Assert.Contains(lv.Database.Groups(), g => g.Name == "Clienti");
        twiceOrg = true;
        await lv.LoadAsync();
        Assert.Empty(liar.Orgs);
    }

    // ------------------------------------------------------------------ N3: the recovery key never by itself, removed members forgotten

    [Fact]
    public async Task A_removed_administrator_listed_again_gets_neither_the_recovery_key_nor_the_organization_keys()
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
        Assert.Empty(store);   // forgotten with the removal

        row["hasRecoveryKey"] = false; row["status"] = 2; row["type"] = 1; row["hasPqKey"] = false;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.EndsWith("/users", StringComparison.Ordinal) || json["data"] is not JsonArray list) return false;
            if (!list.OfType<JsonObject>().Any(m => m["email"]?.ToString() == "anna@esempio.it")) list.Add(row.DeepClone());
            return true;
        });
        var o = await Reload(liar);
        var la = new ServerAdmin(liar, new MemberKeyPins(store));
        await la.SetRecoveryPolicyAsync(o, 1);
        Assert.Equal(0, await la.CompletePqKeysAsync(await Reload(liar)));
        Assert.DoesNotContain(seen, x => x.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal) || x.Item1.EndsWith("/pq-key", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Turning_recovery_on_hands_the_recovery_key_to_nobody_even_to_administrators_confirmed_naming_the_role()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["anna@esempio.it"], 1, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("anna@esempio.it");
        var admin = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "anna@esempio.it"), roleShown: true);
        await admin.SetRecoveryPolicyAsync(org, 1);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(x => x.Email == "anna@esempio.it").RecoveryKey));
        var o = await Reload(owner);
        var m = (await admin.MembersAsync(o)).Single(x => x.Email == "anna@esempio.it");
        Assert.True(admin.AwaitsCheck(o, m));
        // Only the explicit hand-over, whose question names the person and the role.
        await admin.HandOverKeysAsync(o, m, roleShown: true);
        Assert.Equal(o.RecoverySeed, (await Account("anna@esempio.it", register: false)).Orgs.Values.Single().RecoverySeed);
    }

    // ------------------------------------------------------------------ N4: the recovery public key pinned

    [Fact]
    public async Task A_recovery_key_swapped_with_a_check_made_by_an_insider_is_refused_where_the_real_one_was_pinned()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("marco@esempio.it");
        var admin = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        foreach (var m in (await admin.MembersAsync(org)).Where(m => m.Status == 1)) await admin.ConfirmAsync(org, m);
        // The owner's computer: the pins of the keys, the recovery key pinned the moment it is made.
        var ownerStore = new Dictionary<string, string>();
        var ownerPins = new OrgKeyPins(ownerStore);
        var ov = new ServerVault(owner) { KeyCheck = Check(ownerPins) };
        await ov.LoadAsync();
        owner.MadeHere = a => ownerPins.PinMadeHere(a);
        await admin.SetRecoveryPolicyAsync(owner.Orgs.Values.Single(), 2);
        Assert.Equal("1", Assert.Single(ownerStore.Values).Split('|')[4]);   // the recovery key, and "1": made here
        // Marco sees the real key once (and joins), then the server and an insider swap it.
        var marcoStore = new Dictionary<string, string>();
        var marco = await Account("marco@esempio.it", register: false);
        await new ServerVault(marco) { KeyCheck = Check(new OrgKeyPins(marcoStore)) }.LoadAsync();
        Assert.Single(marco.RecoveryRequired);

        var orgKey = org.Key!;
        var (pub2, seed2) = PqCrypto.NewKeyPair();
        var check2 = BwCrypto.Encrypt(SHA256.HashData(pub2), orgKey);
        var ownerPq = owner.PqPublicKey!;
        Func<string, JsonObject, bool> swap = (path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>())
            {
                o["pkRecoveryPublicKey"] = Convert.ToBase64String(pub2);
                o["pkRecoveryPublicKeyCheck"] = check2;
                if (prof["email"]?.ToString() == "titolare@esempio.it") o["pkRecoveryKey"] = PqCrypto.Seal(seed2, ownerPq);
            }
            return true;
        };
        foreach (var (email, store) in new[] { ("titolare@esempio.it", ownerStore), ("marco@esempio.it", marcoStore) })
        {
            var refusals = new List<KeysRefusal>();
            var liar = await Account(email, register: false, lie: swap);
            await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(liar) { KeyCheck = Check(new OrgKeyPins(store), refusals) }.LoadAsync());
            Assert.Equal(KeysChange.RecoveryKey, Assert.Single(refusals).Kind);
        }
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").ResetPasswordKey));
    }

    [Fact]
    public async Task A_recovery_key_seen_before_and_hidden_now_is_never_made_again()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await new ServerVault(owner) { KeyCheck = Check(pins) }.LoadAsync();
        owner.MadeHere = a => pins.PinMadeHere(a);
        await new ServerAdmin(owner).SetRecoveryPolicyAsync(owner.Orgs.Values.Single(), 1);
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var o in json["profile"]!["organizations"]!.AsArray().OfType<JsonObject>()) { o.Remove("pkRecoveryPublicKey"); o.Remove("pkRecoveryKey"); }
            return true;
        });
        await new ServerVault(liar) { KeyCheck = Check(pins) }.LoadAsync();   // a key missing is no change
        var o = liar.Orgs.Values.Single();
        Assert.Null(o.RecoveryPublicKey);
        Assert.NotNull(o.PinnedRecovery);
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(liar).SetRecoveryPolicyAsync(o, 2));
    }

    // ------------------------------------------------------------------ N5: unreserving unseals only what the person saw

    [Fact]
    public async Task Unreserving_unseals_only_the_items_listed_to_the_person_never_one_the_server_lists_there_afterwards()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r1 = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Archivio").AddEntry("Vecchio", "tt", "pw-vecchio", "", "");
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.example.com", "");
        v.Database.Save();
        var bancaId = _server.Db(db => db.Ciphers.ToList().Single(c => JsonNode.Parse(c.Data)!["login"]!["uris"] is not null).Id);
        var lie = false;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync" || !lie) return false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()))
                c["collectionIds"] = new JsonArray(r1.ToString());
            return true;
        });
        var lv = new ServerVault(liar); await lv.LoadAsync();
        // What the question lists: the person reads the titles.
        var listed = lv.ItemsLeavingReserved(org.Id, r1);
        Assert.Equal(["Vecchio"], listed.Select(i => i.Title));
        // The server lists Banca in Archivio from the next reading on: it is not among the items the person accepted.
        lie = true;
        await lv.LoadAsync();
        Assert.Contains(lv.ItemsLeavingReserved(org.Id, r1), i => i.Title == "Banca");   // a new question would show it
        await lv.SetCollectionReservedAsync(org.Id, r1, false, listed.Select(i => i.Id).ToList());
        var reserved = liar.Orgs.Values.Single().ReservedKey!;
        Assert.Equal("pw-banca", ItemKeys.Password(ServerPassword(bancaId), reserved));
        var vecchio = _server.Db(db => db.Ciphers.Single(c => c.Id == listed[0].Id));
        Assert.Equal("pw-vecchio", ItemKeys.Password(vecchio.Data, org.Key!));
    }

    // ------------------------------------------------------------------ N6: a pin of an earlier version takes no e-mail

    [Fact]
    public async Task A_pin_of_an_earlier_version_never_takes_the_email_the_server_lists_and_recovery_waits_for_a_new_check()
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
        await admin.SetRecoveryPolicyAsync(org, 1);
        await marco.SetRecoveryAsync(await Reload(marco), true);
        await lucia.SetRecoveryAsync(await Reload(lucia), true);
        foreach (var k in store.Keys.ToList()) store[k] = store[k].Split('|')[0] + "|2";   // as 0.3.36 wrote them
        var before = store.ToDictionary();
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (path.EndsWith("/users", StringComparison.Ordinal) && json["data"] is JsonArray list)
            {
                list.OfType<JsonObject>().Single(m => m["email"]?.ToString() == "marco@esempio.it").Remove("email");
                foreach (var m in list.OfType<JsonObject>().Where(m => m["email"]?.ToString() == "lucia@esempio.it")) { m["email"] = "marco@esempio.it"; m["name"] = "Marco"; }
                return true;
            }
            if (path.Contains("/recovery/users/", StringComparison.Ordinal)) { json["email"] = "marco@esempio.it"; return true; }
            return false;
        });
        var o = await Reload(liar);
        var la = new ServerAdmin(liar, pins);
        var shownAsMarco = (await la.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        Assert.Null(la.PinnedEmail(o, shownAsMarco));
        Assert.True(la.AwaitsCheck(o, shownAsMarco));   // the new check is offered
        var e = await Assert.ThrowsAsync<RecoveryCheckException>(() => la.RecoverAsync(o, shownAsMarco, Temp));
        Assert.True(e.NeverChecked);
        Assert.DoesNotContain(seen, s => s.Item1.Contains("/recovery/users/", StringComparison.Ordinal));
        Assert.Equal(before, store);   // nothing taken from the server

        // Checked again with the real Marco (honest listing): the e-mail is pinned and recovery goes on.
        var real = (await admin.MembersAsync(await Reload(owner))).Single(x => x.Email == "marco@esempio.it");
        await admin.HandOverKeysAsync(await Reload(owner), real);
        Assert.Equal("marco@esempio.it", admin.PinnedEmail(org, real));
        Assert.False(admin.AwaitsCheck(await Reload(owner), real));
        await admin.RecoverAsync(await Reload(owner), real, Temp);
    }

    // ------------------------------------------------------------------ N7: refused keys in the path without the server

    [Fact]
    public async Task Keys_refused_when_opening_the_copy_on_the_computer_are_said_with_their_kind()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var v = new ServerVault(owner);
        await v.LoadAsync();
        var copy = v.OfflineCopy();
        var orgId = owner.Orgs.Keys.Single();
        var store = new Dictionary<string, string> { [OrgKeyPins.Prefix(Url, owner.Email) + orgId] = "0123456789abcdef0123456789abcdef|" };
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => ServerVault.OpenOfflineAsync(copy, Url, owner.Email, Pw, "device-x", "Test",
            handler: _server.Server.CreateHandler(), keyCheck: Check(new OrgKeyPins(store), refusals)));
        Assert.Equal(KeysChange.OrgKey, Assert.Single(refusals).Kind);
    }

    // ------------------------------------------------------------------ N8: the full item is the one listed

    [Fact]
    public async Task A_full_item_that_is_another_one_or_opens_with_the_organization_key_is_not_taken()
    {
        var (owner, org, _, _, bancaId) = await ReservedBanca();
        var orgKey = org.Key!;
        var mode = 0;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != $"/api/pk/ciphers/{bancaId}" || mode == 0) return false;
            if (mode == 1)
            {
                json["key"] = null;
                json["name"] = BwCrypto.Encrypt("Banca", orgKey);
                json["notes"] = null;
                json["login"] = new JsonObject { ["username"] = BwCrypto.Encrypt("tt", orgKey), ["password"] = BwCrypto.Encrypt("x", orgKey) };
            }
            else json["id"] = Guid.NewGuid().ToString();
            return true;
        });
        var lv = new ServerVault(liar);
        foreach (var m in new[] { 1, 2 })
        {
            mode = m;
            await lv.LoadAsync();
            var e = lv.Database.Entries().Single(x => x.Title == "Banca");
            await Assert.ThrowsAsync<ServerRefusedException>(() => lv.EnsureFullAsync(e));
            Assert.True(lv.Rights(e)!.NeedsFetch);
        }
        mode = 0;
        await lv.LoadAsync();
        var ok = lv.Database.Entries().Single(x => x.Title == "Banca");
        await lv.EnsureFullAsync(ok);
        Assert.Equal("pw-banca-SEGRETA", lv.Database.Entries().Single(x => x.Title == "Banca").Password);
    }

    // ------------------------------------------------------------------ Low: a reserved collection made here is pinned at once

    [Fact]
    public async Task A_reserved_collection_made_here_is_pinned_at_once_also_if_the_archive_is_locked_before_the_next_reading()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        await new ServerVault(owner) { KeyCheck = Check(pins) }.LoadAsync();
        owner.MadeHere = a => pins.PinMadeHere(a);
        var r = await new ServerAdmin(owner).CreateCollectionAsync(owner.Orgs.Values.Single(), "Banche", reserved: true);
        // The list written here (number 2: the first one came with the organization) is kept at once.
        Assert.Equal("2", Assert.Single(store.Values).Split('|')[5]);
        owner.Dispose();   // locked before any new reading

        // The server says it is ordinary at the next sign-in, and drops the list: still reserved, not taken as the first sight.
        _server.Db(db =>
        {
            var c = db.Collections.Single(c => c.Id == r); c.Reserved = false;
            var o = db.Organizations.Single(); o.Manifest = null; o.ManifestVersion = 0;
            return db.SaveChanges();
        });
        var again = await Account("titolare@esempio.it", register: false);
        var v = new ServerVault(again) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        Assert.True(v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == "Banche")));
    }
}
