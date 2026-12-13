using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies, possibly with one insider, must never get reserved content, the recovery key or another member's
/// user key: a role never shown is never pinned, the e-mail is pinned with the keys, an item moved to the reserved key
/// gets no content readable with its old item key, unreserving one collection never unseals items of another, and the
/// key pins are forgotten only as far as what changed.
/// </summary>
public sealed class Round4TrustTests : IDisposable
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

    // ------------------------------------------------------------------ R4-1: a role not shown is not pinned

    [Fact]
    public async Task A_role_the_question_did_not_name_is_not_pinned_and_the_recovery_key_never_follows_by_itself()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        await new ServerAdmin(owner).SetRecoveryPolicyAsync(org, 1);
        org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("marco@esempio.it");

        // At the confirmation the server tells marco is an administrator who has the recovery key already.
        var lieHas = true;
        var store = new Dictionary<string, string>();
        var pins = new MemberKeyPins(store);
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.EndsWith("/users", StringComparison.Ordinal) || json["data"] is not JsonArray list) return false;
            foreach (var m in list.OfType<JsonObject>().Where(m => m["email"]?.ToString() == "marco@esempio.it")) { m["type"] = 1; m["hasRecoveryKey"] = lieHas; }
            return true;
        });
        var o = await Reload(liar);
        var admin = new ServerAdmin(liar, pins);
        var target = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        await admin.ConfirmAsync(o, target);   // the question did not name the role
        Assert.EndsWith("||marco@esempio.it|pq", Assert.Single(store.Values));
        lieHas = false;
        Assert.DoesNotContain(seen, s => s.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal));
        // A hand-over whose question does not name the role does not hand the recovery key either.
        target = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        Assert.True(admin.AwaitsCheck(o, target));
        await admin.HandOverKeysAsync(o, target);
        Assert.DoesNotContain(seen, s => s.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal));
        Assert.Null(_server.Db(db => db.OrgUsers.Single(x => x.Email == "marco@esempio.it").RecoveryKey));
        // Named in the question: pinned, and only then sent (the honest server still refuses a plain user).
        await admin.HandOverKeysAsync(o, target, roleShown: true);
        Assert.Contains(seen, s => s.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal));
        Assert.EndsWith("|1|marco@esempio.it|pq", Assert.Single(store.Values));
    }

    [Fact]
    public async Task A_member_pin_not_in_the_current_form_is_no_pin_and_no_email_is_taken_from_the_server()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["anna@esempio.it"], 1, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await Account("anna@esempio.it");
        var store = new Dictionary<string, string>();
        var admin = new ServerAdmin(owner, new MemberKeyPins(store));
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "anna@esempio.it"), roleShown: true);
        var id = store.Keys.Single();
        Assert.EndsWith("|1|anna@esempio.it|pq", store[id]);
        // A pin in a form of a test build before 0.4 (fingerprint and role only, or without the mark of the keys handed over):
        // no pin at all, never a refusal; nothing is taken from the server.
        var pin = store[id];
        await admin.SetRecoveryPolicyAsync(org, 1);
        foreach (var legacy in new[] { pin.Split('|')[0], pin.Split('|')[0] + "|1", string.Join("|", pin.Split('|')[..3]), pin + "|x", pin.Replace("|pq", "|?") })
        {
            store[id] = legacy;
            var m = (await admin.MembersAsync(await Reload(owner))).Single(x => x.Email == "anna@esempio.it");
            Assert.False(admin.Trusts(org, m));
            Assert.Equal(legacy, store[id]);
            Assert.Null(admin.PinnedEmail(org, m));
            Assert.True(admin.AwaitsCheck(await Reload(owner), m));                // the recovery key waits for a hand-over naming the role
        }
        store[id] = pin;
        Assert.True(admin.Trusts(org, (await admin.MembersAsync(await Reload(owner))).Single(x => x.Email == "anna@esempio.it")));
    }

    // ------------------------------------------------------------------ R4-2: unreserving one collection never unseals another

    [Fact]
    public async Task Unreserving_a_collection_keeps_the_reserved_key_for_items_the_server_lists_there_but_also_in_another_reserved_one()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r1 = await a.CreateCollectionAsync(org, "Archivio", reserved: true);
        var r2 = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.example.com", "n");
        v.Database.Groups().Single(g => g.Name == "Archivio").AddEntry("Vecchio", "tt", "pw-vecchio", "https://vecchio.example.com", "n");
        v.Database.Save();
        var bancaId = _server.Db(db => db.CollectionCiphers.Single(cc => cc.CollectionId == r2).CipherId);
        string Name(Guid id) => _server.Db(x => x.Ciphers.Single(c => c.Id == id)).Data;
        var vecchioId = _server.Db(db => db.CollectionCiphers.Single(cc => cc.CollectionId == r1).CipherId);

        // The server adds Archivio to Banca's collections in every synchronization.
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()))
                c["collectionIds"]!.AsArray().Add(r1.ToString());
            return true;
        });
        var lv = new ServerVault(liar); await lv.LoadAsync();
        await lv.SetCollectionReservedAsync(org.Id, r1, false);
        var keys = liar.Orgs.Values.Single();
        // Banca, really only in the reserved Banche, keeps the reserved key; Vecchio, really in Archivio, goes to the organization key.
        Assert.Equal("Banca", ItemKeys.Name(Name(bancaId), keys.ReservedKey!));
        Assert.Null(ItemKeys.Name(Name(bancaId), keys.Key!));
        Assert.Equal("Vecchio", ItemKeys.Name(Name(vecchioId), keys.Key!));
    }

    [Fact]
    public async Task Unreserving_a_collection_does_not_unseal_an_item_the_server_adds_to_it_after_the_change()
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
        // After the change the server lists Banca only in Archivio, and Banche as ordinary too.
        var after = false;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync" || !after) return false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>().Where(c => c["id"]?.ToString() == bancaId.ToString()))
                c["collectionIds"] = new JsonArray(r1.ToString());
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        });
        var lv = new ServerVault(liar); await lv.LoadAsync();
        after = true;
        await lv.SetCollectionReservedAsync(org.Id, r1, false);
        Assert.Equal("Banca", ItemKeys.Name(_server.Db(x => x.Ciphers.Single(c => c.Id == bancaId)).Data, liar.Orgs.Values.Single().ReservedKey!));
    }

    // ------------------------------------------------------------------ R4-3: no old item key after a move to the reserved key

    [Fact]
    public async Task An_item_with_its_own_key_made_reserved_is_sealed_so_that_the_old_item_key_opens_nothing_new()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var clienti = (await a.CollectionsAsync(org)).Single().Id;
        // An item made by a Bitwarden app: with its own item key, sealed with the organization key.
        var itemKey = SymmetricKey.New();
        var oldKeyField = BwCrypto.Encrypt(itemKey.Bytes, org.Key!);
        await owner.Api.PostAsync("api/ciphers/create", new
        {
            cipher = new
            {
                type = 1, organizationId = org.Id.ToString(), key = oldKeyField,
                name = BwCrypto.Encrypt("Banca", itemKey), notes = (string?)null,
                login = new { username = BwCrypto.Encrypt("tt", itemKey), password = BwCrypto.Encrypt("old-pw", itemKey) },
            },
            collectionIds = new[] { clienti },
        });
        var v = new ServerVault(owner); await v.LoadAsync();
        await v.SetCollectionReservedAsync(org.Id, clienti, true);
        await v.LoadAsync();
        var e = v.Database.Entries().Single(x => x.Title == "Banca");
        await v.EnsureFullAsync(e);
        e = v.Database.Entries().Single(x => x.Title == "Banca");
        e.Edit(ed => ed.Password = "NEW-secret-after-reserving");
        v.Database.Save();
        var cipher = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId != null));
        var now = JsonNode.Parse(cipher.Data)!;
        var password = now["login"]!["password"]!.ToString();
        var reserved = v.Account.Orgs.Values.Single().ReservedKey!;
        // A new item key of its own, sealed with the reserved key: the old item key (known to whoever had the organization
        // key) opens nothing, neither does the organization key.
        Assert.NotNull(cipher.Key);
        var newKey = new SymmetricKey(BwCrypto.Decrypt(cipher.Key!, reserved));
        Assert.NotEqual(itemKey.Bytes, newKey.Bytes);
        Assert.Null(ItemKeys.Password(cipher.Data, v.Account.Orgs.Values.Single().Key!));
        Assert.Equal("NEW-secret-after-reserving", ItemKeys.Password(cipher.Data, reserved));
        Assert.Throws<CryptographicException>(() => BwCrypto.DecryptString(password, itemKey));
        Assert.Throws<CryptographicException>(() => BwCrypto.DecryptString(now["name"]!.ToString(), itemKey));
        // Changes that keep the owner key keep the item key (an item of the Bitwarden apps stays as they made it).
        var personalKey = SymmetricKey.New();
        await owner.Api.PostAsync("api/ciphers", new
        {
            type = 1, key = BwCrypto.Encrypt(personalKey.Bytes, owner.UserKey), name = BwCrypto.Encrypt("Posta", personalKey),
            login = new { username = BwCrypto.Encrypt("tt", personalKey), password = BwCrypto.Encrypt("pw", personalKey) },
        });
        await v.LoadAsync();
        v.Database.Entries().Single(x => x.Title == "Posta").Edit(ed => ed.Password = "pw-2");
        v.Database.Save();
        var posta = _server.Db(db => db.Ciphers.Single(c => c.OrganizationId == null));
        Assert.Equal(personalKey.Bytes, BwCrypto.Decrypt(posta.Key!, owner.UserKey));
    }

    // ------------------------------------------------------------------ R4-4: the e-mail pinned with the keys

    [Fact]
    public async Task A_recovery_of_one_member_labelled_as_another_is_refused_and_the_honest_one_works()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, ["marco@esempio.it", "lucia@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var marco = await Account("marco@esempio.it");
        var lucia = await Account("lucia@esempio.it");
        var pins = new MemberKeyPins(new Dictionary<string, string>());
        var admin = new ServerAdmin(owner, pins);
        foreach (var m in (await admin.MembersAsync(org)).Where(m => m.Status == 1)) await admin.ConfirmAsync(org, m);
        await admin.SetRecoveryPolicyAsync(org, 1);
        await marco.SetRecoveryAsync(await Reload(marco), true);
        await lucia.SetRecoveryAsync(await Reload(lucia), true);

        // The server labels Lucia's entry with Marco's e-mail, and answers the recovery with Marco's e-mail too.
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
        var e = await Assert.ThrowsAsync<RecoveryCheckException>(() => la.RecoverAsync(o, shownAsMarco, Temp));
        Assert.True(e.NeverChecked);
        Assert.DoesNotContain(seen, s => s.Item1.Contains("/recovery/users/", StringComparison.Ordinal));

        // The honest server: Marco is recovered, and the question names the e-mail his keys were checked for.
        var real = (await admin.MembersAsync(await Reload(owner))).Single(x => x.Email == "marco@esempio.it");
        Assert.Equal("marco@esempio.it", admin.PinnedEmail(org, real));
        await admin.RecoverAsync(await Reload(owner), real, Temp);
        Assert.True((await ServerAccount.SignInAsync(Url, "marco@esempio.it", Temp, "d", "Test", _server.Server.CreateHandler())).MustChangePassword);
    }

    // ------------------------------------------------------------------ R4-5: what is forgotten when keys are accepted

    [Fact]
    public async Task A_reserved_collection_made_ordinary_without_a_tag_stays_reserved_and_with_one_turns_ordinary_its_items_keeping_the_reserved_key()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var store1 = new Dictionary<string, string>();
        var store2 = new Dictionary<string, string>();
        var second = await Account("titolare@esempio.it", register: false);
        var v2 = new ServerVault(second) { KeyCheck = Check(new OrgKeyPins(store2)) };
        await v2.LoadAsync();
        v2.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.example.com", "n");
        v2.Database.Save();
        var pinBefore = store2.Values.Single();
        var v1 = new ServerVault(owner) { KeyCheck = Check(new OrgKeyPins(store1)) };
        await v1.LoadAsync();
        // The insider unreserves on the server directly, without unsealing anything (as a co-administrator elsewhere would first).
        await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{r}", new { reserved = false });

        // Without a new list of collections from someone holding the reserved key: no question, nothing to acknowledge, it
        // stays reserved (the list names it reserved).
        var pins2 = new OrgKeyPins(store2);
        second.KeptManifestVersion = o => pins2.KeptManifestVersion(Url, "titolare@esempio.it", o);
        var still = new ServerVault(second) { KeyCheck = Check(pins2) };
        await still.LoadAsync();
        Assert.True(still.IsReservedGroup(still.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.Equal(pinBefore.Split('|')[..3], store2.Values.Single().Split('|')[..3]);
        // An administrator holding the reserved key makes it ordinary from Passwordkept (nothing unsealed): the list says so.
        await v1.LoadAsync();
        await v1.SetCollectionReservedAsync(org.Id, r, false, []);
        var after = new ServerVault(second) { KeyCheck = Check(pins2) };
        await after.LoadAsync();
        // Listed ordinary now, but it still holds Banca, sealed with the reserved key, which no decision made on this
        // computer unseals: for this administrator it stays reserved, waiting for a decision with the items listed (round 18).
        Assert.True(after.IsReservedGroup(after.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.True(second.Orgs.Values.Single().KindUnconfirmed.Contains(r));
        Assert.True(second.Orgs.Values.Single().ReservedItemsUnexpected);
        Assert.Empty(after.KindsToComplete(org.Id));
        Assert.DoesNotContain(r.ToString(), store2.Values.Single().Split('|')[2]);
        // Banca keeps the reserved key: being in an ordinary collection now is not this computer's doing.
        Assert.Equal(0, await after.RekeyAsync());
        Assert.Equal("Banca", ItemKeys.Name(_server.Db(db => db.Ciphers.Single(c => c.OrganizationId != null)).Data, second.Orgs.Values.Single().ReservedKey!));
    }

    [Fact]
    public async Task An_organization_key_change_shows_its_fingerprint_and_a_reserved_key_change_is_never_accepted()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var (key, reserved) = owner.OrgKeyFingerprints()[org.Id];
        var id = OrgKeyPins.Prefix(Url, owner.Email) + org.Id;

        // The organization key differs from the pinned one: refused with the fingerprint of the key given now.
        var store = new Dictionary<string, string> { [id] = "0000|" + reserved };
        var refusal = new OrgKeyPins(store).Check(Url, owner);
        Assert.Equal(KeysChange.OrgKey, refusal!.Kind);
        Assert.Equal(org.KeyFingerprint, refusal.OrgFingerprint);
        Assert.Equal(ServerAccount.OrgFingerprint(org.Key!), refusal.OrgFingerprint);
        Assert.Matches("^[0-9A-F]{4}(-[0-9A-F]{4}){5}$", refusal.OrgFingerprint!);
        Assert.Equal(reserved is null ? null : org.ReservedKeyFingerprint, refusal.ReservedFingerprint);
        // Never accepted with a click: refused again at every check, the pin as it was.
        Assert.Equal(KeysChange.OrgKey, new OrgKeyPins(store).Check(Url, owner)!.Kind);
        Assert.Equal("0000|" + reserved, store[id]);
        // The way back: this server removed from this computer (everything of this server and e-mail, nothing else), then
        // the next sign-in is a first one.
        var otherServer = OrgKeyPins.Prefix("https://altro.esempio.it", owner.Email) + Guid.NewGuid();
        store[otherServer] = "abcd|ef01";
        Assert.True(new OrgKeyPins(store).Forget(Url, owner.Email));
        Assert.Equal([otherServer], store.Keys);
        Assert.Null(new OrgKeyPins(store).Check(Url, owner));
        Assert.Equal(key, store[id].Split('|')[0]);

        // The reserved key differs (or is missing) while the organization key is the same: a change of its own kind.
        store = new Dictionary<string, string> { [id] = key + "|1111" };
        Assert.Equal(KeysChange.ReservedKey, new OrgKeyPins(store).Check(Url, owner)!.Kind);
        Assert.Equal(key + "|1111", store[id]);   // nothing forgotten

        // The keys of the account itself: refused before any check of the pins, with nothing to accept.
        var liar = Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : null;
            if (prof is null) return false;
            prof["pqPublicKey"] = Convert.ToBase64String(new byte[1568]);
            return true;
        });
        var signedIn = await liar;
        var refusals = new List<KeysRefusal>();
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(signedIn) { KeyCheck = Check(new OrgKeyPins(store), refusals) }.LoadAsync());
        Assert.Empty(refusals);
    }

    [Fact]
    public async Task A_new_reserved_key_made_at_the_sign_in_is_said_once()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "titolare@esempio.it").PqKey = null; return db.SaveChanges(); });
        bool Strip(string path, JsonObject json)
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>()) { o["pqKey"] = null; o["reservedKeyExists"] = false; }
            return true;
        }
        var liar = await Account("titolare@esempio.it", register: false, lie: Strip);
        await new ServerVault(liar).LoadAsync();
        Assert.NotNull(liar.Orgs.Values.Single().ReservedKey);
        Assert.Equal(["Azienda"], liar.TakeReservedKeyNotice());
        Assert.Empty(liar.TakeReservedKeyNotice());
    }

    // ------------------------------------------------------------------ R4-6: made reserved here, pinned at once

    [Fact]
    public async Task A_collection_made_reserved_here_is_pinned_at_once_whatever_the_server_says_afterwards()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner);
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var clienti = (await a.CollectionsAsync(org)).Single().Id;
        var store = new Dictionary<string, string>();
        var pins = new OrgKeyPins(store);
        // From now on the server says no collection is reserved.
        var lie = false;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync" || !lie) return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        });
        var v = new ServerVault(liar) { KeyCheck = Check(pins) };
        await v.LoadAsync();
        lie = true;
        // Made reserved from the vault: the reading right after it keeps it reserved, and pinned.
        await v.SetCollectionReservedAsync(org.Id, clienti, true);
        Assert.Equal("2", store.Values.Single().Split('|')[5]);   // the list written here, kept at once
        Assert.True(v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == "Clienti")));
        // Made reserved from the Company page: the same at the next reading.
        var made = await new ServerAdmin(liar).CreateCollectionAsync(liar.Orgs.Values.Single(), "Banche", reserved: true);
        var next = new ServerVault(liar) { KeyCheck = Check(pins) };
        await next.LoadAsync();
        Assert.True(next.IsReservedGroup(next.Database.Groups().Single(g => g.Name == "Banche")));
        Assert.True(next.IsReservedGroup(next.Database.Groups().Single(g => g.Name == "Clienti")));
        Assert.Equal("3", store.Values.Single().Split('|')[5]);
        Assert.True(liar.Orgs.Values.Single().Manifest!.IsListedReserved(made));
    }

    // ------------------------------------------------------------------ an item without a name

    [Fact]
    public async Task An_item_without_a_name_is_counted_unreadable_and_the_rest_is_read()
    {
        var owner = await Account("titolare@esempio.it");
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Root.AddEntry("Banca", "tt", "pw", "https://banca.example.com", "");
        v.Database.Save();
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            var copy = (JsonObject)json["ciphers"]![0]!.DeepClone();
            copy["id"] = Guid.NewGuid().ToString();
            copy.Remove("name");
            json["ciphers"]!.AsArray().Add(copy);
            var noId = (JsonObject)json["ciphers"]![0]!.DeepClone();
            noId["id"] = "not-an-id";
            json["ciphers"]!.AsArray().Add(noId);
            return true;
        });
        var lv = new ServerVault(liar);
        await lv.LoadAsync();
        Assert.Equal(2, lv.Unreadable);
        Assert.Single(lv.Database.Entries(), e => e.Title == "Banca");
    }
}
