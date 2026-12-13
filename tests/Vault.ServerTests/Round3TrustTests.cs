using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies must never get the organization keys, the reserved key, the recovery key or a user key:
/// recovery bound to the checked fingerprint, the recovery key only to roles this administrator confirmed,
/// reserved items never moved to the organization key by what the server says, no new reserved key over a hidden one.
/// </summary>
public sealed class Round3TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea scelta dal titolare 2026!";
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

    /// <summary>Records what the client sends (the server's view of the request bodies).</summary>
    private sealed class Capture(HttpMessageHandler inner, List<(string Path, string Body)> seen) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Content is not null) seen.Add((request.RequestUri!.AbsolutePath, await request.Content.ReadAsStringAsync(ct)));
            return await base.SendAsync(request, ct);
        }
    }

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, JsonObject, bool>? lie = null,
        List<(string, string)>? seen = null, string pw = Pw)
    {
        if (register) await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
        if (seen is not null) handler = new Capture(handler, seen);
        return await ServerAccount.SignInAsync("http://localhost", email, pw, "device-" + email, "Test", handler);
    }

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }
    private static MemberKeyPins Pins() => new(new Dictionary<string, string>());

    /// <summary>An owner, an organization, a member invited with <paramref name="type"/> who created the account.</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, ServerAccount Member)> Waiting(string member = "marco@esempio.it", int type = 2)
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, [member], type, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        return (owner, org, await Account(member));
    }

    /// <summary>Marco confirmed (pinned) and enrolled in account recovery; the owner holds the recovery key.</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, ServerAccount Marco, MemberKeyPins Pins)> Enrolled()
    {
        var (owner, org, marco) = await Waiting();
        var pins = Pins();
        var admin = new ServerAdmin(owner, pins);
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        await admin.SetRecoveryPolicyAsync(org, 1);
        await marco.SetRecoveryAsync(await Reload(marco), true);
        return (owner, await Reload(owner), marco, pins);
    }

    private static bool PostedRecovery(List<(string Path, string Body)> seen) =>
        seen.Any(s => s.Path.Contains("/recovery/users/", StringComparison.Ordinal));

    // ------------------------------------------------------------------ P1: recovery bound to the checked keys

    [Fact]
    public async Task Recovery_with_a_user_key_of_the_servers_own_is_refused_and_nothing_is_sent()
    {
        var (owner, org, _, pins) = await Enrolled();
        var k = SymmetricKey.New();                       // the server's own user key
        var (_, seed) = PqCrypto.NewKeyPair();            // and its own key pair
        var recPub = org.RecoveryPublicKey!;
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.Contains("/recovery/users/", StringComparison.Ordinal)) return false;
            json["resetPasswordKey"] = PqCrypto.Seal(k.Bytes, recPub);
            json["keyCheck"] = BwCrypto.Encrypt(seed, k);
            json["pqPrivateKey"] = BwCrypto.Encrypt(seed, k);
            json.Remove("privateKey");
            return true;
        });
        var o = await Reload(liar);
        var admin = new ServerAdmin(liar, pins);
        var target = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        var e = await Assert.ThrowsAsync<RecoveryCheckException>(() => admin.RecoverAsync(o, target, Temp));
        Assert.False(e.NeverChecked);
        Assert.False(PostedRecovery(seen));
        Assert.False((await Account("marco@esempio.it", register: false)).MustChangePassword);   // his password still works
    }

    [Fact]
    public async Task Recovery_with_the_key_of_another_member_is_refused_and_nothing_is_sent()
    {
        var (owner, org, _, pins) = await Enrolled();
        var admin0 = new ServerAdmin(owner, pins);
        await admin0.InviteAsync(org, ["luca@esempio.it"], 2, []);
        var luca = await Account("luca@esempio.it");
        await admin0.ConfirmAsync(org, (await admin0.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it"));
        await luca.SetRecoveryAsync(await Reload(luca), true);
        // Luca's real sealed key and his real private keys, under Marco's id.
        var (reset, pq, rsa) = _server.Db(db =>
        {
            var u = db.Users.Single(x => x.Email == "luca@esempio.it");
            return (db.OrgUsers.Single(x => x.Email == "luca@esempio.it").ResetPasswordKey!, u.PqPrivateKey!, u.PrivateKey);
        });
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.Contains("/recovery/users/", StringComparison.Ordinal)) return false;
            json["resetPasswordKey"] = reset; json["keyCheck"] = pq; json["pqPrivateKey"] = pq; json["privateKey"] = rsa;
            return true;
        });
        var o = await Reload(liar);
        var admin = new ServerAdmin(liar, pins);
        var target = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        await Assert.ThrowsAsync<RecoveryCheckException>(() => admin.RecoverAsync(o, target, Temp));
        Assert.False(PostedRecovery(seen));
        // Only the sealed key of another member, his own private keys left: they do not open with it.
        seen.Clear();
        var liar2 = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.Contains("/recovery/users/", StringComparison.Ordinal)) return false;
            json["resetPasswordKey"] = reset;
            return true;
        });
        var o2 = await Reload(liar2);
        await Assert.ThrowsAsync<RecoveryCheckException>(() => new ServerAdmin(liar2, pins).RecoverAsync(o2, target, Temp));
        Assert.False(PostedRecovery(seen));
    }

    [Fact]
    public async Task Recovery_of_a_member_never_checked_on_this_computer_is_refused()
    {
        var (owner, org, _, _) = await Enrolled();
        var seen = new List<(string, string)>();
        var other = await Account("titolare@esempio.it", register: false, seen: seen);
        var o = await Reload(other);
        var admin = new ServerAdmin(other, Pins());   // another computer: nothing pinned
        var target = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        var e = await Assert.ThrowsAsync<RecoveryCheckException>(() => admin.RecoverAsync(o, target, Temp));
        Assert.True(e.NeverChecked);
        Assert.False(PostedRecovery(seen));
    }

    // ------------------------------------------------------------------ P4: the recovery key only to confirmed roles

    [Fact]
    public async Task A_member_the_server_calls_administrator_gets_the_recovery_key_only_after_an_explicit_hand_over()
    {
        var (owner, org, marco) = await Waiting(type: 2);
        var pins = Pins();
        await new ServerAdmin(owner, pins).ConfirmAsync(org, (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        await new ServerAdmin(owner, pins).SetRecoveryPolicyAsync(org, 1);
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, seen: seen, lie: (path, json) =>
        {
            if (!path.EndsWith("/users", StringComparison.Ordinal) || json["data"] is not JsonArray list) return false;
            foreach (var m in list.OfType<JsonObject>().Where(m => m["email"]?.ToString() == "marco@esempio.it")) m["type"] = 1;
            return true;
        });
        var o = await Reload(liar);
        var admin = new ServerAdmin(liar, pins);
        Assert.DoesNotContain(seen, s => s.Item1.EndsWith("/recovery/keys", StringComparison.Ordinal));
        // Shown as waiting: the question names the person and the role before anything is handed over.
        var m = (await admin.MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
        Assert.True(admin.AwaitsCheck(o, m));
        Assert.True(admin.GetsRecoveryKey(o, m));
        // Even with the role set by this administrator, the key goes only with a hand-over that names person and role.
        var honest = new ServerAdmin(owner, pins);
        var ownerOrg = await Reload(owner);
        await honest.UpdateMemberAsync(ownerOrg, (await honest.MembersAsync(ownerOrg)).Single(x => x.Email == "marco@esempio.it"), 1, []);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(x => x.Email == "marco@esempio.it").RecoveryKey));
        var promoted = (await honest.MembersAsync(ownerOrg)).Single(x => x.Email == "marco@esempio.it");
        Assert.True(honest.AwaitsCheck(ownerOrg, promoted));
        await honest.HandOverKeysAsync(ownerOrg, promoted, roleShown: true);
        Assert.NotNull((await Account("marco@esempio.it", register: false)).Orgs.Values.Single().RecoverySeed);
    }

    // ------------------------------------------------------------------ P2: reserved items stay on the reserved key

    private async Task<(ServerAccount Owner, OrgInfo Org, Guid Reserved, Func<string> Name)> ReservedItem()
    {
        var owner = await Account("titolare@esempio.it");
        var admin = new ServerAdmin(owner);
        await admin.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var reserved = await admin.CreateCollectionAsync(org, "Banche", reserved: true);
        var v = new ServerVault(owner); await v.LoadAsync();
        v.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.example.com", "n");
        v.Database.Save();
        string Name() => JsonNode.Parse(_server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null)).Data)!["name"]!.ToString();
        Assert.Equal("Banca", BwCrypto.DecryptString(Name(), org.ReservedKey!));
        return (owner, org, reserved, Name);
    }

    private static async Task Edit(ServerAccount a)
    {
        var v = new ServerVault(a); await v.LoadAsync();
        var e = v.Database.Entries().Single(x => x.Title == "Banca");
        await v.EnsureFullAsync(e);
        e = v.Database.Entries().Single(x => x.Title == "Banca");
        e.Edit(ed => ed.Notes = "changed " + Guid.NewGuid());
        v.Database.Save();
    }

    [Fact]
    public async Task A_collection_the_server_turns_ordinary_does_not_move_its_items_to_the_organization_key()
    {
        var (_, org, _, name) = await ReservedItem();
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        });
        await Edit(liar);
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.ReservedKey!));   // still the reserved key
        var v = new ServerVault(liar); await v.LoadAsync();
        Assert.Equal(0, await v.RekeyAsync());
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.ReservedKey!));
    }

    [Fact]
    public async Task An_item_the_server_adds_to_an_ordinary_collection_stays_on_the_reserved_key()
    {
        var (owner, org, _, name) = await ReservedItem();
        var ordinary = (await new ServerAdmin(owner).CollectionsAsync(org)).Single(c => !c.Reserved).Id;
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["ciphers"]!.AsArray().OfType<JsonObject>()) { c["collectionIds"]!.AsArray().Add(ordinary.ToString()); c["reserved"] = false; }
            return true;
        });
        await Edit(liar);
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.ReservedKey!));
    }

    [Fact]
    public async Task Moves_made_here_still_change_the_key()
    {
        var (owner, org, reserved, name) = await ReservedItem();
        // Made ordinary from here: its items go to the organization key.
        var v = new ServerVault(owner); await v.LoadAsync();
        await v.SetCollectionReservedAsync(org.Id, reserved, false);
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.Key!));
        // Reserved again, then the item moved by hand into the ordinary collection: the organization key.
        await v.SetCollectionReservedAsync(org.Id, reserved, true);
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.ReservedKey!));
        await v.LoadAsync();
        var e = v.Database.Entries().Single(x => x.Title == "Banca");
        await v.EnsureFullAsync(e);
        var moved = await v.MoveAsync([v.Database.Entries().Single(x => x.Title == "Banca")], v.Database.Groups().Single(g => g.Name == "Clienti"));
        Assert.Single(moved.Moved);
        Assert.Equal("Banca", BwCrypto.DecryptString(name(), org.Key!));
    }

    [Fact]
    public async Task A_reserved_collection_turned_ordinary_by_the_server_stops_the_archive_but_not_when_changed_here()
    {
        var (owner, org, reserved, _) = await ReservedItem();
        var pins = new Dictionary<string, string>();
        var v = new ServerVault(owner) { KeyCheck = a => AppKeyPins(pins, a) };
        await v.LoadAsync();
        Assert.Contains(reserved.ToString(), Assert.Single(pins).Value, StringComparison.Ordinal);
        var liar = await Account("titolare@esempio.it", register: false, lie: (path, json) =>
        {
            if (path != "/api/sync") return false;
            foreach (var c in json["collections"]!.AsArray().OfType<JsonObject>()) c["reserved"] = false;
            return true;
        });
        var e = await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(liar) { KeyCheck = a => AppKeyPins(pins, a) }.LoadAsync());
        Assert.StartsWith("reserved changed", e.Message, StringComparison.Ordinal);
        // Made ordinary from this computer: no alarm, and the collection is no longer pinned as reserved.
        await v.SetCollectionReservedAsync(org.Id, reserved, false);
        Assert.DoesNotContain(reserved.ToString(), pins.Values.Single(), StringComparison.Ordinal);
        await new ServerVault(owner) { KeyCheck = a => AppKeyPins(pins, a) }.LoadAsync();
    }

    // ------------------------------------------------------------------ P3: a hidden reserved key

    [Fact]
    public async Task No_new_reserved_key_when_reserved_things_exist_and_a_missing_pinned_reserved_key_is_a_change()
    {
        var (owner, org, _, _) = await ReservedItem();
        var pins = new Dictionary<string, string>();
        await new ServerVault(owner) { KeyCheck = a => AppKeyPins(pins, a) }.LoadAsync();
        // The server drops the owner's ML-KEM copy and says no reserved key exists.
        _server.Db(db => { db.OrgUsers.Single(x => x.Email == "titolare@esempio.it").PqKey = null; return db.SaveChanges(); });
        bool Strip(string path, JsonObject json)
        {
            var prof = path == "/api/sync" ? json["profile"] as JsonObject : path == "/api/accounts/profile" ? json : null;
            if (prof is null) return false;
            foreach (var o in prof["organizations"]!.AsArray().OfType<JsonObject>()) { o["pqKey"] = null; o["reservedKeyExists"] = false; }
            return true;
        }
        // Without pins: the reserved collection in the sync is enough, no new key is made.
        var seen = new List<(string, string)>();
        var liar = await Account("titolare@esempio.it", register: false, lie: Strip, seen: seen);
        var lv = new ServerVault(liar);
        await lv.LoadAsync();
        Assert.Null(liar.Orgs.Values.Single().ReservedKey);
        Assert.DoesNotContain(seen, s => s.Item1.EndsWith("/pq-key", StringComparison.Ordinal));
        // With the pins of the app: the reserved key seen before and missing now stops the archive.
        var e = await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(liar) { KeyCheck = a => AppKeyPins(pins, a) }.LoadAsync());
        Assert.StartsWith("changed", e.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(seen, s => s.Item1.EndsWith("/pq-key", StringComparison.Ordinal));
        Assert.NotNull(org.ReservedKey);
    }

    // ------------------------------------------------------------------ the recovery key and the account's own keys

    [Fact]
    public async Task A_recovery_private_key_that_does_not_make_the_checked_public_key_is_not_used()
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        await new ServerAdmin(owner).SetRecoveryPolicyAsync(await Reload(owner), 1);
        Assert.NotNull((await Account("titolare@esempio.it", register: false)).Orgs.Values.Single().RecoverySeed);
        // The server seals a seed of its own for the owner (it knows the owner's public key).
        var (_, fake) = PqCrypto.NewKeyPair();
        _server.Db(db =>
        {
            var u = db.Users.Single(x => x.Email == "titolare@esempio.it");
            db.OrgUsers.Single(x => x.Email == "titolare@esempio.it").RecoveryKey = PqCrypto.Seal(fake, Convert.FromBase64String(u.PqPublicKey!));
            return db.SaveChanges();
        });
        var again = await Account("titolare@esempio.it", register: false);
        Assert.NotNull(again.Orgs.Values.Single().RecoveryPublicKey);
        Assert.Null(again.Orgs.Values.Single().RecoverySeed);
    }

    [Fact]
    public async Task New_keys_made_at_the_sign_in_are_told_once()
    {
        var anna = await Account("anna@esempio.it");
        Assert.False(anna.TakeNewKeysNotice());
        _server.Db(db => { var u = db.Users.Single(x => x.Email == "anna@esempio.it"); u.PqPrivateKey = null; u.PqPublicKey = null; return db.SaveChanges(); });
        var again = await Account("anna@esempio.it", register: false);
        Assert.True(again.MadeNewKeys);
        Assert.True(again.TakeNewKeysNotice());
        Assert.False(again.TakeNewKeysNotice());
    }

    // Faithful copy of Vault.App UnlockViewModel.KeyPins (messages replaced, the move of older pins left out).
    private static string? AppKeyPins(Dictionary<string, string> pinsStore, ServerAccount account)
    {
        var prefix = $"{ServerApi.Normalize("http://localhost").ToString().TrimEnd('/').ToLowerInvariant()}|{account.Email}|";
        var fingerprints = account.OrgKeyFingerprints();
        var pinned = pinsStore.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToHashSet();
        if (pinned.Count > 0 && fingerprints.Keys.FirstOrDefault(o => !pinned.Contains(prefix + o)) is var other && other != Guid.Empty)
            return "changed " + other;
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            var reservedNow = reserved is null ? [] : info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key);
            if (pinsStore.TryGetValue(id, out var pin))
            {
                var parts = pin.Split('|');
                var pinnedReserved = parts.Length > 1 ? parts[1] : "";
                var pinnedCollections = (parts.Length > 2 ? parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries) : [])
                    .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
                if (parts[0] != key || (pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && pinnedCollections.Count > 0))
                    return "changed " + org;
                if (pinnedCollections.Any(c => info.CollectionsReserved.TryGetValue(c, out var r) && !r && !info.UnreservedHere.Contains(c)))
                    return "reserved changed " + org;
                var value = OrgPin(key, reserved ?? pinnedReserved, pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)).Concat(reservedNow));
                if (value != pin) pinsStore[id] = value;
            }
            else pinsStore[id] = OrgPin(key, reserved ?? "", reservedNow);
        }
        return null;

        static string OrgPin(string key, string reserved, IEnumerable<Guid> collections)
        {
            var list = string.Join(",", collections.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
            return list.Length == 0 ? key + "|" + reserved : key + "|" + reserved + "|" + list;
        }
    }
}
