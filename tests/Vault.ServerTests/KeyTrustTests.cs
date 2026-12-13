using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;

/// <summary>
/// A server that lies about public keys: keys are sealed only for our own keys (derived here) or for keys whose
/// fingerprint the administrator checked with the person, never for whatever key the server gives.
/// </summary>
public sealed class KeyTrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea scelta dal titolare 2026!";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes the JSON answers of the real server, as a server in other hands would.</summary>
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

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, JsonObject, bool>? lie = null)
    {
        if (register) await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler handler = _server.Server.CreateHandler();
        if (lie is not null) handler = new Lying(handler, lie);
        return await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", handler);
    }

    private static async Task<OrgInfo> Reload(ServerAccount a)
    {
        await new ServerVault(a).LoadAsync();
        return a.Orgs.Values.Single();
    }

    private static MemberKeyPins Pins() => new(new Dictionary<string, string>());

    /// <summary>An owner with the organization, and a member who signed up and waits to be confirmed.</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, ServerAccount Member)> Waiting(string member = "marco@esempio.it", int type = 2,
        Func<string, JsonObject, bool>? lie = null)
    {
        var owner = await Account("titolare@esempio.it", lie: lie);
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var cols = await new ServerAdmin(owner).CollectionsAsync(org);
        await new ServerAdmin(owner).InviteAsync(org, [member], type, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        return (owner, org, await Account(member));
    }

    private static string FakeRsa() => Convert.ToBase64String(BwCrypto.NewKeyPair().PublicSpki);
    private static string FakePq() => Convert.ToBase64String(PqCrypto.NewKeyPair().PublicKey);

    [Fact]
    public async Task A_server_that_swaps_the_own_post_quantum_public_key_is_refused()
    {
        var (_, _, marco) = await Waiting();
        var mine = marco.PqPublicKey!;
        // Derived from the seed: the same the account registered with.
        Assert.Equal(_server.Db(db => db.Users.Single(u => u.Email == "marco@esempio.it").PqPublicKey), Convert.ToBase64String(mine));
        _server.Db(db => { db.Users.Single(u => u.Email == "marco@esempio.it").PqPublicKey = FakePq(); return db.SaveChanges(); });
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => Account("marco@esempio.it", register: false));
        await Assert.ThrowsAsync<ServerVault.KeysChangedException>(() => new ServerVault(marco).LoadAsync());
        Assert.Equal(mine, marco.PqPublicKey);
    }

    [Fact]
    public async Task The_organization_is_made_with_our_own_RSA_key_not_the_one_of_the_profile()
    {
        // The profile tells a key of the server's own: the RSA copy of the organization key must still be ours.
        var fake = FakeRsa();
        var lied = false;
        var owner = await Account("titolare@esempio.it", lie: (path, json) =>
        {
            if (path != "/api/accounts/profile" || json["accountKeys"]?["publicKeyEncryptionKeyPair"] is not JsonObject pair) return false;
            pair["publicKey"] = fake;
            return lied = true;
        });
        Assert.True(lied);
        await new ServerAdmin(owner).CreateOrganizationAsync("Azienda", "Condivise");
        var org = await Reload(owner);
        var (sealedRsa, sealedPrivate) = _server.Db(db => (db.OrgUsers.Single(o => o.Email == "titolare@esempio.it").Key!,
            db.Users.Single(u => u.Email == "titolare@esempio.it").PrivateKey!));
        var key = BwCrypto.DecryptRsa(sealedRsa, BwCrypto.Decrypt(sealedPrivate, owner.UserKey));
        Assert.Equal(org.Key!.Bytes, key);
    }

    [Fact]
    public async Task The_fingerprint_covers_both_keys_and_matches_the_one_the_member_sees()
    {
        var (owner, org, marco) = await Waiting();
        var m = (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        Assert.Equal(marco.MyFingerprint, m.Fingerprint);
        Assert.Matches("^([0-9A-F]{4}-){5}[0-9A-F]{4}$", m.Fingerprint!);
        // A server swapping only the RSA key changes what the administrator sees: the check with the person finds it.
        _server.Db(db => { db.Users.Single(u => u.Email == "marco@esempio.it").PublicKey = FakeRsa(); return db.SaveChanges(); });
        var swapped = (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        Assert.NotEqual(marco.MyFingerprint, swapped.Fingerprint);
    }

    [Fact]
    public async Task Confirm_refuses_keys_other_than_the_ones_shown()
    {
        var (owner, org, _) = await Waiting();
        var admin = new ServerAdmin(owner, Pins());
        var shown = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        // After the fingerprint was shown, the server gives another post-quantum key for the member.
        _server.Db(db => { db.Users.Single(u => u.Email == "marco@esempio.it").PqPublicKey = FakePq(); return db.SaveChanges(); });
        await Assert.ThrowsAsync<MemberKeysChangedException>(() => admin.ConfirmAsync(org, shown));
        Assert.Equal(OrgUserStatus.Accepted, _server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").Status));

        // The same with only the RSA key changed.
        await admin.InviteAsync(org, ["luca@esempio.it"], 2, []);
        await Account("luca@esempio.it");
        var shown2 = (await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it");
        _server.Db(db => { db.Users.Single(u => u.Email == "luca@esempio.it").PublicKey = FakeRsa(); return db.SaveChanges(); });
        await Assert.ThrowsAsync<MemberKeysChangedException>(() => admin.ConfirmAsync(org, shown2));
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "luca@esempio.it").Key));
    }

    [Fact]
    public async Task Confirm_refuses_when_the_key_read_again_differs_from_the_listed_one()
    {
        // The list shows the real keys, the answer read again at the confirmation gives keys of the server's own.
        var fakePq = FakePq();
        var (owner, org, _) = await Waiting(lie: (path, json) =>
        {
            if (!path.EndsWith("/public-key", StringComparison.Ordinal)) return false;
            json["pqPublicKey"] = fakePq;
            return true;
        });
        var admin = new ServerAdmin(owner, Pins());
        var shown = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        await Assert.ThrowsAsync<MemberKeysChangedException>(() => admin.ConfirmAsync(org, shown));
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey));
    }

    [Fact]
    public async Task RSA_is_sealed_only_for_the_key_inside_the_fingerprint()
    {
        // The list shows no RSA key for the member (so the fingerprint covers none), the key read again has one of the server.
        var fakeRsa = FakeRsa();
        var (owner, org, marco) = await Waiting(lie: (path, json) =>
        {
            if (path.EndsWith("/users", StringComparison.Ordinal) && json["data"] is JsonArray list)
            {
                foreach (var m in list.OfType<JsonObject>()) m["publicKey"] = null;
                return true;
            }
            if (path.EndsWith("/public-key", StringComparison.Ordinal)) { json["publicKey"] = fakeRsa; return true; }
            return false;
        });
        var admin = new ServerAdmin(owner, Pins());
        var shown = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        Assert.Null(shown.RsaPublicKey);
        Assert.Equal(ServerAccount.MemberFingerprint(marco.PqPublicKey, null), shown.Fingerprint);
        await Assert.ThrowsAsync<MemberKeysChangedException>(() => admin.ConfirmAsync(org, shown));
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").Key));
    }

    [Fact]
    public async Task Without_RSA_in_the_fingerprint_the_confirmation_seals_post_quantum_only()
    {
        // The server hides the RSA key everywhere: nothing is sealed with RSA, the member still gets the keys post-quantum.
        var (owner, org, _) = await Waiting(lie: (path, json) =>
        {
            if (path.EndsWith("/users", StringComparison.Ordinal) && json["data"] is JsonArray list)
            {
                foreach (var m in list.OfType<JsonObject>()) m["publicKey"] = null;
                return true;
            }
            if (path.EndsWith("/public-key", StringComparison.Ordinal)) { json["publicKey"] = null; return true; }
            return false;
        });
        var admin = new ServerAdmin(owner, Pins());
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        var marco = _server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it"));
        Assert.Equal(OrgUserStatus.Confirmed, marco.Status);
        Assert.Null(marco.Key);
        Assert.NotNull(marco.PqKey);
    }

    [Fact]
    public async Task Post_quantum_keys_go_by_themselves_only_to_the_keys_checked_at_the_confirmation()
    {
        var (owner, org, marco) = await Waiting();
        var pins = Pins();
        var admin = new ServerAdmin(owner, pins);
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        Assert.NotNull(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey));

        // The keys go missing, the key pair is the checked one: they were handed over from here already, so they go again
        // only with an explicit hand-over (a member removed elsewhere and listed again would otherwise get them).
        _server.Db(db => { db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey = null; return db.SaveChanges(); });
        Assert.Equal(0, await new ServerAdmin(owner).CompletePqKeysAsync(org));   // nothing pinned on that computer
        Assert.Equal(0, await admin.CompletePqKeysAsync(org));
        var again = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        Assert.True(admin.AwaitsCheck(org, again));
        await admin.HandOverKeysAsync(org, again);
        Assert.NotNull(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey));

        // Again, this time the server puts a key of its own in the member's place: never handed over by itself.
        _server.Db(db =>
        {
            db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey = null;
            db.Users.Single(u => u.Email == "marco@esempio.it").PqPublicKey = FakePq();
            return db.SaveChanges();
        });
        Assert.Equal(0, await admin.CompletePqKeysAsync(org));
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "marco@esempio.it").PqKey));
        var m = (await admin.MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        Assert.True(admin.AwaitsCheck(org, m));
        Assert.NotEqual(marco.MyFingerprint, m.Fingerprint);   // what the check with the person finds out
    }

    [Fact]
    public async Task The_recovery_key_goes_by_itself_only_to_administrators_whose_keys_were_checked()
    {
        var (owner, org, _) = await Waiting("admin@esempio.it", type: 1);
        var pins = Pins();
        await new ServerAdmin(owner).ConfirmAsync(org, (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "admin@esempio.it"));
        // Confirmed from another computer (nothing pinned here): turning recovery on hands the key to nobody else.
        await new ServerAdmin(owner, pins).SetRecoveryPolicyAsync(org, 1);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "admin@esempio.it").RecoveryKey));
        var ownerOrg = await Reload(owner);
        var admin = new ServerAdmin(owner, pins);
        var m = (await admin.MembersAsync(ownerOrg)).Single(x => x.Email == "admin@esempio.it");
        Assert.True(admin.AwaitsCheck(ownerOrg, m));
        // Checked with the person: handed over, and pinned for the next time.
        await admin.HandOverKeysAsync(ownerOrg, m, roleShown: true);
        Assert.NotNull(_server.Db(db => db.OrgUsers.Single(o => o.Email == "admin@esempio.it").RecoveryKey));
        Assert.False(admin.AwaitsCheck(ownerOrg, (await admin.MembersAsync(ownerOrg)).Single(x => x.Email == "admin@esempio.it")));
    }

    [Fact]
    public async Task Recovery_without_the_check_of_the_key_or_for_another_address_is_refused()
    {
        var (owner, org, marco) = await Waiting();
        var pins = Pins();
        await new ServerAdmin(owner, pins).ConfirmAsync(org, (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "marco@esempio.it"));
        await new ServerAdmin(owner, pins).SetRecoveryPolicyAsync(org, 1);
        var marcoOrg = await Reload(marco);
        await marco.SetRecoveryAsync(marcoOrg, true);

        async Task Refused(Func<string, JsonObject, bool> lie)
        {
            var liar = await Account("titolare@esempio.it", register: false, lie: lie);
            var o = await Reload(liar);
            var target = (await new ServerAdmin(liar).MembersAsync(o)).Single(x => x.Email == "marco@esempio.it");
            await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(liar, pins).RecoverAsync(o, target, Temp));
        }
        await Refused((path, json) => path.Contains("/recovery/users/", StringComparison.Ordinal) && json.Remove("keyCheck") | json.Remove("pqPrivateKey"));
        await Refused((path, json) =>
        {
            if (!path.Contains("/recovery/users/", StringComparison.Ordinal)) return false;
            json["email"] = "altro@esempio.it";
            return true;
        });
        // Nothing changed: Marco still signs in with his password.
        Assert.False((await Account("marco@esempio.it", register: false)).MustChangePassword);
    }
}
