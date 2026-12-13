using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Core.Model;
using Vault.Core.Server;
using Vault.Server.Data;

namespace Vault.ServerTests;

/// <summary>Account recovery, the change of the master password, deleting a user, and the upgrade of an older database.</summary>
public sealed class RecoveryTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea scelta dal titolare 2026!";
    private const string Fresh = "La mia nuova password principale 2026!";
    public void Dispose() => _server.Dispose();
    // The member keys checked at the confirmations, as the program keeps them on the computer.
    private readonly MemberKeyPins _pins = new(new Dictionary<string, string>());
    private ServerAdmin Admin(ServerAccount a) => new(a, _pins);

    private async Task<ServerAccount> Account(string email, bool register = true, string password = Pw)
    {
        if (register)
        {
            await ServerAccount.RegisterAsync("http://localhost", email, password, null, _server.Invite(email), _server.Server.CreateHandler());
        }
        return await ServerAccount.SignInAsync("http://localhost", email, password, "device-" + email, "Test", _server.Server.CreateHandler());
    }

    private static async Task<ServerVault> Open(ServerAccount a)
    {
        var v = new ServerVault(a);
        await v.LoadAsync();
        return v;
    }

    /// <summary>An owner, and members confirmed with the given types (2 user, 1 administrator).</summary>
    private async Task<(ServerAccount Owner, OrgInfo Org, Dictionary<string, ServerAccount> Members)> Company(params (string Email, int Type)[] members)
    {
        var owner = await Account("titolare@esempio.it");
        var admin = Admin(owner);
        await admin.CreateOrganizationAsync("Azienda", "Condivise");
        await Open(owner);
        var org = owner.Orgs.Values.Single();
        var cols = await admin.CollectionsAsync(org);
        var result = new Dictionary<string, ServerAccount>();
        foreach (var (email, type) in members)
        {
            await admin.InviteAsync(org, [email], type, cols.Select(c => new CollectionAccess(c.Id, false, false)));
            result[email] = await Account(email);
            // As the program asks: the question names the role of owners and administrators.
            await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(x => x.Email == email), roleShown: type is 0 or 1);
        }
        return (owner, org, result);
    }

    private static async Task<OrgInfo> Reload(ServerAccount a)
    {
        await Open(a);
        return a.Orgs.Values.Single();
    }

    [Fact]
    public async Task Optional_recovery_member_enrolls_admin_recovers_member_chooses_a_new_password()
    {
        var (owner, org, members) = await Company(("marco@esempio.it", 2));
        await Admin(owner).SetRecoveryPolicyAsync(org, 1);

        var marco = await Account("marco@esempio.it", register: false);
        var marcoOrg = marco.Orgs.Values.Single();
        Assert.Equal(1, marcoOrg.RecoveryPolicy);
        Assert.NotNull(marcoOrg.RecoveryPublicKey);
        Assert.False(marcoOrg.RecoveryEnrolled);       // optional: nobody is enrolled without choosing it
        Assert.Empty(marco.RecoveryRequired);
        await marco.SetRecoveryAsync(marcoOrg, true);
        var vault = await Open(marco);
        vault.Database.Root.AddEntry("Personale di Marco", "marco", "segreto-personale", "https://esempio.it", "");
        vault.Database.Save();

        var orgNow = await Reload(owner);
        var target = (await Admin(owner).MembersAsync(orgNow)).Single(m => m.Email == "marco@esempio.it");
        Assert.True(target.RecoveryEnrolled);
        await Admin(owner).RecoverAsync(orgNow, target, Temp);

        // His open sessions end; the old password no longer works.
        await Assert.ThrowsAsync<ServerRefusedException>(() => marco.Api.GetAsync("api/accounts/profile"));
        await Assert.ThrowsAsync<ServerRefusedException>(() => Account("marco@esempio.it", register: false));
        var back = await Account("marco@esempio.it", register: false, password: Temp);
        Assert.True(back.MustChangePassword);
        await back.ChangePasswordAsync(Temp, Fresh);
        Assert.False(back.MustChangePassword);
        Assert.Contains((await Open(back)).Database.Entries(), e => e is { Title: "Personale di Marco", Password: "segreto-personale" });

        var again = await Account("marco@esempio.it", register: false, password: Fresh);
        Assert.False(again.MustChangePassword);
        Assert.True(again.Orgs.Values.Single().RecoveryEnrolled);   // the user key did not change: still recoverable
        await Assert.ThrowsAsync<ServerRefusedException>(() => Account("marco@esempio.it", register: false, password: Temp));
        var log = _server.Db(db => db.Events.Select(e => e.Type).ToList());
        Assert.Contains(Vault.Server.Services.EventTypes.AdminResetPassword, log);
        Assert.Contains(Vault.Server.Services.EventTypes.ResetPasswordEnroll, log);
        Assert.Contains(Vault.Server.Services.EventTypes.PolicyUpdated, log);
    }

    [Fact]
    public async Task Required_recovery_is_asked_never_joined_silently_and_cannot_be_left()
    {
        var (owner, org, _) = await Company(("anna@esempio.it", 2));
        await Admin(owner).SetRecoveryPolicyAsync(org, 2);
        var anna = await Account("anna@esempio.it", register: false);
        // Not joined by itself (a server could make up the rule): the program asks, with the key's fingerprint.
        Assert.False(anna.Orgs.Values.Single().RecoveryEnrolled);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "anna@esempio.it").ResetPasswordKey));
        var annaOrg = Assert.Single(anna.RecoveryRequired);
        await anna.SetRecoveryAsync(annaOrg, true);
        Assert.True(annaOrg.RecoveryEnrolled);
        await Assert.ThrowsAsync<ServerRefusedException>(() => anna.SetRecoveryAsync(annaOrg, false));
        Assert.Empty((await Account("anna@esempio.it", register: false)).RecoveryRequired);   // asked until joined
        // With the rule back to "each chooses", leaving is allowed.
        await Admin(owner).SetRecoveryPolicyAsync(await Reload(owner), 1);
        var later = await Account("anna@esempio.it", register: false);
        await later.SetRecoveryAsync(later.Orgs.Values.Single(), false);
        Assert.False((await Account("anna@esempio.it", register: false)).Orgs.Values.Single().RecoveryEnrolled);
    }

    [Fact]
    public async Task Owners_are_recovered_only_by_owners_nobody_recovers_themselves_and_who_is_not_enrolled_is_refused()
    {
        var (owner, org, members) = await Company(("admin@esempio.it", 1), ("luca@esempio.it", 2));
        await Admin(owner).SetRecoveryPolicyAsync(org, 2);
        // The other administrator receives the recovery key only with a hand-over naming person and role, never by itself.
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "admin@esempio.it").RecoveryKey));
        var other = (await Admin(owner).MembersAsync(await Reload(owner))).Single(m => m.Email == "admin@esempio.it");
        Assert.True(Admin(owner).AwaitsCheck(await Reload(owner), other));
        await Admin(owner).HandOverKeysAsync(await Reload(owner), other, roleShown: true);
        var adminAcc = await Join(await Account("admin@esempio.it", register: false));
        var adminOrg = adminAcc.Orgs.Values.Single();
        Assert.NotNull(adminOrg.RecoverySeed);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "luca@esempio.it").RecoveryKey));   // never to plain members

        await Join(await Account("titolare@esempio.it", register: false));   // the owner joins too (required, asked)
        var list = await Admin(adminAcc).MembersAsync(adminOrg);
        var ownerMember = list.Single(m => m.Email == "titolare@esempio.it");
        var self = list.Single(m => m.Email == "admin@esempio.it");
        Assert.True(ownerMember.RecoveryEnrolled);
        await Assert.ThrowsAsync<ServerRefusedException>(() => Admin(adminAcc).RecoverAsync(adminOrg, ownerMember, Temp));
        await Assert.ThrowsAsync<ServerRefusedException>(() => Admin(adminAcc).RecoverAsync(adminOrg, self, Temp));

        // Luca has not signed in since the rule: not enrolled yet.
        var luca = list.Single(m => m.Email == "luca@esempio.it");
        Assert.False(luca.RecoveryEnrolled);
        await Assert.ThrowsAsync<ServerRefusedException>(() => Admin(adminAcc).RecoverAsync(adminOrg, luca, Temp));

        // An administrator who becomes a plain member loses the recovery key.
        var ownerOrg = await Reload(owner);
        var adminMember = (await Admin(owner).MembersAsync(ownerOrg)).Single(m => m.Email == "admin@esempio.it");
        await Admin(owner).UpdateMemberAsync(ownerOrg, adminMember, 2, []);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "admin@esempio.it").RecoveryKey));
        Assert.Null((await Account("admin@esempio.it", register: false)).Orgs.Values.Single().RecoverySeed);
        // Made an administrator again: the key goes once more only with a hand-over naming person and role.
        await Admin(owner).UpdateMemberAsync(ownerOrg, adminMember, 1, []);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "admin@esempio.it").RecoveryKey));
        var again = (await Admin(owner).MembersAsync(ownerOrg)).Single(m => m.Email == "admin@esempio.it");
        Assert.True(Admin(owner).AwaitsCheck(ownerOrg, again));
        await Admin(owner).HandOverKeysAsync(ownerOrg, again, roleShown: true);
        Assert.False(Admin(owner).AwaitsCheck(ownerOrg, (await Admin(owner).MembersAsync(ownerOrg)).Single(m => m.Email == "admin@esempio.it")));
        Assert.NotNull((await Account("admin@esempio.it", register: false)).Orgs.Values.Single().RecoverySeed);
    }

    [Fact]
    public async Task A_recovery_key_swapped_by_the_server_is_not_used()
    {
        var (owner, org, _) = await Company(("anna@esempio.it", 2));
        await Admin(owner).SetRecoveryPolicyAsync(org, 2);
        // The server puts a key of its own in place of the organization's: the check sealed with the organization key fails.
        var (pub, _) = PqCrypto.NewKeyPair();
        _server.Db(db => { db.Organizations.Single().RecoveryPublicKey = Convert.ToBase64String(pub); return db.SaveChanges(); });
        var anna = await Account("anna@esempio.it", register: false);
        Assert.Null(anna.Orgs.Values.Single().RecoveryPublicKey);
        Assert.Empty(anna.RecoveryRequired);
        Assert.Null(_server.Db(db => db.OrgUsers.Single(o => o.Email == "anna@esempio.it").ResetPasswordKey));
    }

    [Fact]
    public async Task Recovery_is_done_only_from_Passwordkept_and_the_Bitwarden_apps_replace_the_temporary_password()
    {
        var (owner, org, _) = await Company(("bw@esempio.it", 2));
        await Admin(owner).SetRecoveryPolicyAsync(org, 2);
        await Join(await Account("bw@esempio.it", register: false));
        var target = (await Admin(owner).MembersAsync(await Reload(owner))).Single(m => m.Email == "bw@esempio.it");
        await Admin(owner).RecoverAsync(await Reload(owner), target, Temp);

        // A Bitwarden app signs in with the temporary password, is told to change it, and does.
        var app = new Client(_server.CreateClient(), "bw@esempio.it", Temp);
        await app.Login();
        Assert.True((bool)(await app.Http.GetFromJsonAsync<JsonObject>("/api/accounts/profile"))!["forcePasswordReset"]!);
        Assert.Equal(HttpStatusCode.Forbidden, (await app.Http.GetAsync($"/api/pk/organizations/{org.Id}/recovery/users/{target.Id}")).StatusCode);
        var mk = BwCrypto.MasterKey(Fresh, "bw@esempio.it", ServerAccount.NewAccountKdf);
        var answer = await app.Http.PutAsJsonAsync("/api/accounts/update-temp-password", new
        {
            newMasterPasswordHash = BwCrypto.MasterPasswordHash(mk, Fresh),
            key = BwCrypto.Encrypt(app.UserKey!.Bytes, BwCrypto.StretchMasterKey(mk)),
            masterPasswordHint = "",
        });
        Assert.True(answer.IsSuccessStatusCode);
        Assert.False((await Account("bw@esempio.it", register: false, password: Fresh)).MustChangePassword);
    }

    [Fact]
    public async Task Changing_the_master_password_ends_the_other_sessions()
    {
        var other = await Account("sara@esempio.it");
        var me = await Account("sara@esempio.it", register: false);
        await Assert.ThrowsAsync<ServerRefusedException>(() => me.ChangePasswordAsync("non è quella giusta 2026!", Fresh));
        await me.ChangePasswordAsync(Pw, Fresh);
        Assert.NotNull(await me.Api.GetAsync("api/accounts/profile"));           // this session signed in again
        await Assert.ThrowsAsync<ServerRefusedException>(() => other.Api.GetAsync("api/accounts/profile"));
        Assert.NotNull(await Account("sara@esempio.it", register: false, password: Fresh));
    }

    [Fact]
    public async Task Admin_console_deletes_a_user_after_a_confirmation_and_the_address_can_come_back()
    {
        var (owner, org, members) = await Company(("ex@esempio.it", 2));
        var ex = members["ex@esempio.it"];
        var vault = await Open(ex);
        vault.Database.Root.AddEntry("Solo mio", "ex", "personale", "https://esempio.it", "");
        vault.Database.Save();
        var shared = await Open(owner);
        var colId = (await Admin(owner).CollectionsAsync(org)).Single().Id;
        Assert.True(_server.Db(db => db.Ciphers.Any(c => c.UserId != null)));

        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        http.DefaultRequestHeaders.Add("Cookie", ok.Headers.GetValues("Set-Cookie").First().Split(';')[0]);
        async Task<string> Post(string path, string confirm)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["confirm"] = confirm }) };
            req.Headers.Add("Origin", "null");
            req.Headers.Add("Sec-Fetch-Site", "same-origin");
            var answer = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
            return await http.GetStringAsync(answer.Headers.Location!.ToString());
        }

        var exId = _server.Db(db => db.Users.Single(u => u.Email == "ex@esempio.it").Id);
        Assert.Contains($"/admin/users/{exId}/delete", await http.GetStringAsync("/admin/users"));
        var ask = await http.GetStringAsync($"/admin/users/{exId}/delete");
        Assert.Contains("non si potranno più recuperare", ask);
        Assert.Contains("non è stato eliminato", await Post($"/admin/users/{exId}/delete", "altro@esempio.it"));
        Assert.True(_server.Db(db => db.Users.Any(u => u.Id == exId)));

        Assert.Contains("ex@esempio.it è stato eliminato", await Post($"/admin/users/{exId}/delete", "EX@esempio.it"));
        Assert.False(_server.Db(db => db.Users.Any(u => u.Id == exId)));
        Assert.False(_server.Db(db => db.Ciphers.Any(c => c.UserId == exId)));
        Assert.False(_server.Db(db => db.Devices.Any(d => d.UserId == exId)));
        Assert.False(_server.Db(db => db.OrgUsers.Any(o => o.Email == "ex@esempio.it")));
        Assert.True(_server.Db(db => db.Collections.Any(c => c.Id == colId)));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == Vault.Server.Services.EventTypes.UserDeleted && e.Detail == "ex@esempio.it")));
        await Assert.ThrowsAsync<ServerRefusedException>(() => ex.Api.GetAsync("api/accounts/profile"));

        // The address can be invited again and make a new account.
        await Admin(owner).InviteAsync(await Reload(owner), ["ex@esempio.it"], 2, []);
        var back = await Account("ex@esempio.it");
        Assert.Empty((await Open(back)).Database.Entries());

        // The only owner cannot be deleted.
        var ownerId = _server.Db(db => db.Users.Single(u => u.Email == "titolare@esempio.it").Id);
        Assert.Contains("unico titolare", await http.GetStringAsync($"/admin/users/{ownerId}/delete"));
        Assert.Contains("unico titolare", await Post($"/admin/users/{ownerId}/delete", "titolare@esempio.it"));
        Assert.True(_server.Db(db => db.Users.Any(u => u.Id == ownerId)));
        Assert.Contains("Questo utente non c'è più.", await Post($"/admin/users/{Guid.NewGuid()}/delete", "x@esempio.it"));
    }

    [Fact]
    public async Task A_database_of_an_older_version_gets_the_new_columns_and_keeps_its_data()
    {
        var (owner, org, members) = await Company(("marco@esempio.it", 2));
        var vault = await Open(members["marco@esempio.it"]);
        vault.Database.Root.AddEntry("Di prima", "marco", "dati-di-prima", "https://esempio.it", "");
        vault.Database.Save();

        // As the database of 0.3.12: without the columns of account recovery and of the forced password change.
        (string Table, string Column)[] added = [("Users", "ForcePasswordReset"), ("Organizations", "RecoveryPolicy"),
            ("Organizations", "RecoveryPublicKey"), ("Organizations", "RecoveryPublicKeyCheck"), ("OrgUsers", "RecoveryKey"), ("OrgUsers", "ResetPasswordKey"), ("Organizations", "Manifest"), ("Organizations", "ManifestVersion")];
        foreach (var (table, column) in added)
#pragma warning disable EF1002 // fixed names of this test, not input
            _server.Db(db => db.Database.ExecuteSqlRaw($"ALTER TABLE \"{table}\" DROP COLUMN \"{column}\""));
#pragma warning restore EF1002
        Assert.False(_server.Db(db => Schema.ColumnExists(db, "OrgUsers", "ResetPasswordKey")));

        _server.Db(db => { Schema.Ensure(db); return 0; });
        foreach (var (table, column) in added) Assert.True(_server.Db(db => Schema.ColumnExists(db, table, column)), $"{table}.{column}");
        _server.Db(db => { Schema.Ensure(db); return 0; });   // a second start changes nothing

        Assert.Equal(0, _server.Db(db => db.Organizations.Single().RecoveryPolicy));
        Assert.False(_server.Db(db => db.Users.Single(u => u.Email == "marco@esempio.it").ForcePasswordReset));
        var again = await Account("marco@esempio.it", register: false);
        Assert.Contains((await Open(again)).Database.Entries(), e => e is { Title: "Di prima", Password: "dati-di-prima" });
        await Admin(owner).SetRecoveryPolicyAsync(await Reload(owner), 1);
        Assert.Equal(1, _server.Db(db => db.Organizations.Single().RecoveryPolicy));
    }

    /// <summary>What Passwordkept does after the person says yes: joins the recovery the organizations ask for.</summary>
    private static async Task<ServerAccount> Join(ServerAccount a)
    {
        foreach (var org in a.RecoveryRequired) await a.SetRecoveryAsync(org, true);
        return a;
    }
}
