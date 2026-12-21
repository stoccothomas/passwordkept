using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Vault.Core.Bitwarden;
using Vault.Server;
using Vault.Server.Api;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.ServerTests;

/// <summary>What an attacker would try: an invitation taken by someone else, guessing in parallel, rights stretched, oversized or broken requests.</summary>
public sealed class SecurityTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();
    private const string Pw = "Una password principale lunga 2026!";

    private Client New(string email, string clientId = "browser") => new(_server.CreateClient(), email, Pw, clientId);

    private async Task<Client> Member(string email, string clientId = "browser")
    {
        var c = New(email, clientId);
        var r = await c.Register(_server.Invite(email));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        await c.Login();
        return c;
    }

    private sealed record Company(Client Owner, Guid OrgId, SymmetricKey Key);

    private async Task<Company> NewCompany()
    {
        var owner = await Member("titolare@esempio.it", "passwordkept");
        var key = SymmetricKey.New();
        var org = await (await owner.Http.PostAsJsonAsync("/api/organizations", new
        {
            name = "Azienda", billingEmail = owner.Email, key = BwCrypto.EncryptRsa(key.Bytes, owner.PublicKeyFromServer(_server)),
        })).Content.ReadFromJsonAsync<JsonObject>();
        return new Company(owner, Guid.Parse(org!["id"]!.ToString()), key);
    }

    private static async Task<HttpResponseMessage> NewCollection(Company co, Client by, string name, bool reserved) =>
        await by.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/collections", new { name = BwCrypto.Encrypt(name, co.Key), reserved });

    private static async Task<Guid> Collection(Company co, string name, bool reserved)
    {
        var r = await NewCollection(co, co.Owner, name, reserved);
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        return Guid.Parse((await r.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString());
    }

    private static async Task<string> Item(Company co, Client by, string name, params Guid[] cols)
    {
        var r = await by.Http.PostAsJsonAsync("/api/ciphers/create", new { cipher = Client.LoginItem(co.Key, name, "u", "pw-" + name, co.OrgId), collectionIds = cols });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        return (await r.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
    }

    /// <summary>Invited by the owner, signed up, confirmed with the organization key sealed for them.</summary>
    private async Task<(Client Client, Guid OrgUserId)> Join(Company co, string email, int type, object[] collections, string clientId = "browser")
    {
        var invited = await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { email }, type, collections });
        Assert.True(invited.IsSuccessStatusCode, await invited.Content.ReadAsStringAsync());
        var c = await Member(email, clientId);
        var users = (await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users"))!["data"]!.AsArray();
        var ou = Guid.Parse(users.Single(u => u!["email"]!.ToString() == email)!["id"]!.ToString());
        var pk = (await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users/{ou}/public-key"))!;
        Assert.True((await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/{ou}/confirm",
            new { key = BwCrypto.EncryptRsa(co.Key.Bytes, Convert.FromBase64String(pk["publicKey"]!.ToString())) })).IsSuccessStatusCode);
        await c.Sync();
        return (c, ou);
    }

    private static object Grant(Guid id, bool readOnly = false, bool manage = false) => new { id, readOnly, hidePasswords = false, manage };

    private async Task<HttpClient> SignedConsole()
    {
        var http = _server.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        http.DefaultRequestHeaders.Add("Cookie", ok.Headers.GetValues("Set-Cookie").First().Split(';')[0]);
        return http;
    }

    private static async Task<string> PostForm(HttpClient http, string path, Dictionary<string, string> form)
    {
        var answer = await http.PostAsync(path, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        return await http.GetStringAsync(answer.Headers.Location!.ToString());
    }

    private static string CodeIn(string page) => System.Text.RegularExpressions.Regex.Match(page, "[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}").Value;

    private static async Task<HttpResponseMessage> PasswordGrant(HttpClient http, string email, string hash, string? peer = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/identity/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password", ["username"] = email, ["password"] = hash, ["scope"] = "api offline_access",
                ["client_id"] = "browser", ["deviceType"] = "2", ["deviceIdentifier"] = "d-" + email, ["deviceName"] = "test",
            }),
        };
        if (peer is not null) req.Headers.Add("X-Test-Peer", peer);
        return await http.SendAsync(req);
    }

    private static Task<HttpResponseMessage> Refresh(Client c) =>
        c.Http.PostAsync("/identity/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "refresh_token", ["refresh_token"] = c.RefreshToken!, ["client_id"] = "browser" }));

    // ------------------------------------------------------------ 1. invitation codes

    [Fact]
    public async Task Knowing_the_invited_address_is_not_enough_to_take_the_account()
    {
        var code = _server.Invite("anna@esempio.it");
        Assert.Matches("^[A-HJ-KMNP-Z2-9]{4}-[A-HJ-KMNP-Z2-9]{4}-[A-HJ-KMNP-Z2-9]{4}$", code);
        // Only a hash of it is kept.
        var stored = _server.Db(db => db.Invitations.Single(i => i.Email == "anna@esempio.it").CodeHash);
        Assert.NotNull(stored);
        Assert.DoesNotContain(code.Replace("-", ""), stored!);

        var thief = New("anna@esempio.it");
        var none = await thief.Register(null);
        Assert.Equal(HttpStatusCode.BadRequest, none.StatusCode);
        var refusal = await none.Content.ReadAsStringAsync();
        Assert.Contains("Sign-up needs an invitation and its code", refusal);
        // The same answer for an address nobody invited: who is about to join is not told.
        Assert.Equal(refusal, await (await New("nessuno@esempio.it").Register("AAAA-BBBB-CCCC")).Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await thief.Register("AAAA-BBBB-CCCC")).StatusCode);
        Assert.False(_server.Db(db => db.Users.Any()));

        // Typed in lower case and without dashes: the same code.
        Assert.True((await New("anna@esempio.it").Register(code.Replace("-", "").ToLowerInvariant())).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await New("anna@esempio.it").Register(code)).StatusCode); // once
    }

    [Fact]
    public async Task An_invitation_of_an_older_version_asks_to_be_invited_again()
    {
        _server.Db(db => { db.Invitations.Add(new Invitation { Email = "vecchio@esempio.it" }); return db.SaveChanges(); });
        var r = await New("vecchio@esempio.it").Register("AAAA-BBBB-CCCC");
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Contains("Sign-up needs an invitation and its code", await r.Content.ReadAsStringAsync());
        Assert.Contains("invitalo di nuovo", await (await SignedConsole()).GetStringAsync("/admin/users"));
    }

    [Fact]
    public async Task Organizations_made_at_the_same_moment_are_still_one()
    {
        var users = await Task.WhenAll(new[] { "uno@esempio.it", "due@esempio.it", "tre@esempio.it" }.Select(e => Member(e, "passwordkept")));
        var answers = await Task.WhenAll(users.SelectMany(u => Enumerable.Range(0, 3).Select(_ => u.Http.PostAsJsonAsync("/api/organizations", new
        {
            name = "Azienda", billingEmail = u.Email, key = BwCrypto.EncryptRsa(SymmetricKey.New().Bytes, u.PublicKeyFromServer(_server)),
        }))));
        Assert.Equal(1, answers.Count(a => a.IsSuccessStatusCode));
        Assert.Equal(1, _server.Db(db => db.Organizations.Count()));
    }

    [Fact]
    public async Task Large_bodies_are_refused_where_no_large_body_belongs()
    {
        var http = _server.CreateClient();
        var big = "{\"email\":\"a@esempio.it\",\"x\":\"" + new string('a', 200_000) + "\"}";
        var r = await http.PostAsync("/identity/accounts/prelogin", new StringContent(big, System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, r.StatusCode);
    }

    [Fact]
    public async Task A_console_invitation_keeps_its_code_when_an_owner_makes_the_place_an_owner()
    {
        var co = await NewCompany();
        var consoleCode = CodeIn(await PostForm(await SignedConsole(), "/admin/invite", new() { ["email"] = "ceo@esempio.it" }));
        await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "ceo@esempio.it" }, type = 2 });
        var id = _server.Db(db => db.OrgUsers.Single(o => o.Email == "ceo@esempio.it").Id);
        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/users/{id}", new { type = 0 })).IsSuccessStatusCode);
        var again = await (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "ceo@esempio.it" }, type = 0 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        Assert.All(again!["invitations"]!.AsArray(), i => Assert.Null(i!["code"]?.GetValue<string?>()));
        Assert.True((await New("ceo@esempio.it").Register(consoleCode)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task Whoever_the_console_invites_enters_the_company_and_sees_nothing_until_confirmed()
    {
        var co = await NewCompany();
        var code = CodeIn(await PostForm(await SignedConsole(), "/admin/invite", new() { ["email"] = "davide@esempio.it" }));
        Assert.True((await New("davide@esempio.it").Register(code)).IsSuccessStatusCode);
        var ou = _server.Db(db => db.OrgUsers.Single(o => o.Email == "davide@esempio.it"));
        Assert.Equal((co.OrgId, OrgUserStatus.Accepted, OrgUserType.User, false), (ou.OrganizationId, ou.Status, ou.Type, ou.AccessAll));
        Assert.Null(ou.Key);
        Assert.Null(ou.PqKey);
        Assert.Empty(_server.Db(db => db.CollectionUsers.Where(c => c.OrgUserId == ou.Id).ToList()));
        // The owner's Passwordkept sees someone to confirm.
        var people = await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users");
        Assert.Contains(people!["data"]!.AsArray(), m => m!["email"]!.ToString() == "davide@esempio.it" && (int)m["status"]! == 1);
    }

    [Fact]
    public async Task The_console_puts_an_account_from_before_in_the_company_once()
    {
        var co = await NewCompany();
        var console = await SignedConsole();
        var code = CodeIn(await PostForm(console, "/admin/invite", new() { ["email"] = "prima@esempio.it" }));
        Assert.True((await New("prima@esempio.it").Register(code)).IsSuccessStatusCode);
        // As on a server updated from 1.2.0: the account is outside the company.
        _server.Db(db => { db.OrgUsers.RemoveRange(db.OrgUsers.Where(o => o.Email == "prima@esempio.it")); return db.SaveChanges(); });
        var id = _server.Db(db => db.Users.Single(u => u.Email == "prima@esempio.it").Id);
        Assert.Contains($"/admin/users/{id}/join", await (await console.GetAsync("/admin/users")).Content.ReadAsStringAsync());
        Assert.Contains("è nell'azienda", await PostForm(console, $"/admin/users/{id}/join", []));
        Assert.Equal(OrgUserStatus.Accepted, _server.Db(db => db.OrgUsers.Single(o => o.Email == "prima@esempio.it").Status));
        Assert.Contains("fa già parte dell'azienda", await PostForm(console, $"/admin/users/{id}/join", []));
        Assert.Contains("Da confermare in Passwordkept", await (await console.GetAsync("/admin/users")).Content.ReadAsStringAsync());
        // Only from the console's own page.
        var other = _server.CreateClient();
        var r = await other.PostAsync($"/admin/users/{id}/join", new FormUrlEncodedContent([]));
        Assert.DoesNotContain("è nell'azienda", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Removed_before_making_the_account_the_old_code_no_longer_brings_the_person_in()
    {
        var co = await NewCompany();
        var res = await (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "tolto@esempio.it" }, type = 2 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        var code = res!["invitations"]![0]!["code"]!.GetValue<string>();
        var id = _server.Db(db => db.OrgUsers.Single(o => o.Email == "tolto@esempio.it").Id);
        Assert.True((await co.Owner.Http.DeleteAsync($"/api/organizations/{co.OrgId}/users/{id}")).IsSuccessStatusCode);
        Assert.False((await New("tolto@esempio.it").Register(code)).IsSuccessStatusCode);
        Assert.False(_server.Db(db => db.OrgUsers.Any(o => o.Email == "tolto@esempio.it")));
        // Never confirmed: nothing to change, not among the people who left.
        var former = await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/former-members");
        Assert.DoesNotContain(former!["data"]!.AsArray(), f => f!["email"]!.ToString() == "tolto@esempio.it");
    }

    [Fact]
    public async Task An_invitation_to_a_wrong_address_is_deleted_and_its_code_stops_working()
    {
        var co = await NewCompany();
        var console = await SignedConsole();
        var code = CodeIn(await PostForm(console, "/admin/invite", new() { ["email"] = "commerciale@echteam.it" }));
        await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "commerciale@echteam.it" }, type = 2 });
        var id = _server.Db(db => db.Invitations.Single(i => i.Email == "commerciale@echteam.it").Id);
        Assert.Contains($"/admin/invitations/{id}/delete", await console.GetStringAsync("/admin/users"));
        Assert.Contains("eliminato", await PostForm(console, $"/admin/invitations/{id}/delete", []));
        Assert.False(_server.Db(db => db.Invitations.Any(i => i.Email == "commerciale@echteam.it")));
        Assert.False(_server.Db(db => db.OrgUsers.Any(o => o.Email == "commerciale@echteam.it")));
        Assert.False((await New("commerciale@echteam.it").Register(code)).IsSuccessStatusCode);
        Assert.Contains("non c'è più", await PostForm(console, $"/admin/invitations/{id}/delete", []));
    }

    [Fact]
    public async Task Wrong_current_passwords_at_a_change_lock_like_wrong_sign_ins()
    {
        var c = await Member("anna@esempio.it");
        HttpResponseMessage last = null!;
        for (var i = 0; i < 11; i++)
            last = await c.Http.PostAsJsonAsync("/api/accounts/password", new { masterPasswordHash = "sbagliata", newMasterPasswordHash = "x", key = "2.a|b|c" });
        Assert.Equal((HttpStatusCode)429, last.StatusCode);
        Assert.True(_server.Db(db => db.Users.Single(u => u.Email == "anna@esempio.it").LockedUntil > DateTime.UtcNow));
    }

    [Fact]
    public async Task The_same_key_twice_deep_inside_an_item_is_400()
    {
        var c = await Member("anna@esempio.it");
        var body = "{\"type\":1,\"name\":\"2.a|b|c\",\"login\":{\"username\":\"2.a|b|c\",\"Username\":\"2.a|b|c\"}}";
        var r = await c.Http.PostAsync("/api/ciphers", new StringContent(body, System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        var profile = await c.Http.PutAsync("/api/accounts/profile", new StringContent("{\"name\":\"a\",\"Name\":\"b\"}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, profile.StatusCode);
    }

    [Fact]
    public async Task An_oversized_key_at_sign_up_is_refused_not_dropped()
    {
        var email = "grande@esempio.it";
        var r = await _server.CreateClient().PostAsJsonAsync("/identity/accounts/register", new
        {
            email, pkInviteCode = _server.Invite(email), masterPasswordHash = "aGFzaA==",
            key = BwCrypto.Encrypt(new byte[64], SymmetricKey.New()), kdf = 0, kdfIterations = 600_000,
            keys = new { publicKey = new string('A', 5000), encryptedPrivateKey = "2.x|y|z" },
        });
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.False(_server.Db(db => db.Users.Any(u => u.Email == email)));
    }

    [Fact]
    public async Task Ten_wrong_codes_are_told_to_the_administrator_and_the_invitation_stays()
    {
        var code = _server.Invite("anna@esempio.it");
        for (var i = 0; i < Identity.MaxWrongInviteCodes; i++) await New("anna@esempio.it").Register("AAAA-BBBB-CCCC");
        // Nobody can stop a colleague's arrival by guessing: the invitation and its code still work.
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.InvitationCodesWrong && e.Detail == "anna@esempio.it")));
        Assert.True((await New("anna@esempio.it").Register(code)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task Wrong_codes_sent_together_are_told_to_the_administrator_exactly_once()
    {
        _server.Invite("anna@esempio.it");
        await Task.WhenAll(Enumerable.Range(0, Identity.MaxWrongInviteCodes * 2).Select(_ => New("anna@esempio.it").Register("AAAA-BBBB-CCCC")));
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.InvitationCodesWrong && e.Detail == "anna@esempio.it")));
        Assert.Equal(Identity.MaxWrongInviteCodes * 2, _server.Db(db => db.Invitations.Single(i => i.Email == "anna@esempio.it").FailedCodes));
    }

    [Fact]
    public async Task Wrong_current_passwords_sent_together_all_count_and_the_lock_is_written_down()
    {
        var c = await Member("anna@esempio.it");
        await Task.WhenAll(Enumerable.Range(0, 30).Select(_ =>
            c.Http.PostAsJsonAsync("/api/accounts/password", new { masterPasswordHash = "sbagliata", newMasterPasswordHash = "x", key = "2.a|b|c" })));
        Assert.True(_server.Db(db => db.Users.Single(u => u.Email == "anna@esempio.it").LockedUntil > DateTime.UtcNow));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.AccountLocked)));
    }

    [Fact]
    public async Task An_ended_session_says_so_as_a_bearer_refusal()
    {
        var r = await _server.CreateClient().GetAsync("/api/sync");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Contains(r.Headers.WwwAuthenticate, h => h.Scheme == "Bearer");
    }

    [Fact]
    public async Task A_pending_member_made_owner_needs_a_code_from_an_owner_and_only_an_owner_confirms_an_owner()
    {
        var co = await NewCompany();
        var (admin, _) = await Join(co, "admin@esempio.it", 1, []);
        // The administrator invites X as a member and gets the code.
        var codeByAdmin = (await (await admin.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "x@esempio.it" }, type = 2 }))
            .Content.ReadFromJsonAsync<JsonObject>())!["invitations"]!.AsArray().Single()!["code"]!.ToString();
        var xId = _server.Db(db => db.OrgUsers.Single(o => o.Email == "x@esempio.it").Id);
        // The owner makes X an owner: the administrator's code stops working.
        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/users/{xId}", new { type = 0 })).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await New("x@esempio.it").Register(codeByAdmin)).StatusCode);
        // The administrator cannot get a new code for that place; the owner can.
        var again = await (await admin.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "x@esempio.it" }, type = 2 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        Assert.All(again!["invitations"]!.AsArray(), i => Assert.Null(i!["code"]?.GetValue<string?>())); // told, without a code
        var byOwner = (await (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "x@esempio.it" }, type = 0 }))
            .Content.ReadFromJsonAsync<JsonObject>())!["invitations"]!.AsArray().Single()!["code"]!.ToString();
        var x = New("x@esempio.it");
        Assert.True((await x.Register(byOwner)).IsSuccessStatusCode);
        // Accepted: only an owner may confirm an owner's place.
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/{xId}/confirm", new { key = (string?)null })).StatusCode);
    }

    [Fact]
    public async Task An_invitation_made_in_the_console_keeps_its_code_when_an_administrator_invites_the_same_address()
    {
        var co = await NewCompany();
        var (admin, _) = await Join(co, "admin@esempio.it", 1, []);
        var consoleCode = _server.Invite("ceo@esempio.it");
        var answer = await (await admin.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "ceo@esempio.it" }, type = 2 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        Assert.All(answer!["invitations"]!.AsArray(), i => Assert.Null(i!["code"]?.GetValue<string?>())); // told, without a code
        Assert.True((await New("ceo@esempio.it").Register(consoleCode)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task Requests_of_the_wrong_kind_are_refused_without_a_500_and_keep_the_security_headers()
    {
        var http = _server.CreateClient();
        var text = await http.PostAsync("/identity/accounts/prelogin", new StringContent("{}", System.Text.Encoding.UTF8, "text/plain"));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, text.StatusCode);
        var twice = await http.PostAsync("/identity/accounts/prelogin", new StringContent("{\"email\":\"a\",\"EMAIL\":\"b\"}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, twice.StatusCode);
        Assert.True(twice.Headers.Contains("X-Frame-Options"));
        var admin = await http.PostAsync("/admin/login", new StringContent("{}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, admin.StatusCode);
        // A form where JSON is expected, and half a surrogate pair in a text: refused, never a 500.
        var form = await http.PostAsync("/identity/accounts/prelogin", new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = "a" }));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, form.StatusCode);
        var surrogate = await http.PostAsync("/identity/accounts/prelogin", new StringContent("{\"email\":\"\\ud800\"}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, surrogate.StatusCode);
        Assert.True(surrogate.Headers.Contains("X-Frame-Options"));
    }

    [Fact]
    public async Task Device_names_and_odd_values_are_checked()
    {
        await Member("anna@esempio.it");
        var http = _server.CreateClient();
        var pre = await (await http.PostAsJsonAsync("/identity/accounts/prelogin", new { email = "anna@esempio.it" })).Content.ReadFromJsonAsync<JsonObject>();
        var mk = BwCrypto.MasterKey(Pw, "anna@esempio.it", new KdfSettings((KdfType)(int)pre!["kdf"]!, (int)pre["kdfIterations"]!));
        var token = await http.PostAsync("/identity/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["username"] = "anna@esempio.it", ["password"] = BwCrypto.MasterPasswordHash(mk, Pw), ["scope"] = "api offline_access",
            ["client_id"] = "browser", ["deviceType"] = "9", ["deviceIdentifier"] = new string('x', 300), ["deviceName"] = "n",
        }));
        Assert.Equal(HttpStatusCode.BadRequest, token.StatusCode);
        var co = await NewCompany();
        var col = await Collection(co, "Condivise", false);
        Assert.Equal(HttpStatusCode.BadRequest, (await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collections/{col}",
            new { name = BwCrypto.Encrypt("Condivise", co.Key), users = "x" })).StatusCode);
        var item = System.Text.Json.JsonSerializer.SerializeToNode(Client.LoginItem(co.Key, "x", "u", "p"))!.AsObject();
        item["organizationId"] = "zz";
        Assert.Equal(HttpStatusCode.BadRequest, (await co.Owner.Http.PostAsJsonAsync("/api/ciphers", item)).StatusCode);
        // Something that is not an address in the list of invitations is left out, not taken as one.
        var odd = await co.Owner.Http.PostAsync($"/api/organizations/{co.OrgId}/users/invite",
            new StringContent("{\"emails\":[{\"a\":\"@\"},5,\"non-un-indirizzo\"],\"type\":2}", System.Text.Encoding.UTF8, "application/json"));
        Assert.True(odd.IsSuccessStatusCode);
        Assert.False(_server.Db(db => db.OrgUsers.Any(o => o.Email.Contains('{') || o.Email == "non-un-indirizzo")));
        // Half a surrogate pair inside a list: 400 too, never a 500.
        var broken = await co.Owner.Http.PostAsync($"/api/organizations/{co.OrgId}/users/invite",
            new StringContent("{\"emails\":[\"\\ud800@esempio.it\"],\"type\":2}", System.Text.Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Equal("2001:db8:1:2::/64", Identity.AddressGroup(System.Net.IPAddress.Parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd")));
        Assert.Equal("203.0.113.9", Identity.AddressGroup(System.Net.IPAddress.Parse("203.0.113.9")));
    }

    [Fact]
    public async Task The_verification_step_answers_the_same_for_every_address()
    {
        _server.Invite("invitato@esempio.it");
        var http = _server.CreateClient();
        var a = await http.PostAsJsonAsync("/identity/accounts/register/send-verification-email", new { email = "invitato@esempio.it" });
        var b = await http.PostAsJsonAsync("/identity/accounts/register/send-verification-email", new { email = "sconosciuto@esempio.it" });
        Assert.Equal(HttpStatusCode.OK, a.StatusCode);
        Assert.Equal(a.StatusCode, b.StatusCode);
        Assert.Equal((await a.Content.ReadAsStringAsync()).Length, (await b.Content.ReadAsStringAsync()).Length);
    }

    [Fact]
    public async Task The_console_shows_the_code_once_and_a_new_invitation_makes_a_new_one()
    {
        var http = await SignedConsole();
        var page = await PostForm(http, "/admin/invite", new() { ["email"] = "nuovo@esempio.it" });
        var first = CodeIn(page);
        Assert.Contains("Vale 14 giorni e viene mostrato solo ora", page);
        Assert.NotEmpty(first);
        Assert.DoesNotContain(first, await http.GetStringAsync("/admin/users"));
        var again = await PostForm(http, "/admin/invite", new() { ["email"] = "nuovo@esempio.it" });
        var second = CodeIn(again);
        Assert.NotEqual(first, second);
        Assert.Equal(1, _server.Db(db => db.Invitations.Count(i => i.Email == "nuovo@esempio.it")));
        Assert.Equal(HttpStatusCode.BadRequest, (await New("nuovo@esempio.it").Register(first)).StatusCode);
        Assert.True((await New("nuovo@esempio.it").Register(second)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task The_organization_invitation_gives_the_codes_to_the_administrator_and_renews_them()
    {
        var co = await NewCompany();
        async Task<JsonArray> Invite(params string[] emails) =>
            (await (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails, type = 2 }))
                .Content.ReadFromJsonAsync<JsonObject>())!["invitations"]!.AsArray();
        await Member("ha.account@esempio.it");
        var list = await Invite("luca@esempio.it", "ha.account@esempio.it");
        var only = Assert.Single(list)!;   // who has an account needs no code
        Assert.Equal("luca@esempio.it", only["email"]!.ToString());
        var first = only["code"]!.ToString();
        var second = (await Invite("luca@esempio.it")).Single()!["code"]!.ToString();
        Assert.NotEqual(first, second);
        Assert.Equal(HttpStatusCode.BadRequest, (await New("luca@esempio.it").Register(first)).StatusCode);
        Assert.True((await New("luca@esempio.it").Register(second)).IsSuccessStatusCode);
        Assert.Equal(2, _server.Db(db => db.OrgUsers.Count(o => o.Email == "luca@esempio.it" || o.Email == "ha.account@esempio.it")));
    }

    [Fact]
    public async Task An_administrator_does_not_get_the_code_of_an_owner_still_to_come()
    {
        var co = await NewCompany();
        var (admin, _) = await Join(co, "admin@esempio.it", 1, []);
        var byOwner = await (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "socio@esempio.it" }, type = 0 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        var code = byOwner!["invitations"]![0]!["code"]!.ToString();
        var byAdmin = await (await admin.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new { emails = new[] { "socio@esempio.it" }, type = 2 }))
            .Content.ReadFromJsonAsync<JsonObject>();
        Assert.All(byAdmin!["invitations"]!.AsArray(), i => Assert.Null(i!["code"]?.GetValue<string?>())); // told, without a code
        Assert.True((await New("socio@esempio.it").Register(code)).IsSuccessStatusCode);   // the owner's code still works
    }

    // ------------------------------------------------------------ 2. guessing the master password

    [Fact]
    public async Task Wrong_passwords_sent_together_all_count_and_the_right_one_after_the_lock_is_refused()
    {
        var mario = New("mario@esempio.it");
        await mario.Register(_server.Invite("mario@esempio.it"));
        var http = _server.CreateClient();
        // From many addresses at once, as a spread attack would.
        var answers = await Task.WhenAll(Enumerable.Range(0, 100).Select(i => PasswordGrant(http, "mario@esempio.it", $"sbagliata-{i}", $"198.51.100.{i + 1}")));
        Assert.All(answers, a => Assert.Equal(HttpStatusCode.BadRequest, a.StatusCode));
        Assert.Equal(10, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.UserFailedLogIn)));
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.AccountLocked)));
        var right = await mario.TryLogin();
        Assert.Equal(HttpStatusCode.BadRequest, right.StatusCode);
        Assert.Contains("Too many failed attempts", await right.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task An_unknown_address_and_a_disabled_account_answer_as_a_wrong_password()
    {
        var mario = New("mario@esempio.it");
        await mario.Register(_server.Invite("mario@esempio.it"));
        var http = _server.CreateClient();
        var unknown = await (await PasswordGrant(http, "nessuno@esempio.it", "x")).Content.ReadAsStringAsync();
        var wrong = await (await PasswordGrant(http, "mario@esempio.it", "x")).Content.ReadAsStringAsync();
        Assert.Equal(wrong, unknown);
        _server.Db(db => { db.Users.Single().Disabled = true; return db.SaveChanges(); });
        Assert.Equal(wrong, await (await PasswordGrant(http, "mario@esempio.it", "x")).Content.ReadAsStringAsync());
        // Only who knows the password is told why.
        Assert.Contains("This account is disabled", await (await mario.TryLogin()).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task One_address_cannot_try_more_than_the_limit_in_a_minute()
    {
        using var server = new ServerFixture(loginsPerMinute: 30);
        var http = server.CreateClient();
        for (var i = 0; i < 30; i++)
            Assert.Equal(HttpStatusCode.BadRequest, (await PasswordGrant(http, $"utente{i}@esempio.it", "x", "203.0.113.80")).StatusCode);
        var over = await PasswordGrant(http, "altro@esempio.it", "x", "203.0.113.80");
        Assert.Equal(HttpStatusCode.TooManyRequests, over.StatusCode);
        Assert.Contains("Too many sign-in attempts from this address", await over.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await PasswordGrant(http, "altro@esempio.it", "x", "203.0.113.81")).StatusCode);
    }

    // ------------------------------------------------------------ 3. members

    [Fact]
    public async Task Member_rights_stay_within_the_rules()
    {
        var co = await NewCompany();
        var a = await Collection(co, "A", false);
        var b = await Collection(co, "B", false);
        var (admin, _) = await Join(co, "admin@esempio.it", 1, [Grant(a, manage: true)]);
        var (_, member) = await Join(co, "membro@esempio.it", 2, [Grant(a), Grant(b)]);
        var users = (await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users"))!["data"]!.AsArray();
        var ownerOu = users.Single(u => u!["email"]!.ToString() == co.Owner.Email)!["id"]!.ToString();

        // An administrator cannot remove an owner.
        Assert.Equal(HttpStatusCode.Forbidden, (await admin.Http.DeleteAsync($"/api/organizations/{co.OrgId}/users/{ownerOu}")).StatusCode);
        // Member types outside the list are refused.
        Assert.Equal(HttpStatusCode.BadRequest, (await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite",
            new { emails = new[] { "strano@esempio.it" }, type = 7 })).StatusCode);
        Assert.False(_server.Db(db => db.OrgUsers.Any(o => o.Email == "strano@esempio.it")));
        Assert.Equal(HttpStatusCode.BadRequest, (await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/users/{member}", new { type = 9 })).StatusCode);
        // The last owner cannot make themselves something else.
        var demote = await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/users/{ownerOu}", new { type = 1 });
        Assert.Equal(HttpStatusCode.BadRequest, demote.StatusCode);
        Assert.Equal(OrgUserType.Owner, _server.Db(db => db.OrgUsers.Single(o => o.Email == co.Owner.Email).Type));

        // Administrators no longer see every collection: one member read alone shows only the collections the caller manages.
        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collection-management",
            new { allowAdminAccessToAllCollectionItems = false })).IsSuccessStatusCode);
        var one = (await admin.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users/{member}"))!;
        Assert.Equal(new[] { a.ToString() }, one["collections"]!.AsArray().Select(c => c!["id"]!.ToString()));
        var listed = (await admin.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users"))!["data"]!.AsArray()
            .Single(u => u!["id"]!.ToString() == member.ToString())!;
        Assert.Equal(new[] { a.ToString() }, listed["collections"]!.AsArray().Select(c => c!["id"]!.ToString()));
    }

    // ------------------------------------------------------------ 4 and 5. reserved items and collections

    [Fact]
    public async Task A_reserved_item_opened_through_the_Bitwarden_path_is_logged_and_counted()
    {
        var co = await NewCompany();
        var banche = await Collection(co, "Banche", true);
        var id = await Item(co, co.Owner, "Banca", banche);
        var (luca, _) = await Join(co, "luca@esempio.it", 2, [Grant(banche, readOnly: true)], "passwordkept");
        var full = (await luca.Http.GetFromJsonAsync<JsonObject>($"/api/ciphers/{id}"))!;
        Assert.Equal("pw-Banca", Client.Open(full["login"]!["password"], co.Key));
        var lucaId = luca.UserIdOn(_server);
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.ItemFetched && e.UserId == lucaId)));
        // One limit for both paths (5 a minute in the tests).
        for (var i = 0; i < 2; i++) Assert.True((await luca.Http.GetAsync($"/api/pk/ciphers/{id}")).IsSuccessStatusCode);
        for (var i = 0; i < 2; i++) Assert.True((await luca.Http.GetAsync($"/api/ciphers/{id}")).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await luca.Http.GetAsync($"/api/ciphers/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await luca.Http.GetAsync($"/api/pk/ciphers/{id}")).StatusCode);
        Assert.Equal(5, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.ItemFetched)));
    }

    [Fact]
    public async Task Only_owners_and_administrators_decide_what_is_reserved()
    {
        var co = await NewCompany();
        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collection-management", new { limitCollectionCreation = false })).IsSuccessStatusCode);
        var clienti = await Collection(co, "Clienti", false);
        var (marco, _) = await Join(co, "marco@esempio.it", 2, [Grant(clienti, manage: true)], "passwordkept");
        Assert.Equal(HttpStatusCode.Forbidden, (await NewCollection(co, marco, "Sua riservata", true)).StatusCode);
        Assert.True((await NewCollection(co, marco, "Sua", false)).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await marco.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collections/{clienti}", new { reserved = true })).StatusCode);
        Assert.False(_server.Db(db => db.Collections.Any(c => c.Reserved)));
        // The same value again is no change: a manager may still save the collection.
        Assert.True((await marco.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collections/{clienti}", new { reserved = false })).IsSuccessStatusCode);

        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/collections/{clienti}", new { reserved = true })).IsSuccessStatusCode);
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.CollectionUpdated && e.CollectionId == clienti && e.Detail == "resa riservata")));
        await Collection(co, "Banche", true);
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.CollectionCreated && e.Detail == "raccolta riservata")));
    }

    [Fact]
    public async Task Who_may_change_an_item_may_move_it_but_not_who_cannot_see_its_password()
    {
        var co = await NewCompany();
        var siti = await Collection(co, "Siti", false);
        var fornitori = await Collection(co, "Fornitori", false);
        var nascoste = await Collection(co, "Nascoste", false);
        var lettura = await Collection(co, "Lettura", false);
        var (chiara, _) = await Join(co, "chiara@esempio.it", 2, [Grant(siti), Grant(fornitori), Grant(lettura, readOnly: true),
            new { id = nascoste, readOnly = false, hidePasswords = true, manage = false }]);
        Guid[] Cols(string id) => _server.Db(db => db.CollectionCiphers.Where(cc => cc.CipherId == Guid.Parse(id)).Select(cc => cc.CollectionId).ToArray());
        var sito = await Item(co, co.Owner, "Sito", siti);
        Assert.True((await chiara.Http.PutAsJsonAsync($"/api/ciphers/{sito}/collections", new { collectionIds = new[] { fornitori } })).IsSuccessStatusCode);
        Assert.Equal(new[] { fornitori }, Cols(sito));
        // Read-only: she may not delete it, so she may not move it.
        var letto = await Item(co, co.Owner, "Letto", lettura);
        Assert.Equal(HttpStatusCode.Forbidden, (await chiara.Http.PutAsJsonAsync($"/api/ciphers/{letto}/collections", new { collectionIds = new[] { fornitori } })).StatusCode);
        Assert.Equal(new[] { lettura }, Cols(letto));
        // Password hidden from her: moved where she sees passwords, she would see it.
        var nascosto = await Item(co, co.Owner, "Nascosto", nascoste);
        Assert.Equal(HttpStatusCode.Forbidden, (await chiara.Http.PutAsJsonAsync($"/api/ciphers/{nascosto}/collections", new { collectionIds = new[] { fornitori } })).StatusCode);
        Assert.Equal(new[] { nascoste }, Cols(nascosto));
    }

    [Fact]
    public async Task A_member_cannot_take_an_item_out_of_the_reserved_collections()
    {
        var co = await NewCompany();
        var banche = await Collection(co, "Banche", true);
        var clienti = await Collection(co, "Clienti", false);
        var (marco, _) = await Join(co, "marco@esempio.it", 2, [Grant(banche, manage: true), Grant(clienti, manage: true)], "passwordkept");
        var reserved = await Item(co, co.Owner, "Banca", banche);
        // Linked also to an ordinary collection it would go to the Bitwarden apps whole, and unlogged.
        Assert.Equal(HttpStatusCode.Forbidden, (await marco.Http.PutAsJsonAsync($"/api/ciphers/{reserved}/collections", new { collectionIds = new[] { banche, clienti } })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await marco.Http.PutAsJsonAsync($"/api/ciphers/{reserved}/collections", new { collectionIds = new[] { clienti } })).StatusCode);
        Assert.Equal(new[] { banche }, _server.Db(db => db.CollectionCiphers.Where(cc => cc.CipherId == Guid.Parse(reserved)).Select(cc => cc.CollectionId).ToList()));
        // Into the reserved ones is fine, and an owner may do both.
        var ordinary = await Item(co, co.Owner, "Wiki", clienti);
        Assert.True((await marco.Http.PutAsJsonAsync($"/api/ciphers/{ordinary}/collections", new { collectionIds = new[] { banche } })).IsSuccessStatusCode);
        Assert.True((await co.Owner.Http.PutAsJsonAsync($"/api/ciphers/{reserved}/collections", new { collectionIds = new[] { clienti } })).IsSuccessStatusCode);
    }

    // ------------------------------------------------------------ 6. events reported by the apps

    [Fact]
    public async Task Events_reported_by_an_app_are_kept_in_bounds()
    {
        var co = await NewCompany();
        var clienti = await Collection(co, "Clienti", false);
        var ids = new List<string>();
        for (var i = 0; i < 40; i++) ids.Add(await Item(co, co.Owner, "Voce " + i, clienti));
        var (luca, _) = await Join(co, "luca@esempio.it", 2, [Grant(clienti)]);
        var lucaId = luca.UserIdOn(_server);
        int Count() => _server.Db(db => db.Events.Count(e => e.UserId == lucaId && e.Type >= 1100 && e.Type < 1200));

        // Only the events a client sees happen: an app cannot write "item deleted" in the log.
        await luca.Http.PostAsJsonAsync("/events/collect", new[] { new { type = EventTypes.CipherDeleted, cipherId = ids[0] }, new { type = 1199, cipherId = ids[0] } });
        Assert.Equal(0, Count());
        // The same event twice in a few seconds counts once.
        await luca.Http.PostAsJsonAsync("/events/collect", new[] { new { type = 1111, cipherId = ids[0] }, new { type = 1111, cipherId = ids[0] } });
        await luca.Http.PostAsJsonAsync("/events/collect", new[] { new { type = 1111, cipherId = ids[0] } });
        Assert.Equal(1, Count());
        // At most 300 a minute.
        var many = ids.SelectMany(id => Enumerable.Range(1107, 8).Select(t => new { type = t, cipherId = id })).ToList();
        foreach (var chunk in many.Chunk(200)) await luca.Http.PostAsJsonAsync("/events/collect", chunk);
        Assert.Equal(300, Count());
    }

    // ------------------------------------------------------------ 7 and 8. the console, sessions, renewals

    [Fact]
    public async Task Disabling_from_the_console_ends_the_renewals_and_is_logged()
    {
        var mario = await Member("mario@esempio.it");
        var http = await SignedConsole();
        var id = _server.Db(db => db.Users.Single().Id);
        await PostForm(http, $"/admin/users/{id}/disable", new());
        Assert.Null(_server.Db(db => db.Devices.Single().RefreshTokenHash));
        await PostForm(http, $"/admin/users/{id}/disable", new());   // active again
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(mario)).StatusCode);
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.UserDisabled && e.UserId == id)));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.UserEnabled && e.UserId == id)));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.ConsoleLoggedIn)));
        await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "sbagliato" }));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.ConsoleFailedLogIn && e.IpAddress != null)));
    }

    [Fact]
    public async Task A_refresh_token_issued_before_a_change_of_the_security_stamp_is_refused()
    {
        var mario = await Member("mario@esempio.it");
        Assert.True((await Refresh(mario)).IsSuccessStatusCode);
        await mario.Login();
        _server.Db(db => { db.Users.Single().SecurityStamp = Guid.NewGuid().ToString(); return db.SaveChanges(); });
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(mario)).StatusCode);
        // A sign-in with the password gives a renewal that works again.
        await mario.Login();
        Assert.True((await Refresh(mario)).IsSuccessStatusCode);
    }

    [Fact]
    public async Task Console_tokens_sent_together_are_all_counted()
    {
        var http = _server.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        async Task<string> Try(string token)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/admin/login") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = token }) };
            req.Headers.Add("X-Test-Peer", "203.0.113.70");
            return await (await http.SendAsync(req)).Content.ReadAsStringAsync();
        }
        var answers = await Task.WhenAll(Enumerable.Range(0, 30).Select(i => Try("sbagliato-" + i)));
        Assert.Equal(5, answers.Count(a => a.Contains("Token sbagliato")));
        Assert.Contains("Troppi tentativi", await Try("test-admin-token"));
    }

    [Fact]
    public async Task Old_console_entries_leave_the_memory()
    {
        var stale = AdminConsole.AddStale(DateTime.UtcNow);
        Assert.True(AdminConsole.Holds(stale));
        await SignedConsole();
        Assert.False(AdminConsole.Holds(stale));
    }

    // ------------------------------------------------------------ 9 and 10. broken and oversized requests

    [Fact]
    public async Task Broken_requests_get_400_not_500()
    {
        var co = await NewCompany();
        var clienti = await Collection(co, "Clienti", false);
        var http = co.Owner.Http;
        var item = Client.LoginItem(co.Key, "Voce", "u", "p", co.OrgId);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsJsonAsync("/api/ciphers/create", new { cipher = item, collectionIds = new[] { "non-un-id" } })).StatusCode);
        // The same collection twice is one link.
        var twice = await http.PostAsJsonAsync("/api/ciphers/create", new { cipher = item, collectionIds = new[] { clienti, clienti } });
        Assert.True(twice.IsSuccessStatusCode, await twice.Content.ReadAsStringAsync());
        var id = (await twice.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync($"/api/ciphers/{id}/collections", new { collectionIds = new[] { "x" } })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsync("/api/folders", new StringContent("{ non è json", System.Text.Encoding.UTF8, "application/json"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await http.PostAsync("/events/collect", new StringContent("{\"a\":1}", System.Text.Encoding.UTF8, "application/json"))).StatusCode);
        Assert.NotEqual(HttpStatusCode.InternalServerError, (await http.PostAsJsonAsync("/api/folders", new { name = new { annidato = true } })).StatusCode);
        var users = (await http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users"))!["data"]!.AsArray();
        var ownerOu = users.Single()!["id"]!.ToString();
        var put = await http.PutAsJsonAsync($"/api/organizations/{co.OrgId}/users/{ownerOu}", new { collections = new[] { new { id = "x" } } });
        Assert.NotEqual(HttpStatusCode.InternalServerError, put.StatusCode);
    }

    [Fact]
    public async Task Oversized_values_are_refused()
    {
        var mario = await Member("mario@esempio.it");
        var item = JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(Client.LoginItem(mario.UserKey!, "Voce", "u", "p")))!.AsObject();
        item["notes"] = BwCrypto.Encrypt(new string('n', 80_000), mario.UserKey!);   // sealed, over 100,000 characters
        var r = await mario.Http.PostAsJsonAsync("/api/ciphers", item);
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Contains("too long", await r.Content.ReadAsStringAsync());
        item["notes"] = BwCrypto.Encrypt(new string('n', 60_000), mario.UserKey!);
        Assert.True((await mario.Http.PostAsJsonAsync("/api/ciphers", item)).IsSuccessStatusCode);
        // Many values each in bounds, together over 1 MB.
        item["fields"] = new JsonArray(Enumerable.Range(0, 14).Select(_ => (JsonNode)new JsonObject
            { ["type"] = 0, ["name"] = BwCrypto.Encrypt("c", mario.UserKey!), ["value"] = BwCrypto.Encrypt(new string('v', 60_000), mario.UserKey!) }).ToArray());
        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PostAsJsonAsync("/api/ciphers", item)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt(new string('f', 2_000), mario.UserKey!) })).StatusCode);
        Assert.True((await mario.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt("Banche", mario.UserKey!) })).IsSuccessStatusCode);
    }

    // ------------------------------------------------------------ 11. the development log

    [Fact]
    public void The_log_of_unknown_requests_hides_secrets()
    {
        var shown = Json.Redact("""{"email":"a@esempio.it","masterPasswordHash":"H4SH","nested":{"Key":"CH14VE","name":"visibile"},"list":[{"refresh_token":"T0KEN"}],"newPassword":"PW"}""");
        foreach (var secret in new[] { "H4SH", "CH14VE", "T0KEN", "PW\"" }) Assert.DoesNotContain(secret, shown);
        Assert.Contains("visibile", shown);
        Assert.Contains("a@esempio.it", shown);
        Assert.DoesNotContain("segreto", Json.Redact("grant_type=password&password=segreto"));
    }

    [Fact]
    public async Task A_refused_item_leaves_only_the_field_in_the_log()
    {
        var mario = await Member("mario@esempio.it");
        var before = Console.Out;
        var captured = new StringWriter();
        Environment.SetEnvironmentVariable("PK_LOG_UNKNOWN", "1");
        try
        {
            Console.SetOut(captured);
            var leaky = new { type = 1, name = BwCrypto.Encrypt("Sito", mario.UserKey!), login = new { username = BwCrypto.Encrypt("u", mario.UserKey!), password = "Segreto-In-Chiaro-42" } };
            Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PostAsJsonAsync("/api/ciphers", leaky)).StatusCode);
        }
        finally
        {
            Console.SetOut(before);
            Environment.SetEnvironmentVariable("PK_LOG_UNKNOWN", null);
        }
        var log = captured.ToString();
        Assert.Contains("REFUSED ITEM field .login.password", log);
        Assert.DoesNotContain("Segreto-In-Chiaro-42", log);
    }

    // ------------------------------------------------------------ 12. the console's own defences

    [Fact]
    public async Task The_console_says_nothing_about_the_server_and_runs_no_script()
    {
        Assert.False(_server.Services.GetRequiredService<IOptions<KestrelServerOptions>>().Value.AddServerHeader);
        var http = _server.CreateClient();
        var page = await http.GetAsync("/admin");
        Assert.Equal("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            page.Headers.GetValues("Content-Security-Policy").Single());
        Assert.False(page.Headers.Contains("Server"));
    }

    [Fact]
    public async Task The_offline_switch_sets_the_state_it_shows_and_a_deleted_user_loses_it()
    {
        await Member("marco@esempio.it");
        var id = _server.Db(db => db.Users.Single().Id);
        var http = await SignedConsole();
        Assert.Contains("name='on' value='true'", await http.GetStringAsync("/admin/users"));
        await PostForm(http, $"/admin/users/{id}/offline", new() { ["on"] = "true" });
        await PostForm(http, $"/admin/users/{id}/offline", new() { ["on"] = "true" });   // sent twice: still on
        Assert.Contains(id, _server.Db(db => ServerOptions.GetOfflineUsersAsync(db).GetAwaiter().GetResult()));
        Assert.Contains("Richiesta incompleta", await PostForm(http, $"/admin/users/{id}/offline", []));
        Assert.Contains(id, _server.Db(db => ServerOptions.GetOfflineUsersAsync(db).GetAwaiter().GetResult()));
        await PostForm(http, $"/admin/users/{id}/delete", new() { ["confirm"] = "marco@esempio.it" });
        Assert.DoesNotContain(id.ToString(), _server.Db(db => ServerOptions.GetTextAsync(db, ServerOptions.OfflineUsers).GetAwaiter().GetResult()));
    }

    [Fact]
    public async Task A_public_suffix_is_not_a_domain_with_one_address_per_customer()
    {
        var co = await NewCompany();
        var refused = await co.Owner.Http.PostAsJsonAsync("/api/pk/tenant-domains", new { domain = "co.uk" });
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.True((await co.Owner.Http.PostAsJsonAsync("/api/pk/tenant-domains", new { domain = "gestionale.example" })).IsSuccessStatusCode);
        var page = await PostForm(await SignedConsole(), "/admin/tenant-domains", new() { ["domains"] = "co.uk\naltro.example" });
        Assert.Contains("co.uk", page);
        Assert.Equal(new[] { "altro.example" }, _server.Db(db => ServerOptions.GetTenantDomainsAsync(db).GetAwaiter().GetResult()));
    }

    // ------------------------------------------------------------ 13. key derivation at sign-up

    [Theory]
    [InlineData(2, 600_000, null, null)]       // unknown kind
    [InlineData(1, 3, 8, 4)]                   // Argon2id with too little memory
    [InlineData(1, 3, 64, 0)]                  // no thread
    [InlineData(1, 3, null, 4)]                // memory not given
    [InlineData(1, 3, 64, null)]               // threads not given
    public async Task A_weak_or_unknown_key_derivation_is_refused(int kdf, int iterations, int? memory, int? parallelism)
    {
        var r = await RawRegister("debole@esempio.it", kdf, iterations, memory, parallelism);
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.False(_server.Db(db => db.Users.Any()));
    }

    [Fact]
    public async Task A_sound_Argon2id_is_accepted()
    {
        Assert.True((await RawRegister("argon@esempio.it", 1, 3, 64, 4)).IsSuccessStatusCode);
        var u = _server.Db(db => db.Users.Single());
        Assert.Equal((1, 64, 4), (u.Kdf, u.KdfMemory!.Value, u.KdfParallelism!.Value));
    }

    private async Task<HttpResponseMessage> RawRegister(string email, int kdf, int iterations, int? memory, int? parallelism) =>
        await _server.CreateClient().PostAsJsonAsync("/identity/accounts/register", new
        {
            email, pkInviteCode = _server.Invite(email), masterPasswordHash = "aGFzaA==",
            key = BwCrypto.Encrypt(SymmetricKey.New().Bytes, SymmetricKey.New()),
            kdf, kdfIterations = iterations, kdfMemory = memory, kdfParallelism = parallelism,
        });
}

internal static class SecurityClientExtensions
{
    public static Guid UserIdOn(this Client c, ServerFixture s) => s.Db(db => db.Users.Single(u => u.Email == c.Email).Id);
}
