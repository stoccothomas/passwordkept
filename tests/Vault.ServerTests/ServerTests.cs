using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.ServerTests;

public sealed class ServerTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();
    private Client New(string email, string clientId = "browser") => new(_server.CreateClient(), email, "Una password principale lunga 2026!", clientId);

    [Fact]
    public async Task Sign_up_only_with_an_invitation()
    {
        var eve = New("eve@esempio.it");
        Assert.Equal(HttpStatusCode.BadRequest, (await eve.Register(null)).StatusCode);
        var code = _server.Invite("eve@esempio.it");
        Assert.True((await eve.Register(code)).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await New("eve@esempio.it").Register(code)).StatusCode); // once
        await eve.Login();
        // The server holds no key in clear and no client login hash as sent.
        var stored = _server.Db(db => db.Users.Single(u => u.Email == "eve@esempio.it"));
        Assert.StartsWith("pbkdf2$", stored.MasterPasswordHash);
        Assert.StartsWith("2.", stored.Key);
        Assert.StartsWith("2.", stored.PrivateKey);
    }

    [Fact]
    public async Task Profile_name_as_the_Bitwarden_apps_change_it()
    {
        var code = _server.Invite("nome@esempio.it");
        var c = New("nome@esempio.it");
        await c.Register(code);
        await c.Login();
        var answer = await c.Http.PutAsJsonAsync("/api/accounts/profile", new { name = " Nome Cognome ", culture = "it-IT", masterPasswordHint = "" });
        Assert.True(answer.IsSuccessStatusCode);
        Assert.Equal("Nome Cognome", (await c.Http.GetFromJsonAsync<JsonObject>("/api/accounts/profile"))!["name"]!.ToString());
        Assert.Equal(HttpStatusCode.BadRequest, (await c.Http.PostAsJsonAsync("/api/accounts/profile", new { name = new string('n', 51) })).StatusCode);
        Assert.True((await c.Http.PostAsJsonAsync("/api/accounts/profile", new { name = "" })).IsSuccessStatusCode);
        Assert.Null(_server.Db(db => db.Users.Single(u => u.Email == "nome@esempio.it").Name));
        Assert.Null(_server.Db(db => db.Users.Single(u => u.Email == "nome@esempio.it").MasterPasswordHint)); // hints stay refused
    }

    [Fact]
    public async Task Tables_are_made_in_a_database_that_has_tables_of_another_program()
    {
        using var server = new ServerFixture();
        using (var other = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(server.Data, "passwordkept.db")}"))
        {
            other.Open();
            using var cmd = other.CreateCommand();
            cmd.CommandText = "CREATE TABLE \"Altro\" (\"Id\" INTEGER PRIMARY KEY, \"Testo\" TEXT); INSERT INTO \"Altro\" VALUES (1, 'resta');";
            cmd.ExecuteNonQuery();
        }
        var code = server.Invite("primo@esempio.it");
        var c = new Client(server.CreateClient(), "primo@esempio.it", "Una password principale lunga 2026!");
        Assert.True((await c.Register(code)).IsSuccessStatusCode);
        await c.Login();
        Assert.True(server.Db(db => Schema.TableExists(db, "Events")));
        // A table of ours lost (a half-made database): made again at the next start, the rest untouched.
        server.Db(db => db.Database.ExecuteSqlRaw("DROP TABLE \"Events\""));
        server.Db(db => { Schema.Ensure(db); return 0; });
        Assert.True(server.Db(db => Schema.TableExists(db, "Events")));
        Assert.Equal(1, server.Db(db => db.Users.Count()));
        Assert.Equal("resta", server.Db(db => db.Database.SqlQueryRaw<string>("SELECT \"Testo\" AS \"Value\" FROM \"Altro\"").Single()));
    }

    [Fact]
    public async Task Personal_vault_round_trip_with_folders()
    {
        var code = _server.Invite("mario@esempio.it");
        var mario = New("mario@esempio.it");
        await mario.Register(code);
        await mario.Login();
        var folder = await (await mario.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt("Banche", mario.UserKey!) })).Content.ReadFromJsonAsync<JsonObject>();
        var item = Client.LoginItem(mario.UserKey!, "Banca Esempio", "TS-1", "Pàss€ ☃");
        var created = await (await mario.Http.PostAsJsonAsync("/api/ciphers", item)).Content.ReadFromJsonAsync<JsonObject>();
        var id = created!["id"]!.ToString();
        var upd = JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(Client.LoginItem(mario.UserKey!, "Banca Esempio", "TS-1", "nuova")))!.AsObject();
        upd["folderId"] = folder!["id"]!.ToString();
        upd["favorite"] = true;
        Assert.True((await mario.Http.PutAsJsonAsync($"/api/ciphers/{id}", upd)).IsSuccessStatusCode);

        var sync = await mario.Sync();
        var c = sync["ciphers"]!.AsArray().Single()!;
        Assert.Equal("Banca Esempio", Client.Open(c["name"], mario.UserKey!));
        Assert.Equal("nuova", Client.Open(c["login"]!["password"], mario.UserKey!));
        Assert.Equal(folder["id"]!.ToString(), c["folderId"]!.ToString());
        Assert.True((bool)c["favorite"]!);
        Assert.Equal("Banche", Client.Open(sync["folders"]![0]!["name"], mario.UserKey!));

        Assert.True((await mario.Http.PutAsync($"/api/ciphers/{id}/delete", null)).IsSuccessStatusCode);
        Assert.NotNull((await mario.Sync())["ciphers"]![0]!["deletedDate"]);
        Assert.True((await mario.Http.PutAsync($"/api/ciphers/{id}/restore", null)).IsSuccessStatusCode);
        Assert.True((await mario.Http.DeleteAsync($"/api/ciphers/{id}")).IsSuccessStatusCode);
        Assert.Empty((await mario.Sync())["ciphers"]!.AsArray());
    }

    [Fact]
    public async Task Clear_text_is_refused()
    {
        var code = _server.Invite("mario@esempio.it");
        var mario = New("mario@esempio.it");
        await mario.Register(code);
        await mario.Login();
        var leaky = new { type = 1, name = BwCrypto.Encrypt("Sito", mario.UserKey!), login = new { username = BwCrypto.Encrypt("u", mario.UserKey!), password = "password in chiaro" } };
        var res = await mario.Http.PostAsJsonAsync("/api/ciphers", leaky);
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Contains("login.password", await res.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PostAsJsonAsync("/api/ciphers", new { type = 1, name = "Nome in chiaro" })).StatusCode);
        Assert.Equal(0, _server.Db(db => db.Ciphers.Count()));
    }

    [Fact]
    public async Task Failed_logins_lock_the_account()
    {
        var code = _server.Invite("mario@esempio.it");
        var mario = New("mario@esempio.it");
        await mario.Register(code);
        for (var i = 0; i < 10; i++) Assert.Equal(HttpStatusCode.BadRequest, (await mario.TryLogin("sbagliata")).StatusCode);
        var locked = await mario.TryLogin();
        Assert.Equal(HttpStatusCode.BadRequest, locked.StatusCode);
        Assert.Contains("Too many", await locked.Content.ReadAsStringAsync());
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.AccountLocked)));
    }

    [Fact]
    public async Task Refresh_token_works_and_a_password_change_stops_old_tokens()
    {
        var code = _server.Invite("mario@esempio.it");
        var mario = New("mario@esempio.it");
        await mario.Register(code);
        await mario.Login();
        var refresh = await mario.Http.PostAsync("/identity/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "refresh_token", ["refresh_token"] = mario.RefreshToken!, ["client_id"] = "browser" }));
        Assert.True(refresh.IsSuccessStatusCode);
        // A new security stamp (password change, disabled user) invalidates the access token at once.
        _server.Db(db => { db.Users.Single().SecurityStamp = Guid.NewGuid().ToString(); return db.SaveChanges(); });
        Assert.Equal(HttpStatusCode.Unauthorized, (await mario.Http.GetAsync("/api/sync")).StatusCode);
    }

    /// <summary>The whole company flow: organization, collections, invitation, confirmation with the key, permissions, reserved collection, removal.</summary>
    [Fact]
    public async Task Sharing_in_the_company()
    {
        // Giulia (owner) creates the organization: its key is made on her device, sealed with her public key.
        var code = _server.Invite("giulia@esempio.it");
        var giulia = New("giulia@esempio.it", "passwordkept");
        await giulia.Register(code);
        await giulia.Login();
        var orgKey = SymmetricKey.New();
        var org = await (await giulia.Http.PostAsJsonAsync("/api/organizations", new
        {
            name = "TECH.TEAM", billingEmail = giulia.Email, key = BwCrypto.EncryptRsa(orgKey.Bytes, giulia.PublicKeyFromServer(_server)),
            collectionName = BwCrypto.Encrypt("Generale", orgKey),
        })).Content.ReadFromJsonAsync<JsonObject>();
        var orgId = Guid.Parse(org!["id"]!.ToString());
        await giulia.Sync();
        Assert.Equal(orgKey.Bytes, giulia.OrgKeys[orgId].Bytes);
        Assert.Equal(HttpStatusCode.Forbidden, (await giulia.Http.PostAsJsonAsync("/api/organizations", new { name = "Seconda", key = BwCrypto.Encrypt("x", orgKey) })).StatusCode);

        async Task<Guid> Collection(string name, bool reserved) => Guid.Parse((await (await giulia.Http.PostAsJsonAsync($"/api/organizations/{orgId}/collections",
            new { name = BwCrypto.Encrypt(name, orgKey), reserved })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString());
        var clienti = await Collection("Clienti", false);
        var banche = await Collection("Banche", true);
        async Task<string> Item(string name, Guid col) => (await (await giulia.Http.PostAsJsonAsync("/api/ciphers/create",
            new { cipher = Client.LoginItem(orgKey, name, "admin", "pw-" + name, orgId), collectionIds = new[] { col } })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        var pec = await Item("PEC clienti", clienti);
        var intesa = await Item("Banca Esempio", banche);

        // Invitation: Luca may now sign up; once he has, he is "accepted" and waits for confirmation.
        var invited = await (await giulia.Http.PostAsJsonAsync($"/api/organizations/{orgId}/users/invite", new
        {
            emails = new[] { "luca@esempio.it" }, type = 2,
            collections = new object[] { new { id = clienti, readOnly = true, hidePasswords = true }, new { id = banche, readOnly = true, hidePasswords = false } },
        })).Content.ReadFromJsonAsync<JsonObject>();
        // The code goes back to the administrator only, once: the address alone does not open the account.
        var lucaCode = invited!["invitations"]![0]!["code"]!.ToString();
        Assert.Equal("luca@esempio.it", invited["invitations"]![0]!["email"]!.ToString());
        var luca = New("luca@esempio.it");
        Assert.Equal(HttpStatusCode.BadRequest, (await luca.Register(null)).StatusCode);
        Assert.True((await luca.Register(lucaCode)).IsSuccessStatusCode);
        await luca.Login();
        Assert.Empty((await luca.Sync())["ciphers"]!.AsArray()); // not confirmed yet: nothing

        // Confirmation: Giulia's client seals the organization key with Luca's public key.
        var users = (await giulia.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{orgId}/users"))!["data"]!.AsArray();
        var lucaOu = users.Single(u => u!["email"]!.ToString() == "luca@esempio.it")!;
        Assert.Equal(1, (int)lucaOu["status"]!);
        var pk = (await giulia.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{orgId}/users/{lucaOu["id"]}/public-key"))!;
        Assert.Equal(HttpStatusCode.BadRequest, (await giulia.Http.PostAsJsonAsync($"/api/organizations/{orgId}/users/{lucaOu["id"]}/confirm", new { key = BwCrypto.Encrypt(orgKey.Bytes, orgKey) })).StatusCode);
        Assert.True((await giulia.Http.PostAsJsonAsync($"/api/organizations/{orgId}/users/{lucaOu["id"]}/confirm",
            new { key = BwCrypto.EncryptRsa(orgKey.Bytes, Convert.FromBase64String(pk["publicKey"]!.ToString())) })).IsSuccessStatusCode);

        // Luca in a Bitwarden app: the client collection, password hidden, read only; the reserved one is not sent.
        var sync = await luca.Sync();
        var ciphers = sync["ciphers"]!.AsArray();
        var only = Assert.Single(ciphers)!;
        Assert.Equal("PEC clienti", Client.Open(only["name"], luca.KeyFor(only)));
        Assert.False((bool)only["viewPassword"]!);
        Assert.False((bool)only["edit"]!);
        Assert.DoesNotContain(sync["collections"]!.AsArray(), c => c!["id"]!.ToString() == banche.ToString());
        Assert.Equal(HttpStatusCode.NotFound, (await luca.Http.GetAsync($"/api/ciphers/{intesa}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await luca.Http.PutAsJsonAsync($"/api/ciphers/{pec}", Client.LoginItem(orgKey, "x", "x", "x", orgId))).StatusCode);
        Assert.True((await luca.Http.PutAsJsonAsync($"/api/ciphers/{pec}/partial", new { favorite = true })).IsSuccessStatusCode);
        Assert.True((bool)(await luca.Sync())["ciphers"]![0]!["favorite"]!); // his own favourite, the item unchanged
        Assert.Equal("pw-PEC clienti", Client.Open((await giulia.Sync())["ciphers"]!.AsArray().Single(c => c!["id"]!.ToString() == pec)!["login"]!["password"], orgKey));

        // Luca in Passwordkept: the reserved item is listed without its secrets, and opened one at a time.
        var lucaPk = New("luca@esempio.it", "passwordkept");
        await lucaPk.Login();
        var pkSync = await lucaPk.Sync();
        var reserved = pkSync["ciphers"]!.AsArray().Single(c => c!["id"]!.ToString() == intesa)!;
        Assert.True((bool)reserved["reserved"]!);
        Assert.Null(reserved["login"]!["password"]);
        Assert.Null(reserved["notes"]);
        Assert.Equal("Banca Esempio", Client.Open(reserved["name"], lucaPk.KeyFor(reserved)));
        var full = (await lucaPk.Http.GetFromJsonAsync<JsonObject>($"/api/pk/ciphers/{intesa}"))!;
        Assert.Equal("pw-Banca Esempio", Client.Open(full["login"]!["password"], lucaPk.KeyFor(full)));
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.ItemFetched)));

        // Opening many items in little time: refused, and the administrator is told once.
        HttpStatusCode last = HttpStatusCode.OK;
        for (var i = 0; i < 8; i++) last = (await lucaPk.Http.GetAsync($"/api/pk/ciphers/{intesa}")).StatusCode;
        Assert.Equal(HttpStatusCode.TooManyRequests, last);
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.BulkAccessAlert)));

        // Events the Bitwarden apps report land in the log, only for items of the organization.
        await luca.Http.PostAsJsonAsync("/events/collect", new[] { new { type = 1111, cipherId = pec, date = DateTime.UtcNow } });
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == EventTypes.CipherClientCopiedPassword)));

        // Luca leaves: what he opened is the list of passwords to change; he no longer sees anything.
        var opened = (await giulia.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{orgId}/users/{lucaOu["id"]}/opened"))!["data"]!.AsArray().Select(x => x!.ToString()).ToList();
        Assert.Contains(intesa, opened);
        Assert.Contains(pec, opened);
        Assert.True((await giulia.Http.DeleteAsync($"/api/organizations/{orgId}/users/{lucaOu["id"]}")).IsSuccessStatusCode);
        var after = await luca.Sync();
        Assert.Empty(after["ciphers"]!.AsArray());
        Assert.Empty(after["profile"]!["organizations"]!.AsArray());
        Assert.Equal(HttpStatusCode.BadRequest, (await giulia.Http.DeleteAsync($"/api/organizations/{orgId}/users/{users.Single(u => u!["email"]!.ToString() == giulia.Email)!["id"]}")).StatusCode);
    }

    [Fact]
    public async Task Admin_console_needs_the_token()
    {
        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });
        Assert.Contains("Token di amministrazione", await http.GetStringAsync("/admin"));
        var wrong = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "no" }));
        Assert.Contains("Token sbagliato", await wrong.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Redirect, (await http.GetAsync("/admin/users")).StatusCode);
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        var cookie = ok.Headers.GetValues("Set-Cookie").First().Split(';')[0];
        http.DefaultRequestHeaders.Add("Cookie", cookie);
        Assert.Contains("Stato", await http.GetStringAsync("/admin"));
        await http.PostAsync("/admin/invite", new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = "nuovo@esempio.it" }));
        Assert.Contains("nuovo@esempio.it", await http.GetStringAsync("/admin/users"));
        Assert.True(_server.Db(db => db.Invitations.Any(i => i.Email == "nuovo@esempio.it")));
    }

    [Fact]
    public async Task Admin_console_turns_the_client_update_notices_off_and_signed_in_clients_read_it()
    {
        var code = _server.Invite("avvisi@esempio.it");
        var c = New("avvisi@esempio.it");
        await c.Register(code);
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.Http.GetAsync("/api/pk/settings")).StatusCode); // only signed in
        await c.Login();
        async Task<bool> Notices() => (bool)(await c.Http.GetFromJsonAsync<JsonObject>("/api/pk/settings"))!["clientUpdateNotices"]!;
        Assert.True(await Notices()); // on by default

        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.Redirect, (await http.PostAsync("/admin/client-updates", new FormUrlEncodedContent(new Dictionary<string, string> { ["on"] = "false" }))).StatusCode);
        Assert.True(await Notices()); // not signed in to the console: nothing changes
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        http.DefaultRequestHeaders.Add("Cookie", ok.Headers.GetValues("Set-Cookie").First().Split(';')[0]);
        async Task<string> Set(bool on, string? origin = null)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, "/admin/client-updates") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["on"] = on ? "true" : "false" }) };
            if (origin is not null) req.Headers.Add("Origin", origin);
            var answer = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
            return await http.GetStringAsync(answer.Headers.Location!.ToString());
        }
        Assert.Contains("Spegnilo se aggiorni tu i client", await http.GetStringAsync("/admin"));
        Assert.Contains("Richiesta rifiutata", await Set(false, "https://altro.example"));
        Assert.True(await Notices());
        var page = await Set(false);
        Assert.Contains("Avvisi spenti", page);
        Assert.Contains("Accendi gli avvisi", page);
        Assert.False(await Notices());
        Assert.True(_server.Db(db => db.Events.Any(e => e.Type == EventTypes.ServerSettingChanged)));
        Assert.Contains("Avvisi accesi", await Set(true));
        Assert.True(await Notices());
    }

    [Fact]
    public async Task Admin_console_says_what_each_form_did()
    {
        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        http.DefaultRequestHeaders.Add("Cookie", ok.Headers.GetValues("Set-Cookie").First().Split(';')[0]);

        async Task<string> Post(string path, string? email = null, string? origin = null, string? fetchSite = null)
        {
            var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(email is null ? [] : new Dictionary<string, string> { ["email"] = email }) };
            if (origin is not null) req.Headers.Add("Origin", origin);
            if (fetchSite is not null) req.Headers.Add("Sec-Fetch-Site", fetchSite);
            var answer = await http.SendAsync(req);
            Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
            var to = answer.Headers.Location!.ToString();
            if (email is { Length: > 0 }) Assert.DoesNotContain(email.Split('@')[0], to); // the address never goes in the URL
            var page = await http.GetStringAsync(to);
            Assert.DoesNotContain("role='status'", await http.GetStringAsync(to)); // shown once
            return page;
        }

        Assert.Contains("Invito registrato per primo.avviso@esempio.it.", await Post("/admin/invite", "Primo.Avviso@esempio.it"));
        Assert.Contains("Nuovo invito per primo.avviso@esempio.it: il codice di prima non vale più.", await Post("/admin/invite", "primo.avviso@esempio.it"));
        Assert.Contains("Indirizzo non valido.", await Post("/admin/invite", "senza-chiocciola"));
        Assert.Contains("&lt;b&gt;@esempio.it", await Post("/admin/invite", "<b>@esempio.it"));
        Assert.Contains("Richiesta rifiutata", await Post("/admin/invite", "altro@esempio.it", "https://altro.example"));
        Assert.False(_server.Db(db => db.Invitations.Any(i => i.Email == "altro@esempio.it")));
        // What a browser sends: "Origin: null" when the page says no-referrer, with Sec-Fetch-Site of the same site.
        Assert.Contains("Invito registrato per da.browser@esempio.it.", await Post("/admin/invite", "da.browser@esempio.it", "null", "same-origin"));
        Assert.Contains("Invito registrato per con.origine@esempio.it.", await Post("/admin/invite", "con.origine@esempio.it", "http://localhost", "same-origin"));
        Assert.Contains("Richiesta rifiutata", await Post("/admin/invite", "solo.null@esempio.it", "null"));
        Assert.Contains("Richiesta rifiutata", await Post("/admin/invite", "da.fuori@esempio.it", "https://altro.example", "cross-site"));
        Assert.Contains("Richiesta rifiutata", await Post("/admin/invite", "mentitore@esempio.it", "http://localhost", "cross-site"));
        Assert.False(_server.Db(db => db.Invitations.Any(i => i.Email == "solo.null@esempio.it" || i.Email == "da.fuori@esempio.it" || i.Email == "mentitore@esempio.it")));
        Assert.Equal("same-origin", (await http.GetAsync("/admin/users")).Headers.GetValues("Referrer-Policy").Single());

        var code = _server.Invite("attivo.avviso@esempio.it");
        Assert.True((await New("attivo.avviso@esempio.it").Register(code)).IsSuccessStatusCode);
        Assert.Contains("attivo.avviso@esempio.it ha già un account.", await Post("/admin/invite", "attivo.avviso@esempio.it"));
        var id = _server.Db(db => db.Users.Single(u => u.Email == "attivo.avviso@esempio.it").Id);
        Assert.Contains("attivo.avviso@esempio.it è disattivato", await Post($"/admin/users/{id}/disable"));
        Assert.Contains("attivo.avviso@esempio.it è di nuovo attivo.", await Post($"/admin/users/{id}/disable"));
        Assert.Contains("Questo utente non c'è più.", await Post($"/admin/users/{Guid.NewGuid()}/disable"));
        Assert.DoesNotContain("role='status'", await http.GetStringAsync("/admin/users?msg=inventato"));
    }

    private static async Task<HttpResponseMessage> AdminLogin(HttpClient http, string token, string? peer, string? forwardedFor, string? proto = null)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, "/admin/login") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = token }) };
        if (peer is not null) req.Headers.Add("X-Test-Peer", peer);
        if (forwardedFor is not null) req.Headers.Add("X-Forwarded-For", forwardedFor);
        if (proto is not null) req.Headers.Add("X-Forwarded-Proto", proto);
        return await http.SendAsync(req);
    }

    [Fact]
    public async Task A_client_reached_directly_cannot_make_up_its_address_or_https()
    {
        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        // A new X-Forwarded-For at each try: still the same caller, blocked after 5 wrong tokens.
        // (The tries are counted per address for the whole process: each test uses addresses of its own.)
        for (var i = 1; i <= 5; i++)
            Assert.Contains("Token sbagliato", await (await AdminLogin(http, "no", "203.0.113.40", $"198.51.100.{i}")).Content.ReadAsStringAsync());
        Assert.Contains("Troppi tentativi", await (await AdminLogin(http, "test-admin-token", "203.0.113.40", "198.51.100.77")).Content.ReadAsStringAsync());
        // X-Forwarded-Proto does not make plain HTTP pass for HTTPS: the cookie is not marked Secure.
        var other = await AdminLogin(http, "test-admin-token", "203.0.113.50", null, "https");
        Assert.Equal(HttpStatusCode.Redirect, other.StatusCode);
        Assert.DoesNotContain("secure", other.Headers.GetValues("Set-Cookie").First(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Forwarded_headers_are_believed_only_from_a_trusted_proxy()
    {
        using var server = new ServerFixture(trustedProxies: "172.18.0.0/16, 10.0.0.5");
        var http = server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        // Through the proxy, six different clients: none of them is blocked by the others' tries.
        for (var i = 1; i <= 6; i++)
            Assert.Contains("Token sbagliato", await (await AdminLogin(http, "no", "172.18.0.3", $"198.51.100.{i}")).Content.ReadAsStringAsync());
        // The proxy says HTTPS: the cookie is Secure.
        var ok = await AdminLogin(http, "test-admin-token", "10.0.0.5", "198.51.100.20", "https");
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        Assert.Contains("secure", ok.Headers.GetValues("Set-Cookie").First(), StringComparison.OrdinalIgnoreCase);
        // Not from the proxy: the headers are ignored, the caller's own address counts.
        for (var i = 1; i <= 5; i++) await AdminLogin(http, "no", "203.0.113.60", $"198.51.100.{100 + i}");
        Assert.Contains("Troppi tentativi", await (await AdminLogin(http, "test-admin-token", "203.0.113.60", "198.51.100.200")).Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData("https://PK.example.com:8443/", "https://pk.example.com:8443")]
    [InlineData("https://pk.example.com:443", "https://pk.example.com")]
    [InlineData("https://pk.example.com", "https://pk.example.com")]
    [InlineData("http://localhost:8080/", "http://localhost:8080")]
    public void The_public_address_is_written_as_browsers_write_their_origin(string given, string expected) =>
        Assert.Equal(expected, ServerSettings.Origin(given));

    [Fact]
    public async Task A_public_address_with_its_own_port_works_for_pages_and_apps()
    {
        using var server = new ServerFixture(publicUrl: "https://pk.example.com:8443/");
        var http = server.CreateClient();
        // The web vault page of the server itself (Origin with the port) may call the API.
        var preflight = new HttpRequestMessage(HttpMethod.Options, "/api/config");
        preflight.Headers.Add("Origin", "https://pk.example.com:8443");
        preflight.Headers.Add("Access-Control-Request-Method", "GET");
        var answer = await http.SendAsync(preflight);
        Assert.Equal("https://pk.example.com:8443", answer.Headers.GetValues("Access-Control-Allow-Origin").Single());
        // Another port is another site: refused.
        var other = new HttpRequestMessage(HttpMethod.Options, "/api/config");
        other.Headers.Add("Origin", "https://pk.example.com");
        other.Headers.Add("Access-Control-Request-Method", "GET");
        Assert.False((await http.SendAsync(other)).Headers.Contains("Access-Control-Allow-Origin"));
        // The Bitwarden apps read the addresses from the configuration: the port is in all of them.
        var env = (await http.GetFromJsonAsync<JsonObject>("/api/config"))!["environment"]!;
        Assert.Equal("https://pk.example.com:8443", env["vault"]!.ToString());
        Assert.Equal("https://pk.example.com:8443/identity", env["identity"]!.ToString());
        Assert.Equal("https://pk.example.com:8443/api", env["api"]!.ToString());
        // And signing in works: the tokens carry the address with its port and are accepted.
        var code = server.Invite("porta@esempio.it");
        var c = new Client(server.CreateClient(), "porta@esempio.it", "Una password principale lunga 2026!");
        Assert.True((await c.Register(code)).IsSuccessStatusCode);
        await c.Login();
        Assert.NotNull(await c.Sync());
    }
}

internal static class ClientExtensions
{
    /// <summary>The public key the server keeps for this client's user.</summary>
    public static byte[] PublicKeyFromServer(this Client c, ServerFixture s) =>
        Convert.FromBase64String(s.Db(db => db.Users.Single(u => u.Email == c.Email).PublicKey!));
}
