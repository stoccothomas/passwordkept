using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.ServerTests;

/// <summary>
/// Calls of the current Bitwarden apps: features this server does not offer (a message the apps show), the newer
/// collection routes, the bulk actions on many items with the rights of each one.
/// </summary>
public sealed class BitwardenGapsTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();
    private const string Pw = "Una password principale lunga 2026!";

    private async Task<Client> Member(string email, string clientId = "browser")
    {
        var c = new Client(_server.CreateClient(), email, Pw, clientId);
        var r = await c.Register(_server.Invite(email));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        await c.Login();
        return c;
    }

    private sealed record Company(Client Owner, Guid OrgId, SymmetricKey Key, Guid Open, Guid ReadOnly);

    /// <summary>An owner with the collections "Clienti" and "Archivio".</summary>
    private async Task<Company> NewCompany()
    {
        var owner = await Member("titolare@esempio.it", "passwordkept");
        var key = SymmetricKey.New();
        var org = await (await owner.Http.PostAsJsonAsync("/api/organizations", new
        {
            name = "Azienda", billingEmail = owner.Email, key = BwCrypto.EncryptRsa(key.Bytes, owner.PublicKeyFromServer(_server)),
        })).Content.ReadFromJsonAsync<JsonObject>();
        var orgId = Guid.Parse(org!["id"]!.ToString());
        async Task<Guid> Collection(string name) => Guid.Parse((await (await owner.Http.PostAsJsonAsync($"/api/organizations/{orgId}/collections",
            new { name = BwCrypto.Encrypt(name, key), reserved = false })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString());
        return new Company(owner, orgId, key, await Collection("Clienti"), await Collection("Archivio"));
    }

    /// <summary>Marco: "Clienti" to change, "Archivio" read-only.</summary>
    private async Task<Client> Marco(Company co)
    {
        var invited = await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/invite", new
        {
            emails = new[] { "marco@esempio.it" }, type = 2,
            collections = new object[] { new { id = co.Open, readOnly = false, hidePasswords = false }, new { id = co.ReadOnly, readOnly = true, hidePasswords = false } },
        });
        Assert.True(invited.IsSuccessStatusCode, await invited.Content.ReadAsStringAsync());
        var marco = await Member("marco@esempio.it");
        var users = (await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users"))!["data"]!.AsArray();
        var ou = users.Single(u => u!["email"]!.ToString() == marco.Email)!["id"]!.ToString();
        var pk = (await co.Owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{co.OrgId}/users/{ou}/public-key"))!;
        Assert.True((await co.Owner.Http.PostAsJsonAsync($"/api/organizations/{co.OrgId}/users/{ou}/confirm",
            new { key = BwCrypto.EncryptRsa(co.Key.Bytes, Convert.FromBase64String(pk["publicKey"]!.ToString())) })).IsSuccessStatusCode);
        await marco.Sync();
        return marco;
    }

    private static async Task<string> Item(Company co, string name, Guid col)
    {
        var r = await co.Owner.Http.PostAsJsonAsync("/api/ciphers/create", new { cipher = Client.LoginItem(co.Key, name, "u", "pw-" + name, co.OrgId), collectionIds = new[] { col } });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        return (await r.Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
    }

    private static async Task<string> Personal(Client c, string name) =>
        (await (await c.Http.PostAsJsonAsync("/api/ciphers", Client.LoginItem(c.UserKey!, name, "u", "pw"))).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();

    private static Task<HttpResponseMessage> Send(Client c, HttpMethod method, string path, object? body = null) =>
        c.Http.SendAsync(new HttpRequestMessage(method, path) { Content = body is null ? null : JsonContent.Create(body) });

    private static async Task<JsonNode> Cipher(Client c, string id) => (await c.Sync())["ciphers"]!.AsArray().Single(x => x!["id"]!.ToString() == id)!;

    [Fact]
    public async Task Features_this_server_lacks_answer_with_a_message_the_apps_show()
    {
        var mario = await Member("mario@esempio.it");
        var id = await Personal(mario, "Banca");
        var calls = new (HttpMethod Method, string Path, string Feature)[]
        {
            (HttpMethod.Get, "/api/sends", "Send"),
            (HttpMethod.Post, "/api/sends", "Send"),
            (HttpMethod.Post, "/api/sends/file/v2", "Send"),
            (HttpMethod.Post, "/api/sends/access/abc", "Send"),
            (HttpMethod.Post, $"/api/ciphers/{id}/attachment/v2", "attachments"),
            (HttpMethod.Delete, $"/api/ciphers/{id}/attachment/abc", "attachments"),
            (HttpMethod.Post, $"/api/ciphers/{id}/attachment", "attachments"),
            (HttpMethod.Post, "/api/ciphers/import", "import"),
            (HttpMethod.Post, "/api/ciphers/import-organization?organizationId=x", "import"),
            (HttpMethod.Put, $"/api/ciphers/{id}/archive", "archive"),
            (HttpMethod.Put, $"/api/ciphers/{id}/unarchive", "archive"),
            (HttpMethod.Put, "/api/ciphers/archive", "archive"),
            (HttpMethod.Put, "/api/ciphers/unarchive", "archive"),
            (HttpMethod.Delete, "/api/accounts", "deleting the account"),
            (HttpMethod.Post, "/api/accounts/delete", "deleting the account"),
        };
        foreach (var (method, path, feature) in calls)
        {
            var r = await Send(mario, method, path, new { ids = new[] { id } });
            Assert.True(r.StatusCode == HttpStatusCode.BadRequest, $"{method} {path}: {r.StatusCode}");
            var e = (await r.Content.ReadFromJsonAsync<JsonObject>())!;
            // As Bitwarden's ErrorResponse reads it: the message, and the first validation error shown by getSingleMessage.
            var message = $"Not available on this Passwordkept server: {feature}.";
            Assert.Equal(message, e["message"]!.ToString());
            Assert.Equal(message, e["validationErrors"]!.AsObject().Single().Value![0]!.ToString());
            Assert.Equal("error", e["object"]!.ToString());
        }
        // Nothing happened to the item, and unknown calls stay 404.
        Assert.Null((await Cipher(mario, id))["deletedDate"]);
        Assert.Equal(HttpStatusCode.NotFound, (await mario.Http.GetAsync("/api/nothing-here")).StatusCode);
    }

    [Fact]
    public async Task Collections_v2_and_shared_folders_v2_move_an_item_and_answer_as_the_current_apps_read_it()
    {
        var co = await NewCompany();
        var marco = await Marco(co);
        var id = await Item(co, "PEC", co.Open);

        var r = await marco.Http.PutAsJsonAsync($"/api/ciphers/{id}/collections_v2", new { collectionIds = new[] { co.Open, co.ReadOnly } });
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode); // into a read-only collection: no

        r = await co.Owner.Http.PutAsJsonAsync($"/api/ciphers/{id}/collections_v2", new { collectionIds = new[] { co.ReadOnly } });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        var a = (await r.Content.ReadFromJsonAsync<JsonObject>())!;
        Assert.False((bool)a["unavailable"]!);
        Assert.Equal(id, a["cipher"]!["id"]!.ToString());
        Assert.Equal([co.ReadOnly.ToString()], a["cipher"]!["collectionIds"]!.AsArray().Select(x => x!.ToString()));

        r = await co.Owner.Http.PostAsJsonAsync($"/api/ciphers/{id}/collections_v2", new { collectionIds = new[] { co.Open } });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());

        r = await co.Owner.Http.PutAsJsonAsync($"/api/ciphers/{id}/shared-folders_v2", new { sharedFolderIds = new[] { co.Open, co.ReadOnly } });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        a = (await r.Content.ReadFromJsonAsync<JsonObject>())!;
        Assert.False((bool)a["unavailable"]!);
        Assert.Equal(2, a["cipher"]!["sharedFolderIds"]!.AsArray().Count);
        Assert.Equal(2, (await Cipher(marco, id))["collectionIds"]!.AsArray().Count);
    }

    [Fact]
    public async Task Bulk_move_delete_restore_and_delete_for_good_on_personal_items()
    {
        var mario = await Member("mario@esempio.it");
        var folder = (await (await mario.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt("Banche", mario.UserKey!) })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        var ids = new[] { await Personal(mario, "Uno"), await Personal(mario, "Due") };
        var other = await Personal(mario, "Tre");

        Assert.True((await mario.Http.PutAsJsonAsync("/api/ciphers/move", new { ids, folderId = folder })).IsSuccessStatusCode);
        Assert.All(ids, id => Assert.Equal(folder, Cipher(mario, id).Result["folderId"]!.ToString()));
        Assert.Null((await Cipher(mario, other))["folderId"]);
        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PutAsJsonAsync("/api/ciphers/move", new { ids, folderId = Guid.NewGuid() })).StatusCode);
        Assert.True((await mario.Http.PostAsJsonAsync("/api/ciphers/move", new { ids, folderId = (string?)null })).IsSuccessStatusCode);
        Assert.Null((await Cipher(mario, ids[0]))["folderId"]);

        Assert.True((await mario.Http.PutAsJsonAsync("/api/ciphers/delete", new { ids })).IsSuccessStatusCode);
        Assert.All(ids, id => Assert.NotNull(Cipher(mario, id).Result["deletedDate"]));
        Assert.Null((await Cipher(mario, other))["deletedDate"]);

        var r = await mario.Http.PutAsJsonAsync("/api/ciphers/restore", new { ids });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        var restored = (await r.Content.ReadFromJsonAsync<JsonObject>())!;
        Assert.Equal("list", restored["object"]!.ToString());
        Assert.Equal(ids.Order(), restored["data"]!.AsArray().Select(c => c!["id"]!.ToString()).Order());
        Assert.All(restored["data"]!.AsArray(), c => Assert.Null(c!["deletedDate"]));

        Assert.True((await Send(mario, HttpMethod.Delete, "/api/ciphers", new { ids })).IsSuccessStatusCode);
        Assert.Equal([other], (await mario.Sync())["ciphers"]!.AsArray().Select(c => c!["id"]!.ToString()));
        Assert.True((await mario.Http.PostAsJsonAsync("/api/ciphers/delete", new { ids = new[] { other } })).IsSuccessStatusCode);
        Assert.Empty((await mario.Sync())["ciphers"]!.AsArray());

        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PutAsJsonAsync("/api/ciphers/delete", new { ids = Array.Empty<string>() })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await mario.Http.PutAsJsonAsync("/api/ciphers/delete", new { ids = new[] { "x" } })).StatusCode);
    }

    [Fact]
    public async Task Bulk_actions_check_every_item_and_change_none_when_one_is_not_allowed()
    {
        var co = await NewCompany();
        var marco = await Marco(co);
        var mine = await Personal(marco, "Mia");
        var open = await Item(co, "Aperta", co.Open);
        var readOnly = await Item(co, "Sola lettura", co.ReadOnly);
        var ownersOwn = await Personal(co.Owner, "Del titolare");

        // A read-only item among others: nothing is put in the trash, deleted or restored.
        foreach (var (method, path) in new[] { (HttpMethod.Put, "/api/ciphers/delete"), (HttpMethod.Delete, "/api/ciphers"), (HttpMethod.Post, "/api/ciphers/delete"), (HttpMethod.Put, "/api/ciphers/restore") })
            Assert.Equal(HttpStatusCode.Forbidden, (await Send(marco, method, path, new { ids = new[] { mine, open, readOnly } })).StatusCode);
        var sync = await marco.Sync();
        Assert.Equal(3, sync["ciphers"]!.AsArray().Count);
        Assert.All(sync["ciphers"]!.AsArray(), c => Assert.Null(c!["deletedDate"]));

        // An item of someone else: unknown, also for moving into a folder, and nothing moves.
        var folder = (await (await marco.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt("Lavoro", marco.UserKey!) })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        Assert.Equal(HttpStatusCode.NotFound, (await marco.Http.PutAsJsonAsync("/api/ciphers/move", new { ids = new[] { mine, ownersOwn }, folderId = folder })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await marco.Http.PutAsJsonAsync("/api/ciphers/delete", new { ids = new[] { mine, ownersOwn } })).StatusCode);
        Assert.Null((await Cipher(marco, mine))["folderId"]);
        Assert.Null((await Cipher(co.Owner, ownersOwn))["deletedDate"]);

        // The folder is personal, as for one item: a read-only item goes into Marco's folder, unchanged for the others.
        Assert.True((await marco.Http.PutAsJsonAsync("/api/ciphers/move", new { ids = new[] { mine, readOnly }, folderId = folder })).IsSuccessStatusCode);
        Assert.Equal(folder, (await Cipher(marco, readOnly))["folderId"]!.ToString());
        Assert.Null((await Cipher(co.Owner, readOnly))["folderId"]);

        // What Marco may change goes, logged for each item as when deleted alone.
        Assert.True((await marco.Http.PutAsJsonAsync("/api/ciphers/delete", new { ids = new[] { mine, open } })).IsSuccessStatusCode);
        Assert.NotNull((await Cipher(co.Owner, open))["deletedDate"]);
        Assert.Equal(1, _server.Db(db => db.Events.Count(e => e.Type == Vault.Server.Services.EventTypes.CipherSoftDeleted && e.CipherId == Guid.Parse(open) && e.OrganizationId == co.OrgId)));
    }
}
