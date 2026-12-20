using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.ServerTests;

/// <summary>
/// Every route of the server, signed in, with thousands of broken, mistyped and oversized bodies: always an answer
/// below 500, and the items nobody touched are still there and still open as they were.
/// </summary>
public sealed class FuzzTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();
    private const string Pw = "Una password principale lunga 2026!";

    private async Task<Client> Member(string email, string clientId = "passwordkept")
    {
        var c = new Client(_server.CreateClient(), email, Pw, clientId);
        var r = await c.Register(_server.Invite(email));
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        await c.Login();
        return c;
    }

    private sealed record World(Client Owner, SymmetricKey OrgKey, Dictionary<string, string> Ids, string Canary, string CanaryName);

    private async Task<World> SetUp()
    {
        var owner = await Member("titolare@esempio.it");
        var orgKey = SymmetricKey.New();
        var org = await (await owner.Http.PostAsJsonAsync("/api/organizations", new
        {
            name = "Azienda", billingEmail = owner.Email, key = BwCrypto.EncryptRsa(orgKey.Bytes, owner.PublicKeyFromServer(_server)),
        })).Content.ReadFromJsonAsync<JsonObject>();
        var orgId = org!["id"]!.ToString();
        var col = (await (await owner.Http.PostAsJsonAsync($"/api/organizations/{orgId}/collections", new { name = BwCrypto.Encrypt("Condivise", orgKey) }))
            .Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        var target = (await (await owner.Http.PostAsJsonAsync("/api/ciphers/create", new { cipher = Client.LoginItem(orgKey, "Bersaglio", "u", "p", Guid.Parse(orgId)), collectionIds = new[] { col } }))
            .Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        var folder = (await (await owner.Http.PostAsJsonAsync("/api/folders", new { name = BwCrypto.Encrypt("Cartella", owner.UserKey!) }))
            .Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        await owner.Http.PostAsJsonAsync($"/api/organizations/{orgId}/users/invite", new { emails = new[] { "anna@esempio.it" }, type = 2, collections = Array.Empty<object>() });
        var users = (await owner.Http.GetFromJsonAsync<JsonObject>($"/api/organizations/{orgId}/users"))!["data"]!.AsArray();
        var member = users.Single(u => u!["email"]!.ToString() == "anna@esempio.it")!["id"]!.ToString();
        // The canary: an item of the owner's own that no request below names.
        var canary = (await (await owner.Http.PostAsJsonAsync("/api/ciphers", Client.LoginItem(owner.UserKey!, "Canarino", "mario", "Segreta-1")))
            .Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
        return new World(owner, orgKey, new() { ["org"] = orgId, ["col"] = col, ["cipher"] = target, ["folder"] = folder, ["member"] = member }, canary, "Canarino");
    }

    private static readonly (string Method, string Path)[] Routes =
    [
        ("POST", "/api/ciphers"), ("POST", "/api/ciphers/create"), ("POST", "/api/ciphers/admin"), ("PUT", "/api/ciphers/{cipher}"),
        ("POST", "/api/ciphers/{cipher}"), ("PUT", "/api/ciphers/{cipher}/partial"), ("PUT", "/api/ciphers/{cipher}/collections"),
        ("POST", "/api/ciphers/{cipher}/collections"), ("PUT", "/api/ciphers/{cipher}/share"), ("POST", "/api/ciphers/{cipher}/share"),
        ("PUT", "/api/ciphers/share"), ("POST", "/api/ciphers/share"), ("PUT", "/api/ciphers/{cipher}/delete"), ("PUT", "/api/ciphers/{cipher}/restore"),
        ("POST", "/api/folders"), ("PUT", "/api/folders/{folder}"), ("POST", "/api/accounts/profile"), ("PUT", "/api/accounts/profile"),
        ("POST", "/api/accounts/keys"), ("POST", "/api/accounts/key-management/user-key-id"), ("POST", "/api/organizations"),
        ("POST", "/api/organizations/{org}/collections"), ("PUT", "/api/organizations/{org}/collections/{col}"),
        ("PUT", "/api/organizations/{org}/collection-management"), ("POST", "/api/organizations/{org}/users/invite"),
        ("PUT", "/api/organizations/{org}/users/{member}"), ("POST", "/api/organizations/{org}/users/{member}/confirm"),
        ("POST", "/api/organizations/{org}/users/{member}/exit-list"), ("PUT", "/api/organizations/{org}/users/{member}/exit-list/marks/{cipher}"),
        ("PUT", "/api/pk/organizations/{org}/manifest"), ("POST", "/api/pk/keys"), ("PUT", "/api/pk/organizations/{org}/users/{member}/pq-key"),
        ("PUT", "/api/pk/organizations/{org}/recovery/policy"), ("PUT", "/api/pk/organizations/{org}/recovery/keys"),
        ("PUT", "/api/pk/organizations/{org}/recovery/enrollment"), ("POST", "/api/pk/organizations/{org}/recovery/users/{member}"),
        ("POST", "/api/pk/tenant-domains"), ("POST", "/api/pk/leaks/ranges"), ("POST", "/events/collect"),
        ("POST", "/identity/accounts/prelogin"), ("POST", "/identity/accounts/register"), ("POST", "/identity/accounts/register/send-verification-email"),
        ("PUT", "/api/accounts/update-temp-password"),
        ("GET", "/api/sync"), ("GET", "/api/ciphers/{cipher}"), ("GET", "/api/pk/ciphers/{cipher}"), ("GET", "/api/organizations/{org}/users"),
        ("GET", "/api/pk/leaks/range/{text}"), ("GET", "/api/organizations/{org}/users/{member}/public-key"), ("GET", "/api/users/{member}/public-key"),
        ("GET", "/api/organizations/{org}/events"), ("GET", "/api/pk/organizations/{org}/manifest"),
    ];

    private static readonly string[] Names =
    [
        "type", "name", "notes", "login", "username", "password", "uris", "uri", "match", "totp", "fido2Credentials", "card", "identity",
        "secureNote", "fields", "value", "folderId", "organizationId", "collectionIds", "favorite", "reprompt", "key", "lastKnownRevisionDate",
        "passwordHistory", "attachments", "id", "ciphers", "collectionRelationships", "users", "groups", "emails", "readOnly", "manage",
        "publicKey", "encryptedPrivateKey", "masterPasswordHash", "email", "keys", "cipher", "ids", "prefixes", "data", "sealed", "revision",
    ];

    private static JsonNode? Value(Random rng, int depth)
    {
        switch (rng.Next(depth > 4 ? 9 : 12))
        {
            case 0: return null;
            case 1: return rng.Next(2) == 0;
            case 2: return rng.Next(-3, 10);
            case 3: return new[] { long.MaxValue, long.MinValue, int.MaxValue + 1L, -1L }[rng.Next(4)];
            case 4: return rng.NextDouble() * Math.Pow(10, rng.Next(-5, 300));
            case 5: return new[] { "2.x|y|z", "2.", "", " ", "0.AAAA|AAAA", "2.AAAA|AAAA|AAAA", "4.AAAA", "7.%%%", "2." + new string('A', 300) + "|AAAA|AAAA",
                "00000000-0000-0000-0000-000000000000", Guid.NewGuid().ToString(), "zz", "2026-13-45T25:61:61Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z",
                "https://esempio.it", "\u0000", "é☃😀" }[rng.Next(18)];
            case 6: return new string('A', rng.Next(2) == 0 ? 1_000 : 200_000);
            case 7: return Guid.NewGuid().ToString();
            case 8: return "2." + Convert.ToBase64String(new byte[16]) + "|" + Convert.ToBase64String(new byte[rng.Next(40)]) + "|" + Convert.ToBase64String(new byte[32]);
            case 9:
            case 10:
            {
                var a = new JsonArray();
                for (var i = rng.Next(4); i > 0; i--) a.Add(Value(rng, depth + 1));
                return a;
            }
            default:
            {
                var o = new JsonObject();
                for (var i = rng.Next(6); i > 0; i--) o[Names[rng.Next(Names.Length)]] = Value(rng, depth + 1);
                return o;
            }
        }
    }

    /// <summary>A real item, with some of its parts changed into something else; or something else altogether.</summary>
    private static string Body(Random rng, World w)
    {
        switch (rng.Next(10))
        {
            case 0: return new[] { "", "{", "[]", "null", "42", "\"x\"", "{\"a\":1,\"a\":2}", "{\"name\":\"\\ud800\"}", new string('[', 300) + new string(']', 300), "{\"type\":1e999}" }[rng.Next(10)];
            case 1: return Value(rng, 0)?.ToJsonString() ?? "null";
            default:
            {
                var item = System.Text.Json.JsonSerializer.SerializeToNode(Client.LoginItem(w.OrgKey, "Altro", "u", "p", Guid.Parse(w.Ids["org"])))!.AsObject();
                if (rng.Next(3) == 0) item = new JsonObject { ["cipher"] = item, ["collectionIds"] = new JsonArray(w.Ids["col"]) };
                for (var i = rng.Next(1, 5); i > 0; i--)
                {
                    JsonObject at = item;
                    if (item["login"] is JsonObject login && rng.Next(3) == 0) at = login;
                    var name = Names[rng.Next(Names.Length)];
                    if (rng.Next(5) == 0) at.Remove(name); else at[name] = Value(rng, 1);
                }
                return item.ToJsonString();
            }
        }
    }

    [Fact]
    public async Task Thousands_of_broken_requests_never_give_a_500_nor_touch_other_items()
    {
        var w = await SetUp();
        var rng = new Random(2026);
        var failures = new List<string>();
        for (var i = 0; i < 3_000; i++)
        {
            var (method, path) = Routes[rng.Next(Routes.Length)];
            foreach (var (k, v) in w.Ids) path = path.Replace("{" + k + "}", rng.Next(20) == 0 ? Guid.NewGuid().ToString() : v);
            path = path.Replace("{text}", new[] { "ABCDE", "zz", "%20", "12345678901234567890" }[rng.Next(4)]);
            var req = new HttpRequestMessage(new HttpMethod(method), path);
            string body = "";
            if (method != "GET")
            {
                body = Body(rng, w);
                var type = rng.Next(30) == 0 ? "text/plain" : rng.Next(30) == 0 ? "application/json; charset=latin1" : "application/json";
                req.Content = new StringContent(body, Encoding.UTF8);
                req.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(type);
            }
            var res = await w.Owner.Http.SendAsync(req);
            if ((int)res.StatusCode >= 500)
                failures.Add($"{method} {path} -> {(int)res.StatusCode}: {(body.Length > 300 ? body[..300] + "..." : body)}");
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures.Distinct().Take(20)));

        // Nothing else damaged: the canary item reads as it was, the account still synchronizes.
        var sync = await w.Owner.Sync();
        var canary = sync["ciphers"]!.AsArray().Single(c => c!["id"]!.ToString() == w.Canary)!;
        Assert.Equal(w.CanaryName, Client.Open(canary, canary["name"], w.Owner.UserKey!));
        Assert.Equal("Segreta-1", Client.Open(canary, canary["login"]!["password"], w.Owner.UserKey!));
    }

    [Fact]
    public async Task Oversized_bodies_are_413_and_the_account_goes_on()
    {
        var w = await SetUp();
        // The 64 KB routes, said in advance or sent in pieces (the 8 MB of items is Kestrel's own limit, not in a test server).
        foreach (var path in new[] { "/api/folders", "/identity/accounts/prelogin", "/api/accounts/profile", "/api/pk/organizations/" + w.Ids["org"] + "/recovery/policy" })
            foreach (var chunked in new[] { false, true })
            {
                var content = new StringContent("{\"name\":\"" + new string('A', 2 * 1024 * 1024) + "\"}", Encoding.UTF8, "application/json");
                if (chunked) content = new StringContent(await content.ReadAsStringAsync(), Encoding.UTF8, "application/json") { Headers = { ContentLength = null } };
                var res = await w.Owner.Http.SendAsync(new HttpRequestMessage(path.Contains("policy") ? HttpMethod.Put : HttpMethod.Post, path) { Content = content });
                Assert.True(res.StatusCode == HttpStatusCode.RequestEntityTooLarge, $"{path} chunked={chunked}: {res.StatusCode}");
            }
        await w.Owner.Sync();
    }

    /// <summary>
    /// Many edits of the same item at once, from two devices: each one answered below 500, and the item ends as one
    /// of them, whole (never half of one and half of another).
    /// </summary>
    [Fact]
    public async Task Concurrent_edits_of_one_item_leave_it_whole()
    {
        var w = await SetUp();
        var second = new Client(_server.CreateClient(), w.Owner.Email, Pw, "browser");
        await second.Login();
        var id = w.Canary;
        var edits = Enumerable.Range(0, 40).Select(async i =>
        {
            var who = i % 2 == 0 ? w.Owner : second;
            var res = await who.Http.PutAsJsonAsync($"/api/ciphers/{id}", Client.LoginItem(w.Owner.UserKey!, "Nome-" + i, "utente-" + i, "pw-" + i));
            return res.StatusCode;
        }).ToList();
        var codes = await Task.WhenAll(edits);
        Assert.All(codes, c => Assert.True((int)c < 500, c.ToString()));
        Assert.Contains(HttpStatusCode.OK, codes);
        var sync = await w.Owner.Sync();
        var item = sync["ciphers"]!.AsArray().Single(c => c!["id"]!.ToString() == id)!;
        var name = Client.Open(item, item["name"], w.Owner.UserKey!);
        var n = name["Nome-".Length..];
        Assert.Equal("utente-" + n, Client.Open(item, item["login"]!["username"], w.Owner.UserKey!));
        Assert.Equal("pw-" + n, Client.Open(item, item["login"]!["password"], w.Owner.UserKey!));
        Assert.Single(sync["ciphers"]!.AsArray(), c => c!["id"]!.ToString() == id);
    }

    [Fact]
    public async Task A_sync_with_many_items_holds_them_all()
    {
        var w = await SetUp();
        var before = (await w.Owner.Sync())["ciphers"]!.AsArray().Count;
        const int many = 600;
        var gate = new SemaphoreSlim(8);
        await Task.WhenAll(Enumerable.Range(0, many).Select(async i =>
        {
            await gate.WaitAsync();
            try
            {
                var res = await w.Owner.Http.PostAsJsonAsync("/api/ciphers", Client.LoginItem(w.Owner.UserKey!, "Voce " + i, "u" + i, "p" + i));
                Assert.True(res.IsSuccessStatusCode, await res.Content.ReadAsStringAsync());
            }
            finally { gate.Release(); }
        }));
        var sync = await w.Owner.Sync();
        var mine = sync["ciphers"]!.AsArray().Where(c => c!["organizationId"] is null).Select(c => Client.Open(c!, c!["name"], w.Owner.UserKey!)).ToHashSet();
        Assert.Equal(before + many, sync["ciphers"]!.AsArray().Count);
        for (var i = 0; i < many; i++) Assert.Contains("Voce " + i, mine);
    }
}
