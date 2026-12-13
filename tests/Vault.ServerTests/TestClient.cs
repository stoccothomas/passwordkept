using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
#if !BWCOMPAT
using Microsoft.AspNetCore.Hosting;
#endif
#if !BWCOMPAT
using Microsoft.AspNetCore.Mvc.Testing;
#endif
#if !BWCOMPAT
using Microsoft.Extensions.DependencyInjection;
#endif
using Vault.Core.Bitwarden;
#if !BWCOMPAT
using Vault.Server.Data;
#endif

#if BWCOMPAT
using Xunit;
#endif

namespace Vault.ServerTests;

#if !BWCOMPAT
/// <summary>A server in memory, with its own temporary data folder.</summary>
public sealed class ServerFixture(bool bitwardenApps = true, string? trustedProxies = null, string? publicUrl = null, int? loginsPerMinute = null) : WebApplicationFactory<Program>
{
    public string Data { get; } = Directory.CreateTempSubdirectory("pk-server-").FullName;

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("PK_TEST", "true");
        builder.UseSetting("PK_DATA", Data);
        builder.UseSetting("PK_BITWARDEN_APPS", bitwardenApps ? "true" : "false");
        if (trustedProxies is not null) builder.UseSetting("PK_TRUSTED_PROXIES", trustedProxies);
        if (publicUrl is not null) builder.UseSetting("PK_PUBLIC_URL", publicUrl);
        if (loginsPerMinute is not null) builder.UseSetting("PK_MAX_LOGINS_PER_MINUTE", loginsPerMinute.ToString());
        // The test server has no network: the address of the caller comes from X-Test-Peer (203.0.113.9 if absent).
        builder.ConfigureServices(s => { s.AddSingleton(_failing); s.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter, PeerAddress>(); });
    }

    /// <summary>Paths whose next request fails as a server in trouble would (502), once each.</summary>
    public sealed class Failing { public readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> Paths = new(); }
    private readonly Failing _failing = new();

    /// <summary>The next request to <paramref name="path"/> fails once.</summary>
    public void FailNext(string path) => _failing.Paths.AddOrUpdate(path, 1, (_, n) => n + 1);

    private sealed class PeerAddress(Failing failing) : Microsoft.AspNetCore.Hosting.IStartupFilter
    {
        public Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> Configure(Action<Microsoft.AspNetCore.Builder.IApplicationBuilder> next) => app =>
        {
            Microsoft.AspNetCore.Builder.UseExtensions.Use(app, (Microsoft.AspNetCore.Http.HttpContext ctx, Func<Task> go) =>
            {
                var path = ctx.Request.Path.Value ?? "";
                if (failing.Paths.TryGetValue(path, out var n) && n > 0 && failing.Paths.TryUpdate(path, n - 1, n))
                {
                    ctx.Response.StatusCode = 502;
                    return Task.CompletedTask;
                }
                ctx.Connection.RemoteIpAddress = System.Net.IPAddress.Parse(
                    ctx.Request.Headers.TryGetValue("X-Test-Peer", out var peer) ? peer.ToString() : "203.0.113.9");
                return go();
            });
            next(app);
        };
    }

    public T Db<T>(Func<VaultDb, T> f)
    {
        using var scope = Services.CreateScope();
        return f(scope.ServiceProvider.GetRequiredService<VaultDb>());
    }

    /// <summary>Invites the address (again: a new code) as the console does; returns the invitation code.</summary>
    public string Invite(string email) => Db(db =>
    {
        var code = Vault.Server.Services.InviteCodes.InviteAsync(db, email, "test").GetAwaiter().GetResult();
        db.SaveChanges();
        return code;
    });

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try { Directory.Delete(Data, true); } catch { }
    }
}
#endif

/// <summary>
/// What a Bitwarden app does, with the real cryptography: keys made and kept on the "device", only
/// sealed values sent to the server.
/// </summary>
public sealed class Client(HttpClient http, string email, string password, string clientId = "browser")
{
    private static readonly KdfSettings Kdf = new(KdfType.Pbkdf2, 600_000);
    public HttpClient Http { get; } = http;
    public string Email { get; } = email;
    public SymmetricKey? UserKey { get; private set; }
    public byte[]? PrivateKey { get; private set; }
    public byte[]? PublicKey { get; private set; }
    public string? RefreshToken { get; private set; }
    public Dictionary<Guid, SymmetricKey> OrgKeys { get; } = [];

    public async Task<HttpResponseMessage> Register(string? inviteCode)
    {
        var mk = BwCrypto.MasterKey(password, Email, Kdf);
        var userKey = SymmetricKey.New();
        var (pub, priv) = BwCrypto.NewKeyPair();
        return await Http.PostAsJsonAsync("/identity/accounts/register", new
        {
            email = Email, name = Email.Split('@')[0], pkInviteCode = inviteCode, masterPasswordHash = BwCrypto.MasterPasswordHash(mk, password),
            key = BwCrypto.Encrypt(userKey.Bytes, BwCrypto.StretchMasterKey(mk)), kdf = 0, kdfIterations = Kdf.Iterations,
            keys = new { publicKey = Convert.ToBase64String(pub), encryptedPrivateKey = BwCrypto.Encrypt(priv, userKey) },
        });
    }

    public async Task<HttpResponseMessage> TryLogin(string? pw = null)
    {
        var pre = await (await Http.PostAsJsonAsync("/identity/accounts/prelogin", new { email = Email })).Content.ReadFromJsonAsync<JsonObject>();
        var kdf = new KdfSettings((KdfType)(int)pre!["kdf"]!, (int)pre["kdfIterations"]!);
        var mk = BwCrypto.MasterKey(pw ?? password, Email, kdf);
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["username"] = Email, ["password"] = BwCrypto.MasterPasswordHash(mk, pw ?? password),
            ["scope"] = "api offline_access", ["client_id"] = clientId, ["deviceType"] = "2", ["deviceIdentifier"] = $"{clientId}-{Email}", ["deviceName"] = clientId,
        });
        var res = await Http.PostAsync("/identity/connect/token", form);
        if (res.IsSuccessStatusCode)
        {
            var t = (await res.Content.ReadFromJsonAsync<JsonObject>())!;
            Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", t["access_token"]!.ToString());
            RefreshToken = t["refresh_token"]!.ToString();
            UserKey = new SymmetricKey(BwCrypto.Decrypt(t["Key"]!.ToString(), BwCrypto.StretchMasterKey(mk)));
            PrivateKey = BwCrypto.Decrypt(t["PrivateKey"]!.ToString(), UserKey);
        }
        return res;
    }

    public async Task Login()
    {
        var r = await TryLogin();
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
    }

    /// <summary>Synchronizes and opens the organization keys found in the profile, with the private key.</summary>
    public async Task<JsonObject> Sync()
    {
        var sync = (await Http.GetFromJsonAsync<JsonObject>("/api/sync"))!;
        RequireAppFields(sync);
        OrgKeys.Clear();
        foreach (var o in sync["profile"]!["organizations"]!.AsArray())
            if (o!["key"] is { } k) OrgKeys[Guid.Parse(o["id"]!.ToString())] = new SymmetricKey(BwCrypto.DecryptRsa(k.ToString(), PrivateKey!));
        return sync;
    }

    /// <summary>
    /// The fields the Bitwarden mobile apps cannot do without (non-optional in their response models): one missing
    /// and the whole synchronization fails on the phone, while the command-line client lets it pass.
    /// </summary>
    private static void RequireAppFields(JsonObject sync)
    {
        static void Need(JsonNode? o, string what, params string[] keys)
        {
            foreach (var k in keys)
                if (o is not JsonObject obj || !obj.ContainsKey(k) || (obj[k] is null && k is not ("key" or "keyConnectorUrl")))
                    throw new Xunit.Sdk.XunitException($"sync: {what} without \"{k}\"");
        }
        foreach (var k in new[] { "ciphers", "collections", "folders", "sends" })
            if (sync[k] is not JsonArray) throw new Xunit.Sdk.XunitException($"sync without the list \"{k}\"");
        Need(sync["profile"], "profile", "id", "emailVerified", "forcePasswordReset", "premium", "twoFactorEnabled", "premiumFromOrganization");
        // Android: without it the account seems to have no master password and the app signs out at once.
        Need(sync["userDecryption"]?["masterPasswordUnlock"], "userDecryption.masterPasswordUnlock", "kdf", "masterKeyEncryptedUserKey", "salt");
        Need(sync["userDecryption"]!["masterPasswordUnlock"]!["kdf"], "userDecryption kdf", "kdfType", "iterations");
        foreach (var o in sync["profile"]!["organizations"]!.AsArray())
            Need(o, "organization", "enabled", "id", "keyConnectorEnabled", "status", "type", "useEvents", "usePolicies", "usersGetPremium");
        foreach (var c in sync["collections"]!.AsArray()) Need(c, "collection", "hidePasswords", "id", "name", "organizationId", "readOnly");
        foreach (var f in sync["folders"]!.AsArray()) Need(f, "folder", "id", "name", "revisionDate");
        foreach (var c in sync["ciphers"]!.AsArray())
        {
            Need(c, "item", "creationDate", "edit", "favorite", "id", "organizationUseTotp", "revisionDate", "type", "viewPassword");
            Need(c!["permissions"], "item permissions", "delete", "restore");
        }
    }

    /// <summary>The key the values of <paramref name="cipher"/> are sealed with: its own item key when it has one, else the owner key.</summary>
    public SymmetricKey KeyFor(JsonNode cipher) =>
        ValuesKey(cipher, cipher["organizationId"]?.ToString() is { Length: > 0 } org ? OrgKeys[Guid.Parse(org)] : UserKey!);

    /// <summary>The item key of <paramref name="cipher"/> opened with <paramref name="owner"/> (as the Bitwarden apps do), or the owner key for an item without one.</summary>
    public static SymmetricKey ValuesKey(JsonNode cipher, SymmetricKey owner) =>
        cipher["key"]?.ToString() is { Length: > 0 } k ? new SymmetricKey(BwCrypto.Decrypt(k, owner)) : owner;

    /// <summary>A value of <paramref name="cipher"/>, opened through its item key when it has one.</summary>
    public static string Open(JsonNode cipher, JsonNode? value, SymmetricKey owner) => Open(value, ValuesKey(cipher, owner));

    public static object LoginItem(SymmetricKey key, string name, string user, string pw, Guid? org = null) => new
    {
        type = 1, organizationId = org, name = BwCrypto.Encrypt(name, key), notes = BwCrypto.Encrypt("nota di " + name, key),
        login = new { username = BwCrypto.Encrypt(user, key), password = BwCrypto.Encrypt(pw, key),
            uris = new[] { new { uri = BwCrypto.Encrypt("https://" + name.ToLowerInvariant().Replace(' ', '-') + ".it", key), match = (int?)null } } },
        favorite = false, reprompt = 0,
    };

    public static string Open(JsonNode? value, SymmetricKey key) => BwCrypto.DecryptString(value!.ToString(), key);
}
