using System.Net;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>
/// The upgrade of a real server with its data, driven by tests/pg-upgrade.sh: a server of the previous version on
/// PostgreSQL is filled ("seed"), then the new version starts on the same database and everything is checked ("check").
/// Without PK_UPGRADE_URL these tests do nothing.
/// </summary>
public sealed class UpgradeTests
{
    private static readonly string? Url = Environment.GetEnvironmentVariable("PK_UPGRADE_URL");
    private static readonly string Admin = Environment.GetEnvironmentVariable("PK_UPGRADE_ADMIN") ?? "";
    private const string Pw = "Una password principale lunga 2026!";
    private const string Temp = "Temporanea data dal titolare 2026!";
    private const string Fresh = "Nuova password di Marco dopo 2026!";

    private static Task<ServerAccount> SignIn(string email, string password = Pw) =>
        ServerAccount.SignInAsync(Url!, email, password, "upgrade-" + email, "Upgrade");

    private static async Task<ServerVault> Open(ServerAccount a)
    {
        var v = new ServerVault(a);
        await v.LoadAsync();
        return v;
    }

    /// <summary>Invites from the console; the code shown there once (none from versions before the codes).</summary>
    private static async Task<string?> Invite(string email)
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = new Uri(Url!) };
        var login = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = Admin }));
        http.DefaultRequestHeaders.Add("Cookie", login.Headers.GetValues("Set-Cookie").First().Split(';')[0]);
        var req = new HttpRequestMessage(HttpMethod.Post, "/admin/invite") { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = email }) };
        req.Headers.Add("Origin", Url!.TrimEnd('/'));
        var answer = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        var page = await http.GetStringAsync(answer.Headers.Location);
        var code = System.Text.RegularExpressions.Regex.Match(page, "[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}");
        return code.Success ? code.Value : null;
    }

    /// <summary>The items written as Passwordkept 0.3.11 wrote them: without a key of their own, sealed with the owner key.</summary>
    private static readonly string[] Keyless = ["Vecchio personale", "Vecchio condiviso", "Vecchio riservato aperto", "Vecchio riservato chiuso"];

    /// <summary>Every item of the reading by name: whether it has a key of its own (opened with the user, organization or reserved key).</summary>
    private static async Task<Dictionary<string, bool>> KeyedByName(ServerAccount a)
    {
        var result = new Dictionary<string, bool>();
        foreach (var c in (await a.Api.GetAsync("api/sync"))!["ciphers"]!.AsArray().OfType<System.Text.Json.Nodes.JsonObject>())
        {
            var owners = c["organizationId"]?.ToString() is { Length: > 0 } o
                ? new[] { a.Orgs[Guid.Parse(o)].Key, a.Orgs[Guid.Parse(o)].ReservedKey } : [a.UserKey];
            if (owners.OfType<Vault.Core.Bitwarden.SymmetricKey>().Select(k => ItemKeys.Name(c.ToJsonString(), k)).FirstOrDefault(n => n is not null) is { } name)
                result[name] = ItemKeys.HasKey(c.ToJsonString());
        }
        return result;
    }

    /// <summary>What each item holds as the archive shows it, read anew (reserved ones opened first).</summary>
    private static async Task<Dictionary<string, (string, string, string, string)>> Contents(ServerAccount a)
    {
        var v = await Open(a);
        foreach (var e in v.Database.Entries().ToList()) await v.EnsureFullAsync(e);
        return v.Database.Entries().ToDictionary(e => e.Title, e => (e.UserName, e.Password, e.Url, e.Notes));
    }

    [Fact]
    public async Task Upgrade_seed_with_the_previous_version()
    {
        if (Url is null || Environment.GetEnvironmentVariable("PK_UPGRADE_PHASE") != "seed") return;
        await ServerAccount.RegisterAsync(Url, "titolare@esempio.it", Pw, "Titolare", await Invite("titolare@esempio.it"));
        var owner = await SignIn("titolare@esempio.it");
        var admin = new ServerAdmin(owner);
        await admin.CreateOrganizationAsync("Azienda", "Condivise");
        var ov = await Open(owner);
        var org = owner.Orgs.Values.Single();
        // As the previous version would (it keeps no list of collections).
        await owner.Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = Vault.Core.Bitwarden.BwCrypto.Encrypt("Banche", org.Key!), reserved = true });
        var cols = await admin.CollectionsAsync(org);
        var codes = await admin.InviteAsync(org, ["marco@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        await ServerAccount.RegisterAsync(Url, "marco@esempio.it", Pw, "Marco", codes.FirstOrDefault()?.Code);
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it"));
        ov = await Open(owner);
        ov.Database.Groups().Single(g => g.Name == "Condivise").AddEntry("Wiki", "team", "pw-wiki", "https://wiki.example.com", "");
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Conto", "azienda", "pw-conto", "https://banca.example.com", "");
        ov.Database.Save();
        // As Passwordkept 0.3.11 wrote items: without a key of their own (personal, ordinary, reserved).
        org = owner.Orgs.Values.Single();
        var condivise = cols.Single(c => c.Name == "Condivise").Id;
        var banche = cols.Single(c => c.Name == "Banche").Id;
        await owner.Api.PostAsync("api/ciphers", Client.LoginItem(owner.UserKey, "Vecchio personale", "io", "pw-vecchio-personale"));
        await owner.Api.PostAsync("api/ciphers/create", new { cipher = Client.LoginItem(org.Key!, "Vecchio condiviso", "team", "pw-vecchio-condiviso", org.Id), collectionIds = new[] { condivise } });
        foreach (var t in new[] { "Vecchio riservato aperto", "Vecchio riservato chiuso" })
            await owner.Api.PostAsync("api/ciphers/create", new { cipher = Client.LoginItem(org.ReservedKey!, t, "banca", "pw-" + t, org.Id), collectionIds = new[] { banche } });
        var mv = await Open(await SignIn("marco@esempio.it"));
        mv.Database.Root.AddEntry("Personale Marco", "marco", "pw-marco", "https://m.example.com", "");
        mv.Database.Root.AddEntry("Da spostare 1", "marco", "pw-s1", "https://s.example.com", "");
        mv.Database.Root.AddEntry("Da spostare 2", "marco", "pw-s2", "https://s.example.com", "");
        mv.Database.Save();
        await mv.Account.Api.PostAsync("api/ciphers", Client.LoginItem(mv.Account.UserKey, "Vecchio di Marco", "marco", "pw-vecchio-marco"));
    }

    [Fact]
    public async Task Upgrade_check_with_the_new_version()
    {
        if (Url is null || Environment.GetEnvironmentVariable("PK_UPGRADE_PHASE") != "check") return;
        // Everything made by the previous version is there.
        var owner = await SignIn("titolare@esempio.it");
        var ov = await Open(owner);
        Assert.Contains(ov.Database.Entries(), e => e is { Title: "Wiki", Password: "pw-wiki" });
        var conto = ov.Database.Entries().Single(e => e.Title == "Conto");
        await ov.EnsureFullAsync(conto);
        Assert.Equal("pw-conto", ov.Database.Entries().Single(e => e.Title == "Conto").Password);
        var marco = await SignIn("marco@esempio.it");
        var mv = await Open(marco);
        Assert.Contains(mv.Database.Entries(), e => e is { Title: "Personale Marco", Password: "pw-marco" });

        // The items 0.3.11 wrote without a key of their own: the first full reading after the update gives each one its key
        // within the key it has, once (reserved ones only once opened here), and every item opens with the same content.
        var keyed = await KeyedByName(owner);
        Assert.All(Keyless, t => Assert.False(keyed[t]));
        var pins = new OrgKeyPins(new Dictionary<string, string>());
        var cv = new ServerVault(owner) { KeyCheck = a => pins.Check(Url!, a)?.Kind.ToString() };
        await cv.LoadAsync();
        var before = await Contents(owner);
        await cv.EnsureFullAsync(cv.Database.Entries().Single(e => e.Title == "Vecchio riservato aperto"));
        Assert.False(cv.FirstConversionDone);
        Assert.Equal(3, await cv.ConvertKeylessAsync());
        Assert.True(cv.FirstConversionDone);
        keyed = await KeyedByName(owner);
        Assert.True(keyed["Vecchio personale"] && keyed["Vecchio condiviso"] && keyed["Vecchio riservato aperto"]);
        // Never opened on this computer: never fetched for this, it waits (with every check before it leaves its key).
        Assert.False(keyed["Vecchio riservato chiuso"]);
        await cv.LoadAsync();
        Assert.Equal(0, await cv.ConvertKeylessAsync());
        Assert.Equal(before, await Contents(owner));
        var mc = new ServerVault(marco);
        await mc.LoadAsync();
        Assert.True(await mc.ConvertKeylessAsync() >= 1);
        Assert.True((await KeyedByName(marco))["Vecchio di Marco"]);
        Assert.Contains((await Open(marco)).Database.Entries(), e => e is { Title: "Vecchio di Marco", Password: "pw-vecchio-marco" });

        // The new columns work: account recovery for everybody, Marco enrolled at sign-in, recovered by the owner.
        var org = owner.Orgs.Values.Single();
        await new ServerAdmin(owner).SetRecoveryPolicyAsync(org, 2);
        var marcoAgain = await SignIn("marco@esempio.it");
        await marcoAgain.SetRecoveryAsync(Assert.Single(marcoAgain.RecoveryRequired), true);
        owner = await SignIn("titolare@esempio.it");
        org = owner.Orgs.Values.Single();
        // Confirmed by the previous version: the fingerprint is checked with Marco here (pinned by the hand-over) before recovering.
        var admin = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        var target = (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it");
        await admin.HandOverKeysAsync(org, target);
        await admin.RecoverAsync(org, target, Temp);
        var back = await SignIn("marco@esempio.it", Temp);
        Assert.True(back.MustChangePassword);
        await back.ChangePasswordAsync(Temp, Fresh);
        var after = await Open(await SignIn("marco@esempio.it", Fresh));
        Assert.Contains(after.Database.Entries(), e => e is { Title: "Personale Marco", Password: "pw-marco" });

        // Many items at once into a collection (bulk share).
        var moving = after.Database.Entries().Where(e => e.Title.StartsWith("Da spostare", StringComparison.Ordinal)).ToList();
        var outcome = await after.MoveAsync(moving, after.Database.Groups().Single(g => g.Name == "Condivise"));
        Assert.Equal(2, outcome.Moved.Count);
        var seen = await Open(await SignIn("titolare@esempio.it"));
        Assert.Equal(2, seen.Database.Entries().Count(e => e.Title.StartsWith("Da spostare", StringComparison.Ordinal) && e.Group.Name == "Condivise"));

        // The list of collections on this database: the first one confirmed, a second one after it, the chain kept.
        var so = seen.Account.Orgs.Values.Single();
        Assert.True(so.CanDecideKinds);
        var rows = await new ServerAdmin(seen.Account).CollectionsAsync(so);
        Assert.Equal(rows.Count, await seen.ConfirmKindsAsync(so.Id, rows.ToDictionary(c => c.Id, c => c.SuggestedReserved)));
        so = seen.Account.Orgs.Values.Single();
        await new ServerAdmin(seen.Account).CreateCollectionAsync(so, "Dopo l'aggiornamento", reserved: false);
        var answer = await seen.Account.Api.GetAsync($"api/pk/organizations/{so.Id}/manifest?since=1");
        var chain = answer!["chain"]!.AsArray().Select(x => x!["manifest"]!.ToString()).ToList();
        Assert.Equal(2L, (long)answer["version"]!);
        Assert.True(OrgManifest.ChainHolds(so.ReservedKey!, so.Id, OrgManifest.Link(chain[0]), 1, chain, answer["manifest"]!.ToString()));
    }
}
