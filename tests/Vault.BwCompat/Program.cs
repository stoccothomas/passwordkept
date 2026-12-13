// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

// Helper of tests/bw-compat.sh: what the official Bitwarden CLI cannot do (sign up, create an
// organization), done with real cryptography against a running server.
//   register <url> <admin-token> <email> <password>
//   org      <url> <owner-email> <owner-password> <member-email>
//   pk-add   <url> <email> <password>           Passwordkept writes a personal item and one in the collection "Clienti"
//   pk-get   <url> <email> <password> <title>   Passwordkept reads an item written by bw: its password
//   pk-keys  <url> <email> <password> <titles>  the items named (comma-separated) that have no key of their own
//   pk-convert <url> <email> <password>         items written without a key of their own (as Passwordkept 0.3 wrote them,
//                                               personal and in "Clienti"), then the conversion after the reading: how many

using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.ServerTests;

var (cmd, url) = (args[0], args[1]);
// The throw-away certificate of the test server, and nothing else, is trusted (PK_TRUST_CERT).
var trusted = Environment.GetEnvironmentVariable("PK_TRUST_CERT") is { } path
    ? System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(path)) : null;
HttpClientHandler Handler(bool cookies = false) => new()
{
    AllowAutoRedirect = !cookies, UseCookies = cookies,
    ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
        errors == System.Net.Security.SslPolicyErrors.None || (trusted is not null && cert is not null && cert.RawData.AsSpan().SequenceEqual(trusted.RawData)),
};
HttpClient H() => new(Handler()) { BaseAddress = new Uri(url) };
if (cmd == "register")
{
    var admin = new HttpClient(Handler(cookies: true)) { BaseAddress = new Uri(url) };
    await admin.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = args[2] }));
    // The console shows the invitation code once, on the page it goes back to: the official bw cannot send it, so the
    // account is made here (with real cryptography, as a Bitwarden app would) and bw only signs in.
    var invited = await admin.PostAsync("/admin/invite", new FormUrlEncodedContent(new Dictionary<string, string> { ["email"] = args[3] }));
    var page = await admin.GetStringAsync(invited.Headers.Location);
    var code = System.Text.RegularExpressions.Regex.Match(page, "[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}").Value;
    var r = await new Client(H(), args[3], args[4]).Register(code);
    Console.WriteLine(r.IsSuccessStatusCode ? "registered" : "register failed: " + await r.Content.ReadAsStringAsync());
    return r.IsSuccessStatusCode ? 0 : 1;
}
if (cmd == "org")
{
    var owner = new Client(H(), args[2], args[3], "passwordkept");
    await owner.Login();
    using var rsa = RSA.Create();
    rsa.ImportPkcs8PrivateKey(owner.PrivateKey!, out _);
    var key = SymmetricKey.New();
    var org = (await (await owner.Http.PostAsJsonAsync("/api/organizations", new { name = "TECH.TEAM", key = BwCrypto.EncryptRsa(key.Bytes, rsa.ExportSubjectPublicKeyInfo()) })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
    async Task<string> Col(string n, bool reserved) => (await (await owner.Http.PostAsJsonAsync($"/api/organizations/{org}/collections",
        new { name = BwCrypto.Encrypt(n, key), reserved })).Content.ReadFromJsonAsync<JsonObject>())!["id"]!.ToString();
    var clienti = await Col("Clienti", false);
    var banche = await Col("Banche", true);
    await owner.Http.PostAsJsonAsync("/api/ciphers/create", new { cipher = Client.LoginItem(key, "Banca riservata", "admin", "segreto-riservato", Guid.Parse(org)), collectionIds = new[] { banche } });
    await owner.Http.PostAsJsonAsync($"/api/organizations/{org}/users/invite", new { emails = new[] { args[4] }, type = 2,
        collections = new object[] { new { id = clienti, readOnly = false, hidePasswords = false }, new { id = banche, readOnly = true, hidePasswords = false } } });
    Console.WriteLine($"{org} {clienti} {banche}");
    return 0;
}
if (cmd == "pk-keys")
{
    var acc = await Vault.Core.Server.ServerAccount.SignInAsync(url, args[2], args[3], "pk-compat-" + args[2], "bw-compat", Handler());
    var sync = (await acc.Api.GetAsync("api/sync"))!;
    var wanted = args[4].Split(',').ToHashSet();
    var named = new List<(string Name, bool Keyed)>();
    foreach (var c in sync["ciphers"]!.AsArray().OfType<JsonObject>())
    {
        // The user key, the organization key, or the reserved key (a reserved item is not among the ones asked about).
        var owners = c["organizationId"]?.ToString() is { Length: > 0 } o ? new[] { acc.Orgs[Guid.Parse(o)].Key, acc.Orgs[Guid.Parse(o)].ReservedKey } : [acc.UserKey];
        string? name = null;
        foreach (var owner in owners.OfType<SymmetricKey>())
            try { name = Client.Open(c, c["name"], owner); break; }
            catch (CryptographicException) { }
        if (name is null) continue;
        if (wanted.Contains(name)) named.Add((name, c["key"]?.ToString() is { Length: > 0 }));
    }
    var missing = wanted.Where(w => !named.Any(n => n.Name == w)).Concat(named.Where(n => !n.Keyed).Select(n => n.Name)).Order().ToList();
    Console.WriteLine(missing.Count == 0 ? "all keyed" : "without a key: " + string.Join(",", missing));
    return 0;
}
if (cmd == "pk-convert")
{
    var acc = await Vault.Core.Server.ServerAccount.SignInAsync(url, args[2], args[3], "pk-compat-" + args[2], "bw-compat", Handler());
    // The keys remembered on this computer, as the program keeps them (first sight here).
    var pins = new Vault.Core.Server.OrgKeyPins(new Dictionary<string, string>());
    var vault = new Vault.Core.Server.ServerVault(acc) { KeyCheck = a => pins.Check(url, a)?.Kind.ToString() };
    await vault.LoadAsync();
    var org = acc.Orgs.Values.Single();
    var clienti = org.CollectionNames.Single(c => c.Value == "Clienti").Key;
    await acc.Api.PostAsync("api/ciphers", Client.LoginItem(acc.UserKey, "Vecchio personale", "vecchio", "vecchia ☃"));
    await acc.Api.PostAsync("api/ciphers/create", new { cipher = Client.LoginItem(org.Key!, "Vecchio condiviso", "vecchio", "vecchia condivisa ☃", org.Id), collectionIds = new[] { clienti } });
    await vault.LoadAsync();
    Console.WriteLine(await vault.ConvertKeylessAsync());
    return 0;
}
if (cmd is "pk-add" or "pk-get")
{
    var acc = await Vault.Core.Server.ServerAccount.SignInAsync(url, args[2], args[3], "pk-compat-" + args[2], "bw-compat", Handler());
    var vault = new Vault.Core.Server.ServerVault(acc);
    var db = await vault.LoadAsync();
    if (cmd == "pk-get")
    {
        var e = db.Entries().First(x => x.Title == args[4]);
        await vault.EnsureFullAsync(e);
        Console.WriteLine(e.Password);
        return 0;
    }
    // The collections were made outside Passwordkept (no list of collections yet): as after an update, whoever
    // administers confirms them with the kind they have now, so the Bitwarden apps read what goes in "Clienti".
    var org = acc.Orgs.Values.Single();
    await vault.ConfirmKindsAsync(org.Id, org.KindUnconfirmed.ToDictionary(c => c, c => org.CollectionsReserved[c]));
    db = vault.Database;
    var mine = db.Root.AddEntry("Da Passwordkept", "pk-utente", "pk ☃ 🔑", "https://pk.esempio.it", "nota da Passwordkept");
    mine.Edit(ed =>
    {
        ed.Set("KP2A_URL", "https://app.pk.esempio.it", protect: false);
        ed.Set("PIN", "2468", protect: true);
        ed.Set("otp", "otpauth://totp/pk?secret=JBSWY3DPEHPK3PXP", protect: true);
        ed.SetPasskey(Vault.Core.Browser.WebAuthn.Create(new Vault.Core.Browser.WebAuthn.Registration(
            "pk.esempio.it", "PK", "pk-utente", "cGstdXRlbnRl", [], true, "{}", [])).Key);
    });
    db.Groups().First(g => g.Name == "Clienti").AddEntry("Da Passwordkept azienda", "pk-azienda", "pk condivisa ☃", "https://azienda.esempio.it");
    // An item bw wrote, changed here: it gets a key of its own (Bitwarden reads it as its own cipher key).
    var pec = db.Entries().First(x => x.Title == "PEC clienti");
    await vault.EnsureFullAsync(pec);
    db.Entries().First(x => x.Title == "PEC clienti").Edit(ed => ed.Notes = "cambiata da Passwordkept");
    db.Root.AddEntry("Da condividere", "pk-condiviso", "pk spostata ☃", "https://spostata.esempio.it");
    await Task.Run(() => db.Save());
    // A personal item moved into the collection: its own key, sealed again with the organization key.
    var moved = await vault.MoveAsync([db.Entries().First(x => x.Title == "Da condividere")], db.Groups().First(g => g.Name == "Clienti"));
    if (moved.Moved.Count != 1) { Console.WriteLine("not moved: " + string.Join(", ", moved.NotMoved.Select(n => n.Reason + " " + n.Detail))); return 1; }
    Console.WriteLine("saved");
    return 0;
}
return 2;
