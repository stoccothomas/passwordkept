using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Browser;
using Vault.Core.Import;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Vault.Core.Server;

namespace Vault.ServerTests;

/// <summary>Passwordkept for computer connected to the server: the archive in memory, saved to the server.</summary>
public sealed class PasswordkeptClientTests : IDisposable
{
    private readonly ServerFixture _server;
    private const string Pw = "Una password principale lunga 2026!";

    public PasswordkeptClientTests() : this(true) { }
    private PasswordkeptClientTests(bool bitwardenApps) => _server = new ServerFixture(bitwardenApps);
    public void Dispose() => _server.Dispose();

    private async Task<ServerAccount> Account(string email, bool register = true)
    {
        if (register)
        {
            await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        }
        return await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", _server.Server.CreateHandler());
    }

    private static async Task<ServerVault> Open(ServerAccount a)
    {
        var v = new ServerVault(a);
        await v.LoadAsync();
        return v;
    }

    private static VaultEntry Find(VaultDatabase db, string title) => db.Entries(includeRecycleBin: true).Single(e => e.Title == title);

    [Fact]
    public async Task Personal_items_round_trip_with_every_part()
    {
        var acc = await Account("anna@esempio.it");
        var vault = await Open(acc);
        Assert.Empty(vault.Database.Entries());
        var e = vault.Database.Root.AddEntry("Banca àèé ☃", "anna", "Pàss€ 1", "https://banca.it", "una nota");
        e.Edit(ed =>
        {
            ed.Set("KP2A_URL", "https://app.banca.it", protect: false);
            ed.Set("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", protect: true);
            ed.Set("PIN", "12345", protect: true);
            ed.Set("Cliente", "C-9", protect: false);
            ed.Favorite = true;
        });
        e.Edit(ed => ed.Password = "Pàss€ 2");
        vault.Database.Save();

        // Nothing in clear on the server.
        var stored = _server.Db(db => db.Ciphers.Single());
        Assert.DoesNotContain("banca", stored.Data, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("12345", stored.Data);

        var again = await Open(await Account("anna@esempio.it", register: false));
        var r = Find(again.Database, "Banca àèé ☃");
        Assert.Equal(("anna", "Pàss€ 2", "https://banca.it", "una nota"), (r.UserName, r.Password, r.Url, r.Notes));
        Assert.True(r.IsFavorite);
        Assert.Contains(r.CustomFields, f => f is { Name: "KP2A_URL", Value: "https://app.banca.it", Protected: false });
        Assert.Contains(r.CustomFields, f => f is { Name: "otp", Protected: true });
        Assert.Contains(r.CustomFields, f => f is { Name: "PIN", Value: "12345", Protected: true });
        Assert.Contains(r.CustomFields, f => f is { Name: "Cliente", Value: "C-9", Protected: false });
        Assert.Contains(r.History, h => h.Password == "Pàss€ 1");

        // A Bitwarden app reads the same item.
        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var c = (await bw.Sync())["ciphers"]![0]!;
        Assert.Equal("Pàss€ 2", Client.Open(c, c["login"]!["password"], bw.UserKey!));
        Assert.Equal("https://app.banca.it", Client.Open(c, c["login"]!["uris"]![1]!["uri"], bw.UserKey!));
        Assert.Equal("Pàss€ 1", Client.Open(c, c["passwordHistory"]![0]!["password"], bw.UserKey!));
        Assert.Equal(1, (int)c["fields"]!.AsArray().Single(f => Client.Open(c, f!["name"], bw.UserKey!) == "PIN")!["type"]!);
    }

    /// <summary>The test client of the Bitwarden apps knows PBKDF2 only: its login with an Argon2id account is done here.</summary>
    private async Task LoginBw(Client bw)
    {
        var mk = BwCrypto.MasterKey(Pw, bw.Email, ServerAccount.NewAccountKdf);
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["username"] = bw.Email, ["password"] = BwCrypto.MasterPasswordHash(mk, Pw),
            ["scope"] = "api offline_access", ["client_id"] = "browser", ["deviceType"] = "2", ["deviceIdentifier"] = "bw-" + bw.Email, ["deviceName"] = "bw",
        });
        var res = await bw.Http.PostAsync("/identity/connect/token", form);
        Assert.True(res.IsSuccessStatusCode, await res.Content.ReadAsStringAsync());
        var t = JsonNode.Parse(await res.Content.ReadAsStringAsync())!;
        bw.Http.DefaultRequestHeaders.Authorization = new("Bearer", t["access_token"]!.ToString());
        typeof(Client).GetProperty("UserKey")!.SetValue(bw, new SymmetricKey(BwCrypto.Decrypt(t["Key"]!.ToString(), BwCrypto.StretchMasterKey(mk))));
        typeof(Client).GetProperty("PrivateKey")!.SetValue(bw, BwCrypto.Decrypt(t["PrivateKey"]!.ToString(), bw.UserKey!));
    }

    [Fact]
    public async Task The_old_versions_shown_are_the_ones_the_server_keeps()
    {
        var vault = await Open(await Account("carla@esempio.it"));
        var e = vault.Database.Root.AddEntry("Posta personale", "carla", "pw-1");
        vault.Database.Save();
        e.Edit(ed => ed.Title = "Posta");          // no new password: not a version on the server
        vault.Database.Save();
        e.Edit(ed => ed.Password = "pw-2");
        vault.Database.Save();
        var here = Find(vault.Database, "Posta");
        Assert.Single(here.History);
        Assert.Equal("pw-1", here.History[0].Password);

        var again = await Open(await Account("carla@esempio.it", register: false));
        var there = Find(again.Database, "Posta");
        Assert.Single(there.History);
        Assert.Equal("pw-1", there.History[0].Password);
    }

    [Fact]
    public async Task Folders_trash_restore_and_delete_for_good()
    {
        var vault = await Open(await Account("bruno@esempio.it"));
        var db = vault.Database;
        var banche = db.Root.AddGroup("Lavoro").AddGroup("Banche");
        banche.AddEntry("Intesa", "b", "p1");
        db.Root.AddEntry("Posta", "b", "p2");
        db.Save();
        Assert.Equal(2, _server.Db(x => x.Folders.Count())); // "Lavoro" and "Lavoro/Banche", as the Bitwarden apps name them

        var v2 = await Open(await Account("bruno@esempio.it", register: false));
        Assert.Equal("Banche", Find(v2.Database, "Intesa").Group.Name);
        Assert.Equal("Lavoro", Find(v2.Database, "Intesa").Group.Parent!.Name);

        // Rename, move, favourite.
        var g = v2.Database.Groups().Single(x => x.Name == "Banche");
        g.Rename("Conti");
        Find(v2.Database, "Posta").MoveTo(g);
        Find(v2.Database, "Intesa").EditWithoutHistory(ed => ed.Favorite = true);
        v2.Database.Save();
        var v3 = await Open(await Account("bruno@esempio.it", register: false));
        Assert.Equal("Conti", Find(v3.Database, "Posta").Group.Name);
        Assert.True(Find(v3.Database, "Intesa").IsFavorite);

        // Recycle bin, restore, delete for good.
        Find(v3.Database, "Posta").Delete();
        v3.Database.Save();
        Assert.NotNull(_server.Db(x => x.Ciphers.Single(c => c.DeletedDate != null)).DeletedDate);
        var v4 = await Open(await Account("bruno@esempio.it", register: false));
        Assert.True(Find(v4.Database, "Posta").IsInRecycleBin);
        Find(v4.Database, "Posta").MoveTo(v4.Database.Root);
        v4.Database.Save();
        Assert.Equal(0, _server.Db(x => x.Ciphers.Count(c => c.DeletedDate != null)));
        Find(v4.Database, "Posta").Delete();
        Find(v4.Database, "Posta").Delete();
        v4.Database.Save();
        Assert.Equal(1, _server.Db(x => x.Ciphers.Count()));

        // A folder thrown away: gone on the server, its accounts in the recycle bin.
        v4.Database.Groups().Single(x => x.Name == "Conti").Delete();
        v4.Database.Save();
        var v5 = await Open(await Account("bruno@esempio.it", register: false));
        Assert.True(Find(v5.Database, "Intesa").IsInRecycleBin);
        Assert.DoesNotContain(v5.Database.Groups(), x => x.Name == "Conti");
    }

    /// <summary>The owner makes the organization; a colleague signs up, is confirmed, and sees what is shared.</summary>
    private async Task<(ServerAccount Owner, ServerVault OwnerVault, OrgInfo Org, ServerAccount Member)> Company(string member = "marco@esempio.it")
    {
        var owner = await Account("titolare@esempio.it");
        await new ServerAdmin(owner).CreateOrganizationAsync("TECH.TEAM", "Clienti");
        var ov = await Open(owner);
        var org = owner.Orgs.Values.Single();
        Assert.True(org.IsAdmin);
        Assert.NotNull(org.ReservedKey);
        var admin = new ServerAdmin(owner);
        var cols = await admin.CollectionsAsync(org);
        await admin.CreateCollectionAsync(org, "Banche", reserved: true);
        cols = await admin.CollectionsAsync(org);
        await admin.InviteAsync(org, [member], 2, cols.Select(c => new CollectionAccess(c.Id, ReadOnly: c.Name == "Banche", HidePasswords: false)));
        var m = await Account(member);
        var waiting = (await admin.MembersAsync(org)).Single(x => x.Email == member);
        Assert.Equal(1, waiting.Status);
        await admin.ConfirmAsync(org, waiting);
        Assert.True((await admin.MembersAsync(org)).Single(x => x.Email == member).HasPqKey);
        await ov.LoadAsync();
        return (owner, ov, org, m);
    }

    [Fact]
    public async Task Display_name_given_at_sign_up_changed_later_and_seen_by_the_administrator()
    {
        await ServerAccount.RegisterAsync("http://localhost", "sara@esempio.it", Pw, "  Sara Bianchi  ", _server.Invite("sara@esempio.it"), _server.Server.CreateHandler());
        var sara = await Account("sara@esempio.it", register: false);
        Assert.Equal("Sara Bianchi", sara.Name);

        var (owner, _, org, member) = await Company();
        Assert.Null(member.Name); // none given at sign-up: the e-mail alone, not a made-up name
        await member.SetNameAsync("Marco Rossi");
        Assert.Equal("Marco Rossi", member.Name);
        var admin = new ServerAdmin(owner);
        Assert.Equal("Marco Rossi", (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it").Name);
        Assert.Equal("Marco Rossi", (await admin.PeopleAsync(org)).Single(p => p.Email == "marco@esempio.it").Name);
        Assert.Equal("Marco Rossi", (await Account("marco@esempio.it", register: false)).Name); // kept across sign-ins

        await member.SetNameAsync("   ");
        Assert.Null(member.Name);
        Assert.Null((await admin.PeopleAsync(org)).Single(p => p.Email == "marco@esempio.it").Name);
        Assert.Equal(ServerAccount.MaxNameLength, ServerAccount.CleanName(new string('x', 80))!.Length);
    }

    [Fact]
    public async Task Shared_and_reserved_collections()
    {
        var (owner, ov, org, member) = await Company();
        var db = ov.Database;
        var orgGroup = db.Groups().Single(g => g.Name == "TECH.TEAM");
        var clienti = orgGroup.Groups.Single(g => g.Name == "Clienti");
        var banche = orgGroup.Groups.Single(g => g.Name == "Banche");
        Assert.True(ov.IsReservedGroup(banche));
        clienti.AddEntry("Gestionale cliente", "admin", "segreto-cliente", "https://gest.it");
        var bankEntry = banche.AddEntry("Banca aziendale", "tt", "segreto-banca", "https://banca.it", "codici in cassaforte");
        var (bankKey, _) = WebAuthn.Create(new WebAuthn.Registration("banca.it", "Banca", "tt", "dHQ", [], true, "{}", []));
        bankEntry.Edit(ed => ed.SetPasskey(bankKey));
        // A personal item moved into the company.
        var mine = db.Root.AddEntry("Wi-Fi ufficio", "", "wifi-pw", "", "");
        db.Save();
        mine.MoveTo(clienti);
        db.Save();

        // The colleague sees both; the reserved one without secrets until opened.
        var mv = await Open(member);
        var bank = Find(mv.Database, "Banca aziendale");
        Assert.Equal("", bank.Password);
        Assert.Null(bank.Passkey);                 // the passkey is a secret too: not in the list
        Assert.True(mv.Rights(bank)!.NeedsFetch);
        Assert.False(mv.Rights(bank)!.CanEdit);
        await mv.EnsureFullAsync(bank);
        bank = Find(mv.Database, "Banca aziendale");
        Assert.Equal(("segreto-banca", "codici in cassaforte"), (bank.Password, bank.Notes));
        Assert.Equal(bankKey.CredentialId, bank.Passkey?.CredentialId);
        Assert.Equal("wifi-pw", Find(mv.Database, "Wi-Fi ufficio").Password);

        // Read-only for the colleague: the server refuses a change.
        bank.Edit(ed => ed.Password = "cambiata");
        var refused = Assert.Throws<ServerSaveException>(() => mv.Database.Save());
        Assert.True(refused.Refused);

        // The reserved item is sealed with the post-quantum key: the organization key (the one RSA hands out) does not open it.
        var sealedBank = _server.Db(x => x.Ciphers.Single(c => c.Data.Length > 0 && x.CollectionCiphers.Any(cc => cc.CipherId == c.Id && x.Collections.Any(k => k.Id == cc.CollectionId && k.Reserved))));
        Assert.Null(ItemKeys.Name(sealedBank.Data, org.Key!));
        Assert.Equal("Banca aziendale", ItemKeys.Name(sealedBank.Data, org.ReservedKey!));

        // A Bitwarden app of the colleague never receives it.
        var bw = new Client(_server.CreateClient(), "marco@esempio.it", Pw);
        await LoginBw(bw);
        var names = (await bw.Sync())["ciphers"]!.AsArray().Select(c => Client.Open(c!["name"], bw.KeyFor(c))).ToList();
        Assert.Contains("Gestionale cliente", names);
        Assert.DoesNotContain("Banca aziendale", names);

        // An item of the company cannot become personal again.
        var back = Find(ov.Database, "Wi-Fi ufficio");
        back.MoveTo(ov.Database.Root);
        Assert.Throws<ServerSaveException>(() => ov.Database.Save());
    }

    [Fact]
    public async Task A_collection_made_reserved_and_back_is_sealed_again()
    {
        var (owner, ov, org, member) = await Company();
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        clienti.AddEntry("Gestionale", "admin", "pw-gest");
        ov.Database.Save();
        var colId = new Guid(Convert.FromBase64String(clienti.Uuid));
        string Data() => _server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null)).Data;

        await ov.SetCollectionReservedAsync(org.Id, colId, true);
        Assert.Equal("Gestionale", ItemKeys.Name(Data(), org.ReservedKey!));
        await ov.SetCollectionReservedAsync(org.Id, colId, false);
        Assert.Equal("Gestionale", ItemKeys.Name(Data(), org.Key!));
        var mv = await Open(member);
        Assert.Equal("pw-gest", Find(mv.Database, "Gestionale").Password);
    }

    [Fact]
    public async Task A_member_who_signed_up_with_a_Bitwarden_app_gets_the_post_quantum_keys_later()
    {
        var owner = await Account("titolare@esempio.it");
        var admin = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await admin.CreateOrganizationAsync("TECH.TEAM", "Clienti");
        var ov = await Open(owner);
        var org = owner.Orgs.Values.Single();
        await admin.CreateCollectionAsync(org, "Banche", reserved: true);
        var cols = await admin.CollectionsAsync(org);
        var codes = await admin.InviteAsync(org, ["luca@esempio.it"], 2, cols.Select(c => new CollectionAccess(c.Id, false, false)));
        var bw = new Client(_server.CreateClient(), "luca@esempio.it", Pw);
        Assert.True((await bw.Register(codes.Single(x => x.Email == "luca@esempio.it").Code)).IsSuccessStatusCode);
        var m = (await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it");
        Assert.False(m.HasPqPublicKey);
        await admin.ConfirmAsync(org, m);   // RSA only: luca has no post-quantum key yet
        Assert.False((await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it").HasPqKey);

        // Luca opens Passwordkept: his post-quantum keys are made; he sees the ordinary collections only.
        var luca = await ServerAccount.SignInAsync("http://localhost", "luca@esempio.it", Pw, "d-luca", "Test", _server.Server.CreateHandler());
        var lv = await Open(luca);
        Assert.Null(luca.Orgs.Values.Single().ReservedKey);
        Assert.True((await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it").HasPqPublicKey);

        // His keys are not the ones checked at the confirmation any more: nothing goes by itself, the administrator
        // checks the new fingerprint with him and hands the keys over.
        Assert.Equal(0, await admin.CompletePqKeysAsync(org));
        var waiting = (await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it");
        Assert.True(admin.AwaitsCheck(org, waiting));
        Assert.Equal(luca.MyFingerprint, waiting.Fingerprint);
        await admin.HandOverKeysAsync(org, waiting);
        Assert.False(admin.AwaitsCheck(org, (await admin.MembersAsync(org)).Single(x => x.Email == "luca@esempio.it")));
        await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "x", "pw-banca");
        ov.Database.Save();
        await lv.LoadAsync();
        Assert.NotNull(luca.Orgs.Values.Single().ReservedKey);
        var bank = Find(lv.Database, "Banca");
        await lv.EnsureFullAsync(bank);
        Assert.Equal("pw-banca", Find(lv.Database, "Banca").Password);
    }

    [Fact]
    public async Task KeePassXC_passkeys_survive_an_import_onto_the_server()
    {
        var dir = Directory.CreateTempSubdirectory("pk-passkey-").FullName;
        try
        {
            var path = Path.Combine(dir, "keepassxc.kdbx");
            var key = new CompositeKey("kx");
            var src = VaultDatabase.Create("KeePassXC", key);
            // As KeePassXC writes them: P-256 and Ed25519 keys in PKCS#8 PEM.
            using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
            var p256 = new Passkey(WebAuthn.B64Url(new byte[32].Select((_, i) => (byte)i).ToArray()), ec.ExportPkcs8PrivateKeyPem() + "\n", "github.com", "anna-gh", "YW5uYQ");
            var gen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
            gen.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom()));
            var ed = gen.GenerateKeyPair();
            var info = Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(ed.Private);
            var edPem = "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(info.GetDerEncoded()) + "\n-----END PRIVATE KEY-----\n";
            var ed25519 = new Passkey(WebAuthn.B64Url(new byte[32].Select((_, i) => (byte)(i + 50)).ToArray()), edPem, "esempio.org", "anna-ed", "YW5uYQ");
            src.Root.AddEntry("GitHub (Passkey)", "anna-gh", "", "https://github.com").Edit(x => x.SetPasskey(p256));
            src.Root.AddEntry("Esempio (Passkey)", "anna-ed", "", "https://esempio.org").Edit(x => x.SetPasskey(ed25519));
            src.Save(path);

            var vault = await Open(await Account("anna@esempio.it"));
            Importer.Apply(vault.Database, KeePassArchive.Read(path, key));
            vault.Database.Save();
            var again = await Open(await Account("anna@esempio.it", register: false));
            Assert.Equal(p256.CredentialId, Find(again.Database, "GitHub (Passkey)").Passkey?.CredentialId);
            // A passkey Bitwarden cannot keep (Ed25519) is not lost: it stays in its fields.
            var kept = Find(again.Database, "Esempio (Passkey)").Passkey;
            Assert.Equal((ed25519.CredentialId, ed25519.RpId), (kept?.CredentialId, kept?.RpId));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Import_a_KeePass_archive_onto_the_server()
    {
        var dir = Directory.CreateTempSubdirectory("pk-import-").FullName;
        try
        {
            var path = Path.Combine(dir, "vecchio.kdbx");
            var key = new CompositeKey("vecchia password");
            var src = VaultDatabase.Create("Vecchio", key);
            var e = src.Root.AddGroup("Lavoro").AddEntry("Gestionale", "anna", "pw-1", "https://gest.it", "nota");
            e.Edit(ed => { ed.Set("PIN", "999", protect: true); ed.Favorite = true; });
            e.Edit(ed => ed.Password = "pw-2");
            src.Root.AddEntry("Nota segreta", notes: "solo testo");
            src.Save(path);

            var vault = await Open(await Account("anna@esempio.it"));
            var result = Importer.Apply(vault.Database, KeePassArchive.Read(path, new CompositeKey("vecchia password")));
            Assert.Equal((1, 1, 0), (result.Accounts, result.Notes, result.Skipped));
            vault.Database.Save();

            var again = await Open(await Account("anna@esempio.it", register: false));
            var g = Find(again.Database, "Gestionale");
            Assert.Equal(("Lavoro", "pw-2", "999"), (g.Group.Name, g.Password, g.CustomFields.Single(f => f.Name == "PIN").Value));
            Assert.True(g.IsFavorite);
            Assert.Contains(g.History, h => h.Password == "pw-1");
            Assert.Equal("solo testo", Find(again.Database, "Nota segreta").Notes);
            Assert.True(Find(again.Database, "Nota segreta").IsNote);
            Assert.Throws<InvalidKeyException>(() => KeePassArchive.Read(path, new CompositeKey("sbagliata")));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Changes_made_elsewhere_are_noticed()
    {
        var a = await Account("anna@esempio.it");
        var one = await Open(a);
        Assert.False(await one.ChangedOnServerAsync());
        var two = await Open(await Account("anna@esempio.it", register: false));
        two.Database.Root.AddEntry("Nuovo", "x", "y");
        two.Database.Save();
        Assert.True(await one.ChangedOnServerAsync());
        await one.LoadAsync();
        Assert.False(await one.ChangedOnServerAsync());
        Assert.Single(one.Database.Entries());
    }

    [Fact]
    public async Task Browser_links_stay_on_this_computer_sealed()
    {
        var vault = await Open(await Account("anna@esempio.it"));
        string? saved = null;
        vault.LocalBlobChanged = b => saved = b;
        vault.Database.SetCustomData("KPXC_BROWSER_Ufficio", "chiave-pubblica");
        vault.Database.Save();
        Assert.NotNull(saved);
        Assert.DoesNotContain("chiave", saved);
        Assert.Empty(_server.Db(x => x.Ciphers.ToList()));
        var again = new ServerVault(await Account("anna@esempio.it", register: false)) { LocalBlob = saved };
        await again.LoadAsync();
        Assert.Equal("chiave-pubblica", again.Database.CustomData["KPXC_BROWSER_Ufficio"]);
    }

    [Fact]
    public async Task The_browser_sees_the_same_archive_at_every_sign_in_and_synchronization()
    {
        var vault = await Open(await Account("anna@esempio.it"));
        var root = vault.Database.Root.Uuid;
        await vault.LoadAsync();
        Assert.Equal(root, vault.Database.Root.Uuid);
        var again = new ServerVault(await Account("anna@esempio.it", register: false));
        await again.LoadAsync();
        Assert.Equal(root, again.Database.Root.Uuid);
        // Another person has an archive of their own.
        var other = await Open(await Account("bruno@esempio.it"));
        Assert.NotEqual(root, other.Database.Root.Uuid);
    }

    [Fact]
    public void Addresses_are_https_except_this_computer()
    {
        Assert.Equal("https://vault.azienda.it/", ServerApi.Normalize("vault.azienda.it").ToString());
        Assert.Equal("http://localhost:8080/", ServerApi.Normalize("http://localhost:8080").ToString());
        Assert.Equal("https://pk.example.com:8443/", ServerApi.Normalize("pk.example.com:8443").ToString());
        Assert.Equal("https://pk.example.com:8443/", ServerApi.Normalize("https://pk.example.com:8443/").ToString());
        Assert.Throws<ArgumentException>(() => ServerApi.Normalize("http://vault.azienda.it"));
    }

    // ------------------------------------------------------------ problems found by the review of 09/12/2026

    [Fact]
    public async Task A_stale_fetch_never_empties_a_reserved_item()
    {
        var (owner, ov, org, member) = await Company();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca", "tt", "pw-banca", "https://banca.it", "nota");
        ov.Database.Save();
        var mv = await Open(member);
        var stale = Find(mv.Database, "Banca");
        await mv.LoadAsync();                  // the archive is read again meanwhile
        await mv.EnsureFullAsync(stale);       // the fetch for the old copy lands nowhere
        mv.Database.Root.AddEntry("Altro", "a", "b");
        mv.Database.Save();
        var check = await Open(owner);
        await check.EnsureFullAsync(Find(check.Database, "Banca"));
        Assert.Equal(("pw-banca", "nota"), (Find(check.Database, "Banca").Password, Find(check.Database, "Banca").Notes));
    }

    [Fact]
    public async Task Moving_into_and_out_of_a_reserved_collection_seals_with_the_right_key()
    {
        var (owner, ov, org, member) = await Company();
        var clienti = ov.Database.Groups().Single(g => g.Name == "Clienti");
        clienti.AddEntry("Gestionale", "admin", "pw-gest", "https://gest.it");
        ov.Database.Save();
        string Data() => _server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null)).Data;

        var e = Find(ov.Database, "Gestionale");
        e.MoveTo(ov.Database.Groups().Single(g => g.Name == "Banche"));
        e.Edit(ed => ed.Notes = "spostato e cambiato");
        ov.Database.Save();
        Assert.Equal("Gestionale", ItemKeys.Name(Data(), org.ReservedKey!));

        // Read again (the item is now listed without secrets), then moved back out.
        await ov.LoadAsync();
        Find(ov.Database, "Gestionale").MoveTo(ov.Database.Groups().Single(g => g.Name == "Clienti"));
        ov.Database.Save();
        Assert.Equal("Gestionale", ItemKeys.Name(Data(), org.Key!));
        var mv = await Open(member);
        Assert.Equal(("pw-gest", "spostato e cambiato"), (Find(mv.Database, "Gestionale").Password, Find(mv.Database, "Gestionale").Notes));
    }

    [Fact]
    public async Task An_item_in_two_collections_keeps_the_other_when_moved()
    {
        var (owner, ov, org, member) = await Company();
        var admin = new ServerAdmin(owner);
        var terza = await admin.CreateCollectionAsync(org, "Terza", reserved: false);
        await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Doppia", "x", "pw");
        ov.Database.Save();
        var clientiId = _server.Db(x => x.Collections.ToList()).Single(c => BwCrypto.DecryptString(c.Name, org.Key!) == "Clienti").Id;
        var id = _server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null).Id);
        await owner.Api.PutAsync($"api/ciphers/{id}/collections", new { collectionIds = new[] { clientiId, terza } });
        await ov.LoadAsync();
        var shownIn = Find(ov.Database, "Doppia").Group.Name;
        var other = shownIn == "Clienti" ? "Terza" : "Clienti";
        Find(ov.Database, "Doppia").MoveTo(ov.Database.Groups().Single(g => g.Name == "Banche"));
        ov.Database.Save();
        var cols = _server.Db(x => x.CollectionCiphers.Where(cc => cc.CipherId == id).Select(cc => cc.CollectionId).ToList());
        Assert.Equal(2, cols.Count);
        Assert.Contains(other == "Terza" ? terza : clientiId, cols);
    }

    [Fact]
    public async Task A_note_that_gets_a_password_becomes_an_account()
    {
        var vault = await Open(await Account("anna@esempio.it"));
        vault.Database.Root.AddEntry("Appunto", notes: "solo testo");
        vault.Database.Save();
        Find(vault.Database, "Appunto").Edit(ed => { ed.UserName = "anna"; ed.Password = "pw-nota"; ed.Url = "https://sito.it"; });
        vault.Database.Save();
        var again = await Open(await Account("anna@esempio.it", register: false));
        var e = Find(again.Database, "Appunto");
        Assert.Equal(("anna", "pw-nota", "https://sito.it", "solo testo"), (e.UserName, e.Password, e.Url, e.Notes));
    }

    [Fact]
    public async Task Passkeys_are_kept_where_Bitwarden_keeps_them()
    {
        var acc = await Account("anna@esempio.it");
        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var k = bw.UserKey!;

        // A passkey made by a Bitwarden app: the id a GUID, the key PKCS#8 in base64url.
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var guid = Guid.NewGuid();
        var created = await bw.Http.PostAsync("/api/ciphers", System.Net.Http.Json.JsonContent.Create(new
        {
            type = 1, name = BwCrypto.Encrypt("Banca", k),
            login = new
            {
                username = BwCrypto.Encrypt("anna", k),
                uris = new[] { new { uri = BwCrypto.Encrypt("https://banca.it", k) } },
                fido2Credentials = new[]
                {
                    new
                    {
                        credentialId = BwCrypto.Encrypt(guid.ToString(), k), keyType = BwCrypto.Encrypt("public-key", k),
                        keyAlgorithm = BwCrypto.Encrypt("ECDSA", k), keyCurve = BwCrypto.Encrypt("P-256", k),
                        keyValue = BwCrypto.Encrypt(WebAuthn.B64Url(ec.ExportPkcs8PrivateKey()), k), rpId = BwCrypto.Encrypt("banca.it", k),
                        rpName = BwCrypto.Encrypt("Banca", k), userHandle = BwCrypto.Encrypt("dXRlbnRl", k), userName = BwCrypto.Encrypt("anna", k),
                        userDisplayName = BwCrypto.Encrypt("Anna", k), counter = BwCrypto.Encrypt("7", k), discoverable = BwCrypto.Encrypt("true", k),
                        creationDate = "2026-11-01T10:00:00Z",
                    },
                },
            },
        }));
        Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        var vault = await Open(acc);
        var banca = Find(vault.Database, "Banca");
        var pk = Assert.IsType<Passkey>(banca.Passkey);
        Assert.Equal(WebAuthn.B64Url(guid.ToByteArray(bigEndian: true)), pk.CredentialId);
        Assert.Equal(("banca.it", "anna", "dXRlbnRl"), (pk.RpId, pk.UserName, pk.UserHandle));
        Assert.True(WebAuthn.CanSign(pk));
        Assert.Equal(7u, pk.Counter);

        // Changed here: the passkey stays as Bitwarden wrote it (same id, counter, date), no extra fields.
        banca.Edit(ed => ed.Notes = "con passkey");
        vault.Database.Save();
        var c = (await bw.Sync())["ciphers"]!.AsArray().Single(x => Client.Open(x!, x!["name"], k) == "Banca")!;
        var f = c["login"]!["fido2Credentials"]![0]!;
        Assert.Equal(guid.ToString(), Client.Open(c, f["credentialId"], k));
        Assert.Equal("7", Client.Open(c, f["counter"], k));
        Assert.Equal("Anna", Client.Open(c, f["userDisplayName"], k));
        Assert.Null(c["fields"]);

        // A sign-in made here counts one more, and the Bitwarden apps go on from there.
        banca.EditWithoutHistory(ed => ed.Set(Passkey.CounterField, "8", false));
        vault.Database.Save();
        c = (await bw.Sync())["ciphers"]!.AsArray().Single(x => Client.Open(x!, x!["name"], k) == "Banca")!;
        Assert.Equal("8", Client.Open(c, c["login"]!["fido2Credentials"]![0]!["counter"], k));
        Assert.Null(c["fields"]);

        // A passkey made by Passwordkept: written for the Bitwarden apps, read back the same.
        var reg = new WebAuthn.Registration("posta.it", "Posta", "anna@posta.it", "YW5uYQ", [], true, "{}", []);
        var (mine, _) = WebAuthn.Create(reg);
        var posta = vault.Database.Root.AddEntry("Posta (passkey)", "anna@posta.it", "", "https://posta.it");
        // KeePassDX's PRF secret has no place in Bitwarden's passkey: it travels as a hidden field.
        posta.Edit(ed => { ed.SetPasskey(mine); ed.Set("KPEX_PASSKEY_PRF", "cHJmLXNlZ3JldG8", true); });
        vault.Database.Save();
        c = (await bw.Sync())["ciphers"]!.AsArray().Single(x => Client.Open(x!, x!["name"], k) == "Posta (passkey)")!;
        f = c["login"]!["fido2Credentials"]![0]!;
        Assert.Equal("b64." + mine.CredentialId, Client.Open(c, f["credentialId"], k));
        Assert.Equal(("ECDSA", "P-256", "posta.it", "true", "0"), (Client.Open(c, f["keyAlgorithm"], k), Client.Open(c, f["keyCurve"], k),
            Client.Open(c, f["rpId"], k), Client.Open(c, f["discoverable"], k), Client.Open(c, f["counter"], k)));
        using (var check = System.Security.Cryptography.ECDsa.Create())
            check.ImportPkcs8PrivateKey(WebAuthn.TryDecode(Client.Open(c, f["keyValue"], k))!, out _);
        Assert.Equal("KPEX_PASSKEY_PRF", Client.Open(c, c["fields"]![0]!["name"], k));
        var again = await Open(await Account("anna@esempio.it", register: false));
        Assert.Equal(mine.CredentialId, Find(again.Database, "Posta (passkey)").Passkey?.CredentialId);
        Assert.Equal("cHJmLXNlZ3JldG8", Find(again.Database, "Posta (passkey)").Get("KPEX_PASSKEY_PRF"));

        // A post-quantum passkey: kept as Bitwarden keeps one (ML-DSA-65, no curve, PKCS#8 with the seed only), read back the same.
        var (pq, _) = WebAuthn.Create(new WebAuthn.Registration("quantum.it", "Quantum", "anna", "YW5uYQ", [], true, "{}", []) { Algorithm = -49 });
        var quantum = vault.Database.Root.AddEntry("Quantum (passkey)", "anna", "", "https://quantum.it");
        quantum.Edit(ed => ed.SetPasskey(pq));
        vault.Database.Save();
        c = (await bw.Sync())["ciphers"]!.AsArray().Single(x => Client.Open(x!, x!["name"], k) == "Quantum (passkey)")!;
        f = c["login"]!["fido2Credentials"]![0]!;
        Assert.Equal(("ML-DSA-65", ""), (Client.Open(c, f["keyAlgorithm"], k), Client.Open(c, f["keyCurve"], k)));
        Assert.Equal(54, WebAuthn.TryDecode(Client.Open(c, f["keyValue"], k))!.Length);
        Assert.Null(c["fields"]);
        var pqBack = Find((await Open(await Account("anna@esempio.it", register: false))).Database, "Quantum (passkey)").Passkey!;
        Assert.Equal(pq.CredentialId, pqBack.CredentialId);
        Assert.Equal("ML-DSA-65", WebAuthn.MlDsaForBitwarden(pqBack)!.Value.Name);

        // Removed here: gone on the server.
        posta.Edit(ed => ed.RemovePasskey());
        vault.Database.Save();
        c = (await bw.Sync())["ciphers"]!.AsArray().Single(x => Client.Open(x!, x!["name"], k) == "Posta (passkey)")!;
        Assert.Null(c["login"]!["fido2Credentials"]);
    }

    [Fact]
    public async Task KeePassXC_fields_that_Bitwarden_imported_are_a_passkey_and_never_vanish()
    {
        var acc = await Account("anna@esempio.it");
        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var k = bw.UserKey!;
        var (key, _) = WebAuthn.Create(new WebAuthn.Registration("banca.it", "Banca", "anna", "YQ", [], true, "{}", []));
        object F(string n, string v) => new { name = BwCrypto.Encrypt(n, k), value = BwCrypto.Encrypt(v, k), type = 1 };
        var fields = key.Fields().Select(f => F(f.Name, f.Value)).ToArray();
        // Bitwarden's KeePassXC import: the passkey as fields. Once alone, once next to a passkey of Bitwarden's.
        Assert.True((await bw.Http.PostAsync("/api/ciphers", System.Net.Http.Json.JsonContent.Create(new
        {
            type = 1, name = BwCrypto.Encrypt("Solo campi", k), login = new { username = BwCrypto.Encrypt("anna", k) }, fields,
        }))).IsSuccessStatusCode);
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        Assert.True((await bw.Http.PostAsync("/api/ciphers", System.Net.Http.Json.JsonContent.Create(new
        {
            type = 1, name = BwCrypto.Encrypt("Tutte e due", k),
            login = new
            {
                username = BwCrypto.Encrypt("anna", k),
                fido2Credentials = new[] { new
                {
                    credentialId = BwCrypto.Encrypt(Guid.NewGuid().ToString(), k), keyType = BwCrypto.Encrypt("public-key", k),
                    keyAlgorithm = BwCrypto.Encrypt("ECDSA", k), keyCurve = BwCrypto.Encrypt("P-256", k),
                    keyValue = BwCrypto.Encrypt(WebAuthn.B64Url(ec.ExportPkcs8PrivateKey()), k), rpId = BwCrypto.Encrypt("posta.it", k),
                    counter = BwCrypto.Encrypt("0", k), discoverable = BwCrypto.Encrypt("true", k), creationDate = "2026-11-01T10:00:00Z",
                } },
            },
            fields,
        }))).IsSuccessStatusCode);

        var vault = await Open(acc);
        Assert.Equal(key.CredentialId, Find(vault.Database, "Solo campi").Passkey?.CredentialId);
        var both = Find(vault.Database, "Tutte e due");
        Assert.Equal("posta.it", both.Passkey?.RpId);
        Assert.Contains(both.CustomFields, f => f.Name == "(2) " + Passkey.PrivateKeyField);
        // Saved again. The fields alone become Bitwarden's passkey (its apps can use it too);
        // next to a passkey of Bitwarden's they stay, under their own names.
        both.Edit(ed => ed.Notes = "x");
        Find(vault.Database, "Solo campi").Edit(ed => ed.Notes = "x");
        vault.Database.Save();
        var ciphers = (await bw.Sync())["ciphers"]!.AsArray();
        var alone = ciphers.Single(x => Client.Open(x!, x!["name"], k) == "Solo campi")!;
        Assert.Null(alone["fields"]);
        Assert.Equal("b64." + key.CredentialId, Client.Open(alone, alone["login"]!["fido2Credentials"]![0]!["credentialId"], k));
        var two = ciphers.Single(x => Client.Open(x!, x!["name"], k) == "Tutte e due")!;
        Assert.Equal(key.Fields().Select(f => f.Name), two["fields"]!.AsArray().Select(f => Client.Open(two, f!["name"], k)));
        Assert.Equal("posta.it", Client.Open(two, two["login"]!["fido2Credentials"]![0]!["rpId"], k));
    }

    [Fact]
    public async Task Cards_identities_and_SSH_keys_made_by_a_Bitwarden_app_are_changed_here_without_losing_anything()
    {
        var acc = await Account("anna@esempio.it");
        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var k = bw.UserKey!;
        string E(string v) => BwCrypto.Encrypt(v, k);
        var sshKey = SshKeys.Generate("anna@portatile");
        // As the iPhone app sends them: every part sealed, the empty ones null, the other parts of the item present.
        foreach (var body in new object[]
        {
            new
            {
                type = 3, name = E("Carta aziendale"), notes = E("Limite 2000"), favorite = false, reprompt = 0, login = (object?)null, secureNote = (object?)null,
                card = new { cardholderName = E("Mario Rossi"), brand = E("Visa"), number = E("4111111111111111"), expMonth = E("3"), expYear = E("2027"), code = E("123"),
                             newerPart = E("una parte che Passwordkept non conosce") },
                identity = (object?)null, sshKey = (object?)null,
                fields = new[] { new { name = E("card_number"), value = E("un campo, non il numero"), type = 0 }, new { name = E("PIN"), value = E("9999"), type = 1 } },
            },
            new
            {
                type = 4, name = E("Documenti Mario"), notes = (string?)null, favorite = true, reprompt = 0, login = (object?)null, secureNote = (object?)null, card = (object?)null,
                identity = new
                {
                    title = E("Dott."), firstName = E("Mario"), middleName = (string?)null, lastName = E("Rossi"), address1 = E("Via Roma 1"), address2 = (string?)null,
                    address3 = (string?)null, city = E("Treviso"), state = E("TV"), postalCode = E("31100"), country = E("IT"), company = E("Esempio Srl"),
                    email = E("mario@esempio.it"), phone = E("+39 0422 000000"), ssn = E("RSSMRA80A01H501U"), username = E("mrossi"),
                    passportNumber = E("YA0000000"), licenseNumber = E("TV0000000X"),
                },
                sshKey = (object?)null, fields = (object?)null,
            },
            new
            {
                type = 5, name = E("Server di prova"), notes = (string?)null, favorite = false, reprompt = 0, login = (object?)null, secureNote = (object?)null, card = (object?)null,
                identity = (object?)null, sshKey = new { privateKey = E(sshKey.PrivateKey), publicKey = E(sshKey.PublicKey), keyFingerprint = E(sshKey.Fingerprint) },
                fields = (object?)null,
            },
        })
        {
            var created = await bw.Http.PostAsync("/api/ciphers", System.Net.Http.Json.JsonContent.Create(body));
            Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        }

        var vault = await Open(acc);
        var card = Find(vault.Database, "Carta aziendale");
        Assert.Equal(ItemKind.Card, card.Kind);
        Assert.False(vault.Rights(card)!.OtherType);
        Assert.True(vault.Rights(card)!.CanEdit);
        Assert.Equal(("Mario Rossi", "4111111111111111", "3", "2027", "123"),
            (card.Part(ItemKind.Card, "cardholderName"), card.Part(ItemKind.Card, "number"), card.Part(ItemKind.Card, "expMonth"),
             card.Part(ItemKind.Card, "expYear"), card.Part(ItemKind.Card, "code")));
        Assert.Contains(card.ExtraFields, f => f is { Name: "(2) card_number", Value: "un campo, non il numero" });
        Assert.Contains(card.ExtraFields, f => f is { Name: "PIN", Value: "9999", Protected: true });
        var id = Find(vault.Database, "Documenti Mario");
        Assert.Equal(ItemKind.Identity, id.Kind);
        Assert.Equal("Treviso", id.Part(ItemKind.Identity, "city"));
        var ssh = Find(vault.Database, "Server di prova");
        Assert.Equal(ItemKind.SshKey, ssh.Kind);
        Assert.Equal(sshKey.PrivateKey, ssh.Part(ItemKind.SshKey, "privateKey"));

        // Changed here: one part each, one part emptied, a field added.
        card.Edit(ed => { ed.SetPart(ItemKind.Card, "code", "456"); ed.SetPart(ItemKind.Card, "brand", ""); ed.Set("Banca", "Banca Esempio", false); });
        id.Edit(ed => ed.SetPart(ItemKind.Identity, "city", "Venezia"));
        var newer = SshKeys.Generate();
        ssh.Edit(ed => { ed.SetPart(ItemKind.SshKey, "privateKey", newer.PrivateKey); ed.SetPart(ItemKind.SshKey, "publicKey", newer.PublicKey); ed.SetPart(ItemKind.SshKey, "keyFingerprint", newer.Fingerprint); });
        vault.Database.Save();
        // As a JSON value: three digits can turn up by chance inside the random base64 of the sealed values.
        Assert.DoesNotContain("\"456\"", string.Concat(_server.Db(db => db.Ciphers.Select(c => c.Data).ToList())));
        Assert.DoesNotContain("Venezia", string.Concat(_server.Db(db => db.Ciphers.Select(c => c.Data).ToList())));

        // The Bitwarden app reads every part, the changed ones changed, the unknown one still there.
        var sync = await bw.Sync();
        JsonNode Item(string name) => sync["ciphers"]!.AsArray().Single(c => Client.Open(c!, c!["name"], k) == name)!;
        JsonNode? current = null;
        string? O(JsonNode? n) => n is null ? null : Client.Open(current!, n, k);
        var c = current = Item("Carta aziendale");
        Assert.Equal(3, (int)c["type"]!);
        Assert.Equal(("Mario Rossi", "4111111111111111", "3", "2027", "456", (string?)null),
            (O(c["card"]!["cardholderName"]), O(c["card"]!["number"]), O(c["card"]!["expMonth"]), O(c["card"]!["expYear"]), O(c["card"]!["code"]), O(c["card"]!["brand"])));
        Assert.Equal("una parte che Passwordkept non conosce", O(c["card"]!["newerPart"]));
        Assert.Equal("Limite 2000", O(c["notes"]));
        Assert.Null(c["login"]);
        var fields = c["fields"]!.AsArray().Select(f => (O(f!["name"]), O(f["value"]), (int)f["type"]!)).ToList();
        Assert.Equal([("card_number", "un campo, non il numero", 0), ("PIN", "9999", 1), ("Banca", "Banca Esempio", 0)], fields);
        var i = current = Item("Documenti Mario");
        Assert.Equal(4, (int)i["type"]!);
        Assert.True((bool)i["favorite"]!);
        foreach (var (part, value) in new[] { ("title", "Dott."), ("firstName", "Mario"), ("lastName", "Rossi"), ("address1", "Via Roma 1"), ("city", "Venezia"),
                     ("state", "TV"), ("postalCode", "31100"), ("country", "IT"), ("company", "Esempio Srl"), ("email", "mario@esempio.it"),
                     ("phone", "+39 0422 000000"), ("ssn", "RSSMRA80A01H501U"), ("username", "mrossi"), ("passportNumber", "YA0000000"), ("licenseNumber", "TV0000000X") })
            Assert.Equal(value, O(i["identity"]![part]));
        Assert.Null(i["identity"]!["middleName"]);
        var s = current = Item("Server di prova");
        Assert.Equal(5, (int)s["type"]!);
        Assert.Equal((newer.PrivateKey, newer.PublicKey, newer.Fingerprint), (O(s["sshKey"]!["privateKey"]), O(s["sshKey"]!["publicKey"]), O(s["sshKey"]!["keyFingerprint"])));
    }

    [Fact]
    public async Task Cards_identities_and_SSH_keys_made_here_reach_the_Bitwarden_apps_as_their_own_kinds()
    {
        var acc = await Account("anna@esempio.it");
        var vault = await Open(acc);
        var db = vault.Database;
        var card = db.Root.AddEntry("Bancomat");
        card.Edit(ed => { ed.SetKind(ItemKind.Card); ed.SetPart(ItemKind.Card, "number", "5555555555554444"); ed.SetPart(ItemKind.Card, "code", "321"); });
        var id = db.Root.AddEntry("Io");
        id.Edit(ed => { ed.SetKind(ItemKind.Identity); ed.SetPart(ItemKind.Identity, "firstName", "Anna"); ed.SetPart(ItemKind.Identity, "email", "anna@esempio.it"); });
        var key = SshKeys.Generate();
        var ssh = db.Root.AddEntry("Chiave NAS");
        ssh.Edit(ed => { ed.SetKind(ItemKind.SshKey); ed.SetPart(ItemKind.SshKey, "privateKey", key.PrivateKey); ed.SetPart(ItemKind.SshKey, "publicKey", key.PublicKey); });
        var empty = db.Root.AddEntry("Carta da riempire");
        empty.Edit(ed => ed.SetKind(ItemKind.Card));
        db.Save();

        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var sync = await bw.Sync(); // also checks the fields the mobile apps cannot do without
        var k = bw.UserKey!;
        JsonNode Item(string name) => sync["ciphers"]!.AsArray().Single(c => Client.Open(c!, c!["name"], k) == name)!;
        Assert.Equal(3, (int)Item("Bancomat")["type"]!);
        Assert.Equal("5555555555554444", Client.Open(Item("Bancomat"), Item("Bancomat")["card"]!["number"], k));
        Assert.Null(Item("Bancomat")["card"]!["cardholderName"]);
        Assert.Null(Item("Bancomat")["login"]);
        Assert.Equal(4, (int)Item("Io")["type"]!);
        Assert.Equal("anna@esempio.it", Client.Open(Item("Io"), Item("Io")["identity"]!["email"], k));
        Assert.Equal(5, (int)Item("Chiave NAS")["type"]!);
        Assert.Equal(key.PublicKey, Client.Open(Item("Chiave NAS"), Item("Chiave NAS")["sshKey"]!["publicKey"], k));
        Assert.Equal(3, (int)Item("Carta da riempire")["type"]!);

        // Read again: the same kinds, also the empty one.
        var again = await Open(await Account("anna@esempio.it", register: false));
        Assert.Equal(ItemKind.Card, Find(again.Database, "Bancomat").Kind);
        Assert.Equal(ItemKind.Identity, Find(again.Database, "Io").Kind);
        Assert.Equal(ItemKind.SshKey, Find(again.Database, "Chiave NAS").Kind);
        Assert.Equal(ItemKind.Card, Find(again.Database, "Carta da riempire").Kind);
        Assert.Equal("321", Find(again.Database, "Bancomat").Part(ItemKind.Card, "code"));
    }

    [Fact]
    public async Task A_card_in_a_reserved_collection_comes_without_its_parts_until_opened()
    {
        var (owner, ov, org, member) = await Company();
        var banche = ov.Database.Groups().Single(g => g.Name == "Banche");
        var card = banche.AddEntry("Carta della banca");
        card.Edit(ed => { ed.SetKind(ItemKind.Card); ed.SetPart(ItemKind.Card, "number", "4111111111111111"); ed.SetPart(ItemKind.Card, "cardholderName", "TECH"); });
        ov.Database.Save();

        var mv = await Open(member);
        var listed = Find(mv.Database, "Carta della banca");
        Assert.Equal(ItemKind.Card, listed.Kind);             // a card already in the list
        Assert.Equal("", listed.Part(ItemKind.Card, "number")); // its parts are secrets: not yet
        Assert.True(mv.Rights(listed)!.NeedsFetch);
        await mv.EnsureFullAsync(listed);
        var opened = Find(mv.Database, "Carta della banca");
        Assert.Equal(("4111111111111111", "TECH"), (opened.Part(ItemKind.Card, "number"), opened.Part(ItemKind.Card, "cardholderName")));
    }

    [Fact]
    public async Task Fields_named_like_Passwordkept_ones_keep_their_name_on_the_server()
    {
        var acc = await Account("anna@esempio.it");
        var bw = new Client(_server.CreateClient(), "anna@esempio.it", Pw);
        await LoginBw(bw);
        var k = bw.UserKey!;
        var created = await bw.Http.PostAsync("/api/ciphers", System.Net.Http.Json.JsonContent.Create(new
        {
            type = 1, name = BwCrypto.Encrypt("Campi strani", k),
            login = new { username = BwCrypto.Encrypt("u", k), password = BwCrypto.Encrypt("p", k) },
            fields = new[]
            {
                new { name = BwCrypto.Encrypt("otp", k), value = BwCrypto.Encrypt("non è un codice", k), type = 0 },
                new { name = BwCrypto.Encrypt("KP2A_URL", k), value = BwCrypto.Encrypt("non è un sito", k), type = 0 },
                new { name = BwCrypto.Encrypt("PIN", k), value = BwCrypto.Encrypt("1", k), type = 1 },
                new { name = BwCrypto.Encrypt("PIN", k), value = BwCrypto.Encrypt("2", k), type = 1 },
            },
        }));
        Assert.True(created.IsSuccessStatusCode, await created.Content.ReadAsStringAsync());
        var vault = await Open(acc);
        Find(vault.Database, "Campi strani").Edit(ed => ed.Notes = "cambiata");
        vault.Database.Save();
        var c = (await bw.Sync())["ciphers"]![0]!;
        var names = c["fields"]!.AsArray().Select(f => Client.Open(c, f!["name"], k)).ToList();
        Assert.Equal(["otp", "KP2A_URL", "PIN", "PIN"], names);
        Assert.Null(c["login"]!["totp"]);
        Assert.Empty(c["login"]!["uris"]?.AsArray() ?? []);   // no site was made of the field
    }

    [Fact]
    public async Task Post_quantum_keys_of_a_member_cannot_be_replaced()
    {
        var (owner, ov, org, member) = await Company();
        var m = (await new ServerAdmin(owner).MembersAsync(org)).Single(x => x.Email == "marco@esempio.it");
        var (fakePub, _) = PqCrypto.NewKeyPair();
        var other = new OrgInfo { Key = SymmetricKey.New(), ReservedKey = SymmetricKey.New() };
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            owner.Api.PutAsync($"api/pk/organizations/{org.Id}/users/{m.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(other, fakePub) }));
        Assert.Contains("already", e.Message);
        Assert.NotNull(m.Fingerprint);
        Assert.Equal(member.MyFingerprint, m.Fingerprint);
    }

    [Fact]
    public async Task An_altered_post_quantum_key_does_not_lock_the_member_out()
    {
        var (owner, ov, org, member) = await Company();
        var (pub, _) = PqCrypto.NewKeyPair();
        _server.Db(db =>
        {
            var ou = db.OrgUsers.Single(o => o.Email == "marco@esempio.it");
            ou.PqKey = PqCrypto.Seal(new byte[128], pub);   // sealed for someone else
            return db.SaveChanges();
        });
        var again = await ServerAccount.SignInAsync("http://localhost", "marco@esempio.it", Pw, "d2", "Test", _server.Server.CreateHandler());
        var v = new ServerVault(again);
        await v.LoadAsync();   // opens, with what the RSA copy gives
        Assert.False(again.Orgs.Values.Single().HasPqKeys);
    }

    // ------------------------------------------------------------ second review, 09/12/2026

    private sealed class StatusHandler(System.Net.HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent("<html>Not here</html>") });
    }

    private sealed class HtmlHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("<html><body>Portale</body></html>", System.Text.Encoding.UTF8, "text/html") });
    }

    [Fact]
    public async Task A_web_site_instead_of_the_server_gives_an_answer_not_a_crash()
    {
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            ServerAccount.SignInAsync("https://sito.esempio.it", "anna@esempio.it", Pw, "d", "t", new HtmlHandler()));
        Assert.StartsWith("This address is not a Passwordkept server", e.Message);
        Assert.ThrowsAny<FormatException>(() => ServerApi.Normalize("https://vault azienda.it:abc"));
        var e405 = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            ServerAccount.SignInAsync("https://www.example.com", "anna@esempio.it", Pw, "d", "t", new StatusHandler(System.Net.HttpStatusCode.MethodNotAllowed)));
        Assert.StartsWith("This address is not a Passwordkept server", e405.Message);
        // Creating the account at a web site: the same message, not the bare status.
        var r405 = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            ServerAccount.RegisterAsync("https://www.example.com", "anna@esempio.it", Pw, null, "AAAA-BBBB-CCCC", new StatusHandler(System.Net.HttpStatusCode.MethodNotAllowed)));
        Assert.StartsWith("This address is not a Passwordkept server", r405.Message);
        var rHtml = await Assert.ThrowsAsync<ServerRefusedException>(() =>
            ServerAccount.RegisterAsync("https://sito.esempio.it", "anna@esempio.it", Pw, null, "AAAA-BBBB-CCCC", new HtmlHandler()));
        Assert.StartsWith("This address is not a Passwordkept server", rHtml.Message);
    }

    [Fact]
    public async Task Places_offered_are_the_ones_this_user_can_write_to()
    {
        var (owner, ov, org, member) = await Company();
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Condiviso", "x", "pw");
        ov.Database.Save();
        var mv = await Open(member);
        var db = mv.Database;
        var banche = db.Groups().Single(g => g.Name == "Banche");      // read-only for Marco
        var clienti = db.Groups().Single(g => g.Name == "Clienti");
        var orgGroup = db.Groups().Single(g => g.Name == "TECH.TEAM");
        var shared = Find(db, "Condiviso");
        Assert.False(mv.CanAddTo(banche));
        Assert.False(mv.CanPlace(null, banche));
        Assert.False(mv.CanPlace(null, orgGroup));
        Assert.True(mv.CanPlace(null, clienti));
        Assert.True(mv.CanPlace(null, db.Root));
        Assert.False(mv.CanPlace(shared, db.Root));                    // an item of the company stays in the company
        Assert.True(mv.CanPlace(shared, clienti));
        Assert.False(mv.CanCreateGroupIn(orgGroup));                   // only administrators make collections
        Assert.True(mv.CanCreateGroupIn(db.Root));
        Assert.True(ov.CanCreateGroupIn(ov.Database.Groups().Single(g => g.Name == "TECH.TEAM")));
    }

    /// <summary>Lets the requests through, or fails them as a server that is off.</summary>
    private sealed class Switch(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public bool Off { get; set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Off ? throw new HttpRequestException("Connection refused") : base.SendAsync(request, ct);
    }

    [Fact]
    public async Task A_shared_item_changed_with_the_server_off_reports_it_and_goes_later()
    {
        var (owner, ov, org, member) = await Company();
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Wiki ufficio", "w", "pw-1", notes: "prima");
        ov.Database.Save();
        var sw = new Switch(_server.Server.CreateHandler());
        var acc = await ServerAccount.SignInAsync("http://localhost", "titolare@esempio.it", Pw, "d-sw", "Test", sw);
        var v = await Open(acc);
        Find(v.Database, "Wiki ufficio").Edit(ed => ed.Notes = "dopo");
        sw.Off = true;
        var e = Assert.Throws<ServerSaveException>(() => v.Database.Save());
        Assert.False(e.Refused);
        sw.Off = false;
        v.Database.Save();
        var check = await Open(member);
        Assert.Equal("dopo", Find(check.Database, "Wiki ufficio").Notes);
    }

    // ------------------------------------------------------------ the two rules of the collections

    [Fact]
    public async Task Someone_outside_the_organization_knows_it_exists_and_sees_the_invitation_without_signing_in_again()
    {
        var (owner, ov, org, member) = await Company();
        // An account from before 1.2.2, when the console invitation did not put people in the organization.
        var luca = await Account("luca@esempio.it");
        _server.Db(db => { db.OrgUsers.RemoveRange(db.OrgUsers.Where(o => o.Email == "luca@esempio.it")); return db.SaveChanges(); });
        var lv = await Open(luca);
        Assert.True(luca.OrganizationExists);
        Assert.Empty(luca.Orgs);
        // One organization per server: a second one is refused.
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(luca).CreateOrganizationAsync("Altra", "Prima"));
        // Invited from the Company page: his Passwordkept sees it at its next look, without signing in again.
        await new ServerAdmin(owner).InviteAsync(org, ["luca@esempio.it"], 2, []);
        Assert.True(await lv.ChangedOnServerAsync());
        await lv.LoadAsync();
        Assert.Equal(1, luca.Orgs.Values.Single().Status);
    }

    [Fact]
    public async Task A_member_reads_the_new_rules_at_the_next_look_and_the_log_names_them()
    {
        var (owner, ov, org, member) = await Company();
        var mv = await Open(member);
        Assert.False(member.Orgs.Values.Single().CanCreateCollections);
        await new ServerAdmin(owner).SetCollectionRulesAsync(org, onlyAdminsCreate: false, adminsSeeAll: true);
        Assert.True(await mv.ChangedOnServerAsync());
        await mv.LoadAsync();
        Assert.True(member.Orgs.Values.Single().CanCreateCollections);
        var ev = _server.Db(db => db.Events.Single(e => e.Type == Vault.Server.Services.EventTypes.OrganizationUpdated && e.Detail!.StartsWith("nuove raccolte")));
        Assert.Equal("nuove raccolte: tutti i membri · gli amministratori vedono tutte le raccolte: sì", ev.Detail);
        Assert.Equal("ha cambiato le regole delle raccolte", Vault.Server.Services.EventTypes.Describe(ev.Type));
    }

    [Fact]
    public async Task KeePass_icons_expiry_and_auto_type_stay_in_a_local_archive()
    {
        var dir = Directory.CreateTempSubdirectory("pk-kpx-").FullName;
        try
        {
            var path = Path.Combine(dir, "sorgente.kdbx");
            var key = new CompositeKey("k");
            var src = VaultDatabase.Create("Sorgente", key);
            var e = src.Root.AddEntry("Conto online", "anna", "pw", "https://banca.it");
            var expiry = new DateTime(2027, 12, 31, 23, 0, 0, DateTimeKind.Utc);
            e.Edit(ed => ed.SetExpiry(expiry));
            var iconUuid = Convert.ToBase64String(Guid.NewGuid().ToByteArray());
            var png = Convert.ToBase64String([0x89, 0x50, 0x4E, 0x47, 1, 2, 3]);
            var x = e.Element;
            x.Element("IconID")!.Value = "62";
            x.Element("IconID")!.AddAfterSelf(new System.Xml.Linq.XElement("CustomIconUUID", iconUuid));
            x.Element("AutoType")!.ReplaceWith(new System.Xml.Linq.XElement("AutoType",
                new System.Xml.Linq.XElement("Enabled", "True"), new System.Xml.Linq.XElement("DataTransferObfuscation", 0),
                new System.Xml.Linq.XElement("DefaultSequence", "{USERNAME}{TAB}{PASSWORD}{ENTER}"),
                new System.Xml.Linq.XElement("Association", new System.Xml.Linq.XElement("Window", "Banca*"), new System.Xml.Linq.XElement("KeystrokeSequence", ""))));
            var meta = src.File.Xml.Root!.Element("Meta")!;
            meta.Element("CustomIcons")!.Add(new System.Xml.Linq.XElement("Icon", new System.Xml.Linq.XElement("UUID", iconUuid), new System.Xml.Linq.XElement("Data", png)));
            src.Save(path);

            var target = Path.Combine(dir, "mio.kdbx");
            var db = VaultDatabase.Create("Mio", key);
            Importer.Apply(db, KeePassArchive.Read(path, key));
            db.Save(target);
            var back = VaultDatabase.Open(target, key);
            var c = back.Entries().Single(y => y.Title == "Conto online");
            Assert.True(c.Expires);
            Assert.Equal(expiry, c.ExpiryTime.ToUniversalTime());
            Assert.Equal("62", c.Element.Element("IconID")!.Value);
            Assert.Equal(iconUuid, c.Element.Element("CustomIconUUID")!.Value);
            Assert.Equal(png, back.File.Xml.Root!.Element("Meta")!.Element("CustomIcons")!.Elements("Icon").Single().Element("Data")!.Value);
            Assert.Equal("{USERNAME}{TAB}{PASSWORD}{ENTER}", c.Element.Element("AutoType")!.Element("DefaultSequence")!.Value);
            Assert.Equal("Banca*", c.Element.Element("AutoType")!.Element("Association")!.Element("Window")!.Value);

            // Onto the server: nothing of this is sent (no place for it), the account arrives.
            var vault = await Open(await Account("anna@esempio.it"));
            Importer.Apply(vault.Database, KeePassArchive.Read(path, key), withAttachments: false);
            vault.Database.Save();
            Assert.Equal("Conto online", Find((await Open(await Account("anna@esempio.it", register: false))).Database, "Conto online").Title);
        }
        finally { Directory.Delete(dir, true); }
    }


    [Fact]
    public async Task With_the_rules_off_anyone_makes_collections_and_admins_see_only_theirs()
    {
        var (owner, ov, org, member) = await Company();
        var admin = new ServerAdmin(owner);
        // Federico is an administrator too.
        await admin.InviteAsync(org, ["federico@esempio.it"], 1, []);
        var federico = await Account("federico@esempio.it");
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(m => m.Email == "federico@esempio.it"));
        // Only an owner changes the rules.
        var fedOrg = (await Open(federico)).Account.Orgs.Values.Single();
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(federico).SetCollectionRulesAsync(fedOrg, false, false));
        await admin.SetCollectionRulesAsync(org, onlyAdminsCreate: false, adminsSeeAll: false);

        // Marco (a user) makes his own collection from the sidebar and puts an account in it.
        var mv = await Open(member);
        var morg = member.Orgs.Values.Single();
        Assert.True(morg.CanCreateCollections);
        var orgGroup = mv.Database.Groups().Single(g => g.Name == "TECH.TEAM");
        Assert.True(mv.CanCreateGroupIn(orgGroup));
        orgGroup.AddGroup("Marco e Anna").AddEntry("Fornitore", "m", "pw-fornitore");
        mv.Database.Save();
        var cols = await new ServerAdmin(member).CollectionsAsync(morg);
        var mine = cols.Single(c => c.Name == "Marco e Anna");
        Assert.True(mine.Manage);

        // The owner, an administrator, does not see it: she was not added. Her own collections she still sees and manages.
        await ov.LoadAsync();
        Assert.DoesNotContain(ov.Database.Entries(), e => e.Title == "Fornitore");
        Assert.Contains(ov.Database.Groups(), g => g.Name == "Clienti");
        Assert.All(await admin.CollectionsAsync(owner.Orgs.Values.Single()), c => Assert.True(c.Manage));
        // Marco adds her; now she sees it.
        var people = await new ServerAdmin(member).PeopleAsync(morg);
        var anna = people.Single(p => p.Email == "titolare@esempio.it");
        var me = people.Single(p => p.Email == "marco@esempio.it");
        await new ServerAdmin(member).SetCollectionPeopleAsync(morg, mine.Id,
            [(me.Id, new CollectionAccess(mine.Id, false, false, true)), (anna.Id, new CollectionAccess(mine.Id, false, false, false))]);
        await ov.LoadAsync();
        Assert.Equal("pw-fornitore", Find(ov.Database, "Fornitore").Password);
        // Federico, administrator, still does not.
        var fv = await Open(federico);
        Assert.DoesNotContain(fv.Database.Entries(), e => e.Title == "Fornitore");

        // The owner changes Marco's rights on her collections: his own collection stays his.
        var marcoRow = (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it");
        await admin.UpdateMemberAsync(org, marcoRow, 2, []);
        cols = await new ServerAdmin(member).CollectionsAsync(morg);
        Assert.Contains(cols, c => c.Name == "Marco e Anna" && c.Manage);

        // Back on: only administrators make collections.
        await admin.SetCollectionRulesAsync(org, true, true);
        await mv.LoadAsync();
        Assert.False(mv.CanCreateGroupIn(mv.Database.Groups().Single(g => g.Name == "TECH.TEAM")));
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(member).CreateCollectionAsync(member.Orgs.Values.Single(), "Altra", false));
    }

    // ------------------------------------------------------------ third review, 09/12/2026

    [Fact]
    public async Task With_admins_not_seeing_all_an_admin_cannot_grant_himself_everything()
    {
        var (owner, ov, org, member) = await Company();
        var admin = new ServerAdmin(owner);
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Segreto", "s", "pw-segreto");
        ov.Database.Save();
        await admin.InviteAsync(org, ["federico@esempio.it"], 1, []);
        var federico = await Account("federico@esempio.it");
        await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(m => m.Email == "federico@esempio.it"));
        await admin.SetCollectionRulesAsync(org, true, adminsSeeAll: false);
        var fv = await Open(federico);
        var fedOrg = federico.Orgs.Values.Single();
        var me = (await new ServerAdmin(federico).MembersAsync(fedOrg)).Single(m => m.Email == "federico@esempio.it");
        await federico.Api.PutAsync($"api/organizations/{org.Id}/users/{me.Id}", new { type = 1, accessAll = true });
        await fv.LoadAsync();
        Assert.DoesNotContain(fv.Database.Entries(), e => e.Title == "Segreto");
        // The log shows him only what he reaches.
        var events = await federico.Api.GetAsync($"api/organizations/{org.Id}/events");
        var secretId = _server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null).Id).ToString();
        Assert.DoesNotContain(events!["data"]!.AsArray(), e => e!["cipherId"]?.ToString() == secretId);
    }

    [Fact]
    public async Task Moving_an_item_keeps_the_collections_the_mover_does_not_reach()
    {
        var (owner, ov, org, member) = await Company();
        var admin = new ServerAdmin(owner);
        var terza = await admin.CreateCollectionAsync(org, "Terza", reserved: false);
        await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Doppia", "x", "pw");
        ov.Database.Save();
        var id = _server.Db(x => x.Ciphers.Single(c => c.OrganizationId != null).Id);
        var clientiId = _server.Db(x => x.Collections.ToList()).Single(c => BwCrypto.DecryptString(c.Name, org.Key!) == "Clienti").Id;
        await owner.Api.PutAsync($"api/ciphers/{id}/collections", new { collectionIds = new[] { clientiId, terza } });
        // Marco reaches Clienti only (Banche read-only): "moving" it to Clienti alone leaves Terza in place.
        await member.Api.PutAsync($"api/ciphers/{id}/collections", new { collectionIds = new[] { clientiId } }).ContinueWith(_ => { });
        var cols = _server.Db(x => x.CollectionCiphers.Where(cc => cc.CipherId == id).Select(cc => cc.CollectionId).ToList());
        Assert.Contains(terza, cols);
        // And never into a collection where he may only read.
        var banche = _server.Db(x => x.Collections.ToList()).Single(c => BwCrypto.DecryptString(c.Name, org.Key!) == "Banche").Id;
        await Assert.ThrowsAsync<ServerRefusedException>(() => member.Api.PutAsync($"api/ciphers/{id}/collections", new { collectionIds = new[] { banche } }));
    }

    [Fact]
    public async Task The_list_of_members_is_not_for_everybody()
    {
        var (owner, ov, org, member) = await Company();
        await Assert.ThrowsAsync<ServerRefusedException>(() => new ServerAdmin(member).PeopleAsync(member.Orgs.Values.Single()));
        await new ServerAdmin(owner).SetCollectionRulesAsync(org, onlyAdminsCreate: false, adminsSeeAll: true);
        await Open(member);
        Assert.NotEmpty(await new ServerAdmin(member).PeopleAsync(member.Orgs.Values.Single()));
    }

    [Fact]
    public async Task Two_changes_of_the_same_item_the_second_is_refused_not_lost()
    {
        var (owner, ov, org, member) = await Company();
        ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Wiki ufficio", "w", "pw-1");
        ov.Database.Save();
        var mv = await Open(member);
        await ov.LoadAsync();
        Find(mv.Database, "Wiki ufficio").Edit(ed => ed.Password = "pw-marco");
        Find(ov.Database, "Wiki ufficio").Edit(ed => ed.Notes = "nota di anna");
        mv.Database.Save();                                  // Marco's goes first
        var e = Assert.Throws<ServerSaveException>(() => ov.Database.Save());
        Assert.True(e.Refused);
        Assert.Equal(["Wiki ufficio"], e.Conflicts);
    }

    [Fact]
    public async Task Restored_and_changed_in_one_save_is_not_a_conflict_with_oneself()
    {
        var vault = await Open(await Account("anna@esempio.it"));
        vault.Database.Root.AddEntry("Posta", "a", "pw-1");
        vault.Database.Save();
        Find(vault.Database, "Posta").Delete();
        vault.Database.Save();
        var e = Find(vault.Database, "Posta");
        e.MoveTo(vault.Database.Root);
        e.Edit(ed => ed.Password = "pw-2");
        vault.Database.Save();
        e.Delete();
        e.MoveTo(vault.Database.Root);
        e.Edit(ed => ed.Password = "pw-3");
        vault.Database.Save();
        var again = await Open(await Account("anna@esempio.it", register: false));
        Assert.Equal("pw-3", Find(again.Database, "Posta").Password);
    }

    public sealed class WithoutBitwardenApps : IDisposable
    {
        private readonly ServerFixture _server = new(bitwardenApps: false);
        public void Dispose() => _server.Dispose();

        [Fact]
        public async Task Only_Passwordkept_signs_in_and_no_key_goes_through_RSA()
        {
            async Task<ServerAccount> Acc(string email)
            {
                await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
                return await ServerAccount.SignInAsync("http://localhost", email, Pw, "d-" + email, "Test", _server.Server.CreateHandler());
            }
            var owner = await Acc("titolare@esempio.it");
            Assert.False(owner.BitwardenApps);
            var admin = new ServerAdmin(owner);
            await admin.CreateOrganizationAsync("TECH.TEAM", "Clienti");
            var ov = new ServerVault(owner);
            await ov.LoadAsync();
            var org = owner.Orgs.Values.Single();
            await admin.InviteAsync(org, ["marco@esempio.it"], 2, (await admin.CollectionsAsync(org)).Select(c => new CollectionAccess(c.Id, false, false)));
            var marco = await Acc("marco@esempio.it");
            await admin.ConfirmAsync(org, (await admin.MembersAsync(org)).Single(m => m.Email == "marco@esempio.it"));
            Assert.All(_server.Db(db => db.OrgUsers.ToList()), m => Assert.Null(m.Key));
            Assert.All(_server.Db(db => db.OrgUsers.ToList()), m => Assert.StartsWith("pq1.", m.PqKey));

            ov.Database.Groups().Single(g => g.Name == "Clienti").AddEntry("Gestionale", "a", "pw");
            ov.Database.Save();
            var mv = new ServerVault(marco);
            await mv.LoadAsync();
            Assert.Equal("pw", mv.Database.Entries().Single().Password);

            // A Bitwarden app cannot sign in at all.
            var mk = BwCrypto.MasterKey(Pw, "marco@esempio.it", ServerAccount.NewAccountKdf);
            var res = await _server.CreateClient().PostAsync("/identity/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password", ["username"] = "marco@esempio.it", ["password"] = BwCrypto.MasterPasswordHash(mk, Pw),
                ["scope"] = "api offline_access", ["client_id"] = "browser", ["deviceType"] = "2", ["deviceIdentifier"] = "x", ["deviceName"] = "x",
            }));
            Assert.False(res.IsSuccessStatusCode);
            Assert.Contains("Passwordkept only", await res.Content.ReadAsStringAsync());
        }
    }
}
