// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.IO.Pipes;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Browser;
using Vault.Core.Security;
using Xunit;

namespace Vault.Tests;

/// <summary>The KeePassXC-Browser protocol, its encryption, the site matching and the pipe to the running program.</summary>
public sealed partial class BrowserTests
{
    // Made with libsodium 1.0 (crypto_scalarmult_base, crypto_box_beforenm, crypto_box_easy, sodium_increment).
    private static readonly byte[] AliceSecret = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] BobSecret = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
    private static readonly byte[] VectorNonce = Enumerable.Range(200, 24).Select(i => (byte)i).ToArray();
    private const string AlicePublic = "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=";
    private const string BobPublic = "VxR2nRFr92Q2rnS8eT0sMK0ZA8WaxSc4BcfiaYtBDDY=";
    private const string Shared = "ctqLu/WgdgzqKh0fLF8Z1U8pL456HdKSt6hqVnzqvGk=";
    private const string Message = "eyJhY3Rpb24iOiJnZXQtZGF0YWJhc2VoYXNoIiwibiI6IsOoIn17ImFjdGlvbiI6ImdldC1kYXRhYmFzZWhhc2giLCJuIjoiw6gifXsiYWN0aW9uIjoiZ2V0LWRhdGFiYXNlaGFzaCIsIm4iOiLDqCJ9";
    private const string Boxed = "47k2OLAeLM+Mkyd4S7F0JL2YUzaa0HS8EYMARIZ6UHcTiMbIxkGzlQ/W0+/hQ90SEuAMVMZKj/P/0+Ra9hc+b2WSaBB8tcRj2PZUddQphEjROSnvNlJIAclAErTJnXhQjEDbNmAFfoDzpLVwMXE3hpDp+SnDtEui9XRFMvFTSEGbUw==";

    [Fact]
    public void Box_matches_libsodium()
    {
        Assert.Equal(AlicePublic, Convert.ToBase64String(NaclBox.PublicKeyOf(AliceSecret)));
        Assert.Equal(BobPublic, Convert.ToBase64String(NaclBox.PublicKeyOf(BobSecret)));
        Assert.Equal(Shared, Convert.ToBase64String(NaclBox.SharedKey(Convert.FromBase64String(BobPublic), AliceSecret)));
        var boxed = NaclBox.Seal(Convert.FromBase64String(Message), VectorNonce, Convert.FromBase64String(BobPublic), AliceSecret);
        Assert.Equal(Boxed, Convert.ToBase64String(boxed));
        Assert.Equal(Message, Convert.ToBase64String(NaclBox.Open(boxed, VectorNonce, Convert.FromBase64String(AlicePublic), BobSecret)!));
    }

    [Fact]
    public void A_changed_box_does_not_open()
    {
        var boxed = Convert.FromBase64String(Boxed);
        boxed[^1] ^= 1;
        Assert.Null(NaclBox.Open(boxed, VectorNonce, Convert.FromBase64String(AlicePublic), BobSecret));
        Assert.Null(NaclBox.Open(Convert.FromBase64String(Boxed), NaclBox.Increment(VectorNonce), Convert.FromBase64String(AlicePublic), BobSecret));
    }

    [Fact]
    public void Nonce_increments_as_libsodium()
    {
        var n = new byte[24]; n[0] = n[1] = n[2] = 0xFF;
        Assert.Equal("AAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAA", Convert.ToBase64String(NaclBox.Increment(n)));
    }

    [Theory]
    [InlineData("https://banca.it", "https://www.banca.it/login", true)]
    [InlineData("banca.it", "https://login.banca.it/", true)]
    [InlineData("https://www.banca.it/x", "https://banca.it", true)]
    [InlineData("https://banca.it", "https://banca.it.example.com/", false)]
    [InlineData("https://banca.it", "https://finta-banca.it/", false)]
    [InlineData("https://login.banca.it", "https://banca.it/", false)]
    [InlineData("", "https://banca.it/", false)]
    [InlineData("https://banca.it", "file:///C:/banca.it", false)]
    public void Accounts_are_offered_only_to_their_site(string entry, string page, bool expected) =>
        Assert.Equal(expected, SiteMatch.Matches(entry, page));

    // ------------------------------------------------------------ the extension's side, as it talks

    private sealed class FakeVault : IBrowserVault
    {
        public bool IsUnlocked { get; set; } = true;
        public string RootUuidHex { get; set; } = "0123456789abcdef0123456789abcdef";
        public Dictionary<string, string> Links { get; } = [];
        public bool Approve { get; set; } = true;
        public List<(string Url, string User, string Password, string? Uuid)> Saved { get; } = [];
        public bool LockedByBrowser;
        public string? LinkKey(string id) => Links.GetValueOrDefault(id);
        public Task<string?> LinkAsync(string idKey)
        {
            if (!Approve) return Task.FromResult<string?>(null);
            Links["Edge"] = idKey;
            return Task.FromResult<string?>("Edge");
        }
        public List<KeyValuePair<string, string>> PageFields { get; } = [];
        public bool? Skip { get; set; }
        public bool? LastHttpAuth;
        public (string Url, string? Group)? SavedIn;
        public BrowserGroup? Groups() => new("Root", "00", [new("Banca e fisco", "11", [])]);
        public Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid, string? groupUuid)
        {
            SavedIn = (url, groupUuid);
            return SaveLoginAsync(url, userName, password, uuid);
        }
        public Task<IReadOnlyList<BrowserLogin>> LoginsAsync(string url, string submitUrl, bool httpAuth = false) =>
            Task.FromResult<IReadOnlyList<BrowserLogin>>(new[] { new BrowserLogin("aa", "Banca", "thomas", "Segreta-1", "Banca e fisco", false) { Otp = Otp, PageFields = PageFields, SkipAutoSubmit = Skip } }
                .Where(_ => SiteMatch.Matches("https://banca.it", url)).ToList());
        public Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid) { Saved.Add((url, userName, password, uuid)); return Task.FromResult(true); }
        public string? Otp { get; set; }
        public Task<string?> OtpAsync(string uuid) => Task.FromResult(uuid == "aa" ? Otp : null);
        public string GeneratePassword() => "generata";
        public void Lock() => LockedByBrowser = true;
        public int ShownForUnlock;
        public void ShowForUnlock() => ShownForUnlock++;
        public List<Passkey> Passkeys { get; } = [];
        public Task<bool> HasPasskeyAsync(string rpId, IReadOnlyList<string> ids) => Task.FromResult(Passkeys.Any(k => k.RpId == rpId && ids.Contains(k.CredentialId)));
        public Task<(Passkey? Key, int Error)> ChoosePasskeyAsync(string rpId, IReadOnlyList<string> allowed)
        {
            var found = Passkeys.Where(k => k.RpId == rpId && (allowed.Count == 0 || allowed.Contains(k.CredentialId))).ToList();
            if (found.Count == 0) return Task.FromResult<(Passkey?, int)>((null, WebAuthn.NoLogins));
            return Task.FromResult<(Passkey?, int)>(Approve ? (found[0], 0) : (null, WebAuthn.Canceled));
        }
        public Task<bool> SavePasskeyAsync(string origin, string rpName, Passkey key)
        {
            if (Approve) Passkeys.Add(key);
            return Task.FromResult(Approve);
        }
    }

    private sealed class Extension(KeePassXcProtocol host, string clientId = "Y2xpZW50aWQtMTIzNDU2Nzg5MDEy")
    {
        public readonly (byte[] Pub, byte[] Sec) Keys = NaclBox.NewKeyPair();
        public readonly (byte[] Pub, byte[] Sec) IdKeys = NaclBox.NewKeyPair();
        private byte[]? _hostKey;
        private string ClientId => clientId;
        public KeePassXcProtocol Host => host;

        public async Task<JsonObject> ChangeKeysAsync()
        {
            var nonce = Random24();
            var answer = Parse(await host.HandleAsync(new JsonObject
            {
                ["action"] = "change-public-keys", ["publicKey"] = Convert.ToBase64String(Keys.Pub),
                ["nonce"] = Convert.ToBase64String(nonce), ["clientID"] = ClientId,
            }.ToJsonString()));
            Assert.Equal(Convert.ToBase64String(NaclBox.Increment(nonce)), (string?)answer["nonce"]);
            _hostKey = Convert.FromBase64String((string)answer["publicKey"]!);
            return answer;
        }

        /// <summary>Sends an encrypted message; the decrypted answer, or the plain error.</summary>
        public async Task<JsonObject> SendAsync(JsonObject message, Func<string, string>? tamper = null, bool triggerUnlock = false)
        {
            var action = (string)message["action"]!;
            var nonce = Random24();
            var boxed = Convert.ToBase64String(NaclBox.Seal(Encoding.UTF8.GetBytes(message.ToJsonString()), nonce, _hostKey!, Keys.Sec));
            if (tamper is not null) boxed = tamper(boxed);
            var request = new JsonObject
            {
                ["action"] = action, ["message"] = boxed, ["nonce"] = Convert.ToBase64String(nonce), ["clientID"] = ClientId,
            };
            if (triggerUnlock) request["triggerUnlock"] = "true";
            var answer = Parse(await host.HandleAsync(request.ToJsonString()));
            if (answer["message"] is null) return answer;
            var replyNonce = Convert.FromBase64String((string)answer["nonce"]!);
            Assert.Equal(NaclBox.Increment(nonce), replyNonce);
            var plain = NaclBox.Open(Convert.FromBase64String((string)answer["message"]!), replyNonce, _hostKey!, Keys.Sec);
            Assert.NotNull(plain);
            return Parse(Encoding.UTF8.GetString(plain));
        }

        /// <summary>The request as sent, encrypted with <paramref name="nonce"/>: to send again, or to change on the way.</summary>
        public string Sealed(JsonObject message, byte[] nonce) => new JsonObject
        {
            ["action"] = (string)message["action"]!, ["clientID"] = ClientId, ["nonce"] = Convert.ToBase64String(nonce),
            ["message"] = Convert.ToBase64String(NaclBox.Seal(Encoding.UTF8.GetBytes(message.ToJsonString()), nonce, _hostKey!, Keys.Sec)),
        }.ToJsonString();

        /// <summary>Any text sealed for the program, as the extension seals its messages.</summary>
        public byte[] SealRaw(string plain, byte[] nonce) => NaclBox.Seal(Encoding.UTF8.GetBytes(plain), nonce, _hostKey!, Keys.Sec);

        /// <summary>An encrypted answer opened, or null when the answer is a plain error.</summary>
        public JsonObject? Open(string? answer)
        {
            var a = Parse(answer);
            if (a["message"] is null) return null;
            var plain = NaclBox.Open(Convert.FromBase64String((string)a["message"]!), Convert.FromBase64String((string)a["nonce"]!), _hostKey!, Keys.Sec);
            return Parse(Encoding.UTF8.GetString(plain!));
        }

        private static byte[] Random24() => System.Security.Cryptography.RandomNumberGenerator.GetBytes(24);
        private static JsonObject Parse(string? json) => (JsonObject)JsonNode.Parse(json!)!;
    }

    private static async Task<(FakeVault, Extension, string Id)> LinkedAsync()
    {
        var vault = new FakeVault();
        var ext = new Extension(new KeePassXcProtocol(vault));
        await ext.ChangeKeysAsync();
        var answer = await ext.SendAsync(new JsonObject
        {
            ["action"] = "associate", ["key"] = Convert.ToBase64String(ext.Keys.Pub),
            ["idKey"] = Convert.ToBase64String(ext.IdKeys.Pub),
        });
        Assert.Equal("true", (string?)answer["success"]);
        return (vault, ext, (string)answer["id"]!);
    }

    [Fact]
    public async Task The_extension_links_and_gets_the_logins_of_the_site()
    {
        var (vault, ext, id) = await LinkedAsync();
        Assert.Equal("Edge", id);
        Assert.Equal(Convert.ToBase64String(ext.IdKeys.Pub), vault.Links["Edge"]);

        var hash = await ext.SendAsync(new JsonObject { ["action"] = "get-databasehash" });
        Assert.Equal(64, ((string)hash["hash"]!).Length);

        var test = await ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        Assert.Equal("true", (string?)test["success"]);

        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var logins = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://www.banca.it/accesso", ["keys"] = keys });
        Assert.Equal(1, (int)logins["count"]!);
        var entry = (JsonObject)((JsonArray)logins["entries"]!)[0]!;
        Assert.Equal(("thomas", "Segreta-1", "Banca"), ((string)entry["login"]!, (string)entry["password"]!, (string)entry["name"]!));

        var other = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it.example.com/", ["keys"] = keys.DeepClone() });
        Assert.Equal("15", (string?)other["errorCode"]);
    }

    [Fact]
    public async Task The_two_step_code_goes_with_the_login_and_again_on_request()
    {
        var (vault, ext, id) = await LinkedAsync();
        vault.Otp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        var expected = () => Totp.Parse(vault.Otp)!.Code(DateTimeOffset.UtcNow);
        var fresh = await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" });
        Assert.Equal("15", (string?)fresh["errorCode"]); // not before the account was given to a page
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var logins = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys });
        var entry = (JsonObject)((JsonArray)logins["entries"]!)[0]!;
        Assert.Equal(expected(), (string?)entry["totp"]);
        Assert.DoesNotContain(vault.Otp, logins.ToJsonString());
        fresh = await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" });
        Assert.Equal(expected(), (string?)fresh["totp"]);
        var other = await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "bb" });
        Assert.Equal("15", (string?)other["errorCode"]);
        // The extension proves its link again while the page stays open (a check, new keys after its background restarted):
        // the account given to the page keeps its code.
        Assert.Equal("true", (string?)(await TestAssociateAsync(ext, id))["success"]);
        Assert.Equal(expected(), (string?)(await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" }))["totp"]);
        await ext.ChangeKeysAsync();
        Assert.Equal("true", (string?)(await TestAssociateAsync(ext, id))["success"]);
        Assert.Equal(expected(), (string?)(await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" }))["totp"]);
        // Locked or another archive opened: proved again, nothing given before counts.
        ext.Host.ArchiveChanged();
        Assert.Equal("true", (string?)(await TestAssociateAsync(ext, id))["success"]);
        Assert.Equal("15", (string?)(await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" }))["errorCode"]);
        await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys.DeepClone() });
        // Removed meanwhile: no code from the old secret.
        vault.Otp = null;
        var gone = await ext.SendAsync(new JsonObject { ["action"] = "get-totp", ["uuid"] = "aa" });
        Assert.Equal("15", (string?)gone["errorCode"]);
    }

    /// <summary>
    /// What KeePassXC gives the extension beyond user name and password: the page's other boxes ("KPH:"), the archive's
    /// "do not submit by itself", the folders to save into, and a login saved into the folder chosen in the browser.
    /// </summary>
    [Fact]
    public async Task Page_fields_auto_submit_and_folders_as_KeePassXC_gives_them()
    {
        var (vault, ext, id) = await LinkedAsync();
        vault.PageFields.Add(KeyValuePair.Create("KPH: pin", "40312"));
        vault.Skip = true;
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var logins = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys });
        var entry = (JsonObject)((JsonArray)logins["entries"]!)[0]!;
        Assert.Equal("40312", (string?)entry["stringFields"]![0]!["KPH: pin"]);
        Assert.Equal("true", (string?)entry["skipAutoSubmit"]);

        var groups = await ext.SendAsync(new JsonObject { ["action"] = "get-database-groups", ["keys"] = keys.DeepClone() });
        var root = groups["groups"]!["groups"]![0]!;
        Assert.Equal(("Root", "Banca e fisco", "11"), ((string)root["name"]!, (string)root["children"]![0]!["name"]!, (string)root["children"]![0]!["uuid"]!));

        var group = new string('1', 32);
        await ext.SendAsync(new JsonObject { ["action"] = "set-login", ["url"] = "https://banca.it/", ["login"] = "u", ["password"] = "p", ["id"] = id, ["groupUuid"] = group });
        Assert.Equal(("https://banca.it/", group), vault.SavedIn);
        await ext.SendAsync(new JsonObject { ["action"] = "set-login", ["url"] = "https://banca.it/", ["login"] = "u", ["password"] = "p", ["id"] = id, ["groupUuid"] = "non-un-id" });
        Assert.Equal(("https://banca.it/", (string?)null), vault.SavedIn);
    }

    /// <summary>KeePassXC's options kept in the archive and its references between entries, read as KeePassXC reads them.</summary>
    [Fact]
    public void KeePassXC_browser_options_and_references_in_the_archive()
    {
        var db = Vault.Core.Model.VaultDatabase.Create("t", new Vault.Core.Kdbx.CompositeKey("k"), Vault.Core.Kdbx.Kdf.NewArgon2id(iterations: 2, memory: 1 << 20));
        var folder = db.Root.AddGroup("Lavoro");
        var main = db.Root.AddEntry("Principale", "anna", "Segreta-1", "https://intranet.it");
        var clone = folder.AddEntry("Copia", "", "", "https://posta.intranet.it");
        var hex = Convert.ToHexString(Convert.FromBase64String(main.Uuid));
        clone.Edit(e => { e.UserName = $"{{REF:U@I:{hex}}}"; e.Password = $"{{REF:P@I:{hex}}}"; e.Set("KPH: codice", "7", false); });
        Assert.Equal(("anna", "Segreta-1"), (BrowserOptions.Resolve(db, clone.UserName), BrowserOptions.Resolve(db, clone.Password)));
        Assert.Equal("{REF:P@I:00000000000000000000000000000000}", BrowserOptions.Resolve(db, "{REF:P@I:00000000000000000000000000000000}"));
        Assert.Equal("7", Assert.Single(BrowserOptions.PageFields(clone)).Value);

        void Data(System.Xml.Linq.XElement el, string key, string value) =>
            (el.Element("CustomData") ?? new System.Xml.Linq.XElement("CustomData").Also(c => el.Add(c)))
                .Add(new System.Xml.Linq.XElement("Item", new System.Xml.Linq.XElement("Key", key), new System.Xml.Linq.XElement("Value", value)));
        Assert.False(BrowserOptions.IsOn(clone, BrowserOptions.HideEntry));
        Data(clone.Element, BrowserOptions.HideEntry, "true");
        Assert.True(BrowserOptions.IsOn(clone, BrowserOptions.HideEntry));
        // The folder decides when it says something.
        Data(folder.Element, BrowserOptions.HideEntry, "false");
        Assert.False(BrowserOptions.IsOn(clone, BrowserOptions.HideEntry));
        Assert.Null(BrowserOptions.SkipsAutoSubmit(main));
        Data(main.Element, BrowserOptions.SkipAutoSubmit, "true");
        Assert.True(BrowserOptions.SkipsAutoSubmit(main));
    }

    [Fact]
    public async Task Nothing_is_given_before_linking_or_with_a_wrong_key()
    {
        var vault = new FakeVault();
        var ext = new Extension(new KeePassXcProtocol(vault));
        await ext.ChangeKeysAsync();
        var logins = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/" });
        Assert.Equal("8", (string?)logins["errorCode"]);
        vault.Links["Edge"] = "chiave-vera";
        var test = await ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = "Edge", ["key"] = "chiave-falsa" });
        Assert.Equal("8", (string?)test["errorCode"]);
    }

    [Fact]
    public async Task A_refused_link_gives_nothing()
    {
        var vault = new FakeVault { Approve = false };
        var ext = new Extension(new KeePassXcProtocol(vault));
        await ext.ChangeKeysAsync();
        var answer = await ext.SendAsync(new JsonObject { ["action"] = "associate", ["key"] = "x", ["idKey"] = "y" });
        Assert.Equal("8", (string?)answer["errorCode"]); // the key is not this session's
        Assert.Empty(vault.Links);
    }

    [Fact]
    public async Task Locked_archive_and_changed_messages_are_refused()
    {
        var (vault, ext, id) = await LinkedAsync();
        var tampered = await ext.SendAsync(new JsonObject { ["action"] = "get-databasehash" }, b => b[..^4] + (b[^4] == 'A' ? "B" : "A") + b[^3..]);
        Assert.Equal("4", (string?)tampered["errorCode"]);
        vault.IsUnlocked = false;
        var locked = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/" });
        Assert.Equal("1", (string?)locked["errorCode"]);
        Assert.Equal(0, vault.ShownForUnlock);
    }

    [Fact]
    public async Task Reopen_database_shows_the_window_to_unlock()
    {
        var (vault, ext, _) = await LinkedAsync();
        vault.IsUnlocked = false;
        var answer = await ext.SendAsync(new JsonObject { ["action"] = "get-databasehash" }, triggerUnlock: true);
        Assert.Equal("1", (string?)answer["errorCode"]);
        Assert.Equal(1, vault.ShownForUnlock);
    }

    [Fact]
    public async Task Saving_generating_and_locking_from_the_browser()
    {
        var (vault, ext, id) = await LinkedAsync();
        var saved = await ext.SendAsync(new JsonObject { ["action"] = "set-login", ["id"] = id, ["url"] = "https://nuovo.it/", ["login"] = "io", ["password"] = "pw" });
        Assert.Equal("true", (string?)saved["success"]);
        Assert.Equal(("https://nuovo.it/", "io", "pw", (string?)null), vault.Saved.Single());
        Assert.Equal("generata", (string?)(await ext.SendAsync(new JsonObject { ["action"] = "generate-password" }))["password"]);
        await ext.SendAsync(new JsonObject { ["action"] = "lock-database" });
        Assert.True(vault.LockedByBrowser);
    }

    // ------------------------------------------------------------ the link belongs to one archive

    private static JsonArray KeysOf(Extension ext, string id) => new(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });

    private static async Task<string?> LoginsErrorAsync(Extension ext, JsonArray? keys)
    {
        var m = new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/" };
        if (keys is not null) m["keys"] = keys;
        return (string?)(await ext.SendAsync(m))["errorCode"];
    }

    private static Task<JsonObject> TestAssociateAsync(Extension ext, string id) =>
        ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });

    [Fact]
    public async Task A_lock_or_another_archive_ends_the_link_until_it_is_proved_again()
    {
        var (vault, ext, id) = await LinkedAsync();
        Assert.Null(await LoginsErrorAsync(ext, KeysOf(ext, id)));

        ext.Host.ArchiveChanged(); // locked, or another archive opened
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));
        Assert.Equal("true", (string?)(await TestAssociateAsync(ext, id))["success"]);
        Assert.Null(await LoginsErrorAsync(ext, KeysOf(ext, id)));

        // Another archive open, even with the same link saved in it: proved again first.
        vault.RootUuidHex = "fedcba9876543210fedcba9876543210";
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));
        await TestAssociateAsync(ext, id);
        Assert.Null(await LoginsErrorAsync(ext, KeysOf(ext, id)));

        // The link removed from the archive (settings): nothing more, also without a lock.
        var saved = vault.Links[id];
        vault.Links.Clear();
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));
        vault.Links[id] = saved;
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));

        // A message while locked: the session forgets the link.
        await TestAssociateAsync(ext, id);
        vault.IsUnlocked = false;
        await ext.SendAsync(new JsonObject { ["action"] = "get-databasehash" });
        vault.IsUnlocked = true;
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));
    }

    [Fact]
    public async Task A_failed_test_ends_the_link_and_the_keys_must_be_the_links()
    {
        var (vault, ext, id) = await LinkedAsync();
        Assert.Equal("8", await LoginsErrorAsync(ext, null));
        Assert.Equal("8", await LoginsErrorAsync(ext, new JsonArray()));
        vault.Links["Altro"] = "chiave-altra";
        Assert.Equal("8", await LoginsErrorAsync(ext, new JsonArray(new JsonObject { ["id"] = "Altro", ["key"] = "chiave-altra" })));
        Assert.Null(await LoginsErrorAsync(ext, KeysOf(ext, id)));

        var bad = await ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = id, ["key"] = "chiave-falsa" });
        Assert.Equal("8", (string?)bad["errorCode"]);
        Assert.Equal("8", await LoginsErrorAsync(ext, KeysOf(ext, id)));
    }

    [Fact]
    public async Task Saving_and_locking_need_the_link()
    {
        var vault = new FakeVault();
        var ext = new Extension(new KeePassXcProtocol(vault));
        await ext.ChangeKeysAsync();
        Assert.Equal("8", (string?)(await ext.SendAsync(new JsonObject { ["action"] = "lock-database" }))["errorCode"]);
        Assert.False(vault.LockedByBrowser);

        var (vault2, ext2, id) = await LinkedAsync();
        var noId = await ext2.SendAsync(new JsonObject { ["action"] = "set-login", ["url"] = "https://banca.it/", ["login"] = "io", ["password"] = "pw" });
        Assert.Equal("8", (string?)noId["errorCode"]);
        var otherId = await ext2.SendAsync(new JsonObject { ["action"] = "set-login", ["id"] = "Altro", ["url"] = "https://banca.it/", ["login"] = "io", ["password"] = "pw" });
        Assert.Equal("8", (string?)otherId["errorCode"]);
        var emptyKeys = await ext2.SendAsync(new JsonObject { ["action"] = "set-login", ["id"] = id, ["keys"] = new JsonArray(), ["url"] = "https://banca.it/", ["login"] = "io", ["password"] = "pw" });
        Assert.Equal("8", (string?)emptyKeys["errorCode"]);
        var badUuid = await ext2.SendAsync(new JsonObject { ["action"] = "set-login", ["id"] = id, ["url"] = "https://banca.it/", ["login"] = "io", ["password"] = "pw", ["uuid"] = "zz" + new string('0', 30) });
        Assert.Equal("12", (string?)badUuid["errorCode"]);
        Assert.Empty(vault2.Saved);
        Assert.Equal("8", (string?)(await ext2.SendAsync(new JsonObject { ["action"] = "get-database-groups", ["keys"] = new JsonArray() }))["errorCode"]);
    }

    [Fact]
    public async Task Sessions_are_capped_and_the_oldest_is_dropped()
    {
        var protocol = new KeePassXcProtocol(new FakeVault());
        var first = new Extension(protocol, "primo");
        await first.ChangeKeysAsync();
        for (var i = 0; i < KeePassXcProtocol.MaxSessions + 10; i++)
            await new Extension(protocol, "client-" + i).ChangeKeysAsync();
        Assert.Equal(KeePassXcProtocol.MaxSessions, protocol.SessionCount);
        // The first browser has to exchange its keys again.
        Assert.Equal("3", (string?)(await first.SendAsync(new JsonObject { ["action"] = "get-databasehash" }))["errorCode"]);
    }

    [Fact]
    public void A_page_changes_only_its_own_items_and_never_the_companys()
    {
        Assert.Equal(LoginUpdateRefusal.None, LoginUpdate.Check(["https://banca.it"], "https://www.banca.it/login", false, true));
        Assert.Equal(LoginUpdateRefusal.OtherSite, LoginUpdate.Check(["https://banca.it"], "https://finta-banca.it/", false, true));
        Assert.Equal(LoginUpdateRefusal.OtherSite, LoginUpdate.Check([""], "https://banca.it/", false, true));
        Assert.Equal(LoginUpdateRefusal.Company, LoginUpdate.Check(["https://banca.it"], "https://banca.it/", true, true));
        Assert.Equal(LoginUpdateRefusal.NoRights, LoginUpdate.Check(["https://banca.it"], "https://banca.it/", false, false));
        Assert.Null(LoginUpdate.ArchiveId("zz" + new string('0', 30)));
        Assert.Null(LoginUpdate.ArchiveId("abc"));
        Assert.Equal(Convert.ToBase64String(new byte[16]), LoginUpdate.ArchiveId(new string('0', 32)));
    }

    [Theory]
    [InlineData("https://banca.it", "http://banca.it/", false)]
    [InlineData("http://banca.it", "https://banca.it/", true)]
    [InlineData("http://banca.it", "http://banca.it/", true)]
    [InlineData("banca.it", "http://banca.it/", false)]
    [InlineData("banca.it", "https://banca.it/", true)]
    [InlineData("10.0.0.1", "http://10.0.0.1/", true)]
    [InlineData("8.8.8.8", "http://8.8.8.8/", false)]
    [InlineData("[2001:db8::1]", "http://[2001:db8::1]/", false)]
    [InlineData("[fd00::1]", "http://[fd00::1]/", true)]
    [InlineData("172.32.0.1", "http://172.32.0.1/", false)]
    [InlineData("172.31.0.1", "http://172.31.0.1/", true)]
    [InlineData("miosito.box", "http://miosito.box/", false)]
    [InlineData("router.home.arpa", "http://router.home.arpa/", true)]
    [InlineData("8.8.8.8", "https://8.8.8.8:1234/", false)]
    [InlineData("fritz.box", "http://fritz.box/", true)]
    [InlineData("nas.lan:5000", "http://nas.lan:5000/", true)]
    [InlineData("10.0.0.1", "http://10.0.0.1:8080/", true)]
    [InlineData("nas", "http://nas:5000/", true)]
    [InlineData("stampante.local", "http://stampante.local/", true)]
    [InlineData("https://10.0.0.1", "http://10.0.0.1/", false)]
    [InlineData("https://nas.example.com:5001", "https://nas.example.com:5001/", true)]
    [InlineData("https://nas.example.com:5001", "https://nas.example.com/", false)]
    [InlineData("https://nas.example.com:5001", "https://nas.example.com:8443/", false)]
    [InlineData("https://banca.it:443", "https://banca.it/", true)]
    [InlineData("https://banca.it", "https://banca.it:8443/", false)]
    [InlineData("https://github.io", "https://mario.github.io/", false)]
    [InlineData("https://github.io", "https://github.io/", true)]
    [InlineData("https://sharepoint.com", "https://azienda.sharepoint.com/", false)]
    [InlineData("https://azienda.sharepoint.com", "https://azienda.sharepoint.com/sites/x", true)]
    [InlineData("https://co.uk", "https://bbc.co.uk/", false)]
    [InlineData("https://gestionale.esempio.it", "https://cliente.gestionale.esempio.it/", true)]
    public void Scheme_port_and_shared_names_are_respected(string entry, string page, bool expected) =>
        Assert.Equal(expected, SiteMatch.Matches(entry, page));

    [Fact]
    public void The_pipe_is_private_to_the_user_and_the_session()
    {
        var win1 = Bridge.PipeNameFor("Thomas", 1, windows: true, linux: false, null, @"C:\Users\thomas");
        var win2 = Bridge.PipeNameFor("thomas", 2, windows: true, linux: false, null, @"C:\Users\thomas");
        Assert.NotEqual(win1, win2);
        Assert.EndsWith("-1", win1);
        var plain = win1[..^2];
        Assert.Equal(plain, win2[..^2]);
        Assert.Equal("/run/user/1000/" + plain, Bridge.PipeNameFor("thomas", 0, false, true, "/run/user/1000", "/home/thomas"));
        Assert.Equal("/home/thomas/.passwordkept/" + plain, Bridge.PipeNameFor("thomas", 0, false, true, null, "/home/thomas"));
        Assert.Equal("/home/thomas/.passwordkept/" + plain, Bridge.PipeNameFor("thomas", 0, false, true, "", "/home/thomas"));
        Assert.Equal(plain, Bridge.PipeNameFor("thomas", 0, false, false, null, "/Users/thomas"));
    }

    [Fact]
    public async Task A_socket_given_as_a_path_gets_a_folder_only_the_user_opens()
    {
        if (OperatingSystem.IsWindows()) return;
        // Short: a socket path has room for about 100 characters.
        var folder = Path.Combine("/tmp", "pk" + Guid.NewGuid().ToString("N")[..8], "run");
        var pipeName = Path.Combine(folder, "s");
        try
        {
            using var server = new BridgeServer(line => Task.FromResult<string?>("{\"echo\":" + line + "}"), pipeName);
            server.Start();
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(folder));
            await Task.Delay(300);
            var toHost = new MemoryStream();
            NativeMessaging.Write(toHost, Encoding.UTF8.GetBytes("{\"action\":\"uno\"}"));
            toHost.Position = 0;
            var fromHost = new MemoryStream();
            await Task.Run(() => NativeHost.Run(new SlowStream(toHost, holdOpenMs: 800), fromHost, pipeName));
            fromHost.Position = 0;
            var answer = NativeMessaging.Read(fromHost);
            Assert.NotNull(answer);
            Assert.Equal("{\"echo\":{\"action\":\"uno\"}}", Encoding.UTF8.GetString(answer));
        }
        finally { try { Directory.Delete(Path.GetDirectoryName(folder)!, true); } catch (IOException) { } }
    }

    [Fact]
    public async Task Native_host_passes_messages_and_signals_through_the_pipe()
    {
        var pipeName = "pk-test-" + Guid.NewGuid().ToString("N")[..12];
        using var server = new BridgeServer(line => Task.FromResult<string?>("{\"echo\":" + line + "}"), pipeName);
        server.Start();

        // The browser's side: framed messages in, framed answers out.
        var toHost = new MemoryStream();
        NativeMessaging.Write(toHost, Encoding.UTF8.GetBytes("{\"action\":\"uno\"}"));
        NativeMessaging.Write(toHost, Encoding.UTF8.GetBytes("{\"action\":\"due\"}"));
        toHost.Position = 0;
        var input = new SlowStream(toHost, holdOpenMs: 1500);
        var fromHost = new MemoryStream();
        var host = Task.Run(() => NativeHost.Run(input, fromHost, pipeName));
        await Task.Delay(700);
        await server.BroadcastAsync("{\"action\":\"database-locked\"}");
        await host;

        fromHost.Position = 0;
        var answers = new List<string>();
        while (NativeMessaging.Read(fromHost) is { } m) answers.Add(Encoding.UTF8.GetString(m));
        Assert.Contains("{\"echo\":{\"action\":\"uno\"}}", answers);
        Assert.Contains("{\"echo\":{\"action\":\"due\"}}", answers);
        Assert.Contains("{\"action\":\"database-locked\"}", answers);
    }

    [Fact]
    public async Task After_turning_the_link_off_and_on_every_browser_reaches_the_new_one()
    {
        var pipeName = "pk-test-" + Guid.NewGuid().ToString("N")[..12];
        var old = new BridgeServer(_ => Task.FromResult<string?>("{\"from\":\"old\"}"), pipeName);
        old.Start();
        await Task.Delay(300);
        old.Dispose();
        using var server = new BridgeServer(_ => Task.FromResult<string?>("{\"from\":\"new\"}"), pipeName);
        server.Start();
        await Task.Delay(300);

        for (var i = 0; i < 5; i++)
        {
            var toHost = new MemoryStream();
            NativeMessaging.Write(toHost, Encoding.UTF8.GetBytes("{\"action\":\"change-public-keys\"}"));
            toHost.Position = 0;
            var fromHost = new MemoryStream();
            await Task.Run(() => NativeHost.Run(new SlowStream(toHost, holdOpenMs: 500), fromHost, pipeName));
            fromHost.Position = 0;
            var answer = NativeMessaging.Read(fromHost);
            Assert.NotNull(answer);
            Assert.Equal("{\"from\":\"new\"}", Encoding.UTF8.GetString(answer));
        }
    }

    [Fact]
    public void Native_host_without_the_program_running_stays_quiet()
    {
        var toHost = new MemoryStream();
        NativeMessaging.Write(toHost, Encoding.UTF8.GetBytes("{\"action\":\"change-public-keys\"}"));
        toHost.Position = 0;
        var fromHost = new MemoryStream();
        Assert.Equal(0, NativeHost.Run(toHost, fromHost, "pk-nobody-" + Guid.NewGuid().ToString("N")[..8]));
        Assert.Equal(0, fromHost.Length);
    }

    /// <summary>Standard input that stays open a while after the last message, as the browser keeps it.</summary>
    private sealed class SlowStream(Stream inner, int holdOpenMs) : Stream
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = inner.Read(buffer, offset, count);
            if (n == 0) Thread.Sleep(holdOpenMs);
            return n;
        }
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
        public override long Length => inner.Length; public override long Position { get => inner.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // ------------------------------------------------------------ passkeys, checked as a site checks them

    private static string Challenge() => WebAuthn.B64Url(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    private static JsonObject CreateOptions(string challenge, string? rpId = "banca.it", JsonArray? algs = null, JsonArray? exclude = null) => new()
    {
        ["challenge"] = challenge,
        ["rp"] = new JsonObject { ["id"] = rpId, ["name"] = "Banca" },
        ["user"] = new JsonObject { ["id"] = WebAuthn.B64Url("utente-42"u8.ToArray()), ["name"] = "thomas@banca.it", ["displayName"] = "Thomas" },
        ["pubKeyCredParams"] = algs ?? new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -8 }, new JsonObject { ["type"] = "public-key", ["alg"] = -7 }),
        ["authenticatorSelection"] = new JsonObject { ["residentKey"] = "required", ["userVerification"] = "preferred" },
        ["excludeCredentials"] = exclude ?? [],
        ["extensions"] = new JsonObject { ["credProps"] = true },
    };

    private static async Task<JsonObject> PasskeyAsync(Extension ext, string id, string action, JsonObject publicKey, string origin)
    {
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var answer = await ext.SendAsync(new JsonObject { ["action"] = action, ["publicKey"] = publicKey.DeepClone(), ["origin"] = origin, ["keys"] = keys });
        Assert.Equal("true", (string?)answer["success"]);
        return (JsonObject)answer["response"]!;
    }

    [Fact]
    public async Task A_passkey_is_made_and_signs_in_as_a_site_checks_it()
    {
        var (vault, ext, id) = await LinkedAsync();
        var challenge = Challenge();
        var made = await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(challenge), "https://login.banca.it");
        Assert.Null(made["errorCode"]);
        var response = (JsonObject)made["response"]!;
        Assert.Equal(-7, (int)response["publicKeyAlgorithm"]!);
        Assert.True((bool)response["clientExtensionResults"]!["credProps"]!["rk"]!);

        // What the site reads: the client data with its own challenge and origin.
        var clientData = JsonNode.Parse(WebAuthn.TryDecode((string)response["clientDataJSON"]!))!;
        Assert.Equal(("webauthn.create", challenge, "https://login.banca.it"), ((string)clientData["type"]!, (string)clientData["challenge"]!, (string)clientData["origin"]!));

        // The authenticator data inside the attestation: site hash, flags, AAGUID, credential id, the public key.
        var attestation = WebAuthn.TryDecode((string)response["attestationObject"]!)!;
        var authData = WebAuthn.TryDecode((string)response["authenticatorData"]!)!;
        Assert.Equal(System.Security.Cryptography.SHA256.HashData("banca.it"u8.ToArray()), authData[..32]);
        Assert.Equal(0x5D, authData[32]); // UP, UV, BE, BS, AT
        Assert.Equal(WebAuthn.Aaguid, authData[37..53]);
        var credentialId = authData[55..(55 + (authData[53] << 8 | authData[54]))];
        Assert.Equal((string)made["id"]!, WebAuthn.B64Url(credentialId));
        Assert.True(attestation.AsSpan().IndexOf(authData) > 0);
        Assert.True(attestation.AsSpan(0, 20).IndexOf("none"u8) > 0);

        var key = Assert.Single(vault.Passkeys);
        Assert.Equal(("banca.it", "thomas@banca.it", WebAuthn.B64Url("utente-42"u8.ToArray())), (key.RpId, key.UserName, key.UserHandle));
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", key.PrivateKeyPem);

        // Signing in: the signature checks with the public key the site kept.
        using var pub = System.Security.Cryptography.ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(WebAuthn.TryDecode((string)response["publicKey"]!), out _);
        var challenge2 = Challenge();
        var get = new JsonObject
        {
            ["challenge"] = challenge2, ["rpId"] = "banca.it", ["userVerification"] = "preferred",
            ["allowCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = (string)made["id"]! }),
        };
        var signed = await PasskeyAsync(ext, id, "passkeys-get", get, "https://www.banca.it");
        var r = (JsonObject)signed["response"]!;
        var ad = WebAuthn.TryDecode((string)r["authenticatorData"]!)!;
        var cd = WebAuthn.TryDecode((string)r["clientDataJSON"]!)!;
        Assert.Equal(("webauthn.get", challenge2), ((string)JsonNode.Parse(cd)!["type"]!, (string)JsonNode.Parse(cd)!["challenge"]!));
        Assert.Equal(0x1D, ad[32]); // UP, UV, BE, BS
        Assert.True(pub.VerifyData(ad.Concat(System.Security.Cryptography.SHA256.HashData(cd)).ToArray(),
            WebAuthn.TryDecode((string)r["signature"]!)!, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence));
        Assert.Equal(key.UserHandle, (string)r["userHandle"]!);
        Assert.Equal((string)made["id"]!, (string)signed["id"]!);

        // Without a list of passkeys (sign-in with no user name): the site's one is offered.
        get.Remove("allowCredentials");
        get["challenge"] = Challenge();
        Assert.NotNull((await PasskeyAsync(ext, id, "passkeys-get", get, "https://banca.it"))["response"]);
    }

    [Fact]
    public async Task Passkeys_are_refused_to_other_sites_and_plain_pages()
    {
        var (vault, ext, id) = await LinkedAsync();
        // Another site's name, a bare suffix, plain http, no ES256 among the algorithms.
        Assert.Equal(28, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), "altra-banca.it"), "https://banca.it"))["errorCode"]!);
        Assert.Equal(28, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), "it"), "https://banca.it"))["errorCode"]!);
        Assert.Equal(28, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), "co.uk"), "https://banca.co.uk"))["errorCode"]!);
        Assert.Equal(25, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge()), "http://banca.it"))["errorCode"]!);
        var rsaOnly = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -257 });
        Assert.Equal(29, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), algs: rsaOnly), "https://banca.it"))["errorCode"]!);
        Assert.Equal(32, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions("corta"), "https://banca.it"))["errorCode"]!);
        Assert.Empty(vault.Passkeys);

        // One made; the page asks for no second one of the same; another site gets none; refused by the person.
        var made = await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge()), "https://banca.it");
        var exclude = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = (string)made["id"]! });
        Assert.Equal(21, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), exclude: exclude), "https://banca.it"))["errorCode"]!);
        var get = new JsonObject { ["challenge"] = Challenge(), ["rpId"] = "finta-banca.it" };
        Assert.Equal(15, (int)(await PasskeyAsync(ext, id, "passkeys-get", get, "https://finta-banca.it"))["errorCode"]!);
        vault.Approve = false;
        var mine = new JsonObject { ["challenge"] = Challenge(), ["rpId"] = "banca.it" };
        Assert.Equal(22, (int)(await PasskeyAsync(ext, id, "passkeys-get", mine, "https://banca.it"))["errorCode"]!);
        Assert.Equal(22, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), "banca.it"), "https://banca.it"))["errorCode"]!);
        Assert.Single(vault.Passkeys);
    }

    /// <summary>
    /// A site that accepts post-quantum signatures gets an ML-DSA passkey (the first level it names): its public key
    /// as COSE "AKP", the private key as Bitwarden and KeePassDX keep it (PKCS#8 with the seed only), a signature the
    /// site can check.
    /// </summary>
    [Theory]
    [InlineData(-48, "ML-DSA-44", 1312)]
    [InlineData(-49, "ML-DSA-65", 1952)]
    [InlineData(-50, "ML-DSA-87", 2592)]
    public async Task A_post_quantum_passkey_is_made_and_signs_in(int alg, string name, int publicLength)
    {
        var (vault, ext, id) = await LinkedAsync();
        var algs = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -7 }, new JsonObject { ["type"] = "public-key", ["alg"] = alg },
            new JsonObject { ["type"] = "public-key", ["alg"] = alg == -48 ? -49 : -48 });
        var made = await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), algs: algs), "https://banca.it");
        Assert.Null(made["errorCode"]);
        var response = (JsonObject)made["response"]!;
        Assert.Equal(alg, (int)response["publicKeyAlgorithm"]!);
        var authData = WebAuthn.TryDecode((string)response["authenticatorData"]!)!;
        var cose = authData[(55 + 32)..];
        var raw = new byte[publicLength];
        Assert.Equal(new byte[] { 0xa3, 0x01, 0x07, 0x03, 0x38, (byte)(-1 - alg), 0x20, 0x59, (byte)(publicLength >> 8), (byte)publicLength }, cose[..10]);
        Assert.Equal(10 + publicLength, cose.Length);
        var spki = Org.BouncyCastle.Asn1.X509.SubjectPublicKeyInfo.GetInstance(WebAuthn.TryDecode((string)response["publicKey"]!));
        var pub = (Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters)Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(spki);
        Assert.Equal(cose[10..], pub.GetEncoded());

        var key = Assert.Single(vault.Passkeys);
        Assert.Equal(name, WebAuthn.MlDsaForBitwarden(key)!.Value.Name);
        Assert.Equal(54, WebAuthn.MlDsaForBitwarden(key)!.Value.SeedOnlyPkcs8.Length);
        Assert.True(WebAuthn.CanSign(key));
        Assert.False(WebAuthn.IsEs256(key));

        var get = new JsonObject { ["challenge"] = Challenge(), ["rpId"] = "banca.it", ["allowCredentials"] = new JsonArray() };
        var signed = (JsonObject)(await PasskeyAsync(ext, id, "passkeys-get", get, "https://banca.it"))["response"]!;
        var data = WebAuthn.TryDecode((string)signed["authenticatorData"]!)!
            .Concat(System.Security.Cryptography.SHA256.HashData(WebAuthn.TryDecode((string)signed["clientDataJSON"]!)!)).ToArray();
        var verifier = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(pub.Parameters, deterministic: false);
        verifier.Init(false, pub);
        verifier.BlockUpdate(data, 0, data.Length);
        Assert.True(verifier.VerifySignature(WebAuthn.TryDecode((string)signed["signature"]!)!));
    }

    [Fact]
    public async Task A_site_without_ES256_or_ML_DSA_gets_no_passkey()
    {
        var (_, ext, id) = await LinkedAsync();
        var algs = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -8 }, new JsonObject { ["type"] = "public-key", ["alg"] = -257 });
        Assert.Equal(29, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), algs: algs), "https://banca.it"))["errorCode"]!);
    }

    [Fact]
    public void A_passkey_is_kept_in_KeePassXCs_fields()
    {
        var db = Vault.Core.Model.VaultDatabase.Create("t", new Vault.Core.Kdbx.CompositeKey("k"), Vault.Core.Kdbx.Kdf.NewArgon2id(iterations: 2, memory: 1 << 20));
        var e = db.Root.AddEntry("Banca (passkey)", "thomas", "", "https://banca.it");
        var reg = new WebAuthn.Registration("banca.it", "Banca", "thomas", "dXRlbnRl", [], true, "{}", []);
        var (key, _) = WebAuthn.Create(reg);
        e.Edit(ed => ed.SetPasskey(key));
        Assert.Equal(key, e.Passkey);
        Assert.Equal("banca.it", e.Get("KPEX_PASSKEY_RELYING_PARTY"));
        Assert.True(e.CustomFields.Single(f => f.Name == "KPEX_PASSKEY_PRIVATE_KEY_PEM").Protected);
        e.Edit(ed => ed.RemovePasskey());
        Assert.Null(e.Passkey);
        Assert.DoesNotContain(e.CustomFields, f => f.Name.StartsWith("KPEX_PASSKEY_"));
    }

    [Fact]
    public void KeePassXCs_Ed25519_and_RSA_passkeys_sign_too()
    {
        var a = new WebAuthn.Assertion("esempio.org", [], "{\"type\":\"webauthn.get\"}", []);
        byte[] Signed(JsonObject r, out byte[] data)
        {
            var resp = (JsonObject)r["response"]!;
            data = WebAuthn.TryDecode((string)resp["authenticatorData"]!)!
                .Concat(System.Security.Cryptography.SHA256.HashData(WebAuthn.TryDecode((string)resp["clientDataJSON"]!)!)).ToArray();
            return WebAuthn.TryDecode((string)resp["signature"]!)!;
        }

        var gen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom()));
        var ed = gen.GenerateKeyPair();
        var edPem = "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(ed.Private).GetDerEncoded()) + "\n-----END PRIVATE KEY-----\n";
        var edKey = new Passkey("aWQ", edPem, "esempio.org", "u", "dQ");
        Assert.True(WebAuthn.CanSign(edKey));
        Assert.False(WebAuthn.IsEs256(edKey));
        var sig = Signed(WebAuthn.Sign(a, edKey), out var data);
        var verifier = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
        verifier.Init(false, ed.Public);
        verifier.BlockUpdate(data, 0, data.Length);
        Assert.True(verifier.VerifySignature(sig));

        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var rsaKey = new Passkey("aWQ", rsa.ExportPkcs8PrivateKeyPem(), "esempio.org", "u", "dQ");
        Assert.True(WebAuthn.CanSign(rsaKey));
        sig = Signed(WebAuthn.Sign(a, rsaKey), out data);
        Assert.True(rsa.VerifyData(data, sig, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1));

        Assert.False(WebAuthn.CanSign(new Passkey("aWQ", "-----BEGIN PRIVATE KEY-----\nbm9uIMOoIHVuYSBjaGlhdmU=\n-----END PRIVATE KEY-----\n", "esempio.org", "u", "dQ")));
    }

    /// <summary>
    /// The "backed up" flags as the passkey keeps them: KeePassDX may write false, and a site may refuse a sign-in where
    /// they change.
    /// </summary>
    [Fact]
    public void Passkey_flags_of_other_apps_are_kept()
    {
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var pem = ec.ExportPkcs8PrivateKeyPem();
        var fields = new Dictionary<string, string>
        {
            [Passkey.PrivateKeyField] = pem, [Passkey.RelyingPartyField] = "esempio.org", [Passkey.CredentialIdField] = "aWQ",
            [Passkey.UserNameField] = "anna", [Passkey.UserHandleField] = "dQ",
            [Passkey.FlagBeField] = "0", [Passkey.FlagBsField] = "false",
        };
        var key = Passkey.From(fields.GetValueOrDefault)!;
        var a = new WebAuthn.Assertion("esempio.org", [], "{\"type\":\"webauthn.get\"}", []);
        var data = WebAuthn.TryDecode((string)WebAuthn.Sign(a, key)["response"]!["authenticatorData"]!)!;
        Assert.Equal(0, data[32] & (8 | 16));
        Assert.Contains((Passkey.FlagBeField, "0", false), key.Fields());
        fields.Remove(Passkey.FlagBeField); fields.Remove(Passkey.FlagBsField);
        data = WebAuthn.TryDecode((string)WebAuthn.Sign(a, Passkey.From(fields.GetValueOrDefault)!)["response"]!["authenticatorData"]!)!;
        Assert.Equal(8 | 16, data[32] & (8 | 16));

        var db = Vault.Core.Model.VaultDatabase.Create("x", new Vault.Core.Kdbx.CompositeKey("pw"));
        var e = db.Root.AddEntry("Esempio", "u", "p", "esempio.org");
        e.Edit(x => x.SetPasskey(key));
        Assert.Contains("Passkey", e.Tags);
    }

    [Fact]
    public async Task Odd_pages_get_an_error_and_the_link_stays()
    {
        var (vault, ext, id) = await LinkedAsync();
        foreach (JsonNode alg in new JsonNode[] { "x", 1.5, 1e30, new JsonObject() })
        {
            var algs = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = alg });
            Assert.Equal(29, (int)(await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), algs: algs), "https://banca.it"))["errorCode"]!);
        }
        var odd = CreateOptions(Challenge());
        odd["user"] = "non un oggetto";
        Assert.NotNull((await PasskeyAsync(ext, id, "passkeys-register", odd, "https://banca.it"))["errorCode"]);
        // Still linked: the next request is answered.
        Assert.Null((await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge()), "https://banca.it"))["errorCode"]);
    }

    [Theory]
    [InlineData("https://evil.blogspot.com", "blogspot.com", 28)]
    [InlineData("https://x.web.app", "web.app", 28)]
    [InlineData("https://a.b.s3.amazonaws.com", "s3.amazonaws.com", 28)]
    [InlineData("https://login.banca.it", "banca.it", 0)]
    [InlineData("https://x.pages.dev", "pages.dev", 28)]
    [InlineData("https://shop.negozio.co.uk", "co.uk", 28)]
    [InlineData("https://shop.negozio.co.uk", "negozio.co.uk", 0)]
    [InlineData("https://a.b.ck", "b.ck", 28)]
    [InlineData("https://a.www.ck", "www.ck", 0)]
    [InlineData("https://xn--bcher-kva.de", "bücher.de", 0)]
    [InlineData("https://shop.xn--bcher-kva.de", "BÜCHER.de", 0)]
    [InlineData("https://banca.it", "login.banca.it", 28)]
    public async Task The_site_name_of_a_passkey_is_the_page_or_a_domain_it_belongs_to(string origin, string rpId, int expected)
    {
        var (_, ext, id) = await LinkedAsync();
        var r = await PasskeyAsync(ext, id, "passkeys-register", CreateOptions(Challenge(), rpId), origin);
        Assert.Equal(expected, (int?)r["errorCode"] ?? 0);
    }
}

internal static class TestExtensions
{
    public static T Also<T>(this T value, Action<T> act) { act(value); return value; }
}
