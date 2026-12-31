// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

using Vault.Core.Security;

namespace Vault.Core.Browser;

/// <summary>A login offered to the browser.</summary>
public sealed record BrowserLogin(string Uuid, string Title, string UserName, string Password, string Group, bool Expired)
{
    /// <summary>The two-step sign-in secret of the account (its "otp" field), when it has one.</summary>
    public string? Otp { get; init; }
    /// <summary>The page's other boxes ("KPH: pin" fields), as KeePassXC gives them.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> PageFields { get; init; } = [];
    /// <summary>Whether the page is sent by itself after filling, when the archive says it (KeePassXC's option).</summary>
    public bool? SkipAutoSubmit { get; init; }
}

/// <summary>A folder offered to the browser, where a login it saves may go.</summary>
public sealed record BrowserGroup(string Name, string Uuid, IReadOnlyList<BrowserGroup> Children);

/// <summary>What the open Passwordkept lets the browser do. Implemented by the app, on its interface thread.</summary>
public interface IBrowserVault
{
    /// <summary>False when no archive is open and unlocked.</summary>
    bool IsUnlocked { get; }
    /// <summary>The root folder's id, lower-case hex: the browser tells archives apart by its hash.</summary>
    string RootUuidHex { get; }
    /// <summary>The identification key saved for a link name, from the archive (KeePassXC keeps it in the same place).</summary>
    string? LinkKey(string id);
    /// <summary>Asks the person to link a new browser. The name given to the link, or null if refused.</summary>
    Task<string?> LinkAsync(string idKey);
    /// <summary>The logins for the page; never the ones of other sites. <paramref name="httpAuth"/>: for the browser's own sign-in box.</summary>
    Task<IReadOnlyList<BrowserLogin>> LoginsAsync(string url, string submitUrl, bool httpAuth = false);
    /// <summary>The folders a login may be saved in, from the top one; null when there are none to offer.</summary>
    BrowserGroup? Groups() => null;
    /// <summary>The same as the other SaveLoginAsync, into the folder the browser names when it may go there.</summary>
    Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid, string? groupUuid) => SaveLoginAsync(url, userName, password, uuid);
    /// <summary>The OTP secret of an account as it is now (null when it has none, or is gone): read again at every code.</summary>
    Task<string?> OtpAsync(string uuid);
    /// <summary>Saves a login from the browser: a new account, or a new password for an existing one.</summary>
    Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid);
    /// <summary>True when an account keeps a passkey for the site with one of these ids (the page wants no second one).</summary>
    Task<bool> HasPasskeyAsync(string rpId, IReadOnlyList<string> credentialIds);
    /// <summary>
    /// Asks the person which passkey to sign in with (only the ones the page accepts, when it names them).
    /// The chosen one, or the error to give: no passkey for the site, or cancelled.
    /// </summary>
    Task<(Passkey? Key, int Error)> ChoosePasskeyAsync(string rpId, IReadOnlyList<string> allowed);
    /// <summary>Asks the person whether to keep a new passkey for the site, and keeps it. False if refused or not saved.</summary>
    Task<bool> SavePasskeyAsync(string origin, string rpName, Passkey key);
    string GeneratePassword();
    void Lock();
    /// <summary>The extension's "Reopen database": show the window so the person can unlock it.</summary>
    void ShowForUnlock();
}

/// <summary>
/// The messages of the KeePassXC-Browser extension, answered as KeePassXC answers them: the extension
/// from the Edge and Chrome stores then works with Passwordkept. Every message after the key exchange is
/// encrypted with <see cref="NaclBox"/>; the archive's data travels only to an extension the person linked.
/// Protocol: https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md
/// </summary>
public sealed class KeePassXcProtocol(IBrowserVault vault)
{
    /// <summary>The KeePassXC version whose protocol this follows; the extension enables its features from it.</summary>
    public const string ProtocolVersion = "2.7.10";
    /// <summary>The name the extension looks for, and the extensions allowed to use it (Edge store, Chrome store).</summary>
    public const string HostName = "org.keepassxc.keepassxc_browser";
    public static readonly string[] AllowedOrigins = ["chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/", "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/"];
    /// <summary>Where KeePassXC keeps a link in the archive's custom data.</summary>
    public const string LinkPrefix = "KPXC_BROWSER_";

    private sealed class Session
    {
        public byte[]? ClientPublicKey;
        public byte[]? PublicKey;
        public byte[]? SecretKey;
        /// <summary>Linked to the archive open now: set by "associate" or "test-associate", cleared at every change.</summary>
        public bool Associated;
        /// <summary>The link the session proved, its key, and the archive it is in (its hash).</summary>
        public string? LinkId, LinkKey, Database;
        public long LastUsed;
        /// <summary>The accounts with an OTP given to this session's pages: "get-totp" answers only for these.</summary>
        public HashSet<string> Otps { get; } = [];
        /// <summary>
        /// The link and the archive <see cref="Otps"/> belong to. The extension proves its link again often (test-associate,
        /// new keys when its background restarts) while the page that asked for the logins stays open: proved again on the
        /// same link and archive, the accounts given before keep their codes.
        /// </summary>
        public string? OtpsFor;

        public void Forget()
        {
            Associated = false;
            LinkId = LinkKey = Database = null;
        }

        /// <summary>Locked, closed, another archive: nothing given before counts any more.</summary>
        public void ForgetAll()
        {
            Forget();
            Otps.Clear();
            OtpsFor = null;
        }
    }

    private readonly ConcurrentDictionary<string, Session> _sessions = new();
    private long _clock;

    /// <summary>
    /// The browsers talking at once. A browser makes a new one at every start; beyond this the one unused
    /// for the longest time is dropped (it only has to exchange its keys again).
    /// </summary>
    public const int MaxSessions = 64;

    /// <summary>The sessions kept now.</summary>
    public int SessionCount => _sessions.Count;

    /// <summary>
    /// The archive was locked, closed or another one opened: no browser stays linked. Each one proves its link
    /// again ("test-associate") on the archive open now before it gets anything.
    /// </summary>
    public void ArchiveChanged()
    {
        foreach (var s in _sessions.Values) s.ForgetAll();
    }

    public static string LockedSignal => new JsonObject { ["action"] = "database-locked" }.ToJsonString();
    public static string UnlockedSignal => new JsonObject { ["action"] = "database-unlocked" }.ToJsonString();

    private const int DatabaseNotOpened = 1, HashNotReceived = 2, PublicKeyNotReceived = 3, CannotDecrypt = 4, Denied = 6,
        AssociationFailed = 8, KeyUnrecognized = 10, IncorrectAction = 12, EmptyMessage = 13, NoUrl = 14, NoLogins = 15, NoGroups = 16;

    private static readonly Dictionary<int, string> ErrorTexts = new()
    {
        [DatabaseNotOpened] = "Database not opened", [HashNotReceived] = "Database hash not available",
        [PublicKeyNotReceived] = "Client public key not received", [CannotDecrypt] = "Cannot decrypt message",
        [Denied] = "Action cancelled or denied", [AssociationFailed] = "KeePassXC association failed, try again",
        [KeyUnrecognized] = "Encryption key is not recognized", [IncorrectAction] = "Incorrect action",
        [EmptyMessage] = "Empty message received", [NoUrl] = "No URL provided", [NoLogins] = "No logins found",
        [NoGroups] = "No groups found",
    };

    /// <summary>
    /// A name twice in a message is refused when read: left in, it would throw at the first lookup, and the extension
    /// would wait for an answer that never comes.
    /// </summary>
    private static readonly JsonDocumentOptions Strict = new() { AllowDuplicateProperties = false };

    private static string Error(string action, int code) =>
        new JsonObject { ["action"] = action, ["errorCode"] = code.ToString(), ["error"] = ErrorTexts.GetValueOrDefault(code, "Unknown error") }.ToJsonString();

    /// <summary>The answer to one message of the extension, or null when none is due.</summary>
    public async Task<string?> HandleAsync(string json)
    {
        JsonObject request;
        try { request = JsonNode.Parse(json, documentOptions: Strict) as JsonObject ?? throw new JsonException(); }
        catch (JsonException) { return Error("", EmptyMessage); }
        var action = Str(request, "action");
        var clientId = Str(request, "clientID");
        if (action.Length == 0) return Error(action, IncorrectAction);
        if (clientId.Length == 0) return null;
        var session = SessionOf(clientId);

        if (action == "change-public-keys") return ChangePublicKeys(request, session, action);
        if (!vault.IsUnlocked)
        {
            session.Forget();
            if (Str(request, "triggerUnlock") == "true") vault.ShowForUnlock();
            return Error(action, session.ClientPublicKey is null ? PublicKeyNotReceived : DatabaseNotOpened);
        }
        if (session.ClientPublicKey is null || session.SecretKey is null) return Error(action, PublicKeyNotReceived);

        var nonce = Str(request, "nonce");
        JsonObject? message = null;
        if (Str(request, "message") is { Length: > 0 } encrypted)
        {
            message = Decrypt(encrypted, nonce, session);
            if (message is null) return Error(action, CannotDecrypt);
        }
        var reply = Nonce(nonce) is { } n ? Convert.ToBase64String(NaclBox.Increment(n)) : null;
        if (reply is null) return Error(action, CannotDecrypt);
        var hash = DatabaseHash();
        // Linked to another archive than the one open now (or the link was removed from it): not linked any more.
        if (session.Associated && (session.Database != hash || session.LinkId is null || vault.LinkKey(session.LinkId) != session.LinkKey))
            session.Forget();

        switch (action)
        {
            case "get-databasehash":
                return Encrypt(action, reply, session, new JsonObject { ["hash"] = hash });

            case "associate":
            {
                if (message is null) return Error(action, CannotDecrypt);
                var key = Str(message, "key");
                if (key.Length == 0 || key != Convert.ToBase64String(session.ClientPublicKey)) return Error(action, AssociationFailed);
                var idKey = Str(message, "idKey") is { Length: > 0 } k ? k : key;
                session.Forget();
                var id = await vault.LinkAsync(idKey);
                if (id is null) return Error(action, Denied);
                // The archive may have changed while the person was asked.
                if (!vault.IsUnlocked || DatabaseHash() != hash || vault.LinkKey(id) != idKey) return Error(action, AssociationFailed);
                Bind(session, id, idKey, hash);
                return Encrypt(action, reply, session, new JsonObject { ["hash"] = hash, ["id"] = id });
            }

            case "test-associate":
            {
                if (message is null) return Error(action, CannotDecrypt);
                var id = Str(message, "id");
                var key = Str(message, "key");
                session.Forget();
                if (id.Length == 0 || key.Length == 0) return Error(action, DatabaseNotOpened);
                if (vault.LinkKey(id) is not { } saved || saved != key) return Error(action, AssociationFailed);
                Bind(session, id, key, hash);
                return Encrypt(action, reply, session, new JsonObject { ["hash"] = hash, ["id"] = id });
            }

            case "get-logins":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message is null) return Error(action, CannotDecrypt);
                if (!KeysMatch(message, session)) return Error(action, AssociationFailed);
                var url = Str(message, "url");
                if (url.Length == 0) return Error(action, NoUrl);
                var logins = await vault.LoginsAsync(url, Str(message, "submitUrl"), Str(message, "httpAuth") == "true");
                // Locked or another archive opened while the items were read from the server: nothing is sent.
                if (!StillBound(session, hash)) return Error(action, AssociationFailed);
                if (logins.Count == 0) return Error(action, NoLogins);
                var entries = new JsonArray();
                foreach (var l in logins)
                {
                    var e = new JsonObject { ["login"] = l.UserName, ["name"] = l.Title, ["password"] = l.Password, ["uuid"] = l.Uuid, ["group"] = l.Group };
                    if (l.Expired) e["expired"] = "true";
                    if (l.SkipAutoSubmit is { } skip) e["skipAutoSubmit"] = skip ? "true" : "false";
                    if (l.PageFields.Count > 0) e["stringFields"] = new JsonArray(l.PageFields.Select(f => (JsonNode)new JsonObject { [f.Key] = f.Value }).ToArray());
                    // The code of the moment, as KeePassXC gives it: the extension fills it in the page's code field.
                    if (Totp.Parse(l.Otp) is { } otp)
                    {
                        e["totp"] = otp.Code(DateTimeOffset.UtcNow);
                        session.Otps.Add(l.Uuid);
                    }
                    entries.Add(e);
                }
                return Encrypt(action, reply, session, new JsonObject
                {
                    ["count"] = logins.Count, ["entries"] = entries, ["hash"] = hash, ["id"] = Str(message, "id"),
                });
            }

            case "set-login":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message is null) return Error(action, CannotDecrypt);
                // The extension names its link here ("id"); a list of keys, when sent, must hold the link too.
                if (message["keys"] is not null ? !KeysMatch(message, session) : Str(message, "id") != session.LinkId)
                    return Error(action, AssociationFailed);
                var url = Str(message, "url");
                if (url.Length == 0) return Error(action, NoUrl);
                var uuid = Str(message, "uuid");
                // An item is named by 32 hex digits; anything else is an error, never a new account made instead.
                if (uuid.Length > 0 && !IsUuid(uuid)) return Error(action, IncorrectAction);
                var groupUuid = Str(message, "groupUuid");
                var ok = await vault.SaveLoginAsync(url, Str(message, "login"), Str(message, "password"), uuid.Length > 0 ? uuid : null,
                    IsUuid(groupUuid) ? groupUuid : null);
                if (!StillBound(session, hash)) return Error(action, AssociationFailed);
                return Encrypt(action, reply, session, new JsonObject
                {
                    ["count"] = null, ["entries"] = null, ["error"] = ok ? "" : "error", ["hash"] = hash, ["success"] = ok ? "true" : "false",
                });
            }

            case "passkeys-register":
            case "passkeys-get":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message is null) return Error(action, CannotDecrypt);
                if (!KeysMatch(message, session)) return Error(action, AssociationFailed);
                var answer = message["publicKey"] is JsonObject pk && pk.Count > 0
                    ? await PasskeyAsync(action, pk, Str(message, "origin"))
                    : PasskeyError(WebAuthn.EmptyPublicKey);
                if (!StillBound(session, hash)) return Error(action, AssociationFailed);
                return Encrypt(action, reply, session, new JsonObject { ["response"] = answer });
            }

            case "get-totp":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message is null) return Error(action, CannotDecrypt);
                // A fresh code (the one from get-logins may be old by now), only for an account already given to a page, from
                // the secret as it is now: changed, removed or no longer the person's, it gives no code.
                var uuid = Str(message, "uuid");
                if (!StillBound(session, hash) || !session.Otps.Contains(uuid)) return Error(action, NoLogins);
                var secret = await vault.OtpAsync(uuid);
                if (!StillBound(session, hash) || Totp.Parse(secret) is not { } totp) return Error(action, NoLogins);
                return Encrypt(action, reply, session, new JsonObject { ["totp"] = totp.Code(DateTimeOffset.UtcNow) });
            }

            case "generate-password":
                return Encrypt(action, reply, session, new JsonObject { ["password"] = vault.GeneratePassword() });

            case "lock-database":
                if (!session.Associated) return Error(action, AssociationFailed);
                vault.Lock();
                return Encrypt(action, reply, session, new JsonObject());

            case "get-database-groups":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message?["keys"] is not null && !KeysMatch(message, session)) return Error(action, AssociationFailed);
                // The folders, as KeePassXC gives them: the top one with its children, to choose where a login is saved.
                if (vault.Groups() is not { } root) return Error(action, NoGroups);
                static JsonObject Node(BrowserGroup g) => new()
                {
                    ["name"] = g.Name, ["uuid"] = g.Uuid, ["children"] = new JsonArray(g.Children.Select(c => (JsonNode)Node(c)).ToArray()),
                };
                return Encrypt(action, reply, session, new JsonObject { ["groups"] = new JsonObject { ["groups"] = new JsonArray(Node(root)) } });
            }

            case "create-new-group":
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message?["keys"] is not null && !KeysMatch(message, session)) return Error(action, AssociationFailed);
                return Error(action, IncorrectAction);

            default:
                return Error(action, IncorrectAction);
        }
    }

    /// <summary>A passkey made or used. Errors go inside the answer, as KeePassXC sends them.</summary>
    private async Task<JsonObject> PasskeyAsync(string action, JsonObject publicKey, string origin)
    {
        try
        {
            if (action == "passkeys-register")
            {
                var code = WebAuthn.ReadRegistration(publicKey, origin, out var reg);
                if (code != 0) return PasskeyError(code);
                if (reg!.Excluded.Count > 0 && await vault.HasPasskeyAsync(reg.RpId, reg.Excluded)) return PasskeyError(WebAuthn.Excluded);
                var (key, credential) = WebAuthn.Create(reg);
                return await vault.SavePasskeyAsync(origin, reg.RpName, key) ? credential : PasskeyError(WebAuthn.Canceled);
            }
            else
            {
                var code = WebAuthn.ReadAssertion(publicKey, origin, out var a);
                if (code != 0) return PasskeyError(code);
                var (key, error) = await vault.ChoosePasskeyAsync(a!.RpId, a.Allowed);
                if (key is null) return PasskeyError(error == 0 ? WebAuthn.Canceled : error);
                return WebAuthn.CanSign(key) ? WebAuthn.Sign(a, key) : PasskeyError(WebAuthn.Unknown);
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Whatever a page sends, the answer is an error for that page, never a broken link with the browser.
            return PasskeyError(WebAuthn.Unknown);
        }
    }

    private static JsonObject PasskeyError(int code) => new() { ["errorCode"] = code };

    private string DatabaseHash() =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(vault.RootUuidHex))).ToLowerInvariant();

    private static void Bind(Session session, string id, string key, string hash)
    {
        session.LinkId = id;
        session.LinkKey = key;
        session.Database = hash;
        session.Associated = true;
        var binding = id + "\n" + key + "\n" + hash;
        if (session.OtpsFor != binding)
        {
            session.Otps.Clear();
            session.OtpsFor = binding;
        }
    }

    /// <summary>After an await: the archive is still open, the same one, and the link still in it.</summary>
    private bool StillBound(Session session, string hash) =>
        session.Associated && vault.IsUnlocked && DatabaseHash() == hash && session.LinkId is { } id && vault.LinkKey(id) == session.LinkKey;

    /// <summary>
    /// The "keys" the extension sends with a request: there must be some, and one of them must be the link this
    /// session proved, still saved in the archive open now.
    /// </summary>
    private bool KeysMatch(JsonObject message, Session session)
    {
        if (message["keys"] is not JsonArray { Count: > 0 } keys || session.LinkId is not { } id) return false;
        return keys.OfType<JsonObject>().Any(k => Str(k, "id") == id && Str(k, "key") == session.LinkKey)
               && vault.LinkKey(id) == session.LinkKey;
    }

    private static bool IsUuid(string s) => s.Length == 32 && s.All(Uri.IsHexDigit);

    /// <summary>The session of a browser; a new one beyond <see cref="MaxSessions"/> drops the one unused the longest.</summary>
    private Session SessionOf(string clientId)
    {
        var session = _sessions.GetOrAdd(clientId, _ => new Session());
        session.LastUsed = Interlocked.Increment(ref _clock);
        while (_sessions.Count > MaxSessions)
        {
            var oldest = _sessions.Where(p => p.Value != session).MinBy(p => p.Value.LastUsed);
            if (oldest.Value is null) break;
            _sessions.TryRemove(oldest);
        }
        return session;
    }

    private string ChangePublicKeys(JsonObject request, Session session, string action)
    {
        var nonce = Nonce(Str(request, "nonce"));
        var clientKey = Key(Str(request, "publicKey"));
        if (nonce is null || clientKey is null) return Error(action, PublicKeyNotReceived);
        var (pub, sec) = NaclBox.NewKeyPair();
        session.ClientPublicKey = clientKey;
        session.PublicKey = pub;
        session.SecretKey = sec;
        session.Forget();
        return new JsonObject
        {
            ["action"] = action, ["version"] = ProtocolVersion, ["publicKey"] = Convert.ToBase64String(pub),
            ["success"] = "true", ["nonce"] = Convert.ToBase64String(NaclBox.Increment(nonce)),
        }.ToJsonString();
    }

    private static JsonObject? Decrypt(string encrypted, string nonce, Session s)
    {
        try
        {
            var n = Nonce(nonce);
            if (n is null) return null;
            var plain = NaclBox.Open(Convert.FromBase64String(encrypted), n, s.ClientPublicKey!, s.SecretKey!);
            return plain is null ? null : JsonNode.Parse(plain, documentOptions: Strict) as JsonObject;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or System.Security.Cryptography.CryptographicException) { return null; }
    }

    private static string Encrypt(string action, string nonce, Session s, JsonObject body)
    {
        body["version"] = ProtocolVersion;
        body["success"] ??= "true";
        body["nonce"] = nonce;
        var sealedBytes = NaclBox.Seal(Encoding.UTF8.GetBytes(body.ToJsonString()), Convert.FromBase64String(nonce), s.ClientPublicKey!, s.SecretKey!);
        return new JsonObject { ["action"] = action, ["message"] = Convert.ToBase64String(sealedBytes), ["nonce"] = nonce }.ToJsonString();
    }

    private static byte[]? Nonce(string b64) => Decode(b64, NaclBox.NonceBytes);
    private static byte[]? Key(string b64) => Decode(b64, NaclBox.KeyBytes);

    private static byte[]? Decode(string b64, int length)
    {
        try { var b = Convert.FromBase64String(b64); return b.Length == length ? b : null; }
        catch (FormatException) { return null; }
    }

    private static string Str(JsonObject o, string name)
    {
        // A lone surrogate ("\ud800") parses but cannot be read as a string: no value, as for a wrong type.
        try { return o[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : ""; }
        catch (InvalidOperationException) { return ""; }
    }
}
