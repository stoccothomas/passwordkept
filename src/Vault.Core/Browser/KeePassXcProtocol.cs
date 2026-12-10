// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vault.Core.Browser;

/// <summary>A login offered to the browser.</summary>
public sealed record BrowserLogin(string Uuid, string Title, string UserName, string Password, string Group, bool Expired);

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
    /// <summary>The logins for the page; never the ones of other sites.</summary>
    Task<IReadOnlyList<BrowserLogin>> LoginsAsync(string url, string submitUrl);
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
        public bool Associated;
    }

    private readonly ConcurrentDictionary<string, Session> _sessions = new();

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

    private static string Error(string action, int code) =>
        new JsonObject { ["action"] = action, ["errorCode"] = code.ToString(), ["error"] = ErrorTexts.GetValueOrDefault(code, "Unknown error") }.ToJsonString();

    /// <summary>The answer to one message of the extension, or null when none is due.</summary>
    public async Task<string?> HandleAsync(string json)
    {
        JsonObject request;
        try { request = JsonNode.Parse(json) as JsonObject ?? throw new JsonException(); }
        catch (JsonException) { return Error("", EmptyMessage); }
        var action = Str(request, "action");
        var clientId = Str(request, "clientID");
        if (action.Length == 0) return Error(action, IncorrectAction);
        if (clientId.Length == 0) return null;
        var session = _sessions.GetOrAdd(clientId, _ => new Session());

        if (action == "change-public-keys") return ChangePublicKeys(request, session, action);
        if (!vault.IsUnlocked)
        {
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
                var id = await vault.LinkAsync(idKey);
                if (id is null) return Error(action, Denied);
                session.Associated = true;
                return Encrypt(action, reply, session, new JsonObject { ["hash"] = hash, ["id"] = id });
            }

            case "test-associate":
            {
                if (message is null) return Error(action, CannotDecrypt);
                var id = Str(message, "id");
                var key = Str(message, "key");
                if (id.Length == 0 || key.Length == 0) return Error(action, DatabaseNotOpened);
                if (vault.LinkKey(id) is not { } saved || saved != key) return Error(action, AssociationFailed);
                session.Associated = true;
                return Encrypt(action, reply, session, new JsonObject { ["hash"] = hash, ["id"] = id });
            }

            case "get-logins":
            {
                if (!session.Associated) return Error(action, AssociationFailed);
                if (message is null) return Error(action, CannotDecrypt);
                var url = Str(message, "url");
                if (url.Length == 0) return Error(action, NoUrl);
                if (!KeysKnown(message)) return Error(action, AssociationFailed);
                var logins = await vault.LoginsAsync(url, Str(message, "submitUrl"));
                if (logins.Count == 0) return Error(action, NoLogins);
                var entries = new JsonArray();
                foreach (var l in logins)
                {
                    var e = new JsonObject { ["login"] = l.UserName, ["name"] = l.Title, ["password"] = l.Password, ["uuid"] = l.Uuid, ["group"] = l.Group };
                    if (l.Expired) e["expired"] = "true";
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
                var url = Str(message, "url");
                if (url.Length == 0) return Error(action, NoUrl);
                var uuid = Str(message, "uuid");
                var ok = await vault.SaveLoginAsync(url, Str(message, "login"), Str(message, "password"), uuid.Length > 0 ? uuid : null);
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
                if (!KeysKnown(message)) return Error(action, AssociationFailed);
                var answer = message["publicKey"] is JsonObject pk && pk.Count > 0
                    ? await PasskeyAsync(action, pk, Str(message, "origin"))
                    : PasskeyError(WebAuthn.EmptyPublicKey);
                return Encrypt(action, reply, session, new JsonObject { ["response"] = answer });
            }

            case "generate-password":
                return Encrypt(action, reply, session, new JsonObject { ["password"] = vault.GeneratePassword() });

            case "lock-database":
                vault.Lock();
                return Encrypt(action, reply, session, new JsonObject());

            case "get-database-groups":
                if (!session.Associated) return Error(action, AssociationFailed);
                return Error(action, NoGroups);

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

    private bool KeysKnown(JsonObject message)
    {
        if (message["keys"] is not JsonArray keys) return true;
        return keys.OfType<JsonObject>().Any(k => vault.LinkKey(Str(k, "id")) is { } saved && saved == Str(k, "key"));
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
        session.Associated = false;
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
            return plain is null ? null : JsonNode.Parse(plain) as JsonObject;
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

    private static string Str(JsonObject o, string name) =>
        o[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";
}
