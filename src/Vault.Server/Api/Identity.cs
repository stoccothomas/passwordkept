// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>Login, token renewal, the key derivation settings, and sign-up for invited addresses only.</summary>
public static class Identity
{
    public static void Map(WebApplication app)
    {
        app.MapPost("/identity/accounts/prelogin", Prelogin);
        app.MapPost("/api/accounts/prelogin", Prelogin);
        app.MapPost("/identity/accounts/prelogin/password", Prelogin);
        app.MapPost("/identity/connect/token", Token).DisableAntiforgery();
        app.MapPost("/identity/accounts/register", Register);
        app.MapPost("/api/accounts/register", Register);
        app.MapPost("/identity/accounts/register/finish", Register);
        app.MapPost("/identity/accounts/register/send-verification-email", SendVerification);
    }

    private static async Task<IResult> Prelogin(HttpRequest req, VaultDb db)
    {
        var body = await req.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var email = (body.Str("email") ?? "").Trim().ToLowerInvariant();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email);
        // Unknown addresses get the defaults: the answer does not tell who has an account.
        var kdf = user is null ? KdfSettings.Default : new KdfSettings((KdfType)user.Kdf, user.KdfIterations, user.KdfMemory, user.KdfParallelism);
        // Both shapes: the older apps read "kdf...", the newer ones "kdfSettings" and "salt" (the e-mail).
        return Results.Json(new
        {
            kdf = (int)kdf.Type, kdfIterations = kdf.Iterations, kdfMemory = kdf.MemoryMiB, kdfParallelism = kdf.Parallelism,
            kdfSettings = new { kdfType = (int)kdf.Type, iterations = kdf.Iterations, memory = kdf.MemoryMiB, parallelism = kdf.Parallelism },
            salt = user?.Email ?? email,
        }, Json.Options);
    }

    private static IResult TooOldClient() => Results.Json(new
    {
        error = "invalid_grant",
        error_description = ClientVersions.TooOldMessage,
        ErrorModel = new { Message = ClientVersions.TooOldMessage, Object = "error" },
    }, statusCode: 400);

    private static IResult InvalidGrant(string message = "Username or password is incorrect. Try again.") => Results.Json(new
    {
        error = "invalid_grant",
        error_description = "invalid_username_or_password",
        ErrorModel = new { Message = message, Object = "error" },
    }, statusCode: 400);

    /// <summary>
    /// The password checks of one address run one at a time: parallel wrong attempts are all counted, and none slips
    /// in after the lock. Striped by the address, so the memory stays bounded whatever addresses are tried.
    /// </summary>
    private static readonly SemaphoreSlim[] Gates = Enumerable.Range(0, 256).Select(_ => new SemaphoreSlim(1, 1)).ToArray();
    /// <summary>A wrong master password (at sign-in or at a change): counted, and at the limit the account locks for 15 minutes.</summary>
    internal static void CountFailure(VaultDb db, User user, ServerSettings settings, Caller? caller, string? detail)
    {
        Audit.Log(db, EventTypes.UserFailedLogIn, caller, userId: user.Id, detail: detail);
        if (++user.FailedLogins < settings.MaxFailedLogins) return;
        user.LockedUntil = DateTime.UtcNow.AddMinutes(15);
        user.FailedLogins = 0;
        Audit.Log(db, EventTypes.AccountLocked, caller, userId: user.Id, detail: detail);
    }

    internal static SemaphoreSlim Gate(string email) => Gates[(int)((uint)StringComparer.Ordinal.GetHashCode(email) % Gates.Length)];

    /// <summary>Checked for unknown addresses, so that they cost the same time as known ones.</summary>
    private static readonly Lazy<string> Dummy = new(() => Secrets.HashLogin(Secrets.NewToken()));

    /// <summary>
    /// Password sign-ins per address of the caller (an IPv6 /64), in the current minute: each one takes a place before
    /// the check and a right password gives it back, so only failures use them up. A whole office behind one address
    /// signs in at nine without being stopped, a guesser is.
    /// </summary>
    private static readonly ConcurrentDictionary<string, (int Count, DateTime Since)> PerAddress = new();

    /// <summary>The address counted for the limits: an IPv6 address by its /64 network (one connection has billions of them).</summary>
    internal static string? AddressGroup(System.Net.IPAddress? a)
    {
        if (a is null) return null;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return a.ToString();
        var b = a.GetAddressBytes();
        Array.Clear(b, 8, 8);
        return new System.Net.IPAddress(b) + "/64";
    }

    /// <summary>
    /// Takes one place among the attempts of this address in the current minute, before the slow check: many attempts
    /// at the same time cannot all slip through. False when the address has used them up.
    /// </summary>
    private static bool TakeAttempt(string ip, ServerSettings settings)
    {
        var now = DateTime.UtcNow;
        if (PerAddress.Count > 10_000)
            foreach (var old in PerAddress.Where(p => now - p.Value.Since > TimeSpan.FromMinutes(1)).Select(p => p.Key).ToList()) PerAddress.TryRemove(old, out _);
        var use = PerAddress.AddOrUpdate(ip, _ => (1, now), (_, u) => now - u.Since > TimeSpan.FromMinutes(1) ? (1, now) : (u.Count + 1, u.Since));
        return use.Count <= settings.MaxLoginsPerMinutePerAddress;
    }

    /// <summary>A right password gives its place back: only failures use up the attempts of an address.</summary>
    private static void GiveBack(string ip) =>
        PerAddress.AddOrUpdate(ip, _ => (0, DateTime.UtcNow), (_, u) => (Math.Max(0, u.Count - 1), u.Since));

    private static async Task<IResult> Token(HttpRequest req, VaultDb db, Tokens tokens, ServerSettings settings)
    {
        if (!req.HasFormContentType) return InvalidGrant();
        var form = await req.ReadFormAsync();
        string F(string n) => form[n].ToString();
        var ip = AddressGroup(req.HttpContext.Connection.RemoteIpAddress);

        // A Passwordkept older than the one this server works with: said at sign-in, nothing issued.
        if (ClientVersions.TooOld(req)) return TooOldClient();
        if (F("grant_type") == "refresh_token")
        {
            var hash = Secrets.Sha256(F("refresh_token"));
            var device = await db.Devices.FirstOrDefaultAsync(d => d.RefreshTokenHash == hash);
            var owner = device is null ? null : await db.Users.FindAsync(device.UserId);
            if (device is null || owner is null || owner.Disabled || device.LastSeen < DateTime.UtcNow.AddDays(-settings.RefreshTokenDays))
                return InvalidGrant();
            // Issued before a change of password, a recovery or a disable: no longer valid (devices of older versions have no stamp yet).
            if (device.SecurityStamp is not null && device.SecurityStamp != owner.SecurityStamp) return InvalidGrant();
            if (!settings.BitwardenApps && device.ClientId != "passwordkept") return InvalidGrant("This server accepts Passwordkept only.");
            return await Issue(db, tokens, owner, device, settings);
        }
        if (F("grant_type") != "password") return InvalidGrant();
        if (!TakeAttempt(ip ?? "", settings))
            return Results.Json(new
            {
                error = "invalid_grant",
                error_description = "too_many_requests",
                ErrorModel = new { Message = "Too many sign-in attempts from this address: try again in a minute.", Object = "error" },
            }, statusCode: 429);
        if (!settings.BitwardenApps && F("client_id") != "passwordkept")
            return InvalidGrant("This server accepts Passwordkept only.");

        var email = F("username").Trim().ToLowerInvariant();
        var gate = Gate(email);
        await gate.WaitAsync();
        try
        {
            // Read inside the gate: the count of failed attempts is the one the previous check saved.
            var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email);
            if (user is null)
            {
                Secrets.VerifyLogin(F("password"), Dummy.Value);
                return InvalidGrant();
            }
            // A locked account says so only to who knows its password: to anybody else it answers as an unknown address,
            // after the same work, so the lock tells nothing about which addresses exist.
            if (user.LockedUntil > DateTime.UtcNow)
            {
                var right = Secrets.VerifyLogin(F("password"), user.MasterPasswordHash);
                return right ? InvalidGrant("Too many failed attempts: try again later.") : InvalidGrant();
            }
            if (!Secrets.VerifyLogin(F("password"), user.MasterPasswordHash))
            {
                CountFailure(db, user, settings, null, ip);
                await db.SaveChangesAsync();
                return InvalidGrant();
            }
            // Said only to who knows the password: the answer does not tell others that the account exists.
            if (user.Disabled) return InvalidGrant("This account is disabled.");
            GiveBack(ip ?? "");
            user.FailedLogins = 0;
            if (F("deviceIdentifier").Length > 256 || F("deviceName").Length > 256 || F("client_id").Length > 64)
                return Json.Error("The device name or the app name is too long.");
            var identifier = F("deviceIdentifier").Length > 0 ? F("deviceIdentifier") : Guid.NewGuid().ToString();
            var dev = await db.Devices.FirstOrDefaultAsync(d => d.UserId == user.Id && d.Identifier == identifier);
            if (dev is null)
            {
                dev = new Device { UserId = user.Id, Identifier = identifier };
                db.Devices.Add(dev);
            }
            dev.Name = F("deviceName");
            dev.Type = int.TryParse(F("deviceType"), out var t) ? t : 0;
            dev.ClientId = F("client_id");
            var caller = new Caller(user, dev.ClientId, dev.Name, ip);
            Audit.Log(db, EventTypes.UserLoggedIn, caller);
            return await Issue(db, tokens, user, dev, settings);
        }
        finally { gate.Release(); }
    }

    private static async Task<IResult> Issue(VaultDb db, Tokens tokens, User user, Device device, ServerSettings settings)
    {
        var refresh = Secrets.NewToken();
        device.RefreshTokenHash = Secrets.Sha256(refresh);
        device.SecurityStamp = user.SecurityStamp;
        device.LastSeen = DateTime.UtcNow;
        var memberships = await db.OrgUsers.Where(o => o.UserId == user.Id).ToListAsync();
        await db.SaveChangesAsync();
        var kdf = new { KdfType = user.Kdf, Iterations = user.KdfIterations, Memory = user.KdfMemory, Parallelism = user.KdfParallelism };
        return Results.Json(new Dictionary<string, object?>
        {
            ["access_token"] = tokens.AccessToken(user, device, memberships),
            ["expires_in"] = settings.AccessTokenMinutes * 60,
            ["token_type"] = "Bearer",
            ["refresh_token"] = refresh,
            ["scope"] = "api offline_access",
            ["Key"] = user.Key,
            ["PrivateKey"] = user.PrivateKey,
            ["Kdf"] = user.Kdf,
            ["KdfIterations"] = user.KdfIterations,
            ["KdfMemory"] = user.KdfMemory,
            ["KdfParallelism"] = user.KdfParallelism,
            ["ResetMasterPassword"] = false,
            ["ForcePasswordReset"] = user.ForcePasswordReset,
            ["MasterPasswordPolicy"] = new { Object = "masterPasswordPolicy" },
            // The account keys as the current apps read them ("V1": RSA key pair, no signing keys).
            ["AccountKeys"] = user.PublicKey is null ? null : new Dictionary<string, object>
            {
                ["publicKeyEncryptionKeyPair"] = new Dictionary<string, object?> { ["publicKey"] = user.PublicKey, ["wrappedPrivateKey"] = user.PrivateKey, ["object"] = "publicKeyEncryptionKeyPair" },
                ["object"] = "privateKeys",
            },
            ["UserDecryptionOptions"] = new
            {
                HasMasterPassword = true,
                MasterPasswordUnlock = new { Kdf = kdf, MasterKeyEncryptedUserKey = user.Key, Salt = user.Email },
                Object = "userDecryptionOptions",
            },
        });
    }

    /// <summary>
    /// With no e-mail server, the verification token is the answer itself. The same for every address: whether one
    /// is invited is not told here; the sign-up itself asks for the invitation code.
    /// </summary>
    private static async Task<IResult> SendVerification(HttpRequest req)
    {
        var body = await req.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var email = (body.Str("email") ?? "").Trim().ToLowerInvariant();
        return Results.Json(Secrets.Sha256("verify|" + email));
    }

    /// <summary>Wrong invitation codes for one invitation before the administrator is told (twice as many per address: refused for 15 minutes).</summary>
    public const int MaxWrongInviteCodes = 10;

    private static readonly ConcurrentDictionary<string, (int Count, DateTime Since)> WrongCodes = new();

    /// <summary>The weakest Argon2id memory accepted, in MiB (as the Bitwarden apps).</summary>
    public const int MinArgon2MemoryMiB = 16;

    private static async Task<IResult> Register(HttpRequest req, VaultDb db, ServerSettings settings)
    {
        var body = await req.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var email = (body.Str("email") ?? "").Trim().ToLowerInvariant();
        var invitation = await db.Invitations.FirstOrDefaultAsync(i => i.Email == email && i.ExpirationDate > DateTime.UtcNow);
        // One answer whether the address is invited or not, the code wrong or missing: nobody learns who is about to join.
        const string refused = "Sign-up needs an invitation and its code: check the code, or ask your administrator for a new invitation.";
        // Wrong codes are limited per address of the caller (a code has 59 bits: guessing is hopeless, but no flood).
        // The invitation itself stays: cancelling it would let anybody stop the arrival of a colleague.
        var from = AddressGroup(req.HttpContext.Connection.RemoteIpAddress) ?? "";
        // The try is taken before the code is looked at, in one step, and given back when the code is right.
        var now = DateTime.UtcNow;
        if (WrongCodes.Count > 10_000)
            foreach (var old in WrongCodes.Where(p => now - p.Value.Since > TimeSpan.FromMinutes(15)).Select(p => p.Key).ToList()) WrongCodes.TryRemove(old, out _);
        var tries = WrongCodes.AddOrUpdate(from, _ => (1, now), (_, u) => now - u.Since > TimeSpan.FromMinutes(15) ? (1, now) : (u.Count + 1, u.Since));
        if (tries.Count > settings.MaxWrongInviteCodesPerAddress)
            return Json.Error("Too many sign-up attempts from this address: try again in 15 minutes.", 429);
        if (invitation?.CodeHash is null || !InviteCodes.Matches(body.Str("pkInviteCode"), invitation.CodeHash))
        {
            // Told to the administrator once, when the wrong codes for an invitation reach the threshold.
            if (invitation?.CodeHash is not null)
            {
                // Behind the gate of the address, as wrong passwords: one step at a time, so the step that reaches the
                // threshold is seen by exactly one request and the administrator is told exactly once. The gates live in
                // the server process, like the one that keeps a single organization: one server per database.
                var gate = Gate(invitation.Email);
                await gate.WaitAsync();
                try
                {
                    await db.Invitations.Where(i => i.Id == invitation.Id).ExecuteUpdateAsync(u => u.SetProperty(i => i.FailedCodes, i => i.FailedCodes + 1));
                    var count = await db.Invitations.Where(i => i.Id == invitation.Id).Select(i => i.FailedCodes).SingleAsync();
                    if (count == MaxWrongInviteCodes)
                    {
                        Audit.Log(db, EventTypes.InvitationCodesWrong, null, detail: invitation.Email, ip: from);
                        await db.SaveChangesAsync();
                    }
                }
                finally { gate.Release(); }
            }
            return Json.Error(refused);
        }
        WrongCodes.AddOrUpdate(from, _ => (0, now), (_, u) => (Math.Max(0, u.Count - 1), u.Since));
        if (await db.Users.AnyAsync(u => u.Email == email)) return Json.Error("An account with this address exists already.");

        var hash = body.Str("masterPasswordHash");
        var key = body.Str("key") ?? body.Str("userSymmetricKey");
        var keys = (body.Get("keys") ?? body.Get("userAsymmetricKeys")) as JsonObject;
        var kdfText = body.Str("kdf");
        var kdf = 0;
        if (kdfText is not null && (!int.TryParse(kdfText, out kdf) || kdf is not (0 or 1))) return Json.Error("Unknown key derivation.");
        var iterations = int.TryParse(body.Str("kdfIterations"), out var it) ? it : 600_000;
        int? memory = int.TryParse(body.Str("kdfMemory"), out var m) ? m : null;
        int? parallelism = int.TryParse(body.Str("kdfParallelism"), out var p) ? p : null;
        if (string.IsNullOrEmpty(hash) || !BwCrypto.IsEncString(key)) return Json.Error("Incomplete registration.");
        // Keys of the usual sizes only: an oversized one would travel in every answer to the account.
        if (key!.Length > 2048 || hash.Length > 512 || keys?.Str("publicKey") is { Length: > 4096 } || keys?.Str("encryptedPrivateKey") is { Length: > 16384 }
            || (body.Get("pqKeys") as JsonObject)?.Str("encryptedPrivateKey") is { Length: > 16384 } || (body.Get("pqKeys") as JsonObject)?.Str("publicKey") is { Length: > 4096 })
            return Json.Error("A key is too large.");
        if (kdf == 0 && iterations < 600_000) return Json.Error("The key derivation is too weak: at least 600,000 PBKDF2 iterations.");
        if (kdf == 1 && (iterations < 2 || memory is not >= MinArgon2MemoryMiB || parallelism is not >= 1))
            return Json.Error($"The key derivation is too weak: Argon2id needs at least 2 iterations, {MinArgon2MemoryMiB} MiB of memory and 1 thread.");

        var user = new User
        {
            Email = email,
            Name = body.Str("name")?.Trim() is { Length: > 0 and <= VaultApi.MaxNameLength } n ? n : null,
            MasterPasswordHash = Secrets.HashLogin(hash),
            MasterPasswordHint = null, // hints are refused (NIST SP 800-63B-4)
            Key = key!,
            PublicKey = keys?.Str("publicKey"),
            PrivateKey = keys?.Str("encryptedPrivateKey"),
            Kdf = kdf,
            KdfIterations = iterations,
            KdfMemory = kdf == 1 ? memory : null,
            KdfParallelism = kdf == 1 ? parallelism : null,
        };
        // Passwordkept also sends its post-quantum key pair.
        if (body.Get("pqKeys") is JsonObject pq)
        {
            if (!PqKeys.Valid(pq.Str("publicKey"), pq.Str("encryptedPrivateKey"))) return Json.Error("Invalid post-quantum keys.");
            user.PqPublicKey = pq.Str("publicKey");
            user.PqPrivateKey = pq.Str("encryptedPrivateKey");
        }
        db.Users.Add(user);
        db.Invitations.Remove(invitation);
        // A pending invitation to the organization becomes "accepted": an administrator confirms it.
        foreach (var ou in await db.OrgUsers.Where(o => o.Email == email && o.Status == OrgUserStatus.Invited).ToListAsync())
        {
            ou.UserId = user.Id;
            ou.Status = OrgUserStatus.Accepted;
        }
        await db.SaveChangesAsync();
        return Results.Ok(new { @object = "register" });
    }
}
