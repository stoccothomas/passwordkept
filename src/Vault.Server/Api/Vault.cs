// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>Profile, synchronization, items and folders.</summary>
public static class VaultApi
{
    /// <summary>The longest name shown next to the e-mail, as in the Bitwarden apps.</summary>
    public const int MaxNameLength = 50;

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization();
        api.MapGet("/accounts/profile", async (HttpContext ctx, VaultDb db) =>
            await With(ctx, db, async c => Results.Json(await Profile(db, c), Json.Options)));
        // The name shown to colleagues next to the e-mail (the Bitwarden apps change it here too).
        async Task<IResult> SetProfile(HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (body.ContainsKey("name"))
            {
                var name = body.Str("name")?.Trim();
                if (name is { Length: > MaxNameLength }) return Json.Error($"The name is longer than {MaxNameLength} characters.");
                c.User.Name = string.IsNullOrEmpty(name) ? null : name;
                c.User.RevisionDate = DateTime.UtcNow;
                await db.SaveChangesAsync();
            }
            return Results.Json(await Profile(db, c), Json.Options);
        });
        api.MapPut("/accounts/profile", SetProfile);
        api.MapPost("/accounts/profile", SetProfile);
        api.MapGet("/accounts/revision-date", async (HttpContext ctx, VaultDb db) =>
            await With(ctx, db, c => Task.FromResult(Results.Json(new DateTimeOffset(c.User.AccountRevisionDate).ToUnixTimeMilliseconds()))));
        api.MapPost("/accounts/keys", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (c.User.PublicKey is not null) return Json.Error("The keys are set already.");
            if (body.Str("publicKey") is not { Length: > 0 and <= 4096 } || body.Str("encryptedPrivateKey") is not { Length: > 0 and <= 16384 })
                return Json.Error("Invalid keys.");
            c.User.PublicKey = body.Str("publicKey");
            c.User.PrivateKey = body.Str("encryptedPrivateKey");
            await db.SaveChangesAsync();
            return Results.Json(await Profile(db, c), Json.Options);
        }));
        api.MapPost("/accounts/key-management/user-key-id", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var id = body.Str("userKeyId");
            if (string.IsNullOrEmpty(id) || id.Length > 64) return Json.Error("Invalid key id.");
            c.User.UserKeyId = id;
            await db.SaveChangesAsync();
            return Results.Ok();
        }));
        // Public key of another user, to seal a key for them: only between members of the same organization.
        api.MapGet("/users/{id:guid}/public-key", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var mine = await db.OrgUsers.Where(o => o.UserId == c.User.Id && o.Status == OrgUserStatus.Confirmed).Select(o => o.OrganizationId).ToListAsync();
            var shared = await db.OrgUsers.AnyAsync(o => o.UserId == id && mine.Contains(o.OrganizationId));
            var u = shared ? await db.Users.FindAsync(id) : null;
            return u?.PublicKey is null ? Results.NotFound() : Results.Json(new { userId = u.Id, publicKey = u.PublicKey, @object = "userKey" }, Json.Options);
        }));
        api.MapGet("/sync", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => Sync(ctx, db, c)));

        api.MapGet("/ciphers", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var userData = await db.CipherUserData.Where(u => u.UserId == c.User.Id).ToDictionaryAsync(u => u.CipherId);
            return Results.Json(new { data = (await Access.Visible(db, c)).Select(a => CipherJson(a, db, c, userData: userData)).ToList(), @object = "list" }, Json.Options);
        }));
        api.MapGet("/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db, Audit audit) => await With(ctx, db, async c =>
        {
            var a = await Access.One(db, c, id);
            return a is null ? Results.NotFound() : await OpenOneAsync(db, audit, c, a, logEveryItem: false);
        }));
        api.MapPost("/ciphers", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => CreateCipher(ctx, db, c, null)));
        api.MapPost("/ciphers/create", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var cipher = body.Get("cipher") as JsonObject ?? [];
            if (Ids(body) is not { } cols) return Json.Error("Invalid collection id.");
            return await CreateCipher(ctx, db, c, (cipher, cols));
        }));
        api.MapPost("/ciphers/admin", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var cipher = body.Get("cipher") as JsonObject ?? [];
            if (Ids(body) is not { } cols) return Json.Error("Invalid collection id.");
            return await CreateCipher(ctx, db, c, (cipher, cols));
        }));
        api.MapPut("/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => UpdateCipher(id, ctx, db, c)));
        api.MapPost("/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => UpdateCipher(id, ctx, db, c)));
        // Folder and favourite are personal: anyone who sees the item may set them, read-only or not.
        api.MapPut("/ciphers/{id:guid}/partial", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var a = await Access.One(db, c, id);
            if (a is null) return Results.NotFound();
            await SetUserData(db, c, id, await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? []);
            c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Json(CipherJson(a, db, c), Json.Options);
        }));
        api.MapPut("/ciphers/share", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => ShareCiphers(ctx, db, c)));
        api.MapPost("/ciphers/share", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => ShareCiphers(ctx, db, c)));
        api.MapPut("/ciphers/{id:guid}/share", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => ShareCipher(id, ctx, db, c)));
        api.MapPost("/ciphers/{id:guid}/share", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => ShareCipher(id, ctx, db, c)));
        api.MapPut("/ciphers/{id:guid}/collections", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => SetCollections(id, ctx, db, c)));
        api.MapPost("/ciphers/{id:guid}/collections", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => SetCollections(id, ctx, db, c)));
        // The same for the current apps: answered as {unavailable, cipher}; "shared-folders" is the newer name of the collections.
        api.MapPut("/ciphers/{id:guid}/collections_v2", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => SetCollections(id, ctx, db, c, optional: true)));
        api.MapPost("/ciphers/{id:guid}/collections_v2", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => SetCollections(id, ctx, db, c, optional: true)));
        api.MapPut("/ciphers/{id:guid}/shared-folders_v2", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => SetCollections(id, ctx, db, c, "sharedFolderIds", optional: true)));
        api.MapPut("/ciphers/{id:guid}/delete", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => DeleteCipher(id, db, c, soft: true)));
        api.MapDelete("/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => DeleteCipher(id, db, c, soft: false)));
        api.MapPost("/ciphers/{id:guid}/delete", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => DeleteCipher(id, db, c, soft: false)));
        api.MapPut("/ciphers/{id:guid}/restore", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, c => RestoreCipher(id, db, c)));

        // Many items at once (the apps' bulk actions, {"ids": [...]}): the single action for each, with its checks.
        api.MapPut("/ciphers/delete", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => Bulk(ctx, db, c, id => DeleteCipher(id, db, c, soft: true))));
        api.MapDelete("/ciphers", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => Bulk(ctx, db, c, id => DeleteCipher(id, db, c, soft: false))));
        api.MapPost("/ciphers/delete", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => Bulk(ctx, db, c, id => DeleteCipher(id, db, c, soft: false))));
        api.MapPut("/ciphers/restore", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => Bulk(ctx, db, c, id => RestoreCipher(id, db, c), async ids =>
        {
            var restored = new List<JsonObject>();
            foreach (var id in ids) restored.Add(CipherJson((await Access.One(db, c, id))!, db, c));
            return Results.Json(new { data = restored, @object = "list" }, Json.Options);
        })));
        api.MapPut("/ciphers/move", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => MoveCiphers(ctx, db, c)));
        api.MapPost("/ciphers/move", async (HttpContext ctx, VaultDb db) => await With(ctx, db, c => MoveCiphers(ctx, db, c)));

        api.MapGet("/folders", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
            Results.Json(new { data = (await db.Folders.Where(f => f.UserId == c.User.Id).ToListAsync()).Select(FolderJson), @object = "list" }, Json.Options)));
        api.MapPost("/folders", async (HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (Json.FirstClearText(body.Get("name")) is not null) return Json.Error("The folder name must be encrypted.");
            if (body.Str("name") is { Length: > Organizations.MaxNameLength }) return Json.Error("The folder name is too long.");
            var f = new Folder { UserId = c.User.Id, Name = body.Str("name") ?? "" };
            db.Folders.Add(f);
            c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Json(FolderJson(f), Json.Options);
        }));
        api.MapPut("/folders/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var f = await db.Folders.FirstOrDefaultAsync(x => x.Id == id && x.UserId == c.User.Id);
            if (f is null) return Results.NotFound();
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (Json.FirstClearText(body.Get("name")) is not null) return Json.Error("The folder name must be encrypted.");
            if (body.Str("name") is { Length: > Organizations.MaxNameLength }) return Json.Error("The folder name is too long.");
            f.Name = body.Str("name") ?? f.Name;
            f.RevisionDate = c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Json(FolderJson(f), Json.Options);
        }));
        api.MapDelete("/folders/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db) => await With(ctx, db, async c =>
        {
            var f = await db.Folders.FirstOrDefaultAsync(x => x.Id == id && x.UserId == c.User.Id);
            if (f is null) return Results.NotFound();
            foreach (var ud in await db.CipherUserData.Where(u => u.UserId == c.User.Id && u.FolderId == id).ToListAsync()) ud.FolderId = null;
            db.Folders.Remove(f);
            c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Ok();
        }));
    }

    /// <summary>Runs the endpoint for an authenticated, valid caller; 401 otherwise.</summary>
    public static async Task<IResult> With(HttpContext ctx, VaultDb db, Func<Caller, Task<IResult>> run)
    {
        var caller = await Caller.FromAsync(ctx, db);
        if (caller is not null) return await run(caller);
        // The session ended (password changed, account disabled): said as the token's own refusal, so that a client
        // tells it from a proxy asking for a password of its own.
        ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
        return Results.Unauthorized();
    }

    /// <summary>
    /// One item opened alone, through the Bitwarden path or Passwordkept's: an item of the organization counts against
    /// the limit of items opened in little time, and a reserved one (any, with <paramref name="logEveryItem"/>) is logged.
    /// </summary>
    internal static async Task<IResult> OpenOneAsync(VaultDb db, Audit audit, Caller c, CipherAccess a, bool logEveryItem, bool decision = false)
    {
        if (a.Cipher.OrganizationId is { } org)
        {
            Audit.Limit? counted = decision ? audit.AllowDecisionView(db, c, org) : audit.AllowView(db, c, org) ? Audit.Limit.Normal : null;
            if (counted is null)
            {
                await db.SaveChangesAsync();
                return Json.Error("Too many items opened in little time: wait a minute. The administrator has been told.", 429);
            }
            // Fetched to decide: said in the log, with the limit it was counted against (the one of every item, or the
            // allowance of decisions over it).
            var detail = !decision ? null : counted == Audit.Limit.Decision
                ? "per decidere il tipo di una raccolta (oltre il limite normale, quota per le decisioni)"
                : "per decidere il tipo di una raccolta (entro il limite normale)";
            if (a.Reserved || logEveryItem) Audit.Log(db, EventTypes.ItemFetched, c, org, a.Cipher.Id, detail: detail);
            await db.SaveChangesAsync();
        }
        return Results.Json(CipherJson(a, db, c, full: true), Json.Options);
    }

    /// <summary>The "collectionIds" of a request, each once; null when one is not an id.</summary>
    internal static List<Guid>? Ids(JsonObject body, string name = "collectionIds")
    {
        var list = new List<Guid>();
        foreach (var n in body.Get(name) as JsonArray ?? [])
        {
            if (!Guid.TryParse(n?.ToString(), out var id)) return null;
            if (!list.Contains(id)) list.Add(id);
        }
        return list;
    }

    // ------------------------------------------------------------ JSON shapes

    public static async Task<object> Profile(VaultDb db, Caller c)
    {
        var orgs = new List<object>();
        foreach (var m in await db.OrgUsers.Where(o => o.UserId == c.User.Id && o.Status != OrgUserStatus.Invited).ToListAsync())
        {
            var org = await db.Organizations.FindAsync(m.OrganizationId);
            if (org is null) continue;
            orgs.Add(new Dictionary<string, object?>
            {
                ["id"] = org.Id, ["name"] = org.Name, ["key"] = m.Status == OrgUserStatus.Confirmed ? m.Key : null,
                ["pqKey"] = c.IsPasswordkept && m.Status == OrgUserStatus.Confirmed ? m.PqKey : null,
                ["reservedKeyExists"] = await db.OrgUsers.AnyAsync(x => x.OrganizationId == org.Id && x.PqKey != null),
                // Account recovery (Passwordkept only): the rule, its public key, the private key sealed for this
                // owner or administrator, and whether this member is enrolled.
                ["pkRecoveryPolicy"] = c.IsPasswordkept ? org.RecoveryPolicy : null,
                ["pkRecoveryPublicKey"] = c.IsPasswordkept ? org.RecoveryPublicKey : null,
                ["pkRecoveryPublicKeyCheck"] = c.IsPasswordkept ? org.RecoveryPublicKeyCheck : null,
                ["pkRecoveryKey"] = c.IsPasswordkept && m.Status == OrgUserStatus.Confirmed && Access.IsAdmin(m) ? m.RecoveryKey : null,
                ["pkRecoveryEnrolled"] = c.IsPasswordkept ? m.ResetPasswordKey is not null : null,
                // The list of the collections and of their kinds (Passwordkept only, confirmed members): sealed with a key
                // derived from the reserved key, read only by whoever holds it.
                ["pkManifest"] = c.IsPasswordkept && m.Status == OrgUserStatus.Confirmed ? org.Manifest : null,
                ["pkManifestVersion"] = c.IsPasswordkept && m.Status == OrgUserStatus.Confirmed ? org.ManifestVersion : null,
                ["status"] = (int)m.Status, ["type"] = (int)m.Type, ["enabled"] = m.Status != OrgUserStatus.Revoked,
                ["userId"] = c.User.Id, ["organizationUserId"] = m.Id, ["hasPublicAndPrivateKeys"] = org.PublicKey is not null,
                ["useGroups"] = false, ["useDirectory"] = false, ["useEvents"] = true, ["useTotp"] = true, ["use2fa"] = true,
                ["useApi"] = false, ["useSso"] = false, ["useKeyConnector"] = false, ["keyConnectorEnabled"] = false, ["keyConnectorUrl"] = null, ["usePolicies"] = false, ["useResetPassword"] = false,
                ["useCustomPermissions"] = false, ["useSecretsManager"] = false, ["usePasswordManager"] = true, ["useActivateAutofillPolicy"] = false,
                ["selfHost"] = true, ["usersGetPremium"] = true, ["seats"] = null, ["maxCollections"] = null, ["maxStorageGb"] = null,
                ["ssoBound"] = false, ["identifier"] = null, ["resetPasswordEnrolled"] = false, ["accessSecretsManager"] = false,
                ["planProductType"] = 3, ["productTierType"] = 3, ["limitCollectionCreation"] = org.LimitCollectionCreation, ["limitCollectionDeletion"] = org.LimitCollectionCreation,
                ["allowAdminAccessToAllCollectionItems"] = org.AllowAdminAccessAll, ["familySponsorshipAvailable"] = false,
                ["permissions"] = new Dictionary<string, bool>
                {
                    ["accessEventLogs"] = Access.IsAdmin(m), ["accessImportExport"] = Access.IsAdmin(m), ["accessReports"] = Access.IsAdmin(m),
                    ["createNewCollections"] = Access.IsAdmin(m) || !org.LimitCollectionCreation,
                    ["editAnyCollection"] = Access.IsAdmin(m) && org.AllowAdminAccessAll, ["deleteAnyCollection"] = Access.IsAdmin(m) && org.AllowAdminAccessAll,
                    ["manageGroups"] = false, ["managePolicies"] = false, ["manageSso"] = false, ["manageUsers"] = Access.IsAdmin(m),
                    ["manageResetPassword"] = false, ["manageScim"] = false,
                },
                ["object"] = "profileOrganization",
            });
        }
        return new Dictionary<string, object?>
        {
            ["id"] = c.User.Id, ["name"] = c.User.Name, ["email"] = c.User.Email, ["emailVerified"] = true, ["premium"] = true,
            ["premiumFromOrganization"] = false, ["masterPasswordHint"] = null, ["culture"] = "it-IT", ["twoFactorEnabled"] = false,
            ["key"] = c.User.Key, ["privateKey"] = c.User.PrivateKey, ["securityStamp"] = c.User.SecurityStamp,
            ["accountKeys"] = c.User.PublicKey is null ? null : new Dictionary<string, object>
            {
                ["publicKeyEncryptionKeyPair"] = new Dictionary<string, object?> { ["publicKey"] = c.User.PublicKey, ["wrappedPrivateKey"] = c.User.PrivateKey, ["object"] = "publicKeyEncryptionKeyPair" },
                ["object"] = "privateKeys",
            },
            ["pqPublicKey"] = c.IsPasswordkept ? c.User.PqPublicKey : null,
            ["pqPrivateKey"] = c.IsPasswordkept ? c.User.PqPrivateKey : null,
            // There is one organization per server: who is not in it must not be offered to create another.
            ["pkOrganizationExists"] = c.IsPasswordkept ? await db.Organizations.AnyAsync() : (bool?)null,
            ["forcePasswordReset"] = c.User.ForcePasswordReset, ["usesKeyConnector"] = false, ["avatarColor"] = null, ["creationDate"] = c.User.CreationDate,
            ["organizations"] = orgs, ["providers"] = Array.Empty<object>(), ["providerOrganizations"] = Array.Empty<object>(),
            ["object"] = "profile",
        };
    }

    private static object FolderJson(Folder f) => new { id = f.Id, name = f.Name, revisionDate = f.RevisionDate, @object = "folder" };

    // Fields of an item that hold secrets: left out of the list Passwordkept gets for reserved collections.
    private static readonly string[] SecretParts = ["notes", "fields", "passwordHistory", "card", "identity", "sshKey"];

    public static JsonObject CipherJson(CipherAccess a, VaultDb db, Caller c, bool full = false, Dictionary<Guid, CipherUserData>? userData = null)
    {
        var o = JsonNode.Parse(a.Cipher.Data) as JsonObject ?? [];
        // Reserved items reach Passwordkept as a list without secrets; each one is opened on its own, counted and logged.
        if (a.Reserved && !full)
        {
            foreach (var p in SecretParts) o.Remove(p);
            if (o["login"] is JsonObject login) { login.Remove("password"); login.Remove("totp"); login.Remove("fido2Credentials"); }
        }
        var ud = userData is not null ? userData.GetValueOrDefault(a.Cipher.Id)
                 : db.CipherUserData.Local.FirstOrDefault(u => u.CipherId == a.Cipher.Id && u.UserId == c.User.Id)
                   ?? db.CipherUserData.FirstOrDefault(u => u.CipherId == a.Cipher.Id && u.UserId == c.User.Id);
        o["id"] = a.Cipher.Id.ToString();
        o["organizationId"] = a.Cipher.OrganizationId?.ToString();
        o["folderId"] = ud?.FolderId?.ToString();
        o["favorite"] = ud?.Favorite ?? false;
        o["type"] = a.Cipher.Type;
        o["reprompt"] = a.Cipher.Reprompt;
        o["key"] = a.Cipher.Key;
        o["edit"] = a.Edit;
        o["viewPassword"] = a.ViewPassword;
        o["permissions"] = new JsonObject { ["delete"] = a.Edit, ["restore"] = a.Edit };
        o["organizationUseTotp"] = true;
        o["collectionIds"] = new JsonArray(a.CollectionIds.Select(x => (JsonNode)x.ToString()).ToArray());
        o["revisionDate"] = a.Cipher.RevisionDate;
        o["creationDate"] = a.Cipher.CreationDate;
        o["deletedDate"] = a.Cipher.DeletedDate;
        o["attachments"] = null;
        o["reserved"] = a.Reserved;
        o["object"] = "cipherDetails";
        return o;
    }

    // ------------------------------------------------------------ handlers

    private static async Task<IResult> Sync(HttpContext ctx, VaultDb db, Caller c)
    {
        var visible = await Access.Visible(db, c);
        var collections = new List<object>();
        foreach (var m in await Access.ConfirmedMemberships(db, c.User.Id))
        {
            var reach = await Access.Collections(db, m);
            // What this device now holds: kept for the exit list, also after the member leaves.
            await ExitLists.RecordAsync(db, m, c.User, reach, await Access.SeesAll(db, m));
            foreach (var (id, cu) in reach)
            {
                var col = await db.Collections.FindAsync(id);
                if (col is null || (col.Reserved && !c.IsPasswordkept)) continue;
                collections.Add(new { id = col.Id, organizationId = col.OrganizationId, name = col.Name, externalId = col.ExternalId,
                    readOnly = cu.ReadOnly, hidePasswords = cu.HidePasswords, manage = cu.Manage, reserved = col.Reserved, @object = "collectionDetails" });
            }
        }
        await db.SaveChangesAsync();
        var folders = (await db.Folders.Where(f => f.UserId == c.User.Id).ToListAsync()).Select(FolderJson).ToList();
        // Folder and favourite of every item, read once (looked up per item, a sync of thousands of items stayed slow).
        var userData = await db.CipherUserData.Where(u => u.UserId == c.User.Id).ToDictionaryAsync(u => u.CipherId);
        return Results.Json(new Dictionary<string, object?>
        {
            ["profile"] = await Profile(db, c),
            ["folders"] = folders,
            ["collections"] = collections,
            ["ciphers"] = visible.Select(a => CipherJson(a, db, c, userData: userData)).ToList(),
            ["domains"] = new { equivalentDomains = Array.Empty<object>(), globalEquivalentDomains = Array.Empty<object>(), @object = "domains" },
            ["policies"] = Array.Empty<object>(),
            ["sends"] = Array.Empty<object>(),
            // How this account unlocks: the Android app reads it at every sync and, without it, takes the account for
            // one with no master password, finds no way to unlock and goes back to the login page.
            ["userDecryption"] = new Dictionary<string, object?>
            {
                ["masterPasswordUnlock"] = c.User.Key is null ? null : new Dictionary<string, object?>
                {
                    ["kdf"] = new Dictionary<string, object?> { ["kdfType"] = c.User.Kdf, ["iterations"] = c.User.KdfIterations, ["memory"] = c.User.KdfMemory, ["parallelism"] = c.User.KdfParallelism },
                    ["masterKeyEncryptedUserKey"] = c.User.Key,
                    ["salt"] = c.User.Email,
                },
            },
            ["object"] = "sync",
        }, Json.Options);
    }

    private static readonly string[] ServerParts = ["id", "organizationId", "folderId", "favorite", "lastKnownRevisionDate", "collectionIds",
        "attachments", "attachments2", "edit", "viewPassword", "permissions", "revisionDate", "creationDate", "deletedDate", "object", "reserved", "organizationUseTotp"];

    /// <summary>The longest sealed value of an item: a note of tens of thousands of characters, sealed, fits.</summary>
    public const int MaxSealedValueLength = 100_000;
    /// <summary>The largest item, as stored.</summary>
    public const int MaxItemLength = 1_000_000;

    /// <summary>Keeps the sealed parts of an item; refuses one with a secret in clear, or too large.</summary>
    private static (string? Data, string? Error) SealedData(JsonObject body)
    {
        var data = new JsonObject();
        foreach (var (k, v) in body)
            if (k.Length > 0 && !ServerParts.Contains(k, StringComparer.OrdinalIgnoreCase)) data[char.ToLowerInvariant(k[0]) + k[1..]] = v?.DeepClone();
        if (!Vault.Core.Bitwarden.BwCrypto.IsEncString(data["name"]?.ToString())) return (null, "The item name must be encrypted.");
        var clear = Json.FirstClearText(data);
        // Only where the clear value is, never the value: the log must not keep what the server refused to keep.
        if (clear is not null && Environment.GetEnvironmentVariable("PK_LOG_UNKNOWN") == "1") Console.WriteLine("REFUSED ITEM field " + clear);
        if (clear is not null) return (null, $"A value is not encrypted: {clear}");
        if (Json.FirstLongerThan(data, MaxSealedValueLength) is { } longPath) return (null, $"A value is too long: {longPath}");
        var text = data.ToJsonString();
        return text.Length > MaxItemLength ? (null, "The item is too large.") : (text, null);
    }

    /// <summary>Folder and favourite of an item for the caller, made when there are none yet.</summary>
    private static async Task<CipherUserData> UserData(VaultDb db, Caller c, Guid cipherId)
    {
        var ud = await db.CipherUserData.FindAsync(cipherId, c.User.Id);
        if (ud is null) { ud = new CipherUserData { CipherId = cipherId, UserId = c.User.Id }; db.CipherUserData.Add(ud); }
        return ud;
    }

    private static async Task SetUserData(VaultDb db, Caller c, Guid cipherId, JsonObject body)
    {
        var ud = await UserData(db, c, cipherId);
        var folder = body.Str("folderId");
        ud.FolderId = Guid.TryParse(folder, out var f) && await db.Folders.AnyAsync(x => x.Id == f && x.UserId == c.User.Id) ? f : null;
        ud.Favorite = bool.TryParse(body.Str("favorite"), out var fav) && fav;
    }

    private static async Task<IResult> CreateCipher(HttpContext ctx, VaultDb db, Caller c, (JsonObject Cipher, List<Guid> Collections)? shared)
    {
        var body = shared?.Cipher ?? await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var (data, error) = SealedData(body);
        if (data is null) return Json.Error(error!);
        Guid? orgId = null;
        if (body.Str("organizationId") is { Length: > 0 } orgText)
        {
            if (!Guid.TryParse(orgText, out var o)) return Json.Error("Invalid organization.");
            orgId = o;
        }
        var cipher = new Cipher { Type = int.TryParse(body.Str("type"), out var t) ? t : 1, Data = data, Key = body.Str("key"), Reprompt = int.TryParse(body.Str("reprompt"), out var r) ? r : 0 };
        var cols = shared?.Collections ?? [];
        if (orgId is { } org)
        {
            var m = (await Access.ConfirmedMemberships(db, c.User.Id)).FirstOrDefault(x => x.OrganizationId == org);
            if (m is null) return Json.Error("You are not a member of this organization.", 403);
            if (cols.Count == 0) return Json.Error("An item of the organization needs at least one collection.");
            var reach = await Access.Collections(db, m);
            var all = await Access.SeesAll(db, m);
            if (cols.Any(id => !reach.TryGetValue(id, out var p) || (p.ReadOnly && !all)))
                return Json.Error("You cannot add items to this collection.", 403);
            cipher.OrganizationId = org;
            foreach (var id in cols) db.CollectionCiphers.Add(new CollectionCipher { CollectionId = id, CipherId = cipher.Id });
        }
        else cipher.UserId = c.User.Id;
        db.Ciphers.Add(cipher);
        await SetUserData(db, c, cipher.Id, body);
        Audit.Log(db, EventTypes.CipherCreated, c, orgId, cipher.Id);
        await Touch(db, cipher);
        await db.SaveChangesAsync();
        var a = (await Access.One(db, c, cipher.Id))!;
        return Results.Json(CipherJson(a, db, c, full: true), Json.Options);
    }

    private static async Task<IResult> UpdateCipher(Guid id, HttpContext ctx, VaultDb db, Caller c)
    {
        var a = await Access.One(db, c, id);
        if (a is null) return Results.NotFound();
        if (!a.Edit) return Json.Error("You cannot change this item.", 403);
        var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        await SetUserData(db, c, id, body);
        {
            var (data, error) = SealedData(body);
            if (data is null) return Json.Error(error!);
            // A stale copy must not overwrite a newer one silently.
            if (body.Str("lastKnownRevisionDate") is { Length: > 0 } knownText
                && !DateTime.TryParse(knownText, null, System.Globalization.DateTimeStyles.AdjustToUniversal, out _))
                return Json.Error("Invalid revision date.");
            if (DateTime.TryParse(body.Str("lastKnownRevisionDate"), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var known)
                // Passwordkept keeps the date exactly: precise to the millisecond, since two clients that come back online
                // together save within the same second. The Bitwarden apps round it: one second, as their own server does.
                && a.Cipher.RevisionDate - known > (c.IsPasswordkept ? TimeSpan.FromMilliseconds(1) : TimeSpan.FromSeconds(1)))
                return Json.Error("The item was changed by someone else: sync and try again.");
            a.Cipher.Data = data;
            a.Cipher.Key = body.Str("key");
            a.Cipher.Type = int.TryParse(body.Str("type"), out var t) ? t : a.Cipher.Type;
            a.Cipher.Reprompt = int.TryParse(body.Str("reprompt"), out var r) ? r : 0;
            a.Cipher.RevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.CipherUpdated, c, a.Cipher.OrganizationId, id);
            await Touch(db, a.Cipher);
        }
        await db.SaveChangesAsync();
        return Results.Json(CipherJson((await Access.One(db, c, id))!, db, c, full: true), Json.Options);
    }

    /// <summary>A personal item moved into the organization, re-encrypted by the client with the organization key.</summary>
    /// <summary>The most items shared in one request.</summary>
    public const int MaxBulkShare = 500;

    /// <summary>
    /// Many personal items into the organization at once (Bitwarden's PUT /api/ciphers/share): all of them or none.
    /// Each comes sealed again by the client with the organization key, as for one item.
    /// </summary>
    private static async Task<IResult> ShareCiphers(HttpContext ctx, VaultDb db, Caller c)
    {
        var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var list = (body.Get("ciphers") as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        if (Ids(body) is not { } cols) return Json.Error("Invalid collection id.");
        if (list.Count == 0) return Json.Error("No items given.");
        if (list.Count > MaxBulkShare) return Json.Error($"At most {MaxBulkShare} items at a time.");
        var orgs = list.Select(x => x.Str("organizationId")).Distinct().ToList();
        if (orgs.Count != 1 || !Guid.TryParse(orgs[0], out var org)) return Json.Error("All the items must go to the same organization.");
        var m = (await Access.ConfirmedMemberships(db, c.User.Id)).FirstOrDefault(x => x.OrganizationId == org);
        if (m is null) return Json.Error("You are not a member of this organization.", 403);
        var reach = await Access.Collections(db, m);
        var all = await Access.SeesAll(db, m);
        if (cols.Count == 0 || cols.Any(x => !reach.TryGetValue(x, out var p) || (p.ReadOnly && !all)))
            return Json.Error("You cannot add items to this collection.", 403);
        // Checked all before anything changes.
        var ready = new List<(Cipher Cipher, string Data, string? Key)>();
        foreach (var inner in list)
        {
            if (!Guid.TryParse(inner.Str("id"), out var id)) return Json.Error("An item has no id.");
            var cipher = await db.Ciphers.FirstOrDefaultAsync(x => x.Id == id && x.UserId == c.User.Id);
            if (cipher is null) return Json.Error($"Item {id} is not one of your personal items.", 404);
            if (ready.Any(r => r.Cipher.Id == id)) return Json.Error($"Item {id} is given twice.");
            var (data, error) = SealedData(inner);
            if (data is null) return Json.Error(error!);
            ready.Add((cipher, data, inner.Str("key")));
        }
        foreach (var (cipher, data, key) in ready)
        {
            cipher.Data = data;
            cipher.Key = key;
            cipher.UserId = null;
            cipher.OrganizationId = org;
            cipher.RevisionDate = DateTime.UtcNow;
            foreach (var x in cols) db.CollectionCiphers.Add(new CollectionCipher { CollectionId = x, CipherId = cipher.Id });
            Audit.Log(db, EventTypes.CipherUpdated, c, org, cipher.Id, detail: "condiviso con l'organizzazione");
        }
        await Touch(db, ready[0].Cipher);
        await db.SaveChangesAsync();
        var answer = new List<JsonObject>();
        foreach (var (cipher, _, _) in ready) answer.Add(CipherJson((await Access.One(db, c, cipher.Id))!, db, c, full: true));
        return Results.Json(new { data = answer, @object = "list" }, Json.Options);
    }

    private static async Task<IResult> ShareCipher(Guid id, HttpContext ctx, VaultDb db, Caller c)
    {
        var cipher = await db.Ciphers.FirstOrDefaultAsync(x => x.Id == id && x.UserId == c.User.Id);
        if (cipher is null) return Results.NotFound();
        var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        var inner = body.Get("cipher") as JsonObject ?? [];
        if (Ids(body) is not { } cols) return Json.Error("Invalid collection id.");
        if (!Guid.TryParse(inner.Str("organizationId"), out var org)) return Json.Error("No organization given.");
        var m = (await Access.ConfirmedMemberships(db, c.User.Id)).FirstOrDefault(x => x.OrganizationId == org);
        if (m is null) return Json.Error("You are not a member of this organization.", 403);
        var reach = await Access.Collections(db, m);
        var all = await Access.SeesAll(db, m);
        if (cols.Count == 0 || cols.Any(x => !reach.TryGetValue(x, out var p) || (p.ReadOnly && !all)))
            return Json.Error("You cannot add items to this collection.", 403);
        var (data, error) = SealedData(inner);
        if (data is null) return Json.Error(error!);
        cipher.Data = data;
        cipher.Key = inner.Str("key");
        cipher.UserId = null;
        cipher.OrganizationId = org;
        cipher.RevisionDate = DateTime.UtcNow;
        foreach (var x in cols) db.CollectionCiphers.Add(new CollectionCipher { CollectionId = x, CipherId = id });
        Audit.Log(db, EventTypes.CipherUpdated, c, org, id, detail: "condiviso con l'organizzazione");
        await Touch(db, cipher);
        await db.SaveChangesAsync();
        return Results.Json(CipherJson((await Access.One(db, c, id))!, db, c, full: true), Json.Options);
    }

    private static async Task<IResult> SetCollections(Guid id, HttpContext ctx, VaultDb db, Caller c, string field = "collectionIds", bool optional = false)
    {
        var a = await Access.One(db, c, id);
        if (a?.Cipher.OrganizationId is not { } org) return Results.NotFound();
        var m = (await Access.ConfirmedMemberships(db, c.User.Id)).First(x => x.OrganizationId == org);
        // Moving is creating it there and deleting it here: whoever may change the item may move it. Not who sees it
        // without its password: put where the password shows, it would show to them.
        if (!await Access.SeesAll(db, m) && !a.Manage && !(a.Edit && a.ViewPassword)) return Json.Error("You cannot move this item.", 403);
        var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        if (Ids(body, field) is not { } cols) return Json.Error("Invalid collection id.");
        var reach = await Access.Collections(db, m);
        var all = await Access.SeesAll(db, m);
        // Into a collection the caller can write to; the collections the caller does not reach stay as they are.
        if (cols.Count == 0 || cols.Any(x => !reach.TryGetValue(x, out var p) || (p.ReadOnly && !all))) return Json.Error("You cannot use this collection.", 403);
        var links = await db.CollectionCiphers.Where(cc => cc.CipherId == id).ToListAsync();
        // An item is reserved while all its collections are. Linked also to an ordinary collection it would reach the
        // Bitwarden apps and every sync whole: only owners and administrators take an item out of the reserved ones.
        if (!Access.IsAdmin(m))
        {
            var reserved = await db.Collections.Where(x => x.OrganizationId == org && x.Reserved).Select(x => x.Id).ToListAsync();
            var kept = links.Where(l => !reach.ContainsKey(l.CollectionId)).Select(l => l.CollectionId);
            if (links.Count > 0 && links.All(l => reserved.Contains(l.CollectionId)) && !cols.Concat(kept).All(reserved.Contains))
                return Json.Error("Only owners and administrators can take an item out of the reserved collections.", 403);
        }
        db.CollectionCiphers.RemoveRange(links.Where(l => reach.ContainsKey(l.CollectionId)));
        foreach (var x in cols) db.CollectionCiphers.Add(new CollectionCipher { CollectionId = x, CipherId = id });
        a.Cipher.RevisionDate = DateTime.UtcNow;
        await Touch(db, a.Cipher);
        await db.SaveChangesAsync();
        // The item as it is now (its new date): a client that changes it right after does not look stale.
        var now = await Access.One(db, c, id);
        if (!optional) return Results.Json(CipherJson(now ?? a, db, c), Json.Options);
        // The current apps: whether the caller still sees the item, and the item under both names of its collections.
        var cipher = now is null ? null : CipherJson(now, db, c);
        if (cipher is not null) cipher["sharedFolderIds"] = cipher["collectionIds"]!.DeepClone();
        return Results.Json(new { unavailable = now is null, cipher, @object = "optionalCipherDetails" }, Json.Options);
    }

    private static async Task<IResult> RestoreCipher(Guid id, VaultDb db, Caller c)
    {
        var a = await Access.One(db, c, id);
        if (a is null) return Results.NotFound();
        if (!a.Edit) return Json.Error("You cannot change this item.", 403);
        a.Cipher.DeletedDate = null;
        a.Cipher.RevisionDate = DateTime.UtcNow;
        Audit.Log(db, EventTypes.CipherRestored, c, a.Cipher.OrganizationId, a.Cipher.Id);
        await Touch(db, a.Cipher);
        await db.SaveChangesAsync();
        return Results.Json(CipherJson(a, db, c), Json.Options);
    }

    /// <summary>The most items in one bulk request, as on Bitwarden's own server.</summary>
    public const int MaxBulk = 500;

    /// <summary>
    /// The items of a bulk request ({"ids": [...]}), each checked before anything changes: all of them may go on,
    /// or the answer says why not. <paramref name="edit"/>: the caller must be allowed to change each one.
    /// </summary>
    private static async Task<(List<Guid> Ids, JsonObject Body, IResult? Error)> BulkIds(HttpContext ctx, VaultDb db, Caller c, bool edit)
    {
        var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
        if (Ids(body, "ids") is not { } ids) return ([], body, Json.Error("Invalid item id."));
        if (ids.Count == 0) return (ids, body, Json.Error("No items given."));
        if (ids.Count > MaxBulk) return (ids, body, Json.Error($"At most {MaxBulk} items at a time."));
        foreach (var id in ids)
        {
            var a = await Access.One(db, c, id);
            if (a is null) return (ids, body, Json.Error($"Item {id} not found.", 404));
            if (edit && !a.Edit) return (ids, body, Json.Error($"You cannot change item {id}.", 403));
        }
        return (ids, body, null);
    }

    /// <summary>A bulk action as the single one done for each item, once all of them passed its checks.</summary>
    private static async Task<IResult> Bulk(HttpContext ctx, VaultDb db, Caller c, Func<Guid, Task<IResult>> each, Func<List<Guid>, Task<IResult>>? answer = null)
    {
        var (ids, _, error) = await BulkIds(ctx, db, c, edit: true);
        if (error is not null) return error;
        foreach (var id in ids)
            if (await each(id) is var result and IStatusCodeHttpResult { StatusCode: >= 300 }) return result;
        return answer is null ? Results.Ok() : await answer(ids);
    }

    /// <summary>
    /// Many items into a folder, or out of any (Bitwarden's PUT /ciphers/move). As for one item (PUT /ciphers/{id}/partial)
    /// the folder is personal: whoever sees an item may put it in a folder of their own, read-only or not.
    /// </summary>
    private static async Task<IResult> MoveCiphers(HttpContext ctx, VaultDb db, Caller c)
    {
        var (ids, body, error) = await BulkIds(ctx, db, c, edit: false);
        if (error is not null) return error;
        Guid? folder = null;
        if (body.Str("folderId") is { Length: > 0 } text)
        {
            if (!Guid.TryParse(text, out var f) || !await db.Folders.AnyAsync(x => x.Id == f && x.UserId == c.User.Id)) return Json.Error("Invalid folder.");
            folder = f;
        }
        foreach (var id in ids) (await UserData(db, c, id)).FolderId = folder;
        c.User.AccountRevisionDate = DateTime.UtcNow;
        await db.SaveChangesAsync();
        return Results.Ok();
    }

    private static async Task<IResult> DeleteCipher(Guid id, VaultDb db, Caller c, bool soft)
    {
        var a = await Access.One(db, c, id);
        if (a is null) return Results.NotFound();
        if (!a.Edit) return Json.Error("You cannot delete this item.", 403);
        if (soft)
        {
            a.Cipher.DeletedDate = a.Cipher.RevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.CipherSoftDeleted, c, a.Cipher.OrganizationId, id);
        }
        else
        {
            db.CollectionCiphers.RemoveRange(db.CollectionCiphers.Where(cc => cc.CipherId == id));
            db.CipherUserData.RemoveRange(db.CipherUserData.Where(u => u.CipherId == id));
            db.Ciphers.Remove(a.Cipher);
            Audit.Log(db, EventTypes.CipherDeleted, c, a.Cipher.OrganizationId, id);
        }
        await Touch(db, a.Cipher);
        await db.SaveChangesAsync();
        return Results.Ok();
    }

    /// <summary>Tells the clients of everyone concerned that something changed (they compare the revision date).</summary>
    public static async Task Touch(VaultDb db, Cipher cipher)
    {
        var now = DateTime.UtcNow;
        if (cipher.UserId is { } u && await db.Users.FindAsync(u) is { } owner) owner.AccountRevisionDate = now;
        if (cipher.OrganizationId is { } org)
            foreach (var user in await db.OrgUsers.Where(o => o.OrganizationId == org && o.UserId != null).Join(db.Users, o => o.UserId, x => x.Id, (o, x) => x).ToListAsync())
                user.AccountRevisionDate = now;
    }
}
