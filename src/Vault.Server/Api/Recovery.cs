// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>
/// Account recovery, as an organization rule (off, each member chooses, everybody), and the change of the master
/// password. All keys are made and opened by Passwordkept, post-quantum (ML-KEM-1024):
/// <list type="bullet">
/// <item>the organization has a recovery key pair: the public key in clear, the private key only sealed for each
/// owner and administrator with their own ML-KEM key;</item>
/// <item>an enrolled member's Passwordkept seals the member's user key with the recovery public key;</item>
/// <item>to recover, the Passwordkept of an owner or administrator opens that user key and seals it again under a
/// temporary master password: the server receives only the new login hash and the new sealed key.</item>
/// </list>
/// The server opens none of these keys. Who can recover a member can read that member's personal items.
/// </summary>
public static class Recovery
{
    public const int Off = 0, Optional = 1, Required = 2;

    public static void Map(WebApplication app)
    {
        // Bitwarden's change of the master password (the apps call it too): the user key stays, sealed again.
        app.MapPost("/api/accounts/password", async (HttpContext ctx, VaultDb db, ServerSettings settings) => await VaultApi.With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            // Wrong current passwords count like wrong sign-ins, behind the same gate per address: guessing through a
            // stolen session is stopped the same way, also with many tries at the same moment.
            var gate = Identity.Gate(c.User.Email);
            await gate.WaitAsync(ctx.RequestAborted);
            try
            {
                await db.Entry(c.User).ReloadAsync(ctx.RequestAborted);
                if (c.User.LockedUntil > DateTime.UtcNow) return Json.Error("Too many failed attempts: try again later.", 429);
                if (!Secrets.VerifyLogin(body.Str("masterPasswordHash") ?? "", c.User.MasterPasswordHash))
                {
                    Audit.Log(db, EventTypes.UserFailedLogIn, c, userId: c.User.Id, detail: "cambio password");
                    if (++c.User.FailedLogins >= settings.MaxFailedLogins)
                    {
                        c.User.LockedUntil = DateTime.UtcNow.AddMinutes(15);
                        c.User.FailedLogins = 0;
                        Audit.Log(db, EventTypes.AccountLocked, c, userId: c.User.Id, detail: "cambio password");
                    }
                    await db.SaveChangesAsync();
                    return Json.Error("The current master password is wrong.");
                }
            }
            finally { gate.Release(); }
            var hash = body.Str("newMasterPasswordHash");
            var key = body.Str("key");
            if (string.IsNullOrEmpty(hash) || !BwCrypto.IsEncString(key) || key!.Length > 2048 || hash.Length > 512) return Json.Error("Incomplete request.");
            c.User.FailedLogins = 0;
            c.User.MasterPasswordHash = Secrets.HashLogin(hash);
            c.User.Key = key!;
            c.User.ForcePasswordReset = false;
            EndSessions(db, c.User);
            Audit.Log(db, EventTypes.UserChangedPassword, c);
            await db.SaveChangesAsync();
            return Results.Ok();
        })).RequireAuthorization();
        // The Bitwarden apps, after a recovery: the new master password, without the temporary one.
        app.MapPut("/api/accounts/update-temp-password", async (HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async c =>
        {
            if (!c.User.ForcePasswordReset) return Json.Error("No temporary master password to replace.");
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var hash = body.Str("newMasterPasswordHash");
            var key = body.Str("key");
            if (string.IsNullOrEmpty(hash) || !BwCrypto.IsEncString(key)) return Json.Error("Incomplete request.");
            c.User.MasterPasswordHash = Secrets.HashLogin(hash);
            c.User.Key = key!;
            c.User.ForcePasswordReset = false;
            EndSessions(db, c.User);
            Audit.Log(db, EventTypes.UserChangedPassword, c);
            await db.SaveChangesAsync();
            return Results.Ok();
        })).RequireAuthorization();

        var api = app.MapGroup("/api/pk/organizations/{orgId:guid}/recovery").RequireAuthorization();

        // The rule. Turning it on the first time brings the recovery public key and its private key sealed for the caller.
        api.MapPut("/policy", async (Guid orgId, HttpContext ctx, VaultDb db) => await Member(ctx, db, orgId, async (c, m, org) =>
        {
            if (!Access.IsAdmin(m)) return Json.Error("Only owners and administrators change account recovery.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (!int.TryParse(body.Str("policy"), out var policy) || policy is < Off or > Required) return Json.Error("Invalid rule.");
            if (policy != Off && org.RecoveryPublicKey is null)
            {
                var pub = body.Str("publicKey");
                var bytes = pub is null ? [] : TryBase64(pub);
                if (!PqCrypto.IsPublicKey(bytes)) return Json.Error("The recovery public key is missing.");
                if (!PqCrypto.IsSealed(body.Str("recoveryKey"))) return Json.Error("The recovery key must be sealed for you.");
                if (!BwCrypto.IsEncString(body.Str("publicKeyCheck"))) return Json.Error("The check of the recovery public key is missing.");
                org.RecoveryPublicKey = pub;
                org.RecoveryPublicKeyCheck = body.Str("publicKeyCheck");
                m.RecoveryKey = body.Str("recoveryKey");
            }
            else if (policy != Off && m.RecoveryKey is null)
                return Json.Error("You do not hold the recovery key yet: an administrator who has it hands it over first.");
            org.RecoveryPolicy = policy;
            org.RevisionDate = DateTime.UtcNow;
            await Touch(db, orgId);
            Audit.Log(db, EventTypes.PolicyUpdated, c, orgId, detail: PolicyText(policy));
            await db.SaveChangesAsync();
            return Results.Ok();
        }));

        // An owner or administrator who holds the recovery key hands it to the others who lack it.
        api.MapPut("/keys", async (Guid orgId, HttpContext ctx, VaultDb db) => await Member(ctx, db, orgId, async (c, m, org) =>
        {
            if (!Access.IsAdmin(m) || m.RecoveryKey is null) return Json.Error("Not allowed.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var given = 0;
            foreach (var k in (body.Get("keys") as JsonArray)?.OfType<JsonObject>() ?? [])
            {
                if (!Guid.TryParse(k.Str("id"), out var id) || !PqCrypto.IsSealed(k.Str("recoveryKey"))) continue;
                var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
                // Only to owners and administrators already confirmed, and never replacing a key someone has.
                if (ou is null || ou.Status != OrgUserStatus.Confirmed || !Access.IsAdmin(ou) || ou.RecoveryKey is not null) continue;
                ou.RecoveryKey = k.Str("recoveryKey");
                if (await db.Users.FindAsync(ou.UserId) is { } u) u.AccountRevisionDate = DateTime.UtcNow;
                given++;
            }
            await db.SaveChangesAsync();
            return Results.Json(new { given }, Json.Options);
        }));

        // The member enrolls (their user key sealed with the recovery public key) or, when the rule lets them choose, leaves.
        api.MapPut("/enrollment", async (Guid orgId, HttpContext ctx, VaultDb db) => await Member(ctx, db, orgId, async (c, m, org) =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var sealedKey = body.Str("resetPasswordKey");
            if (string.IsNullOrEmpty(sealedKey))
            {
                if (org.RecoveryPolicy == Required) return Json.Error("The organization requires account recovery for everybody.");
                m.ResetPasswordKey = null;
                Audit.Log(db, EventTypes.ResetPasswordWithdraw, c, orgId, userId: c.User.Id, detail: c.User.Email);
            }
            else
            {
                if (org.RecoveryPolicy == Off || org.RecoveryPublicKey is null) return Json.Error("Account recovery is off.");
                if (!PqCrypto.IsSealed(sealedKey)) return Json.Error("The key must be sealed with the recovery public key.");
                m.ResetPasswordKey = sealedKey;
                Audit.Log(db, EventTypes.ResetPasswordEnroll, c, orgId, userId: c.User.Id, detail: c.User.Email);
            }
            m.RevisionDate = DateTime.UtcNow;
            c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Ok();
        }));

        // What the recovering Passwordkept needs: the member's sealed user key and how their master key is derived.
        api.MapGet("/users/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Member(ctx, db, orgId, async (c, m, org) =>
        {
            var (ou, user, refusal) = await Target(db, c, m, org, id);
            if (refusal is not null) return refusal;
            return Results.Json(new
            {
                id = ou!.Id, email = user!.Email, resetPasswordKey = ou.ResetPasswordKey, recoveryKey = m.RecoveryKey,
                // Sealed with the member's user key: the recovering Passwordkept checks with it that the key it opened is the real one.
                keyCheck = user.PqPrivateKey ?? user.PrivateKey,
                // Both private keys, sealed with the member's user key: their public keys must be the ones the administrator
                // checked with the person, so a user key of anybody else is refused.
                pqPrivateKey = user.PqPrivateKey, privateKey = user.PrivateKey,
                kdf = user.Kdf, kdfIterations = user.KdfIterations, kdfMemory = user.KdfMemory, kdfParallelism = user.KdfParallelism,
            }, Json.Options);
        }));

        // The recovery itself: a temporary master password chosen by the owner or administrator. The member's sessions
        // end; at the next sign-in Passwordkept asks the member for a new master password.
        api.MapPost("/users/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Member(ctx, db, orgId, async (c, m, org) =>
        {
            var (ou, user, refusal) = await Target(db, c, m, org, id);
            if (refusal is not null) return refusal;
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var hash = body.Str("newMasterPasswordHash");
            var key = body.Str("key");
            if (string.IsNullOrEmpty(hash) || !BwCrypto.IsEncString(key)) return Json.Error("Incomplete request.");
            user!.MasterPasswordHash = Secrets.HashLogin(hash);
            user.Key = key!;
            user.ForcePasswordReset = true;
            user.FailedLogins = 0;
            user.LockedUntil = null;
            EndSessions(db, user);
            Audit.Log(db, EventTypes.AdminResetPassword, c, orgId, userId: user.Id, detail: user.Email);
            await db.SaveChangesAsync();
            return Results.Ok();
        }));
    }

    /// <summary>The member to recover, or why not: rule on, enrolled, not oneself, an owner only by another owner.</summary>
    private static async Task<(OrgUser? Member, User? User, IResult? Refusal)> Target(VaultDb db, Caller c, OrgUser m, Organization org, Guid id)
    {
        if (!Access.IsAdmin(m) || m.RecoveryKey is null) return (null, null, Json.Error("Not allowed.", 403));
        if (org.RecoveryPolicy == Off) return (null, null, Json.Error("Account recovery is off."));
        var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == org.Id);
        if (ou is null || ou.UserId is null || await db.Users.FindAsync(ou.UserId) is not { } user) return (null, null, Results.NotFound());
        if (user.Id == c.User.Id) return (null, null, Json.Error("Nobody can recover their own account.", 403));
        if (ou.Type == OrgUserType.Owner && m.Type != OrgUserType.Owner) return (null, null, Json.Error("Only an owner can recover an owner.", 403));
        if (ou.ResetPasswordKey is null) return (null, null, Json.Error("This member is not enrolled in account recovery."));
        return (ou, user, null);
    }

    /// <summary>Every token and every refresh token of the user stop working.</summary>
    internal static void EndSessions(VaultDb db, User user)
    {
        user.SecurityStamp = Guid.NewGuid().ToString();
        user.AccountRevisionDate = DateTime.UtcNow;
        foreach (var d in db.Devices.Where(d => d.UserId == user.Id)) d.RefreshTokenHash = null;
    }

    internal static string PolicyText(int policy) => policy switch
    {
        Required => "recupero dell'account: per tutti",
        Optional => "recupero dell'account: a scelta di ciascuno",
        _ => "recupero dell'account: spento",
    };

    private static byte[] TryBase64(string s)
    {
        var bytes = new byte[s.Length];
        return Convert.TryFromBase64String(s, bytes, out var n) ? bytes[..n] : [];
    }

    private static async Task Touch(VaultDb db, Guid orgId)
    {
        foreach (var u in await db.OrgUsers.Where(o => o.OrganizationId == orgId && o.UserId != null).Join(db.Users, o => o.UserId, x => x.Id, (o, x) => x).ToListAsync())
            u.AccountRevisionDate = DateTime.UtcNow;
    }

    private static Task<IResult> Member(HttpContext ctx, VaultDb db, Guid orgId, Func<Caller, OrgUser, Organization, Task<IResult>> run) =>
        VaultApi.With(ctx, db, async c =>
        {
            if (!c.IsPasswordkept) return Json.Error("Account recovery is done from Passwordkept.", 403);
            var m = (await Access.ConfirmedMemberships(db, c.User.Id)).FirstOrDefault(x => x.OrganizationId == orgId);
            if (m is null || await db.Organizations.FindAsync(orgId) is not { } org) return Json.Error("Not allowed.", 403);
            return await run(c, m, org);
        });
}
