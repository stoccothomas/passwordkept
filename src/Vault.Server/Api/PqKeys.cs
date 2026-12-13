// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>
/// The post-quantum keys of Passwordkept (ML-KEM-1024), next to the RSA keys of the Bitwarden protocol:
/// the user's key pair, and the organization keys an administrator seals for each member. The server only
/// checks their shape: it can open none of them.
/// </summary>
public static class PqKeys
{
    public static bool Valid(string? publicKey, string? sealedPrivateKey)
    {
        if (publicKey is null || !BwCrypto.IsEncString(sealedPrivateKey)) return false;
        var bytes = new byte[publicKey.Length];
        return Convert.TryFromBase64String(publicKey, bytes, out var n) && PqCrypto.IsPublicKey(bytes[..n]);
    }

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api/pk").RequireAuthorization();

        // A key pair for a user who signed up with a Bitwarden app and now uses Passwordkept.
        api.MapPost("/keys", async (HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async c =>
        {
            if (c.User.PqPublicKey is not null) return Json.Error("The post-quantum keys are set already.");
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (!Valid(body.Str("publicKey"), body.Str("encryptedPrivateKey"))) return Json.Error("Invalid post-quantum keys.");
            c.User.PqPublicKey = body.Str("publicKey");
            c.User.PqPrivateKey = body.Str("encryptedPrivateKey");
            c.User.AccountRevisionDate = DateTime.UtcNow;
            await db.SaveChangesAsync();
            return Results.Ok();
        }));

        // An administrator seals the organization keys for a member already confirmed (one who had no post-quantum key then).
        api.MapPut("/organizations/{orgId:guid}/users/{id:guid}/pq-key", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async c =>
        {
            // The body read and checked, and the rights of the caller, before anything is locked: a slow or refused request
            // never holds the lock of the organization (nor the gate below) while it is read.
            var (refused, pqKey) = await CheckHandOverAsync(orgId, id, ctx, db, c);
            if (refused is not null) return refused;
            // One hand-over at a time: the check that nobody holds the keys yet and the writing of the first ones are one
            // step, so that two owners (or two computers of one) making the first reserved key together never both succeed.
            // Here within this process; across processes, by the lock of the organization's row (see HandOverAsync).
            await HandOverGate.WaitAsync();
            try { return await HandOverAsync(orgId, id, pqKey!, db, c); }
            finally { HandOverGate.Release(); }
        }));
    }

    private static readonly SemaphoreSlim HandOverGate = new(1, 1);

    /// <summary>
    /// What can be checked without any lock: the body (the keys sealed for the member), and that the caller is an owner or
    /// administrator of the organization handing the keys to a confirmed member of it. Checked again under the lock where
    /// it could change meanwhile (see <see cref="HandOverAsync"/>).
    /// </summary>
    private static async Task<(IResult? Error, string? PqKey)> CheckHandOverAsync(Guid orgId, Guid id, HttpContext ctx, VaultDb db, Caller c)
    {
        JsonObject body;
        try { body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? []; }
        catch (System.Text.Json.JsonException) { return (Json.Error("The keys must be sealed with the member's post-quantum key."), null); }
        if (!PqCrypto.IsSealed(body.Str("pqKey"))) return (Json.Error("The keys must be sealed with the member's post-quantum key."), null);
        // Read without tracking: the check under the lock (see HandOverAsync) reads the rows again, never these copies.
        var m = await db.OrgUsers.AsNoTracking().FirstOrDefaultAsync(x => x.UserId == c.User.Id && x.OrganizationId == orgId && x.Status == OrgUserStatus.Confirmed);
        if (m is null || !Access.IsAdmin(m)) return (Json.Error("Not allowed.", 403), null);
        var ou = await db.OrgUsers.AsNoTracking().FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
        if (ou is null || ou.Status != OrgUserStatus.Confirmed) return (Json.Error("Only a confirmed member gets the keys."), null);
        if (ou.Id == m.Id ? m.Type != OrgUserType.Owner : m.PqKey is null) return (Json.Error("Only an administrator holding the keys hands them over.", 403), null);
        return (null, body.Str("pqKey"));
    }

    private static async Task<IResult> HandOverAsync(Guid orgId, Guid id, string pqKey, VaultDb db, Caller c)
    {
        // Across server processes too (the gate above is one process only): the hand-overs of one organization go one after
        // the other, the row of the organization locked for the whole transaction (an update of it, on PostgreSQL a row lock
        // that a second transaction waits on, on SQLite the write lock of the database). Each check below is a new statement
        // after the lock: under PostgreSQL's READ COMMITTED it sees the keys written by a hand-over committed meanwhile. The
        // body and the rights were checked before the lock (see CheckHandOverAsync): the lock is held only for these few
        // statements, the rights read again under it (a role or a key taken away meanwhile).
        await using var tx = await db.Database.BeginTransactionAsync();
        if (await db.Organizations.Where(o => o.Id == orgId).ExecuteUpdateAsync(u => u.SetProperty(o => o.RevisionDate, o => o.RevisionDate)) == 0)
            return Json.Error("Not allowed.", 403);
        // Read again from the database (no copy kept by the context from before the lock: a role or a key taken away meanwhile).
        var m = await db.OrgUsers.AsNoTracking().FirstOrDefaultAsync(x => x.UserId == c.User.Id && x.OrganizationId == orgId && x.Status == OrgUserStatus.Confirmed);
        if (m is null || !Access.IsAdmin(m)) return Json.Error("Not allowed.", 403);
        var ou = await db.OrgUsers.AsNoTracking().FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
        if (ou is null || ou.Status != OrgUserStatus.Confirmed) return Json.Error("Only a confirmed member gets the keys.");
        // Only someone who holds the keys hands them over: an administrator who holds only the organization key (the
        // Bitwarden apps, one not handed the reserved key yet) cannot make a copy that opens, and one of their own making
        // would make them a writer of the list of collections. To oneself, only the owner making the first reserved key
        // of the organization, while nobody holds one.
        var self = ou.Id == m.Id;
        if (self)
        {
            if (m.Type != OrgUserType.Owner) return Json.Error("Only an administrator holding the keys hands them over.", 403);
            // Someone holds them already (made meanwhile by another owner, or by another computer of this one): told as
            // a conflict, the client reads again and waits for the keys to be handed over.
            if (await db.OrgUsers.AnyAsync(o => o.OrganizationId == orgId && o.PqKey != null))
                return Json.Error("The reserved key of the organization was made meanwhile: read again.", 409);
        }
        else if (m.PqKey is null) return Json.Error("Only an administrator holding the keys hands them over.", 403);
        // Only to complete a hand-over, never to replace keys a member has: that would split the organization.
        if (ou.PqKey is not null) return Json.Error("This member has the post-quantum keys already.");
        // Written only while still missing (and, the first reserved key, while nobody in the organization holds one): one
        // statement, so that a second server process or a request racing this one never writes over it.
        var rows = self
            ? await db.OrgUsers.Where(o => o.Id == ou.Id && o.PqKey == null && !db.OrgUsers.Any(x => x.OrganizationId == orgId && x.PqKey != null))
                .ExecuteUpdateAsync(u => u.SetProperty(o => o.PqKey, pqKey).SetProperty(o => o.RevisionDate, DateTime.UtcNow))
            : await db.OrgUsers.Where(o => o.Id == ou.Id && o.PqKey == null)
                .ExecuteUpdateAsync(u => u.SetProperty(o => o.PqKey, pqKey).SetProperty(o => o.RevisionDate, DateTime.UtcNow));
        if (rows == 0)
            return self ? Json.Error("The reserved key of the organization was made meanwhile: read again.", 409)
                : Json.Error("This member has the post-quantum keys already.");
        if (await db.Users.FindAsync(ou.UserId) is { } u) u.AccountRevisionDate = DateTime.UtcNow;
        Audit.Log(db, EventTypes.OrgUserConfirmed, c, orgId, userId: ou.UserId, detail: ou.Email + " (post-quantum)");
        await db.SaveChangesAsync();
        await tx.CommitAsync();
        return Results.Ok();
    }
}
