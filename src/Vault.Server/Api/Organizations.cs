// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Core.Bitwarden;
using Vault.Core.Server;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>
/// The company: one organization per installation, its members, its collections. Handing the key of
/// the organization to a member (confirmation) is done by the client of an administrator, which has
/// the key: the server never has it in clear.
/// </summary>
public static partial class Organizations
{
    private static readonly SemaphoreSlim CreateGate = new(1, 1);

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api/organizations").RequireAuthorization();

        api.MapPost("", async (HttpContext ctx, VaultDb db, ServerSettings settings) => await VaultApi.With(ctx, db, async c =>
        {
            // One organization per server: the check and the making one at a time, or two requests together make two.
            await CreateGate.WaitAsync();
            try { return await CreateAsync(ctx, db, settings, c); }
            finally { CreateGate.Release(); }
        }));
        async Task<IResult> CreateAsync(HttpContext ctx, VaultDb db, ServerSettings settings, Caller c)
        {
            if (await db.Organizations.AnyAsync()) return Json.Error("This server has an organization already: ask its owner for an invitation.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var key = body.Str("key");
            var pqKey = body.Str("pqKey");
            if (pqKey is not null && !PqCrypto.IsSealed(pqKey)) return Json.Error("Invalid post-quantum key.");
            // Without the Bitwarden apps the key is handed over only post-quantum: no RSA copy is kept.
            if (!settings.BitwardenApps) key = null;
            if (key is null ? pqKey is null : !BwCrypto.IsEncString(key)) return Json.Error("The organization key must be sealed for its owner.");
            var keys = body.Get("keys") as JsonObject;
            if (body.Str("name") is { Length: > 200 } || body.Str("billingEmail") is { Length: > 256 }) return Json.Error("The name is too long.");
            if (keys?.Str("publicKey") is { Length: > 4096 } || keys?.Str("encryptedPrivateKey") is { Length: > 16384 }
                || key is { Length: > 2048 } || pqKey is { Length: > 8192 } || body.Str("collectionName") is { Length: > MaxNameLength })
                return Json.Error("A key or name is too large.");
            var org = new Organization { Name = body.Str("name") ?? "Organization", BillingEmail = body.Str("billingEmail") ?? c.User.Email,
                PublicKey = keys?.Str("publicKey"), PrivateKey = keys?.Str("encryptedPrivateKey") };
            db.Organizations.Add(org);
            var owner = new OrgUser { OrganizationId = org.Id, UserId = c.User.Id, Email = c.User.Email, Key = key, PqKey = pqKey, Status = OrgUserStatus.Confirmed, Type = OrgUserType.Owner };
            db.OrgUsers.Add(owner);
            Collection? first = null;
            if (body.Str("collectionName") is { } colName && BwCrypto.IsEncString(colName))
            {
                first = new Collection { OrganizationId = org.Id, Name = colName };
                db.Collections.Add(first);
                db.CollectionUsers.Add(new CollectionUser { CollectionId = first.Id, OrgUserId = owner.Id, Manage = true });
            }
            c.User.AccountRevisionDate = DateTime.UtcNow;
            // A row found there already (two requests at once): a change made meanwhile, asked again, never a failure of the server.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (IsDuplicateKey(e))
            {
                db.ChangeTracker.Clear();
                return Json.Error("The organization was changed meanwhile: try again.", 409);
            }
            return Results.Json(new { id = org.Id, name = org.Name, collectionId = first?.Id, @object = "organization" }, Json.Options);
        }

        api.MapGet("/{orgId:guid}", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var org = (await db.Organizations.FindAsync(orgId))!;
            return Results.Json(new { id = org.Id, name = org.Name, billingEmail = org.BillingEmail, publicKey = org.PublicKey, useEvents = true, @object = "organization" }, Json.Options);
        }, adminOnly: false));

        // -------------------------------------------------- members
        api.MapGet("/{orgId:guid}/users", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            // Rights shown only on the collections the caller manages (all of them for who sees all).
            var mine = await Access.Manageable(db, m);
            var list = new List<object>();
            foreach (var ou in await db.OrgUsers.Where(o => o.OrganizationId == orgId).ToListAsync())
            {
                var u = ou.UserId is { } id ? await db.Users.FindAsync(id) : null;
                var cols = (await db.CollectionUsers.Where(cu => cu.OrgUserId == ou.Id).ToListAsync()).Where(cu => mine.Contains(cu.CollectionId))
                    .Select(cu => new { id = cu.CollectionId, readOnly = cu.ReadOnly, hidePasswords = cu.HidePasswords, manage = cu.Manage }).ToList();
                list.Add(new { id = ou.Id, userId = ou.UserId, email = ou.Email, name = u?.Name, status = (int)ou.Status, type = (int)ou.Type,
                    accessAll = ou.AccessAll, collections = cols, twoFactorEnabled = false, hasPqKey = ou.PqKey is not null,
                    resetPasswordEnrolled = ou.ResetPasswordKey is not null, hasRecoveryKey = ou.RecoveryKey is not null,
                    publicKey = u?.PublicKey, pqPublicKey = u?.PqPublicKey, @object = "organizationUserUserDetails" });
            }
            return Results.Json(new { data = list, @object = "list" }, Json.Options);
        }));

        api.MapGet("/{orgId:guid}/users/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            if (ou is null) return Results.NotFound();
            var u = ou.UserId is { } uid ? await db.Users.FindAsync(uid) : null;
            // As in the list: rights shown only on the collections the caller manages.
            var mine = await Access.Manageable(db, m);
            var cols = (await db.CollectionUsers.Where(cu => cu.OrgUserId == ou.Id).ToListAsync()).Where(cu => mine.Contains(cu.CollectionId))
                .Select(cu => new { id = cu.CollectionId, readOnly = cu.ReadOnly, hidePasswords = cu.HidePasswords, manage = cu.Manage }).ToList();
            return Results.Json(new { id = ou.Id, userId = ou.UserId, email = ou.Email, name = u?.Name, status = (int)ou.Status, type = (int)ou.Type,
                accessAll = ou.AccessAll, collections = cols, groups = Array.Empty<object>(), twoFactorEnabled = false, @object = "organizationUserDetails" }, Json.Options);
        }));
        api.MapPost("/{orgId:guid}/users/invite", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            // Only texts that look like an address: an object or a number in the list is not one.
            var emails = (body.Get("emails") as JsonArray)?.OfType<JsonValue>().Select(e => e.TryGetValue<string>(out var t) ? t.Trim().ToLowerInvariant() : "")
                .Where(e => e.Length <= 256 && AdminConsole.LooksLikeEmail(e)).ToList() ?? [];
            if (!ReadType(body, OrgUserType.User, out var type)) return Json.Error("Unknown member type.");
            if (type == OrgUserType.Owner && m.Type != OrgUserType.Owner) return Json.Error("Only an owner can invite an owner.", 403);
            var manageable = await Access.Manageable(db, m);
            var cols = ReadCollections(body).Where(cu => manageable.Contains(cu.CollectionId)).ToList();
            // The codes of who has no account yet: shown once to the administrator, who hands each one over.
            var codes = new List<object>();
            foreach (var email in emails.Distinct())
            {
                var user = await db.Users.FirstOrDefaultAsync(u => u.Email == email);
                var existing = await db.OrgUsers.FirstOrDefaultAsync(o => o.OrganizationId == orgId && o.Email == email);
                // Invited again before the account was made: a new code, the old one no longer works. The code of an
                // owner still to come only to an owner, or an administrator could take that place.
                // An invitation made by someone else (the console, another administrator) keeps its code: whoever invites
                // again does not get a code that would let them sign up in that person's place.
                // An expired or code-less invitation counts as none.
                var pending = user is null ? await db.Invitations.FirstOrDefaultAsync(i => i.Email == email && i.ExpirationDate > DateTime.UtcNow && i.CodeHash != null) : null;
                // An owner making an owner of someone still pending as a member takes the invitation over (a new code, only
                // for this owner), unless it was made in the console, which stays the console's for everybody.
                var ownerTakesOver = existing is { Status: OrgUserStatus.Invited } && type == OrgUserType.Owner && m.Type == OrgUserType.Owner
                                     && pending?.InvitedBy != "admin";
                var newCode = user is null && (pending is null || pending.InvitedBy == c.User.Email || ownerTakesOver)
                              && (existing is null || existing.Type != OrgUserType.Owner || m.Type == OrgUserType.Owner);
                if (newCode) codes.Add(new { email, code = await InviteCodes.InviteAsync(db, email, c.User.Email) });
                // No new code: told, so the administrator knows the code is with whoever invited first.
                else if (user is null) codes.Add(new { email, code = (string?)null });
                // The place becomes an owner's only together with a code only this owner has (or, for someone with an
                // account already, with no code at all).
                if (ownerTakesOver && (newCode || user is not null)) existing!.Type = OrgUserType.Owner;
                if (existing is not null) continue;
                // "Access to every collection" only from an owner: an administrator could otherwise get round the rules.
                var ou = new OrgUser { OrganizationId = orgId, Email = email, Type = type,
                    AccessAll = m.Type == OrgUserType.Owner && bool.TryParse(body.Str("accessAll"), out var aa) && aa,
                    UserId = user?.Id, Status = user is null ? OrgUserStatus.Invited : OrgUserStatus.Accepted };
                db.OrgUsers.Add(ou);
                // Their Passwordkept sees the invitation at its next look at the server, without signing in again.
                if (user is not null) user.AccountRevisionDate = DateTime.UtcNow;
                foreach (var cu in cols) db.CollectionUsers.Add((cu with { OrgUserId = ou.Id }).ToEntity());
                Audit.Log(db, EventTypes.OrgUserInvited, c, orgId, detail: email);
            }
            await db.SaveChangesAsync();
            return Results.Json(new { invitations = codes, @object = "invitations" }, Json.Options);
        }));

        api.MapGet("/{orgId:guid}/users/{id:guid}/public-key", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            var u = ou?.UserId is { } uid ? await db.Users.FindAsync(uid) : null;
            if (u is null || (u.PublicKey is null && u.PqPublicKey is null)) return Results.NotFound();
            return Results.Json(new { userId = u.Id, publicKey = u.PublicKey, pqPublicKey = u.PqPublicKey, @object = "organizationUserPublicKeyResponseModel" }, Json.Options);
        }));

        api.MapPost("/{orgId:guid}/users/{id:guid}/confirm", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db, ServerSettings settings) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            if (ou is null || ou.Status != OrgUserStatus.Accepted) return Json.Error("Only a member who accepted can be confirmed.");
            if (ou.Type == OrgUserType.Owner && m.Type != OrgUserType.Owner) return Json.Error("Only an owner can confirm an owner.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var key = settings.BitwardenApps ? body.Str("key") : null;
            var pqKey = body.Str("pqKey");
            // The key arrives sealed with the member's public key (RSA for the Bitwarden apps, ML-KEM for Passwordkept):
            // nobody else, the server included, can open it.
            if (key is not null && (!key.StartsWith("4.") || !BwCrypto.IsEncString(key))) return Json.Error("The key must be sealed with the member's public key.");
            if (pqKey is not null && !PqCrypto.IsSealed(pqKey)) return Json.Error("Invalid post-quantum key.");
            if (key is null && pqKey is null) return Json.Error("The key must be sealed with the member's public key.");
            // The post-quantum copy of the keys only from an administrator who holds them (see PqKeys).
            if (pqKey is not null && m.PqKey is null) return Json.Error("Only an administrator holding the keys hands them over.", 403);
            ou.Key = key;
            ou.PqKey = pqKey;
            ou.Status = OrgUserStatus.Confirmed;
            ou.RevisionDate = DateTime.UtcNow;
            if (await db.Users.FindAsync(ou.UserId) is { } u) u.AccountRevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.OrgUserConfirmed, c, orgId, userId: ou.UserId, detail: ou.Email);
            await db.SaveChangesAsync();
            return Results.Ok();
        }));

        api.MapPut("/{orgId:guid}/users/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            if (ou is null) return Results.NotFound();
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (!ReadType(body, ou.Type, out var type)) return Json.Error("Unknown member type.");
            if ((type == OrgUserType.Owner || ou.Type == OrgUserType.Owner) && m.Type != OrgUserType.Owner) return Json.Error("Only an owner can change an owner.", 403);
            if (ou.Type == OrgUserType.Owner && type != OrgUserType.Owner && ou.Status == OrgUserStatus.Confirmed
                && await db.OrgUsers.CountAsync(o => o.OrganizationId == orgId && o.Type == OrgUserType.Owner && o.Status == OrgUserStatus.Confirmed) <= 1)
                return Json.Error("The last owner cannot stop being an owner: make someone else owner first.");
            // A member still to sign up who becomes an owner: the code given so far (maybe by an administrator) stops
            // working, so that only an owner, inviting again, hands over the code of an owner's place.
            // An invitation made in the console stays the console's: its code is kept.
            if (type == OrgUserType.Owner && ou.Type != OrgUserType.Owner && ou.Status == OrgUserStatus.Invited)
                foreach (var inv in await db.Invitations.Where(i => i.Email == ou.Email && i.InvitedBy != "admin").ToListAsync()) inv.CodeHash = null;
            ou.Type = type;
            // Who is no longer an owner or administrator loses the private key of account recovery.
            if (!Access.IsAdmin(ou)) ou.RecoveryKey = null;
            // Kept when not sent (the current Bitwarden apps no longer send it); changed only by an owner.
            if (m.Type == OrgUserType.Owner && bool.TryParse(body.Str("accessAll"), out var aa)) ou.AccessAll = aa;
            // Only the collections the caller manages change: access to the others stays as it is.
            var manageable = await Access.Manageable(db, m);
            db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => cu.OrgUserId == id && manageable.Contains(cu.CollectionId)));
            foreach (var cu in ReadCollections(body).Where(cu => manageable.Contains(cu.CollectionId))) db.CollectionUsers.Add((cu with { OrgUserId = id }).ToEntity());
            if (await db.Users.FindAsync(ou.UserId) is { } u) u.AccountRevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.OrgUserUpdated, c, orgId, userId: ou.UserId, detail: ou.Email);
            await db.SaveChangesAsync();
            return Results.Ok();
        }));

        api.MapDelete("/{orgId:guid}/users/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            if (ou is null) return Results.NotFound();
            if (ou.Type == OrgUserType.Owner && m.Type != OrgUserType.Owner) return Json.Error("Only an owner can remove an owner.", 403);
            if (ou.Type == OrgUserType.Owner && await db.OrgUsers.CountAsync(o => o.OrganizationId == orgId && o.Type == OrgUserType.Owner && o.Status == OrgUserStatus.Confirmed) <= 1)
                return Json.Error("The last owner cannot be removed.");
            await ExitLists.LeaveAsync(db, ou);
            db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => cu.OrgUserId == id));
            db.OrgUsers.Remove(ou);
            // Removed before making the account: the invitation goes too, or the code would still bring the person in.
            if (ou.UserId is null) db.Invitations.RemoveRange(db.Invitations.Where(i => i.Email == ou.Email));
            if (await db.Users.FindAsync(ou.UserId) is { } u) u.AccountRevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.OrgUserRemoved, c, orgId, userId: ou.UserId, detail: ou.Email);
            await db.SaveChangesAsync();
            return Results.Ok();
        }));
        api.MapPost("/{orgId:guid}/users/{id:guid}/delete", async (Guid orgId, Guid id, HttpContext ctx) =>
            Results.Redirect($"/api/organizations/{orgId}/users/{id}", preserveMethod: true));

        // What a member who leaves has opened: the passwords to change.
        api.MapGet("/{orgId:guid}/users/{id:guid}/opened", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            var userId = ou?.UserId ?? (await db.Events.Where(e => e.OrganizationId == orgId && e.Detail == (ou != null ? ou.Email : "")).Select(e => e.UserId).FirstOrDefaultAsync());
            if (userId is null) return Results.NotFound();
            int[] opening = [EventTypes.CipherClientViewed, EventTypes.CipherClientToggledPasswordVisible, EventTypes.CipherClientCopiedPassword,
                             EventTypes.CipherClientAutofilled, EventTypes.ItemFetched, EventTypes.CipherUpdated, EventTypes.CipherCreated];
            var ids = await db.Events.Where(e => e.UserId == userId && e.OrganizationId == orgId && e.CipherId != null && opening.Contains(e.Type))
                .Select(e => e.CipherId).Distinct().ToListAsync();
            return Results.Json(new { data = ids, @object = "list" }, Json.Options);
        }));

        // -------------------------------------------------- collections
        api.MapGet("/{orgId:guid}/collections", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var reach = await Access.Collections(db, m);
            var cols = await db.Collections.Where(x => x.OrganizationId == orgId && reach.Keys.Contains(x.Id)).ToListAsync();
            var ids = cols.Select(x => x.Id).ToList();
            // How many people are in each: shown on the button that opens them, to who manages the collection.
            var counts = await db.CollectionUsers.Where(cu => ids.Contains(cu.CollectionId)).GroupBy(cu => cu.CollectionId)
                .Select(g => new { g.Key, Count = g.Count() }).ToDictionaryAsync(x => x.Key, x => x.Count);
            return Results.Json(new { data = cols.Select(x => CollectionJson(x, reach[x.Id].Manage, reach[x.Id].Manage ? counts.GetValueOrDefault(x.Id) : null)), @object = "list" }, Json.Options);
        }, adminOnly: false));

        // Who is in a collection: for whoever manages it.
        api.MapGet("/{orgId:guid}/collections/{id:guid}/users", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            if (!(await Access.Manageable(db, m)).Contains(id)) return Json.Error("Not allowed.", 403);
            var list = await db.CollectionUsers.Where(cu => cu.CollectionId == id)
                .Select(cu => new { id = cu.OrgUserId, readOnly = cu.ReadOnly, hidePasswords = cu.HidePasswords, manage = cu.Manage }).ToListAsync();
            return Results.Json(new { data = list, @object = "list" }, Json.Options);
        }, adminOnly: false));

        // The members, without keys or rights: for whoever adds people to a collection.
        async Task<IResult> Mini(Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            // Only for who can put people in a collection: one they manage, or the right to make one.
            var org = (await db.Organizations.FindAsync(orgId))!;
            if (!Access.IsAdmin(m) && org.LimitCollectionCreation && (await Access.Manageable(db, m)).Count == 0) return Json.Error("Not allowed.", 403);
            var list = await (from o in db.OrgUsers.Where(o => o.OrganizationId == orgId && o.Status != OrgUserStatus.Revoked)
                              join u in db.Users on o.UserId equals u.Id into us
                              from u in us.DefaultIfEmpty()
                              select new { id = o.Id, userId = o.UserId, email = o.Email, name = u == null ? null : u.Name, status = (int)o.Status, type = (int)o.Type, @object = "organizationUserUserMiniDetails" })
                .ToListAsync();
            return Results.Json(new { data = list, @object = "list" }, Json.Options);
        }, adminOnly: false);
        api.MapGet("/{orgId:guid}/users/mini", Mini);
        api.MapGet("/{orgId:guid}/users/mini-details", Mini);   // the name the Bitwarden web vault uses

        // The two rules of the organization, set by an owner.
        api.MapPut("/{orgId:guid}/collection-management", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            if (m.Type != OrgUserType.Owner) return Json.Error("Only an owner changes these rules.", 403);
            var org = (await db.Organizations.FindAsync(orgId))!;
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (bool.TryParse(body.Str("limitCollectionCreation"), out var limit)) org.LimitCollectionCreation = limit;
            if (bool.TryParse(body.Str("allowAdminAccessToAllCollectionItems"), out var all))
            {
                // Administrators stop reaching every collection: one that nobody manages would be left without anyone
                // who can open its rights, so the owner who turns this off becomes its manager.
                if (org.AllowAdminAccessAll && !all)
                    foreach (var colId in await db.Collections.Where(x => x.OrganizationId == orgId).Select(x => x.Id).ToListAsync())
                        if (!await db.CollectionUsers.AnyAsync(cu => cu.CollectionId == colId && cu.Manage))
                        {
                            var mine = await db.CollectionUsers.FirstOrDefaultAsync(cu => cu.CollectionId == colId && cu.OrgUserId == m.Id);
                            if (mine is null) db.CollectionUsers.Add(new CollectionUser { CollectionId = colId, OrgUserId = m.Id, Manage = true });
                            else mine.Manage = true;
                        }
                org.AllowAdminAccessAll = all;
            }
            org.RevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.OrganizationUpdated, c, orgId, detail: RulesText(org.LimitCollectionCreation, org.AllowAdminAccessAll));
            await TouchOrg(db, orgId);
            await db.SaveChangesAsync();
            return Results.Json(new { limitCollectionCreation = org.LimitCollectionCreation, allowAdminAccessToAllCollectionItems = org.AllowAdminAccessAll }, Json.Options);
        }));

        api.MapPost("/{orgId:guid}/collections", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var org = (await db.Organizations.FindAsync(orgId))!;
            if (org.LimitCollectionCreation && !Access.IsAdmin(m)) return Json.Error("Only administrators make collections here.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (!BwCrypto.IsEncString(body.Str("name"))) return Json.Error("The collection name must be encrypted.");
            if (body.Str("name")!.Length > MaxNameLength) return Json.Error("The collection name is too long.");
            var reserved = bool.TryParse(body.Str("reserved"), out var r) && r;
            if (reserved && !Access.IsAdmin(m)) return Json.Error("Only owners and administrators make reserved collections.", 403);
            if (body.Str("externalId") is { Length: > 300 }) return Json.Error("The external id is too long.");
            var col = new Collection { OrganizationId = orgId, Name = body.Str("name")!, ExternalId = body.Str("externalId"), Reserved = reserved };
            // An id chosen by the client (Passwordkept lists a new collection only under the id it chose): taken only when
            // nothing has it yet, never one of a collection that exists (it would be handed back as the new one).
            if (body.Get("id") is JsonValue idv && idv.TryGetValue<string>(out var idText))
            {
                if (!Guid.TryParse(idText, out var wanted) || wanted == Guid.Empty) return Json.Error("The id of the collection is not valid.");
                if (await db.Collections.AnyAsync(x => x.Id == wanted) || await db.Organizations.AnyAsync(x => x.Id == wanted)
                    || await db.Folders.AnyAsync(x => x.Id == wanted))
                    return Json.Error("A collection with this id exists already.", 409);
                col.Id = wanted;
            }
            db.Collections.Add(col);
            await SetCollectionUsers(db, orgId, col.Id, body);
            // Whoever makes a collection manages it, administrators too: the access stays if the rules change.
            if (!db.CollectionUsers.Local.Any(cu => cu.CollectionId == col.Id && cu.OrgUserId == m.Id))
                db.CollectionUsers.Add(new CollectionUser { CollectionId = col.Id, OrgUserId = m.Id, Manage = true });
            Audit.Log(db, EventTypes.CollectionCreated, c, orgId, collectionId: col.Id, detail: col.Reserved ? "raccolta riservata" : null);
            await TouchOrg(db, orgId);
            // A row found there already (two requests at once): a change made meanwhile, asked again.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (IsDuplicateKey(e))
            {
                db.ChangeTracker.Clear();
                return Json.Error("The collection was changed meanwhile: try again.", 409);
            }
            return Results.Json(CollectionJson(col, true), Json.Options);
        }, adminOnly: false));

        api.MapPut("/{orgId:guid}/collections/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var col = await db.Collections.FirstOrDefaultAsync(x => x.Id == id && x.OrganizationId == orgId);
            if (col is null) return Results.NotFound();
            if (!(await Access.Manageable(db, m)).Contains(id)) return Json.Error("Not allowed.", 403);
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var renamed = false;
            if (body.Str("name") is { } name)
            {
                if (!BwCrypto.IsEncString(name)) return Json.Error("The collection name must be encrypted.");
                if (name.Length > MaxNameLength) return Json.Error("The collection name is too long.");
                renamed = name != col.Name;
                col.Name = name;
            }
            string? detail = null;
            if (bool.TryParse(body.Str("reserved"), out var r) && r != col.Reserved)
            {
                // Reserved or not decides who receives the items whole: the rules of the organization, not of one collection.
                // For whoever holds the reserved key, the list of collections decides (see the manifest below).
                if (!Access.IsAdmin(m)) return Json.Error("Only owners and administrators make a collection reserved or ordinary.", 403);
                col.Reserved = r;
                detail = r ? "resa riservata" : "non più riservata";
            }
            if (renamed) detail = detail is null ? "rinominata" : detail + ", rinominata";
            // Only a list replaces the people of the collection: anything else (a mistake) would empty it.
            if (body.Get("users") is { } users && users is not JsonArray) return Json.Error("users must be a list.");
            if (body.Get("users") is JsonArray) await SetCollectionUsers(db, orgId, id, body);
            col.RevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.CollectionUpdated, c, orgId, collectionId: id, detail: detail);
            await TouchOrg(db, orgId);
            // Two changes at once (of its people, or the collection deleted meanwhile): the second is asked again.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (e is DbUpdateConcurrencyException || IsDuplicateKey(e))
            {
                return Json.Error("The collection was changed meanwhile: try again.", 409);
            }
            return Results.Json(CollectionJson(col, true), Json.Options);
        }, adminOnly: false));

        api.MapDelete("/{orgId:guid}/collections/{id:guid}", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var col = await db.Collections.FirstOrDefaultAsync(x => x.Id == id && x.OrganizationId == orgId);
            if (col is null) return Results.NotFound();
            if (!(await Access.Manageable(db, m)).Contains(id)) return Json.Error("Not allowed.", 403);
            // As the profile tells the apps: with the creation limited, only administrators delete collections.
            if (!Access.IsAdmin(m) && (await db.Organizations.FindAsync(orgId))!.LimitCollectionCreation)
                return Json.Error("Only administrators delete collections here.", 403);
            if (await db.CollectionCiphers.AnyAsync(cc => cc.CollectionId == id)) return Json.Error("The collection still holds items: move or delete them first.");
            db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => cu.CollectionId == id));
            db.Collections.Remove(col);
            Audit.Log(db, EventTypes.CollectionDeleted, c, orgId, collectionId: id);
            await TouchOrg(db, orgId);
            // Deleted meanwhile by another request: asked again.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateConcurrencyException) { return Json.Error("The collection was changed meanwhile: try again.", 409); }
            return Results.Ok();
        }, adminOnly: false));

        // -------------------------------------------------- the list of collections (Passwordkept)
        // One sealed list of the collections and of their kinds per organization (see Vault.Core.Server.OrgManifest), made
        // and read only by whoever holds the reserved key. The server keeps it with its number and hands it back as it came:
        // it checks only its shape, its size, and that a new one replaces the one its writer read (compare-and-set).
        app.MapGet("/api/pk/organizations/{orgId:guid}/manifest", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var org = (await db.Organizations.FindAsync(orgId))!;
            // With since=k: the lists kept from number k on, the last one included (what a computer that kept number k checks
            // link by link). Missing (too old, or kept before this version): from the first one kept; the computer then
            // finds the chain broken and keeps what it knows reserved.
            // Only for a member who holds the reserved key (the only one who can open a list): the sizes are read first, and
            // only the lists that fit in the answer are read.
            if (m.PqKey is not null && ctx.Request.Query["since"] is { Count: 1 } q && long.TryParse(q[0], System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture, out var since) && since >= 1 && since <= org.ManifestVersion)
            {
                // As a rule the whole chain fits (the server keeps no more than that, see the PUT below): one sum, then the
                // lists. Only when it does not are the sizes read one by one, to stop where the answer is full.
                var upTo = org.ManifestVersion;
                var range = db.ManifestHistory.Where(h => h.OrganizationId == orgId && h.Version >= since && h.Version <= org.ManifestVersion);
                if (await range.SumAsync(h => (long)h.Manifest.Length) > MaxChainLength)
                {
                    var sizes = await range.OrderBy(h => h.Version).Take(OrgManifest.HistoryKept + 1).Select(h => new { h.Version, h.Manifest.Length }).ToListAsync();
                    long size = 0;
                    upTo = since - 1;
                    foreach (var h in sizes)
                    {
                        if ((size += h.Length) > MaxChainLength) break;
                        upTo = h.Version;
                    }
                }
                var chain = await db.ManifestHistory.Where(h => h.OrganizationId == orgId && h.Version >= since && h.Version <= upTo)
                    .OrderBy(h => h.Version).Select(h => new { version = h.Version, manifest = h.Manifest }).ToListAsync();
                return Results.Json(new { version = org.ManifestVersion, manifest = org.Manifest, chain }, Json.Options);
            }
            return Results.Json(new { version = org.ManifestVersion, manifest = org.Manifest }, Json.Options);
        }, adminOnly: false)).RequireAuthorization();

        app.MapPut("/api/pk/organizations/{orgId:guid}/manifest", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            // Only owners and administrators who hold the reserved key (a post-quantum copy of the keys): nobody else can
            // make a list that opens, and nobody else may replace one with junk.
            if (m.PqKey is null) return Json.Error("Only an administrator holding the reserved key writes the list of collections.", 403);
            JsonObject body;
            try { body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? []; }
            catch (System.Text.Json.JsonException) { return Json.Error("The list of collections must be JSON."); }
            if (!ReadNumber(body, "expectedVersion", out var expected) || !ReadNumber(body, "version", out var version) || version < 1 || version > OrgManifest.MaxVersion)
                return Json.Error("The numbers of the list are not valid.");
            if (body.Get("manifest") is not JsonValue mv || !mv.TryGetValue<string>(out var manifest) || manifest.Length > OrgManifest.MaxSealedLength
                || !BwCrypto.IsEncString(manifest))
                return Json.Error("The list of collections must be sealed.");
            // One above the list it replaces, never a jump: the numbers are the links of the chain the computers check.
            // Told as "changed meanwhile" (an older client numbering from another list): it reads again and tries again.
            if (version != expected + 1) return Json.Error("A new list has the number after the one it replaces.", 409);
            var before = await db.Organizations.Where(o => o.Id == orgId).Select(o => new { o.Manifest, o.ManifestVersion }).SingleAsync();
            // Written only while the list kept is still the one its writer read: two administrators at once, the second is
            // told to read again (on SQLite and PostgreSQL alike, one statement), and the list joins the ones kept, in one
            // transaction.
            await using var tx = await db.Database.BeginTransactionAsync();
            var rows = await db.Organizations.Where(o => o.Id == orgId && o.ManifestVersion == expected)
                .ExecuteUpdateAsync(u => u.SetProperty(o => o.Manifest, manifest).SetProperty(o => o.ManifestVersion, version)
                    .SetProperty(o => o.RevisionDate, DateTime.UtcNow));
            if (rows == 0) return Json.Error("The list of collections was changed meanwhile: read it again and try again.", 409);
            // Lists kept with this number or above belong to no chain any more (the list was taken back by whoever runs
            // the server, for one): the chain goes on from the one replaced.
            await db.ManifestHistory.Where(h => h.OrganizationId == orgId && h.Version >= version).ExecuteDeleteAsync();
            // The list replaced, kept before this version had none kept: the first link.
            if (expected > 0 && before.ManifestVersion == expected && before.Manifest is { } replaced
                && !await db.ManifestHistory.AnyAsync(h => h.OrganizationId == orgId && h.Version == expected))
                db.ManifestHistory.Add(new ManifestHistory { OrganizationId = orgId, Version = expected, Manifest = replaced });
            db.ManifestHistory.Add(new ManifestHistory { OrganizationId = orgId, Version = version, Manifest = manifest });
            Audit.Log(db, EventTypes.OrganizationUpdated, c, orgId, detail: $"elenco delle raccolte, versione {version}");
            await TouchOrg(db, orgId);
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (IsDuplicateKey(e))
            {
                db.ChangeTracker.Clear();
                return Json.Error("The list of collections was changed meanwhile: read it again and try again.", 409);
            }
            // Only the last ones are kept, and no more than what one chain may hold (a longer one is never given anyway).
            await db.ManifestHistory.Where(h => h.OrganizationId == orgId && h.Version < version - OrgManifest.HistoryKept).ExecuteDeleteAsync();
            // One sum; the sizes one by one only when over, to take away the oldest ones that do not fit.
            if (await db.ManifestHistory.Where(h => h.OrganizationId == orgId).SumAsync(h => (long)h.Manifest.Length) > MaxChainLength)
            {
                var kept = await db.ManifestHistory.Where(h => h.OrganizationId == orgId).OrderByDescending(h => h.Version)
                    .Select(h => new { h.Version, h.Manifest.Length }).ToListAsync();
                long total = 0;
                if (kept.FirstOrDefault(h => (total += h.Length) > MaxChainLength) is { } first)
                    await db.ManifestHistory.Where(h => h.OrganizationId == orgId && h.Version <= first.Version).ExecuteDeleteAsync();
            }
            await tx.CommitAsync();
            return Results.Json(new { version }, Json.Options);
        })).RequireAuthorization();

        api.MapGet("/{orgId:guid}/events", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var events = await db.Events.Where(e => e.OrganizationId == orgId).OrderByDescending(e => e.Date).Take(2000).ToListAsync();
            // An administrator who does not reach every collection reads only the events of what they reach.
            if (!await Access.SeesAll(db, m))
            {
                var reach = (await Access.Collections(db, m)).Keys.ToHashSet();
                var items = (await Access.Visible(db, c)).Select(a => a.Cipher.Id).ToHashSet();
                events = events.Where(e => (e.CipherId is null && e.CollectionId is null)
                                           || (e.CollectionId is { } col && reach.Contains(col))
                                           || (e.CipherId is { } ci && items.Contains(ci))).ToList();
            }
            events = events.Take(500).ToList();
            return Results.Json(new { data = events.Select(e => new { type = e.Type, date = e.Date, userId = e.UserId, actingUserId = e.ActingUserId,
                cipherId = e.CipherId, collectionId = e.CollectionId, ipAddress = e.IpAddress, @object = "event" }), @object = "list" }, Json.Options);
        }));
    }

    private sealed record CollectionGrant(Guid CollectionId, Guid OrgUserId, bool ReadOnly, bool HidePasswords, bool Manage)
    {
        public CollectionUser ToEntity() => new() { CollectionId = CollectionId, OrgUserId = OrgUserId, ReadOnly = ReadOnly, HidePasswords = HidePasswords, Manage = Manage };
    }

    private static List<CollectionGrant> ReadCollections(JsonObject body) =>
        (body.Get("collections") as JsonArray)?.OfType<JsonObject>()
            .Select(o => (Ok: Guid.TryParse(o.Str("id"), out var id), Id: id, O: o)).Where(x => x.Ok)
            .DistinctBy(x => x.Id)
            .Select(x => new CollectionGrant(x.Id, Guid.Empty,
                bool.TryParse(x.O.Str("readOnly"), out var ro) && ro,
                bool.TryParse(x.O.Str("hidePasswords"), out var hp) && hp,
                bool.TryParse(x.O.Str("manage"), out var mg) && mg)).ToList() ?? [];

    /// <summary>The member type of the request, one of <see cref="OrgUserType"/>; <paramref name="fallback"/> when not sent.</summary>
    private static bool ReadType(JsonObject body, OrgUserType fallback, out OrgUserType type)
    {
        type = fallback;
        if (body.Str("type") is not { } text) return true;
        if (!int.TryParse(text, out var t) || !Enum.IsDefined(typeof(OrgUserType), t)) return false;
        type = (OrgUserType)t;
        return true;
    }

    /// <summary>The longest sealed name of a collection or folder: a long name sealed is far shorter than this.</summary>
    public const int MaxNameLength = 2_000;

    /// <summary>
    /// The people of a collection replaced by the list <c>users</c>: a member listed twice counts once (the first time), and
    /// only members of the organization of the collection count.
    /// </summary>
    private static async Task SetCollectionUsers(VaultDb db, Guid orgId, Guid collectionId, JsonObject body)
    {
        db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => cu.CollectionId == collectionId));
        var seen = new HashSet<Guid>();
        foreach (var o in (body.Get("users") as JsonArray)?.OfType<JsonObject>() ?? [])
            if (Guid.TryParse(o.Str("id"), out var ouId) && seen.Add(ouId) && await db.OrgUsers.AnyAsync(x => x.Id == ouId && x.OrganizationId == orgId))
                db.CollectionUsers.Add(new CollectionUser { CollectionId = collectionId, OrgUserId = ouId,
                    ReadOnly = bool.TryParse(o.Str("readOnly"), out var ro) && ro,
                    HidePasswords = bool.TryParse(o.Str("hidePasswords"), out var hp) && hp,
                    Manage = bool.TryParse(o.Str("manage"), out var mg) && mg });
    }

    private static object CollectionJson(Collection c, bool manage = false, int? people = null) => new { id = c.Id, organizationId = c.OrganizationId, name = c.Name, externalId = c.ExternalId, reserved = c.Reserved, manage, peopleCount = people, @object = "collection" };

    /// <summary>The most a chain of lists of collections answered at once weighs (a computer finds a shorter one broken).</summary>
    private const long MaxChainLength = 64L * 1024 * 1024;

    /// <summary>A whole number of a request, 0 or more; false when it is missing or is not one.</summary>
    private static bool ReadNumber(JsonObject body, string name, out long value)
    {
        value = 0;
        return body.Get(name) is JsonValue v && v.TryGetValue<long>(out value) && value >= 0;
    }

    /// <summary>A write refused because a row with the same key is there already (two requests at once), on either database.</summary>
    private static bool IsDuplicateKey(DbUpdateException e) => e.InnerException switch
    {
        Npgsql.PostgresException p => p.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation,
        Microsoft.Data.Sqlite.SqliteException s => s.SqliteErrorCode == 19 && s.SqliteExtendedErrorCode is 1555 or 2067,
        _ => false,
    };

    /// <summary>The two collection rules as the console shows them.</summary>
    internal static string RulesText(bool limit, bool adminsSeeAll) =>
        $"nuove raccolte: {(limit ? "solo gli amministratori" : "tutti i membri")} · gli amministratori vedono tutte le raccolte: {(adminsSeeAll ? "sì" : "no")}";

    private static async Task TouchOrg(VaultDb db, Guid orgId)
    {
        foreach (var u in await db.OrgUsers.Where(o => o.OrganizationId == orgId && o.UserId != null).Join(db.Users, o => o.UserId, x => x.Id, (o, x) => x).ToListAsync())
            u.AccountRevisionDate = DateTime.UtcNow;
    }

    /// <summary>Runs the handler for a confirmed member of the organization; an administrator unless said otherwise.</summary>
    internal static Task<IResult> Admin(HttpContext ctx, VaultDb db, Guid orgId, Func<Caller, OrgUser, Task<IResult>> run, bool adminOnly = true) =>
        VaultApi.With(ctx, db, async c =>
        {
            var m = (await Access.ConfirmedMemberships(db, c.User.Id)).FirstOrDefault(x => x.OrganizationId == orgId);
            if (m is null || (adminOnly && !Access.IsAdmin(m))) return Json.Error("Not allowed.", 403);
            return await run(c, m);
        });
}
