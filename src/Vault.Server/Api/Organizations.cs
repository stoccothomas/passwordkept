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
            // Passwordkept chooses the ids of the organization and of its first collection, so that the tag of the kind of
            // that collection (which names both, see Vault.Core.Server.CollectionKind) comes in this same request.
            var firstTag = body.Str("collectionKindTag");
            if (firstTag is not null && !IsKindTag(firstTag)) return Json.Error("Invalid kind tag.");
            Guid chosenFirst = Guid.Empty;
            if (firstTag is not null && Guid.TryParse(body.Str("id"), out var chosenOrg) && chosenOrg != Guid.Empty
                && Guid.TryParse(body.Str("collectionId"), out chosenFirst) && chosenFirst != Guid.Empty && chosenFirst != chosenOrg
                && !await IdTaken(db, chosenOrg) && !await IdTaken(db, chosenFirst))
                org.Id = chosenOrg;
            else
            {
                firstTag = null;
                chosenFirst = Guid.Empty;
            }
            db.Organizations.Add(org);
            var owner = new OrgUser { OrganizationId = org.Id, UserId = c.User.Id, Email = c.User.Email, Key = key, PqKey = pqKey, Status = OrgUserStatus.Confirmed, Type = OrgUserType.Owner };
            db.OrgUsers.Add(owner);
            Collection? first = null;
            if (body.Str("collectionName") is { } colName && BwCrypto.IsEncString(colName))
            {
                first = new Collection { OrganizationId = org.Id, Name = colName, KindTag = firstTag };
                if (chosenFirst != Guid.Empty) first.Id = chosenFirst;
                db.Collections.Add(first);
                db.CollectionUsers.Add(new CollectionUser { CollectionId = first.Id, OrgUserId = owner.Id, Manage = true });
            }
            c.User.AccountRevisionDate = DateTime.UtcNow;
            // A chosen id taken meanwhile (by another server process, or a collection made at the same moment): refused,
            // never a failure of the server. Said so only when that is what happened (an id chosen by the client, now
            // taken): any other row found there already is a change made meanwhile, asked again (as for a collection).
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (IsDuplicateKey(e))
            {
                db.ChangeTracker.Clear();
                var chosen = firstTag is not null && chosenFirst != Guid.Empty;
                return chosen && (await IdTaken(db, org.Id) || await IdTaken(db, chosenFirst))
                    ? Json.Error("This id is taken.", 409)
                    : Json.Error("The organization was changed meanwhile: try again.", 409);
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
            // The tag of its kind (see Vault.Core.Server.CollectionKind) comes from its maker in this request, with the id
            // it names, chosen by Passwordkept. Only here may someone who is not an administrator give a tag: afterwards
            // the kind is the administrators' to decide (see the PUT).
            var chosenId = false;
            if (body.Str("kindTag") is { } tag)
            {
                if (!IsKindTag(tag)) return Json.Error("Invalid kind tag.");
                if (!Guid.TryParse(body.Str("id"), out var chosen) || chosen == Guid.Empty) return Json.Error("A tagged collection comes with its id.");
                if (await IdTaken(db, chosen)) return Json.Error("This id is taken.", 409);
                col.Id = chosen;
                col.KindTag = tag;
                chosenId = true;
            }
            db.Collections.Add(col);
            await SetCollectionUsers(db, orgId, col.Id, body);
            // Whoever makes a collection manages it, administrators too: the access stays if the rules change.
            if (!db.CollectionUsers.Local.Any(cu => cu.CollectionId == col.Id && cu.OrgUserId == m.Id))
                db.CollectionUsers.Add(new CollectionUser { CollectionId = col.Id, OrgUserId = m.Id, Manage = true });
            Audit.Log(db, EventTypes.CollectionCreated, c, orgId, collectionId: col.Id, detail: col.Reserved ? "raccolta riservata" : null);
            await TouchOrg(db, orgId);
            // The same chosen id in two requests at once: the second finds it taken only here (the key of the table). Said
            // so only when that is what happened (an id chosen by the client, now taken): any other row found there already
            // is a change made meanwhile, asked again.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (IsDuplicateKey(e))
            {
                db.ChangeTracker.Clear();
                return chosenId && await IdTaken(db, col.Id)
                    ? Json.Error("This id is taken.", 409)
                    : Json.Error("The collection was changed meanwhile: try again.", 409);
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
            var tag = body.Str("kindTag");
            if (tag is not null && !IsKindTag(tag)) return Json.Error("Invalid kind tag.");
            if (!ReadPrevious(body, out var checkedPrevious, out var previous)) return Json.Error("Invalid kind tag.");
            var flagChange = bool.TryParse(body.Str("reserved"), out var r) && r != col.Reserved;
            // Two decisions on the kind taken at once on what was there before: only one is taken, the other is refused and
            // its maker reads again (see KindTaken). A rename that changes nothing else keeps its number.
            if (tag is not null && tag != col.KindTag && !KindTaken(col.KindTag, tag, checkedPrevious, previous, renamed && !flagChange))
                return Json.Error("The kind of this collection was changed meanwhile: read it again and try again.", 409);
            if (flagChange)
            {
                // Reserved or not decides who receives the items whole: the rules of the organization, not of one collection.
                if (!Access.IsAdmin(m)) return Json.Error("Only owners and administrators make a collection reserved or ordinary.", 403);
                col.Reserved = r;
                detail = r ? "resa riservata" : "non più riservata";
                // The tag of the old kind no longer holds: the new one, or none (a client without the reserved key).
                col.KindTag = tag;
            }
            else if (tag is not null)
            {
                // The kind of a collection is the administrators' to decide (its maker tags it only when making it, in the
                // POST). A change without the field (a Bitwarden app renaming it) keeps the tag.
                if (!Access.IsAdmin(m)) return Json.Error("Only owners and administrators change the kind of a collection.", 403);
                col.KindTag = tag;
            }
            // Only a list replaces the people of the collection: anything else (a mistake) would empty it.
            if (body.Get("users") is { } users && users is not JsonArray) return Json.Error("users must be a list.");
            if (body.Get("users") is JsonArray) await SetCollectionUsers(db, orgId, id, body);
            col.RevisionDate = DateTime.UtcNow;
            Audit.Log(db, EventTypes.CollectionUpdated, c, orgId, collectionId: id, detail: detail);
            await TouchOrg(db, orgId);
            // Two changes of its people at once: the second finds the rows changed meanwhile, and is asked again. Two changes of
            // its kind at once: the row is written only while its tag is still the one read here (see VaultDb), the second
            // finds it changed meanwhile.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException e) when (e is DbUpdateConcurrencyException || IsDuplicateKey(e))
            {
                return Json.Error(e is DbUpdateConcurrencyException ? "The kind of this collection was changed meanwhile: read it again and try again."
                    : "The collection was changed meanwhile: try again.", 409);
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
            // Its kind changed meanwhile (see VaultDb): asked again.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateConcurrencyException) { return Json.Error("The collection was changed meanwhile: try again.", 409); }
            return Results.Ok();
        }, adminOnly: false));

        // -------------------------------------------------- log
        // The kinds of several collections at once, tagged by an administrator's Passwordkept (see
        // Vault.Core.Server.CollectionKind): reserved ones it finds without a valid tag, or the ones an administrator confirms
        // as ordinary. Only the server's checks of shape here: what a tag says only its maker can check.
        app.MapPost("/api/pk/organizations/{orgId:guid}/collection-kinds", async (Guid orgId, HttpContext ctx, VaultDb db) => await Admin(ctx, db, orgId, async (c, m) =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            if (body.Get("tags") is not JsonArray list || list.Count > 10_000) return Json.Error("tags must be a list.");
            // "previous": the tag the administrator's Passwordkept saw (null for none). Given, the tag is replaced only while
            // it is still that one: a decision taken meanwhile elsewhere is never overwritten by one made on what was before.
            // Not given: only a tag numbered above the one kept (see KindTaken), as for the PUT.
            // "kind": what the administrator's Passwordkept says the tag is, only for the log ("reserved" when it tags by itself
            // a collection it finds reserved, "ordinary" when an administrator confirms one); the server cannot read the tag.
            var wanted = new Dictionary<Guid, (string Tag, bool Checked, string? Previous, string Detail)>();
            foreach (var o in list.OfType<JsonObject>())
            {
                if (!Guid.TryParse(o.Str("id"), out var id) || o.Str("kindTag") is not { } tag || !IsKindTag(tag)) return Json.Error("Invalid kind tag.");
                if (o.Get("previous") is { } p && (p is not JsonValue pv || !pv.TryGetValue<string>(out _))) return Json.Error("Invalid kind tag.");
                if (o.Get("kind") is { } k && (k is not JsonValue kv || !kv.TryGetValue<string>(out _))) return Json.Error("Invalid kind tag.");
                var detail = o.Str("kind") switch { "reserved" => "tipo riservato", "ordinary" => "confermata come normale", _ => "tipo confermato" };
                wanted[id] = (tag, o.ContainsKey("previous"), o.Str("previous"), detail);
            }
            var ids = wanted.Keys.ToList();
            var cols = ids.Count == 0 ? [] : await db.Collections.Where(x => x.OrganizationId == orgId && ids.Contains(x.Id)).ToListAsync();
            var done = new List<Guid>();
            foreach (var col in cols)
            {
                var w = wanted[col.Id];
                if (col.KindTag == w.Tag) { done.Add(col.Id); continue; }
                if (!KindTaken(col.KindTag, w.Tag, w.Checked, w.Previous, sameNumber: false)) continue;
                col.KindTag = w.Tag;
                col.RevisionDate = DateTime.UtcNow;
                Audit.Log(db, EventTypes.CollectionUpdated, c, orgId, collectionId: col.Id, detail: w.Detail);
                done.Add(col.Id);
            }
            if (db.ChangeTracker.HasChanges())
            {
                await TouchOrg(db, orgId);
                // A tag changed meanwhile by another request (see VaultDb): nothing of this one is written, asked again.
                try { await db.SaveChangesAsync(); }
                catch (DbUpdateConcurrencyException) { return Json.Error("The kind of a collection was changed meanwhile: read it again and try again.", 409); }
            }
            // The collections that carry the tag sent now: the others were changed meanwhile, or are not of this organization.
            return Results.Json(new { tagged = done.Count, ids = done }, Json.Options);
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

    private static object CollectionJson(Collection c, bool manage = false, int? people = null) => new { id = c.Id, organizationId = c.OrganizationId, name = c.Name, externalId = c.ExternalId, reserved = c.Reserved, kindTag = c.KindTag, manage, peopleCount = people, @object = "collection" };

    /// <summary>
    /// Whether a tag of the kind replaces the one kept: with <paramref name="checkedPrevious"/> (the administrator's
    /// Passwordkept says which tag it saw), only while the tag kept is still that one, whatever its number (a number made up
    /// by someone else, near the top, never blocks a decision); otherwise only a tag numbered above the one kept, or at the
    /// same number with <paramref name="sameNumber"/> (a rename that changes nothing else keeps its number). Only the number
    /// written in the tag is read: what it says only its maker can check.
    /// </summary>
    internal static bool KindTaken(string? kept, string tag, bool checkedPrevious, string? previous, bool sameNumber)
    {
        if (checkedPrevious) return kept == previous;
        var before = SaneNumber(kept);
        var now = SaneNumber(tag);
        return now > before || (sameNumber && now == before);
    }

    /// <summary>
    /// The number written in a tag; 0 for none (no tag, one of version 1), and for one above <see cref="SaneKindNumber"/>:
    /// far more decisions than any collection gets, so such a number is made up, and never holds back a decision.
    /// </summary>
    private static long SaneNumber(string? tag) => Vault.Core.Server.CollectionKind.Seq(tag) is { } n && n <= SaneKindNumber ? n : 0;

    internal const long SaneKindNumber = 1_000_000_000;

    /// <summary>"previous" of a request: given (null for none) or not; false when it is not text.</summary>
    private static bool ReadPrevious(JsonObject body, out bool given, out string? previous)
    {
        given = body.Get("previous") is not null || body.Any(p => string.Equals(p.Key, "previous", StringComparison.OrdinalIgnoreCase));
        previous = null;
        if (body.Get("previous") is not { } p) return true;
        if (p is not JsonValue v || !v.TryGetValue<string>(out var text)) return false;
        previous = text;
        return true;
    }

    /// <summary>The shape of a tag of the kind of a collection (see Vault.Core.Server.CollectionKind); only its maker can check it.</summary>
    internal static bool IsKindTag(string tag) => tag.Length <= 100 && KindTagShape().IsMatch(tag);

    /// <summary>A write refused because a row with the same key is there already (two requests at once), on either database.</summary>
    private static bool IsDuplicateKey(DbUpdateException e) => e.InnerException switch
    {
        Npgsql.PostgresException p => p.SqlState == Npgsql.PostgresErrorCodes.UniqueViolation,
        Microsoft.Data.Sqlite.SqliteException s => s.SqliteErrorCode == 19 && s.SqliteExtendedErrorCode is 1555 or 2067,
        _ => false,
    };

    /// <summary>An id a collection or organization chosen by Passwordkept may not take: one any organization, collection or folder has.</summary>
    private static async Task<bool> IdTaken(VaultDb db, Guid id) =>
        await db.Collections.AnyAsync(x => x.Id == id) || await db.Organizations.AnyAsync(x => x.Id == id) || await db.Folders.AnyAsync(x => x.Id == id);

    // Version 2 (numbered); version 1 (timed) still kept as it comes from an earlier Passwordkept, read as no tag.
    [System.Text.RegularExpressions.GeneratedRegex(@"^v(1\.[0-9]{1,19}|2\.[0-9]{1,15})\.[A-Za-z0-9+/]{43}=$")]
    private static partial System.Text.RegularExpressions.Regex KindTagShape();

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
