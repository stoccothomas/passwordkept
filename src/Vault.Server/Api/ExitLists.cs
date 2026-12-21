// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>
/// The exit list of a member who leaves: which items they could reach, which they opened, which were changed since.
/// The server knows only ids, permissions and dates; names and passwords are opened by the Passwordkept of an
/// administrator, which builds the list. What a member could reach is recorded when their devices sync, and kept
/// after the membership ends, so the list works for members already removed.
/// </summary>
public static class ExitLists
{
    /// <summary>A sync within this time of the last one does not write again.</summary>
    private static readonly TimeSpan Coarse = TimeSpan.FromMinutes(10);

    /// <summary>What a member's devices received at this sync: one row per collection, the dates widened.</summary>
    public static async Task RecordAsync(VaultDb db, OrgUser m, User? user, IReadOnlyDictionary<Guid, CollectionUser> reach, bool seesAll, bool force = false)
    {
        var now = DateTime.UtcNow;
        var rows = await db.AccessHistory.Where(h => h.OrgUserId == m.Id).ToListAsync();
        var current = reach.Values.Select(cu => (Id: cu.CollectionId, Edit: !cu.ReadOnly || cu.Manage, See: !cu.HidePasswords)).ToList();
        // An administrator who sees all reaches the items outside every collection too.
        if (seesAll) current.Add((Guid.Empty, true, true));
        foreach (var (id, edit, see) in current)
        {
            var row = rows.FirstOrDefault(r => r.CollectionId == id);
            if (row is null)
            {
                db.AccessHistory.Add(new AccessHistory { OrganizationId = m.OrganizationId, OrgUserId = m.Id, UserId = m.UserId, Email = m.Email,
                    CollectionId = id, CanEdit = edit, SawPasswords = see, FirstDate = now, LastDate = now });
                continue;
            }
            if (force || now - row.LastDate > Coarse || (edit && !row.CanEdit) || (see && !row.SawPasswords))
            {
                row.LastDate = now;
                row.CanEdit |= edit;
                row.SawPasswords |= see;
                row.UserId ??= m.UserId;
            }
        }
    }

    /// <summary>A member leaves the organization (removed, or the account deleted): what they reached is kept, with the date.</summary>
    public static async Task LeaveAsync(VaultDb db, OrgUser m, User? user = null)
    {
        user ??= m.UserId is { } uid ? await db.Users.FindAsync(uid) : null;
        if (m.Status == OrgUserStatus.Confirmed)
            await RecordAsync(db, m, user, await Access.Collections(db, m), await Access.SeesAll(db, m), force: true);
        var exit = await db.MemberExits.FindAsync(m.OrganizationId, m.Id);
        if (exit is null) db.MemberExits.Add(exit = new MemberExit { OrganizationId = m.OrganizationId, OrgUserId = m.Id });
        exit.Email = m.Email;
        exit.UserId ??= m.UserId;
        exit.Name = user?.Name ?? exit.Name;
        exit.Ended = DateTime.UtcNow;
    }

    /// <summary>The events that mean an item was opened, shown or used by its user.</summary>
    internal static readonly int[] Opening = [EventTypes.CipherClientViewed, EventTypes.CipherClientToggledPasswordVisible, EventTypes.CipherClientCopiedPassword,
        EventTypes.CipherClientAutofilled, EventTypes.ItemFetched, EventTypes.CipherUpdated, EventTypes.CipherCreated];

    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api/organizations").RequireAuthorization();

        // Members who left: their exit list stays available.
        api.MapGet("/{orgId:guid}/former-members", async (Guid orgId, HttpContext ctx, VaultDb db) => await Organizations.Admin(ctx, db, orgId, async (c, m) =>
        {
            var present = await db.OrgUsers.Where(o => o.OrganizationId == orgId).Select(o => o.Id).ToListAsync();
            // Only who was confirmed: an invitation to a wrong address, or someone never confirmed, saw no password.
            var list = await db.MemberExits.Where(x => x.OrganizationId == orgId && x.Ended != null && !present.Contains(x.OrgUserId)
                    && db.AccessHistory.Any(h => h.OrganizationId == orgId && h.OrgUserId == x.OrgUserId))
                .OrderByDescending(x => x.Ended).ToListAsync();
            return Results.Json(new { data = list.Select(x => new { id = x.OrgUserId, userId = x.UserId, email = x.Email, name = x.Name, ended = x.Ended }), @object = "list" }, Json.Options);
        }));

        // The list of one member, present or former: opening it the first time sets the date changes count from.
        api.MapPost("/{orgId:guid}/users/{id:guid}/exit-list", async (Guid orgId, Guid id, HttpContext ctx, VaultDb db) => await Organizations.Admin(ctx, db, orgId, async (c, m) =>
        {
            var ou = await db.OrgUsers.FirstOrDefaultAsync(o => o.Id == id && o.OrganizationId == orgId);
            var exit = await db.MemberExits.FindAsync(orgId, id);
            var history = await db.AccessHistory.Where(h => h.OrganizationId == orgId && h.OrgUserId == id).ToListAsync();
            if (ou is null && exit is null && history.Count == 0) return Results.NotFound();
            var userId = ou?.UserId ?? exit?.UserId ?? history.Select(h => h.UserId).FirstOrDefault(u => u is not null);
            var user = userId is { } uid ? await db.Users.FindAsync(uid) : null;
            var now = DateTime.UtcNow;
            if (exit is null) db.MemberExits.Add(exit = new MemberExit { OrganizationId = orgId, OrgUserId = id, Email = ou?.Email ?? history.First().Email, UserId = userId });
            exit.Opened ??= now;
            exit.Name = user?.Name ?? exit.Name;

            // Collections: what was recorded, and what the member reaches now (a member who has not synced since).
            var cols = history.ToDictionary(h => h.CollectionId, h => (Edit: h.CanEdit, See: h.SawPasswords, First: (DateTime?)h.FirstDate, Last: (DateTime?)h.LastDate, Current: false));
            if (ou is { Status: OrgUserStatus.Confirmed })
            {
                var reach = await Access.Collections(db, ou);
                var live = reach.Values.Select(cu => (Id: cu.CollectionId, Edit: !cu.ReadOnly || cu.Manage, See: !cu.HidePasswords)).ToList();
                if (await Access.SeesAll(db, ou)) live.Add((Guid.Empty, true, true));
                foreach (var (cid, edit, see) in live)
                    cols[cid] = cols.TryGetValue(cid, out var was) ? (was.Edit || edit, was.See || see, was.First, was.Last, true) : (edit, see, null, null, true);
            }
            var reserved = await db.Collections.Where(x => x.OrganizationId == orgId && x.Reserved).Select(x => x.Id).ToListAsync();
            var all = cols.ContainsKey(Guid.Empty);
            var ids = cols.Keys.Where(k => k != Guid.Empty).ToList();
            var links = await db.CollectionCiphers.Where(cc => ids.Contains(cc.CollectionId) || all).ToListAsync();
            var orgCiphers = await db.Ciphers.Where(x => x.OrganizationId == orgId && x.DeletedDate == null).Select(x => x.Id).ToListAsync();
            var live2 = orgCiphers.ToHashSet();
            var byCipher = links.Where(l => live2.Contains(l.CipherId)).GroupBy(l => l.CipherId).ToDictionary(g => g.Key, g => g.Select(l => l.CollectionId).ToList());
            var items = (all ? orgCiphers : byCipher.Keys.ToList())
                .Select(cid => new { id = cid, collectionIds = byCipher.GetValueOrDefault(cid) ?? [] }).ToList();

            var who = userId ?? Guid.Empty;
            var opened = await db.Events
                .Where(e => e.UserId == who && e.OrganizationId == orgId && e.CipherId != null && Opening.Contains(e.Type))
                .GroupBy(e => e.CipherId).Select(g => new { id = g.Key, date = g.Max(e => e.Date) }).ToListAsync();
            var marks = await db.ExitMarks.Where(x => x.OrganizationId == orgId && x.OrgUserId == id).Select(x => new { id = x.CipherId, date = x.Date }).ToListAsync();
            await db.SaveChangesAsync();

            var status = ou is null ? "removed" : user?.Disabled == true ? "disabled" : ou.Status == OrgUserStatus.Revoked ? "removed" : "active";
            var reference = exit.Ended ?? (user?.Disabled == true ? user.DisabledDate : null) ?? exit.Opened;
            return Results.Json(new
            {
                id, email = ou?.Email ?? exit.Email, name = user?.Name ?? exit.Name, userId, status,
                opened = exit.Opened, ended = exit.Ended, disabled = user?.Disabled == true ? user.DisabledDate : null, reference,
                lastSync = history.Count == 0 ? (DateTime?)null : history.Max(h => h.LastDate),
                allItems = all,
                collections = cols.Where(x => x.Key != Guid.Empty).Select(x => new { id = x.Key, canEdit = x.Value.Edit, sawPasswords = x.Value.See,
                    reserved = reserved.Contains(x.Key), current = x.Value.Current, first = x.Value.First, last = x.Value.Last }),
                items, openedItems = opened, marks, @object = "exitList",
            }, Json.Options);
        }));

        // An item ticked as changed by hand, or the tick taken back.
        api.MapPut("/{orgId:guid}/users/{id:guid}/exit-list/marks/{cipherId:guid}", async (Guid orgId, Guid id, Guid cipherId, HttpContext ctx, VaultDb db) =>
            await Organizations.Admin(ctx, db, orgId, async (c, m) =>
            {
                if (!await db.MemberExits.AnyAsync(x => x.OrganizationId == orgId && x.OrgUserId == id)) return Results.NotFound();
                if (!await db.Ciphers.AnyAsync(x => x.Id == cipherId && x.OrganizationId == orgId)) return Results.NotFound();
                var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
                var changed = !bool.TryParse(body.Str("changed"), out var ch) || ch;
                var mark = await db.ExitMarks.FindAsync(orgId, id, cipherId);
                if (changed && mark is null) db.ExitMarks.Add(new ExitMark { OrganizationId = orgId, OrgUserId = id, CipherId = cipherId, MarkedBy = c.User.Id });
                else if (!changed && mark is not null) db.ExitMarks.Remove(mark);
                await db.SaveChangesAsync();
                return Results.Ok();
            }));
    }
}
