// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>What a caller may see and change. Every endpoint goes through here.</summary>
public sealed record CipherAccess(Cipher Cipher, bool Edit, bool ViewPassword, bool Manage, List<Guid> CollectionIds, bool Reserved);

public static class Access
{
    public static async Task<List<OrgUser>> ConfirmedMemberships(VaultDb db, Guid userId) =>
        await db.OrgUsers.Where(o => o.UserId == userId && o.Status == OrgUserStatus.Confirmed).ToListAsync();

    public static bool IsAdmin(OrgUser m) => m.Type is OrgUserType.Owner or OrgUserType.Admin;

    /// <summary>An owner or administrator of an organization that lets them reach every collection.</summary>
    public static async Task<bool> SeesAll(VaultDb db, OrgUser m) =>
        IsAdmin(m) && await db.Organizations.Where(o => o.Id == m.OrganizationId).Select(o => o.AllowAdminAccessAll).FirstOrDefaultAsync();

    /// <summary>
    /// The collections of the organization a member can reach, with the permissions. Owners and admins
    /// reach all of them, with every right, unless the organization turned that off.
    /// </summary>
    public static async Task<Dictionary<Guid, CollectionUser>> Collections(VaultDb db, OrgUser m)
    {
        var all = await SeesAll(db, m);
        if (all || m.AccessAll)
            // Reaching every collection (set by an owner) is not managing them: that comes with seeing all only.
            return await db.Collections.Where(c => c.OrganizationId == m.OrganizationId)
                .ToDictionaryAsync(c => c.Id, c => new CollectionUser { CollectionId = c.Id, OrgUserId = m.Id, Manage = all });
        return await db.CollectionUsers.Where(cu => cu.OrgUserId == m.Id).ToDictionaryAsync(cu => cu.CollectionId);
    }

    /// <summary>The collections whose people a member may change: all for who sees all, else the ones they manage.</summary>
    public static async Task<HashSet<Guid>> Manageable(VaultDb db, OrgUser m) =>
        (await Collections(db, m)).Values.Where(cu => cu.Manage).Select(cu => cu.CollectionId).ToHashSet();

    /// <summary>
    /// Every item the caller can see. Items of reserved collections are left out for the Bitwarden apps,
    /// which keep a synced copy on the device.
    /// </summary>
    public static async Task<List<CipherAccess>> Visible(VaultDb db, Caller caller, bool includeDeleted = true)
    {
        var result = new List<CipherAccess>();
        var own = await db.Ciphers.Where(c => c.UserId == caller.User.Id && (includeDeleted || c.DeletedDate == null)).ToListAsync();
        result.AddRange(own.Select(c => new CipherAccess(c, true, true, true, [], false)));

        foreach (var m in await ConfirmedMemberships(db, caller.User.Id))
        {
            var reach = await Collections(db, m);
            var reserved = await db.Collections.Where(c => c.OrganizationId == m.OrganizationId && c.Reserved).Select(c => c.Id).ToListAsync();
            var links = await db.CollectionCiphers.Where(cc => reach.Keys.Contains(cc.CollectionId)).ToListAsync();
            var byCipher = links.GroupBy(l => l.CipherId).ToDictionary(g => g.Key, g => g.Select(l => l.CollectionId).ToList());
            var ids = byCipher.Keys.ToList();
            var all = await SeesAll(db, m);
            var ciphers = await db.Ciphers.Where(c => c.OrganizationId == m.OrganizationId && (all || ids.Contains(c.Id))
                                                     && (includeDeleted || c.DeletedDate == null)).ToListAsync();
            foreach (var c in ciphers)
            {
                var cols = byCipher.GetValueOrDefault(c.Id) ?? [];
                var perms = cols.Select(id => reach[id]).ToList();
                var isReserved = cols.Count > 0 && cols.All(reserved.Contains);
                if (isReserved && !caller.IsPasswordkept) continue;
                var admin = all;
                result.Add(new CipherAccess(c,
                    Edit: admin || perms.Any(p => !p.ReadOnly),
                    ViewPassword: admin || perms.Any(p => !p.HidePasswords),
                    Manage: admin || perms.Any(p => p.Manage),
                    CollectionIds: cols, Reserved: isReserved));
            }
        }
        return result;
    }

    /// <summary>One item, with the same rules as <see cref="Visible"/>, without reading every other item.</summary>
    public static async Task<CipherAccess?> One(VaultDb db, Caller caller, Guid id)
    {
        var c = await db.Ciphers.FindAsync(id);
        if (c is null) return null;
        if (c.UserId == caller.User.Id) return new CipherAccess(c, true, true, true, [], false);
        if (c.OrganizationId is not { } org) return null;
        var m = (await ConfirmedMemberships(db, caller.User.Id)).FirstOrDefault(x => x.OrganizationId == org);
        if (m is null) return null;
        var reach = await Collections(db, m);
        var cols = (await db.CollectionCiphers.Where(cc => cc.CipherId == id).Select(cc => cc.CollectionId).ToListAsync())
            .Where(reach.ContainsKey).ToList();
        var admin = await SeesAll(db, m);
        if (!admin && cols.Count == 0) return null;
        var reserved = await db.Collections.Where(x => x.OrganizationId == org && x.Reserved).Select(x => x.Id).ToListAsync();
        var isReserved = cols.Count > 0 && cols.All(reserved.Contains);
        if (isReserved && !caller.IsPasswordkept) return null;
        var perms = cols.Select(x => reach[x]).ToList();
        return new CipherAccess(c,
            Edit: admin || perms.Any(p => !p.ReadOnly),
            ViewPassword: admin || perms.Any(p => !p.HidePasswords),
            Manage: admin || perms.Any(p => p.Manage),
            CollectionIds: cols, Reserved: isReserved);
    }
}
