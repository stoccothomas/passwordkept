// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>
/// A server has one organization: every account belongs to it. A new account enters as "accepted", so it sees
/// nothing until an administrator confirms it from Passwordkept, the only place where the organization key is.
/// </summary>
public static class Membership
{
    /// <summary>The organization of the server (the oldest, on a database from before the one-organization rule).</summary>
    public static Task<Guid?> OrgIdAsync(VaultDb db) => db.Organizations.OrderBy(o => o.CreationDate).Select(o => (Guid?)o.Id).FirstOrDefaultAsync();

    /// <summary>Puts the account in the organization, waiting for the confirmation. False when there is no organization or it is in already.</summary>
    public static async Task<bool> JoinAsync(VaultDb db, User user, string? ip = null)
    {
        var org = await OrgIdAsync(db);
        if (org is not { } orgId) return false;
        var existing = await db.OrgUsers.FirstOrDefaultAsync(o => o.OrganizationId == orgId && (o.UserId == user.Id || o.Email == user.Email));
        if (existing is not null)
        {
            if (existing.Status != OrgUserStatus.Invited) return false;
            existing.UserId = user.Id;
            existing.Status = OrgUserStatus.Accepted;
        }
        else
            db.OrgUsers.Add(new OrgUser { OrganizationId = orgId, Email = user.Email, UserId = user.Id, Type = OrgUserType.User, Status = OrgUserStatus.Accepted });
        // The Passwordkept of the administrators shows the person to confirm at its next look at the server.
        foreach (var admin in await db.OrgUsers.Where(o => o.OrganizationId == orgId && o.UserId != null && o.Status == OrgUserStatus.Confirmed
                     && (o.Type == OrgUserType.Owner || o.Type == OrgUserType.Admin)).Select(o => o.UserId!.Value).ToListAsync())
            if (await db.Users.FindAsync(admin) is { } a) a.AccountRevisionDate = DateTime.UtcNow;
        Audit.Log(db, EventTypes.OrgUserJoined, null, orgId, userId: user.Id, detail: user.Email, ip: ip);
        return true;
    }
}
