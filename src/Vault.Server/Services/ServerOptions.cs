// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>The settings of the whole server chosen in the console, kept in the database.</summary>
public static class ServerOptions
{
    /// <summary>Whether the Passwordkept clients say when a newer version is out. Off when the administrator updates them.</summary>
    public const string ClientUpdateNotices = "client-update-notices";

    public static async Task<bool> GetFlagAsync(VaultDb db, string name, bool fallback) =>
        await db.Options.AsNoTracking().FirstOrDefaultAsync(o => o.Name == name) is { } o ? o.Value == "true" : fallback;

    public static async Task SetFlagAsync(VaultDb db, string name, bool value)
    {
        if (await db.Options.FindAsync(name) is { } o) o.Value = value ? "true" : "false";
        else db.Options.Add(new ServerOption { Name = name, Value = value ? "true" : "false" });
    }
}
