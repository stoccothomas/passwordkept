// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>The settings of the whole server chosen in the console, kept in the database.</summary>
public static class ServerOptions
{
    /// <summary>Whether the Passwordkept clients say when a newer version is out. Off when the administrator updates them.</summary>
    public const string ClientUpdateNotices = "client-update-notices";
    /// <summary>Whether the server keeps the leaked-password database for the clients (default: PK_LEAK_DATABASE).</summary>
    public const string LeakDatabase = "leak-database";
    /// <summary>When the server last looked whether the leaked-password lists changed.</summary>
    public const string LeakDatabaseChecked = "leak-database-checked";

    /// <summary>Domains where each customer has a name of their own ("gestionale.example"), one per line: two accounts there are not duplicates.</summary>
    public const string TenantDomains = "tenant-domains";

    /// <summary>The users who may keep a copy of their archive on the computer and use Passwordkept without the server (ids, one per line).</summary>
    public const string OfflineUsers = "offline-users";

    public static async Task<HashSet<Guid>> GetOfflineUsersAsync(VaultDb db) =>
        (await GetTextAsync(db, OfflineUsers)).Split('\n').Select(l => Guid.TryParse(l.Trim(), out var g) ? g : Guid.Empty)
            .Where(g => g != Guid.Empty).ToHashSet();

    public static async Task SetOfflineUserAsync(VaultDb db, Guid user, bool allowed)
    {
        var set = await GetOfflineUsersAsync(db);
        if (allowed) set.Add(user); else set.Remove(user);
        await SetTextAsync(db, OfflineUsers, string.Join('\n', set));
    }

    public static async Task<string> GetTextAsync(VaultDb db, string name) =>
        (await db.Options.AsNoTracking().FirstOrDefaultAsync(o => o.Name == name))?.Value ?? "";

    public static async Task SetTextAsync(VaultDb db, string name, string value)
    {
        if (await db.Options.FindAsync(name) is { } o) o.Value = value;
        else db.Options.Add(new ServerOption { Name = name, Value = value });
    }

    /// <summary>The domains of <see cref="TenantDomains"/>, cleaned.</summary>
    public static async Task<List<string>> GetTenantDomainsAsync(VaultDb db) =>
        (await GetTextAsync(db, TenantDomains)).Split('\n').Select(Vault.Core.Browser.PublicSuffix.Clean).OfType<string>().Distinct().ToList();

    public static async Task<DateTime?> GetDateAsync(VaultDb db, string name) =>
        await db.Options.AsNoTracking().FirstOrDefaultAsync(o => o.Name == name) is { } o
        && DateTime.TryParse(o.Value, null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d : null;

    public static async Task SetDateAsync(VaultDb db, string name, DateTime value)
    {
        var text = value.ToUniversalTime().ToString("O");
        if (await db.Options.FindAsync(name) is { } o) o.Value = text;
        else db.Options.Add(new ServerOption { Name = name, Value = text });
    }

    public static async Task<bool> GetFlagAsync(VaultDb db, string name, bool fallback) =>
        await db.Options.AsNoTracking().FirstOrDefaultAsync(o => o.Name == name) is { } o ? o.Value == "true" : fallback;

    public static async Task SetFlagAsync(VaultDb db, string name, bool value)
    {
        if (await db.Options.FindAsync(name) is { } o) o.Value = value ? "true" : "false";
        else db.Options.Add(new ServerOption { Name = name, Value = value ? "true" : "false" });
    }
}
