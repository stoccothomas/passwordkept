// Passwordkept Server
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Data.Common;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;

namespace Vault.Server.Data;

/// <summary>
/// Creates the tables of the server. EnsureCreated alone does nothing when the database has any table already
/// (a database shared with another program, or one left half made): then only the missing tables are created.
/// </summary>
public static partial class Schema
{
    public static void Ensure(VaultDb db)
    {
        db.Database.EnsureCreated();
        var tables = db.Model.GetEntityTypes().Select(t => t.GetTableName()).OfType<string>().Distinct().ToList();
        var missing = tables.Where(t => !TableExists(db, t)).ToHashSet(StringComparer.Ordinal);
        if (missing.Count == 0) return;
        // The script EF Core would run on an empty database: its statements for the missing tables, in order.
        foreach (var statement in Statements(db.Database.GenerateCreateScript()))
            if (Target(statement) is { } table && missing.Contains(table))
                db.Database.ExecuteSqlRaw(statement);
    }

    public static bool TableExists(VaultDb db, string table)
    {
        var connection = db.Database.GetDbConnection();
        var opened = connection.State != System.Data.ConnectionState.Open;
        if (opened) connection.Open();
        try
        {
            using var command = connection.CreateCommand();
            command.CommandText = $"SELECT 1 FROM \"{table.Replace("\"", "\"\"")}\" WHERE 1 = 0";
            command.ExecuteScalar();
            return true;
        }
        catch (DbException) { return false; }
        finally { if (opened) connection.Close(); }
    }

    internal static IEnumerable<string> Statements(string script) =>
        script.Split(";", StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Select(s => string.Join('\n', s.Split('\n').Where(l => !l.TrimStart().StartsWith("--", StringComparison.Ordinal))).Trim())
            .Where(s => s.Length > 0);

    /// <summary>The table a CREATE TABLE or CREATE INDEX statement is about.</summary>
    internal static string? Target(string statement)
    {
        var m = CreateTable().Match(statement);
        if (m.Success) return m.Groups[1].Value;
        m = CreateIndex().Match(statement);
        return m.Success ? m.Groups[1].Value : null;
    }

    [GeneratedRegex("^CREATE TABLE (?:IF NOT EXISTS )?\"([^\"]+)\"\\s*\\(", RegexOptions.IgnoreCase)]
    private static partial Regex CreateTable();

    [GeneratedRegex("^CREATE (?:UNIQUE )?INDEX (?:IF NOT EXISTS )?\"[^\"]+\" ON \"([^\"]+)\"", RegexOptions.IgnoreCase)]
    private static partial Regex CreateIndex();
}
