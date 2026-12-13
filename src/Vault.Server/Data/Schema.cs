// Passwordkept Server
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Data.Common;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;

namespace Vault.Server.Data;

/// <summary>
/// Creates and updates the tables of the server. EnsureCreated alone does nothing when the database has any table
/// already (a database shared with another program, one left half made, or one made by an older version): then the
/// missing tables are created, and the columns and indexes a newer version added are added to the existing ones.
/// Nothing is ever dropped or changed: the data stays as it is.
/// </summary>
public static partial class Schema
{
    public static void Ensure(VaultDb db, ILogger? log = null)
    {
        db.Database.EnsureCreated();
        var tables = db.Model.GetEntityTypes().Select(t => t.GetTableName()).OfType<string>().Distinct().ToList();
        var missing = tables.Where(t => !TableExists(db, t)).ToHashSet(StringComparer.Ordinal);
        var script = Statements(db.Database.GenerateCreateScript()).ToList();
        // The script EF Core would run on an empty database: its statements for the missing tables, in order.
        foreach (var statement in script)
            if (Target(statement) is { } table && missing.Contains(table))
            {
                db.Database.ExecuteSqlRaw(statement);
                if (CreateTable().IsMatch(statement)) log?.LogInformation("Database: table {Table} created", table);
            }
        AddMissingColumns(db, missing, log);
        // Indexes of the tables that existed already: the ones a newer version added.
        foreach (var statement in script)
            if (CreateIndex().Match(statement) is { Success: true } m && !missing.Contains(m.Groups[1].Value))
                try { db.Database.ExecuteSqlRaw(IfNotExists().Replace(statement, "$1 IF NOT EXISTS ", 1)); }
                catch (DbException e) { log?.LogWarning("Database: index on {Table} not created: {Error}", m.Groups[1].Value, e.Message); }
    }

    /// <summary>Adds to the existing tables the columns of this version they lack, with the default of their type.</summary>
    private static void AddMissingColumns(VaultDb db, ISet<string> createdNow, ILogger? log)
    {
        var mappings = db.GetService<IRelationalTypeMappingSource>();
        foreach (var entity in db.Model.GetEntityTypes())
        {
            if (entity.GetTableName() is not { } table || createdNow.Contains(table)) continue;
            var id = StoreObjectIdentifier.Table(table, entity.GetSchema());
            foreach (var property in entity.GetProperties())
            {
                if (property.GetColumnName(id) is not { } column || ColumnExists(db, table, column)) continue;
                var type = property.GetColumnType(id);
                var sql = $"ALTER TABLE {Quote(table)} ADD COLUMN {Quote(column)} {type}";
                if (!property.IsColumnNullable(id))
                {
                    var mapping = mappings.FindMapping(property) ?? throw new InvalidOperationException($"No type for {table}.{column}");
                    sql += $" NOT NULL DEFAULT {mapping.GenerateSqlLiteral(DefaultOf(property.ClrType))}";
                }
                db.Database.ExecuteSqlRaw(sql);
                log?.LogInformation("Database: column {Table}.{Column} added", table, column);
            }
        }
    }

    /// <summary>The value existing rows get in a new column that cannot be empty.</summary>
    internal static object DefaultOf(Type type)
    {
        type = Nullable.GetUnderlyingType(type) ?? type;
        if (type == typeof(string)) return "";
        if (type == typeof(DateTime)) return DateTime.UnixEpoch;
        if (type == typeof(Guid)) return Guid.Empty;
        return Activator.CreateInstance(type)!;
    }

    private static string Quote(string name) => "\"" + name.Replace("\"", "\"\"") + "\"";

    public static bool ColumnExists(VaultDb db, string table, string column) =>
        Probe(db, $"SELECT {Quote(column)} FROM {Quote(table)} WHERE 1 = 0");

    private static bool Probe(VaultDb db, string sql)
    {
        var connection = db.Database.GetDbConnection();
        var opened = connection.State != System.Data.ConnectionState.Open;
        if (opened) connection.Open();
        try
        {
            using var command = connection.CreateCommand();
            command.CommandText = sql;
            command.ExecuteScalar();
            return true;
        }
        catch (DbException) { return false; }
        finally { if (opened) connection.Close(); }
    }

    public static bool TableExists(VaultDb db, string table) => Probe(db, $"SELECT 1 FROM {Quote(table)} WHERE 1 = 0");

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

    [GeneratedRegex("^(CREATE (?:UNIQUE )?INDEX) (?!IF NOT EXISTS)", RegexOptions.IgnoreCase)]
    private static partial Regex IfNotExists();
}
