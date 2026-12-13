// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;

namespace Vault.Core.Import;

/// <summary>
/// Reads the passwords a browser exports as CSV: Chrome and Edge ("name,url,username,password,note"),
/// Firefox ("url,username,password,…"). Columns are found by their header, in any order.
/// </summary>
public static class BrowserCsv
{
    public static List<ImportedItem> Read(string path, string folderName)
    {
        var rows = Parse(File.ReadAllText(path, Encoding.UTF8));
        if (rows.Count == 0) throw new InvalidDataException("Empty file");
        var header = rows[0].Select(h => h.Trim().ToLowerInvariant()).ToList();
        int Col(params string[] names) => names.Select(n => header.IndexOf(n)).FirstOrDefault(i => i >= 0, -1);
        int name = Col("name", "title"), url = Col("url", "origin"), user = Col("username", "login"), pass = Col("password"), note = Col("note", "notes");
        if (pass < 0 || (url < 0 && name < 0)) throw new InvalidDataException("Not a browser password export (.csv)");
        string At(List<string> row, int i) => i >= 0 && i < row.Count ? row[i] : "";

        var items = new List<ImportedItem>();
        foreach (var row in rows.Skip(1))
        {
            if (row.All(c => c.Length == 0)) continue;
            var item = new ImportedItem
            {
                Url = At(row, url),
                UserName = At(row, user),
                Password = At(row, pass),
                Notes = At(row, note),
            };
            item.Title = At(row, name) is { Length: > 0 } n ? n : HostOf(item.Url);
            if (folderName.Length > 0) item.Folder.Add(folderName);
            items.Add(item);
        }
        return items;
    }

    private static string HostOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Host.Length > 0 ? (u.Host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? u.Host[4..] : u.Host) : url;

    /// <summary>RFC 4180: commas, double quotes doubled inside quoted fields, line breaks inside quotes.</summary>
    internal static List<List<string>> Parse(string text)
    {
        if (text.Length > 0 && text[0] == '﻿') text = text[1..];
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                else if (c == '"') quoted = false;
                else field.Append(c);
            }
            else if (c == '"') quoted = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c is '\r' or '\n')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                row.Add(field.ToString()); field.Clear();
                rows.Add(row); row = [];
            }
            else field.Append(c);
        }
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); rows.Add(row); }
        return rows;
    }
}
