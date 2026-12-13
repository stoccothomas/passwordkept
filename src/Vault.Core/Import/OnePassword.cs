// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text.Json;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>
/// Reads the "1Password Interchange File" (.1pif) that 1Password 4 to 7 export: one JSON record per item,
/// records separated by a fixed marker line. Logins become accounts, secure notes become notes, the other
/// kinds (software licences, wallet, identities, accounts) keep their fields as extra fields. The passwords
/// 1Password kept from its generator go to a folder of their own; items in its trash go to the recycle bin.
/// </summary>
public static class OnePasswordPif
{
    private const string Separator = "***5642bee8-a5ff-11dc-8314-0800200c9a66***";

    /// <summary>Reads a .1pif file, or the folder 1Password exports with a data.1pif inside.</summary>
    public static List<ImportedItem> Read(string path, string generatedFolderName)
    {
        if (Directory.Exists(path)) path = Path.Combine(path, "data.1pif");
        var text = File.ReadAllText(path);
        if (!text.Contains(Separator, StringComparison.Ordinal) && !text.TrimStart().StartsWith('{'))
            throw new InvalidDataException("Not a 1Password export (.1pif)");
        var records = new List<JsonElement>();
        foreach (var chunk in text.Split(Separator))
        {
            var json = chunk.Trim();
            if (json.Length == 0) continue;
            using var doc = JsonDocument.Parse(json);
            records.Add(doc.RootElement.Clone());
        }
        return FromRecords(records, generatedFolderName);
    }

    /// <summary>
    /// Turns 1PIF records into items. The OPVault reader builds records of the same shape from the
    /// vault's decrypted overviews and details, so both formats share this mapping.
    /// </summary>
    internal static List<ImportedItem> FromRecords(IReadOnlyList<JsonElement> records, string generatedFolderName)
    {
        // Folders first: names and parents, by uuid.
        var folders = records.Where(r => Str(r, "typeName").StartsWith("system.folder", StringComparison.Ordinal))
            .ToDictionary(r => Str(r, "uuid"), r => (Title: Str(r, "title"), Parent: Str(r, "folderUuid")));
        List<string> FolderPath(string uuid)
        {
            var path = new List<string>();
            var seen = new HashSet<string>();
            while (uuid.Length > 0 && folders.TryGetValue(uuid, out var f) && seen.Add(uuid))
            {
                path.Insert(0, f.Title);
                uuid = f.Parent;
            }
            return path;
        }

        var items = new List<ImportedItem>();
        foreach (var r in records)
        {
            var type = Str(r, "typeName");
            if (type.StartsWith("system.", StringComparison.Ordinal)) continue; // folders, tombstones
            var item = new ImportedItem
            {
                Title = Str(r, "title"),
                Trashed = r.TryGetProperty("trashed", out var t) && t.ValueKind == JsonValueKind.True,
                Favorite = r.TryGetProperty("faveIndex", out _),
                Created = Time(r, "createdAt"),
                Modified = Time(r, "updatedAt"),
            };
            item.Folder.AddRange(type == "passwords.Password" ? [generatedFolderName] : FolderPath(Str(r, "folderUuid")));
            item.Kind = OnePasswordKinds.Of(type);
            if (r.TryGetProperty("openContents", out var open) && open.TryGetProperty("tags", out var tags) && tags.ValueKind == JsonValueKind.Array)
                item.Tags.AddRange(tags.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0));

            var url = Str(r, "location");
            if (r.TryGetProperty("secureContents", out var sc) && sc.ValueKind == JsonValueKind.Object)
            {
                item.Notes = Str(sc, "notesPlain");
                if (type == "passwords.Password") item.Password = Str(sc, "password");

                // Login form fields: user name and password by designation, the rest as extra fields.
                if (sc.TryGetProperty("fields", out var fields) && fields.ValueKind == JsonValueKind.Array)
                    foreach (var f in fields.EnumerateArray())
                    {
                        var value = Str(f, "value");
                        if (value.Length == 0) continue;
                        switch (Str(f, "designation"))
                        {
                            case "username" when item.UserName.Length == 0: item.UserName = value; break;
                            case "password" when item.Password.Length == 0: item.Password = value; break;
                            default:
                                var type1 = Str(f, "type");
                                if (type1 is "B" or "C" or "I" or "R" or "S") break; // buttons, checkboxes, radios, submit
                                item.Fields.Add(new CustomField(FirstNonEmpty(Str(f, "name"), Str(f, "id"), "Field"), value, type1 == "P"));
                                break;
                        }
                    }

                // Other URLs beyond the first.
                if (sc.TryGetProperty("URLs", out var urls) && urls.ValueKind == JsonValueKind.Array)
                {
                    var list = urls.EnumerateArray().Select(u => (Label: Str(u, "label"), Url: Str(u, "url"))).Where(u => u.Url.Length > 0).ToList();
                    if (url.Length == 0 && list.Count > 0) url = list[0].Url;
                    foreach (var u in list.Where(u => u.Url != url))
                        item.Fields.Add(new CustomField(u.Label.Length > 0 ? u.Label : "URL", u.Url, false));
                }

                // Sections: licences, wallet, identities. A user name or password in them fills the standard fields.
                if (sc.TryGetProperty("sections", out var sections) && sections.ValueKind == JsonValueKind.Array)
                    foreach (var s in sections.EnumerateArray())
                    {
                        if (!s.TryGetProperty("fields", out var sf) || sf.ValueKind != JsonValueKind.Array) continue;
                        foreach (var f in sf.EnumerateArray())
                        {
                            var kind = Str(f, "k");
                            var value = FieldValue(f, kind);
                            if (value.Length == 0) continue;
                            var name = Str(f, "n");
                            if (OnePasswordKinds.TryPart(item, name, value, f)) continue;
                            var label = FirstNonEmpty(Str(f, "t"), name, "Field");
                            if (name == "username" && item.UserName.Length == 0) { item.UserName = value; continue; }
                            if (name == "password" && item.Password.Length == 0) { item.Password = value; continue; }
                            if (kind == "URL" && url.Length == 0) { url = value; continue; }
                            item.Fields.Add(new CustomField(label, value, kind == "concealed"));
                        }
                    }

                if (sc.TryGetProperty("passwordHistory", out var ph) && ph.ValueKind == JsonValueKind.Array)
                    foreach (var h in ph.EnumerateArray())
                        if (Str(h, "value") is { Length: > 0 } old && Time(h, "time") is { } when)
                            item.PasswordHistory.Add((old, when));
            }
            item.Url = url;
            items.Add(item);
        }
        return items;
    }

    private static string FieldValue(JsonElement f, string kind)
    {
        if (!f.TryGetProperty("v", out var v)) return "";
        switch (v.ValueKind)
        {
            case JsonValueKind.String: return v.GetString() ?? "";
            case JsonValueKind.Number when kind == "date" && v.TryGetInt64(out var secs):
                return DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime.ToString("dd/MM/yyyy", CultureInfo.InvariantCulture);
            case JsonValueKind.Number when kind == "monthYear" && v.TryGetInt32(out var ym):
                return $"{ym % 100:00}/{ym / 100}";
            case JsonValueKind.Number: return v.GetRawText();
            case JsonValueKind.Object: // an address
                return string.Join(", ", v.EnumerateObject().Select(p => p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() : null)
                    .Where(x => !string.IsNullOrWhiteSpace(x)));
            default: return "";
        }
    }

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static DateTime? Time(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var secs) && secs > 0
            ? DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime
            : null;

    private static string FirstNonEmpty(params string[] values) => values.FirstOrDefault(v => v.Length > 0) ?? "";
}
