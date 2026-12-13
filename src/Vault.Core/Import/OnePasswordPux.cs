// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.IO.Compression;
using System.Text.Json;
using Vault.Core.IO;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>
/// Reads the "1Password Unencrypted Export" (.1pux) of 1Password 8: a zip with <c>export.data</c>, a JSON
/// tree of accounts, vaults and items (format described at support.1password.com/1pux-format). Logins become
/// accounts, secure notes become notes, the other kinds keep their fields as extra fields. Each vault becomes
/// a folder when there is more than one; archived items go to a folder of their own; the passwords 1Password
/// kept from its generator go to another. Attachments and documents are not imported.
/// </summary>
public static class OnePasswordPux
{
    private const string Password = "005"; // category of the passwords kept from the generator

    /// <summary>The most an export may give once uncompressed: far more than any real one, and still bearable in memory.</summary>
    public const long MaxBytes = 256L * 1024 * 1024;

    public static List<ImportedItem> Read(string path, string generatedFolderName, string archivedFolderName, long maxBytes = MaxBytes)
    {
        using var zip = OpenZip(path);
        var data = zip.GetEntry("export.data") ?? throw new InvalidDataException("Not a 1Password export (.1pux)");
        // Counted on what really comes out, whatever size the zip says.
        using var stream = new LimitedReadStream(data.Open(), maxBytes, "The 1Password export");
        using var doc = JsonDocument.Parse(stream);
        if (!doc.RootElement.TryGetProperty("accounts", out var accounts) || accounts.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("Not a 1Password export (.1pux)");

        var vaults = accounts.EnumerateArray()
            .SelectMany(a => a.TryGetProperty("vaults", out var v) && v.ValueKind == JsonValueKind.Array ? v.EnumerateArray() : [])
            .ToList();
        var items = new List<ImportedItem>();
        foreach (var vault in vaults)
        {
            var vaultName = vault.TryGetProperty("attrs", out var va) ? Str(va, "name") : "";
            if (!vault.TryGetProperty("items", out var list) || list.ValueKind != JsonValueKind.Array) continue;
            foreach (var r in list.EnumerateArray())
            {
                var item = ReadItem(r);
                if (item is null) continue;
                var category = Str(r, "categoryUuid");
                if (vaults.Count > 1 && vaultName.Length > 0) item.Folder.Add(vaultName);
                if (category == Password) item.Folder.Add(generatedFolderName);
                if (Str(r, "state") == "archived") item.Folder.Add(archivedFolderName);
                items.Add(item);
            }
        }
        return items;
    }

    private static ZipArchive OpenZip(string path)
    {
        try { return ZipFile.OpenRead(path); }
        catch (InvalidDataException) { throw new InvalidDataException("Not a 1Password export (.1pux)"); }
    }

    private static ImportedItem? ReadItem(JsonElement r)
    {
        if (r.ValueKind != JsonValueKind.Object) return null;
        var overview = r.TryGetProperty("overview", out var o) ? o : default;
        var details = r.TryGetProperty("details", out var d) ? d : default;
        var item = new ImportedItem
        {
            Title = Str(overview, "title"),
            Favorite = r.TryGetProperty("favIndex", out var fav) && fav.ValueKind == JsonValueKind.Number && fav.TryGetInt64(out var fi) && fi != 0,
            Created = Time(r, "createdAt"),
            Modified = Time(r, "updatedAt"),
            Notes = Str(details, "notesPlain"),
        };
        if (overview.ValueKind == JsonValueKind.Object && overview.TryGetProperty("tags", out var tags) && tags.ValueKind == JsonValueKind.Array)
            item.Tags.AddRange(tags.EnumerateArray().Select(t => t.GetString() ?? "").Where(t => t.Length > 0));

        var url = Str(overview, "url");
        if (overview.ValueKind == JsonValueKind.Object && overview.TryGetProperty("urls", out var urls) && urls.ValueKind == JsonValueKind.Array)
        {
            var all = urls.EnumerateArray().Select(u => (Label: Str(u, "label"), Url: Str(u, "url"))).Where(u => u.Url.Length > 0).ToList();
            if (url.Length == 0 && all.Count > 0) url = all[0].Url;
            foreach (var u in all.Where(u => u.Url != url))
                item.Fields.Add(new CustomField(u.Label.Length > 0 ? u.Label : "URL", u.Url, false));
        }

        if (Str(r, "categoryUuid") == Password) item.Password = Str(details, "password");
        item.Kind = OnePasswordKinds.Of(Str(r, "categoryUuid"));

        // Login form fields: user name and password by designation, the rest as extra fields.
        if (details.ValueKind == JsonValueKind.Object && details.TryGetProperty("loginFields", out var fields) && fields.ValueKind == JsonValueKind.Array)
            foreach (var f in fields.EnumerateArray())
            {
                var value = Str(f, "value");
                if (value.Length == 0) continue;
                var designation = Str(f, "designation");
                var type = FirstNonEmpty(Str(f, "fieldType"), Str(f, "type"));
                if (designation == "username" && item.UserName.Length == 0) { item.UserName = value; continue; }
                if (designation == "password" && item.Password.Length == 0) { item.Password = value; continue; }
                if (type is "B" or "C" or "I" or "R" or "S") continue; // buttons, checkboxes, radios, submit
                item.Fields.Add(new CustomField(FirstNonEmpty(Str(f, "name"), Str(f, "id"), "Field"), value, type == "P"));
            }

        // Sections: licences, wallet, identities, extra fields of a login.
        if (details.ValueKind == JsonValueKind.Object && details.TryGetProperty("sections", out var sections) && sections.ValueKind == JsonValueKind.Array)
            foreach (var s in sections.EnumerateArray())
            {
                if (!s.TryGetProperty("fields", out var sf) || sf.ValueKind != JsonValueKind.Array) continue;
                foreach (var f in sf.EnumerateArray())
                {
                    var (kind, value) = FieldValue(f);
                    if (value.Length == 0) continue;
                    var id = Str(f, "id");
                    if (OnePasswordKinds.TryPart(item, id, value, f)) continue;
                    var label = FirstNonEmpty(Str(f, "title"), id, "Field");
                    if (id == "username" && item.UserName.Length == 0) { item.UserName = value; continue; }
                    if (id == "password" && item.Password.Length == 0) { item.Password = value; continue; }
                    if (kind == "url" && url.Length == 0) { url = value; continue; }
                    item.Fields.Add(new CustomField(label, value, kind is "concealed" or "totp" or "creditCardNumber" or "sshKey"));
                }
            }

        if (details.ValueKind == JsonValueKind.Object && details.TryGetProperty("passwordHistory", out var ph) && ph.ValueKind == JsonValueKind.Array)
            foreach (var h in ph.EnumerateArray())
                if (Str(h, "value") is { Length: > 0 } old && Time(h, "time") is { } when)
                    item.PasswordHistory.Add((old, when));

        item.Url = url;
        return item;
    }

    /// <summary>A section field's value: <c>{"concealed": "1234"}</c>, <c>{"email": {"email_address": …}}</c>, <c>{"date": 1585333569}</c>…</summary>
    private static (string Kind, string Value) FieldValue(JsonElement f)
    {
        if (!f.TryGetProperty("value", out var v) || v.ValueKind != JsonValueKind.Object) return ("", "");
        foreach (var p in v.EnumerateObject())
        {
            var value = p.Value;
            var text = value.ValueKind switch
            {
                JsonValueKind.String => value.GetString() ?? "",
                JsonValueKind.Number when p.Name == "date" && value.TryGetInt64(out var secs) =>
                    DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime.ToString("dd/MM/yyyy", CultureInfo.InvariantCulture),
                JsonValueKind.Number when p.Name == "monthYear" && value.TryGetInt32(out var ym) => $"{ym % 100:00}/{ym / 100}",
                JsonValueKind.Number => value.GetRawText(),
                JsonValueKind.Object when p.Name == "email" => Str(value, "email_address"),
                JsonValueKind.Object when p.Name == "sshKey" => Str(value, "privateKey"),
                JsonValueKind.Object => string.Join(", ", value.EnumerateObject()
                    .Select(x => x.Value.ValueKind == JsonValueKind.String ? x.Value.GetString() : null)
                    .Where(x => !string.IsNullOrWhiteSpace(x))),
                _ => "",
            };
            if (text.Length > 0) return (p.Name, text);
        }
        return ("", "");
    }

    private static string Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    private static DateTime? Time(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var secs) && secs > 0
            ? DateTimeOffset.FromUnixTimeSeconds(secs).UtcDateTime
            : null;

    private static string FirstNonEmpty(params string[] values) => values.FirstOrDefault(v => v.Length > 0) ?? "";
}
