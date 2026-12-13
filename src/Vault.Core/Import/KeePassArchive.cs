// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>
/// Another KeePass archive (KeePass, KeePassXC, Passwordkept), read with its password and key file: every
/// account and note with its folders, extra fields, tags, attachments and old passwords. It goes into the
/// open archive or onto the server like any other import.
/// </summary>
public static class KeePassArchive
{
    public static List<ImportedItem> Read(string path, CompositeKey key)
    {
        var db = VaultDatabase.Open(path, key);
        var items = new List<ImportedItem>();
        foreach (var e in db.Entries(includeRecycleBin: true))
        {
            var item = new ImportedItem
            {
                Title = e.Title, UserName = e.UserName, Password = e.Password, Url = e.Url, Notes = e.Notes,
                Favorite = e.IsFavorite, Trashed = e.IsInRecycleBin,
                Created = e.Created == DateTime.MinValue ? null : e.Created,
                Modified = e.Modified == DateTime.MinValue ? null : e.Modified,
            };
            item.Fields.AddRange(e.CustomFields);
            item.Tags.AddRange(e.Tags.Where(t => !t.Equals(VaultEntry.FavoriteTag, StringComparison.OrdinalIgnoreCase)));
            // The folder path below the root group, without the recycle bin.
            var names = new List<string>();
            for (var g = e.Group; g is not null && !g.IsRoot; g = g.Parent)
                if (!g.IsRecycleBin) names.Add(g.Name);
            names.Reverse();
            item.Folder.AddRange(names);
            var current = e.Password;
            foreach (var h in e.History)
                if (h.Password.Length > 0 && h.Password != current && !item.PasswordHistory.Any(p => p.Password == h.Password))
                    item.PasswordHistory.Add((h.Password, h.Modified));
            foreach (var a in e.Attachments)
                if (e.AttachmentData(a.Name) is { } data) item.Attachments.Add((a.Name, data));
            var x = e.Element;
            item.KeePass = new KeePassExtras
            {
                IconId = x.Element("IconID")?.Value,
                CustomIcon = x.Element("CustomIconUUID")?.Value is { Length: > 0 } uuid ? db.CustomIcon(uuid) : null,
                ForegroundColor = x.Element("ForegroundColor")?.Value,
                BackgroundColor = x.Element("BackgroundColor")?.Value,
                OverrideUrl = x.Element("OverrideURL")?.Value,
                Expiry = e.Expires ? e.ExpiryTime : null,
                AutoType = x.Element("AutoType"),
            };
            items.Add(item);
        }
        return items;
    }
}
