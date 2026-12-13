// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Xml.Linq;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>One account or note read from another program's export, before it enters the archive.</summary>
public sealed class ImportedItem
{
    public string Title { get; set; } = "";
    public string UserName { get; set; } = "";
    public string Password { get; set; } = "";
    public string Url { get; set; } = "";
    public string Notes { get; set; } = "";
    /// <summary>The folder path in the other program, outermost first; empty for none.</summary>
    public List<string> Folder { get; } = [];
    public List<CustomField> Fields { get; } = [];
    public List<string> Tags { get; } = [];
    public bool Favorite { get; set; }
    public bool Trashed { get; set; }
    public DateTime? Created { get; set; }
    public DateTime? Modified { get; set; }
    /// <summary>Old passwords with the time they were replaced, oldest first.</summary>
    public List<(string Password, DateTime When)> PasswordHistory { get; } = [];
    public List<(string Name, byte[] Data)> Attachments { get; } = [];
    /// <summary>A card, an identity or an SSH key in the other program: its parts by Bitwarden's names ("number", "email").</summary>
    public ItemKind Kind { get; set; } = ItemKind.Login;
    public Dictionary<string, string> Parts { get; } = [];
    /// <summary>
    /// From another KeePass archive only: what only KeePass archives hold (icon, custom icon, colours, URL override,
    /// expiry, auto-type), as the elements of its entry. Kept when the import goes into an archive.
    /// </summary>
    public KeePassExtras? KeePass { get; set; }
}

/// <summary>The KeePass-only parts of an entry, copied as they are.</summary>
public sealed class KeePassExtras
{
    public string? IconId { get; init; }
    /// <summary>The custom icon itself ("Meta/CustomIcons/Icon"), with its UUID.</summary>
    public XElement? CustomIcon { get; init; }
    public string? ForegroundColor { get; init; }
    public string? BackgroundColor { get; init; }
    public string? OverrideUrl { get; init; }
    public DateTime? Expiry { get; init; }
    public XElement? AutoType { get; init; }
}

/// <summary>What an import did.</summary>
public sealed record ImportResult(int Accounts, int Notes, int Skipped, int Attachments = 0);

/// <summary>Puts imported items into an archive: folders by name, dates and old passwords kept, duplicates skipped.</summary>
public static class Importer
{
    /// <param name="into">The group the imported folders go under; the root when null.</param>
    /// <param name="withAttachments">False where attachments cannot be kept (a server): they are counted, not added.
    /// The KeePass-only parts (icon, expiry, auto-type) follow the same rule: a server has no place for them.</param>
    public static ImportResult Apply(VaultDatabase db, IEnumerable<ImportedItem> items, VaultGroup? into = null, bool withAttachments = true)
    {
        var existing = new HashSet<string>(db.Entries(includeRecycleBin: true).Select(e => Key(e.Title, e.UserName, e.Password, e.Url, e.Notes, PartsKey(e))));
        int accounts = 0, notes = 0, skipped = 0, attachments = 0;
        foreach (var item in items)
        {
            if (item.Title.Length == 0 && item.UserName.Length == 0 && item.Password.Length == 0 && item.Url.Length == 0 && item.Notes.Length == 0 && item.Fields.Count == 0
                && item.Parts.Count == 0)
                continue;
            var typed = item.Kind is ItemKind.Card or ItemKind.Identity or ItemKind.SshKey;
            if (typed && item.Kind == ItemKind.SshKey && !item.Parts.ContainsKey("publicKey")
                && SshKeys.Describe(item.Parts.GetValueOrDefault("privateKey", "")) is { } described)
            {
                item.Parts["publicKey"] = described.PublicKey;
                item.Parts["keyFingerprint"] = described.Fingerprint;
            }
            var prefix = ItemParts.PrefixOf(item.Kind);
            var itemParts = typed
                ? string.Join("\u0002", item.Parts.Where(p => p.Value.Trim().Length > 0).OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => prefix + p.Key + "=" + p.Value.Trim()))
                : "";
            if (!existing.Add(Key(item.Title, item.UserName, item.Password, item.Url, item.Notes, itemParts)))
            {
                skipped++;
                continue;
            }
            var group = FolderFor(into ?? db.Root, item.Folder);
            var entry = group.AddEntry(item.Title, item.UserName, item.Password, item.Url, item.Notes);
            var e = entry.Element;
            foreach (var f in item.Fields.Where(f => f.Name.Length > 0))
            {
                var name = UniqueName(entry, f.Name);
                var v = new XElement("Value", f.Value);
                if (f.Protected) v.SetAttributeValue("Protected", "True");
                e.Element("AutoType")!.AddBeforeSelf(new XElement("String", new XElement("Key", name), v));
            }
            if (typed)
                entry.EditWithoutHistory(ed =>
                {
                    ed.SetKind(item.Kind);
                    foreach (var (k, v) in item.Parts) ed.SetPart(item.Kind, k, v.Trim());
                });
            var tags = item.Tags.Where(t => t.Length > 0).ToList();
            if (item.Favorite) tags.Add(VaultEntry.FavoriteTag);
            e.Element("Tags")!.Value = string.Join(";", tags.Distinct(StringComparer.OrdinalIgnoreCase).Select(t => t.Replace(";", ",")));

            // Attachments before the dates: adding them touches the entry, the dates of the other program come after.
            if (item.Attachments.Count > 0 && !withAttachments) attachments += item.Attachments.Count;
            else if (item.Attachments.Count > 0)
            {
                entry.EditWithoutHistory(ed => { foreach (var (name, data) in item.Attachments) ed.AddAttachment(name, data); });
                attachments += item.Attachments.Count;
            }
            var times = e.Element("Times")!;
            if (withAttachments && item.KeePass is { } kp) ApplyKeePass(db, e, kp);
            var created = item.Created ?? item.Modified;
            var modified = item.Modified ?? item.Created;
            if (created is { } c) times.Element("CreationTime")!.Value = KdbxFile.FormatTime(c);
            if (modified is { } m)
            {
                times.Element("LastModificationTime")!.Value = KdbxFile.FormatTime(m);
                times.Element("LastAccessTime")!.Value = KdbxFile.FormatTime(m);
            }

            // Old passwords become old versions, as if the password had been changed in this archive.
            var history = e.Element("History")!;
            foreach (var (old, when) in item.PasswordHistory.OrderBy(h => h.When))
            {
                var version = new XElement(e);
                version.Element("History")!.Remove();
                var pw = version.Elements("String").First(s => s.Element("Key")!.Value == "Password").Element("Value")!;
                pw.Value = old;
                version.Element("Times")!.Element("LastModificationTime")!.Value = KdbxFile.FormatTime(when);
                history.Add(version);
            }

            if (item.Trashed) entry.Delete();
            if (entry.IsNote) notes++; else accounts++;
        }
        return new ImportResult(accounts, notes, skipped, attachments);
    }

    private static void ApplyKeePass(VaultDatabase db, XElement e, KeePassExtras kp)
    {
        if (kp.IconId is { Length: > 0 } icon) VaultDatabase.SetChild(e, "IconID", icon);
        if (kp.CustomIcon?.Element("UUID")?.Value is { Length: > 0 } uuid)
        {
            db.AddCustomIcon(kp.CustomIcon);
            e.Element("CustomIconUUID")?.Remove();
            e.Element("IconID")!.AddAfterSelf(new XElement("CustomIconUUID", uuid));
        }
        if (kp.ForegroundColor is { } fg) VaultDatabase.SetChild(e, "ForegroundColor", fg);
        if (kp.BackgroundColor is { } bg) VaultDatabase.SetChild(e, "BackgroundColor", bg);
        if (kp.OverrideUrl is { } ou) VaultDatabase.SetChild(e, "OverrideURL", ou);
        if (kp.Expiry is { } when)
        {
            var times = e.Element("Times")!;
            VaultDatabase.SetChild(times, "Expires", "True");
            VaultDatabase.SetChild(times, "ExpiryTime", KdbxFile.FormatTime(when));
        }
        if (kp.AutoType is { } at) e.Element("AutoType")!.ReplaceWith(new XElement(at));
    }

    private static string Key(params string[] parts) => string.Join("\u0001", parts);

    private static string PartsKey(VaultEntry e) =>
        string.Join("\u0002", e.CustomFields.Where(f => ItemParts.IsPart(f.Name) && f.Value.Length > 0).OrderBy(f => f.Name, StringComparer.Ordinal).Select(f => f.Name + "=" + f.Value));

    private static VaultGroup FolderFor(VaultGroup start, IReadOnlyList<string> path)
    {
        var group = start;
        foreach (var name in path.Where(n => n.Trim().Length > 0))
            group = group.Groups.FirstOrDefault(g => !g.IsRecycleBin && g.Name == name.Trim()) ?? group.AddGroup(name.Trim());
        return group;
    }

    private static string UniqueName(VaultEntry entry, string name)
    {
        var taken = new HashSet<string>(VaultEntry.StandardFields.Concat(entry.CustomFields.Select(c => c.Name)));
        if (!taken.Contains(name)) return name;
        for (var i = 2; ; i++)
            if (!taken.Contains($"{name} ({i})")) return $"{name} ({i})";
    }
}
