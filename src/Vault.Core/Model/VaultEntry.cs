// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text;
using System.Xml.Linq;
using Vault.Core.Kdbx;

namespace Vault.Core.Model;

/// <summary>A field of an entry beyond the standard five, as KeePass calls them "string fields".</summary>
public sealed record CustomField(string Name, string Value, bool Protected);

/// <summary>An attachment of an entry.</summary>
public sealed record Attachment(string Name, int Size);

/// <summary>One account: a view on an Entry element of the KeePass XML.</summary>
public sealed class VaultEntry
{
    public static readonly string[] StandardFields = ["Title", "UserName", "Password", "URL", "Notes"];
    /// <summary>The tag that marks a favourite. KeePass has no favourites of its own: a tag is visible in every app.</summary>
    public const string FavoriteTag = "Favorite";

    private readonly VaultDatabase _db;
    public XElement Element { get; }

    internal VaultEntry(VaultDatabase db, XElement element)
    {
        _db = db;
        Element = element;
    }

    public string Uuid => Element.Element("UUID")?.Value ?? "";
    public VaultGroup Group => new(_db, Element.Parent!);
    public bool IsInRecycleBin => _db.RecycleBinElement() is { } bin && Element.Ancestors("Group").Contains(bin);

    public string Title => Get("Title");
    public string UserName => Get("UserName");
    public string Password => Get("Password");
    public string Url => Get("URL");
    public string Notes => Get("Notes");

    /// <summary>
    /// A secure note: no user name, password or site, only text. KeePass has no note type: an entry with
    /// those three fields empty is shown as a note here and stays an ordinary entry in every other app.
    /// </summary>
    public bool IsNote => Kind == ItemKind.Note;

    /// <summary>
    /// What the item is: a card, an identity or an SSH key by its fields (or by what Passwordkept wrote when it was
    /// made, while it is still empty), a note when it has no user name, password or site, an account otherwise.
    /// An entry with a user name, password or site is an account even with a field named like a card's ("card_number"
    /// added in another app): taken for a card, it would reach the server without them.
    /// </summary>
    public ItemKind Kind
    {
        get
        {
            var marked = Element.Element("CustomData")?.Elements("Item")
                .FirstOrDefault(i => i.Element("Key")?.Value == ItemParts.KindDataKey)?.Element("Value")?.Value;
            if (Enum.TryParse<ItemKind>(marked, out var k) && k is ItemKind.Card or ItemKind.Identity or ItemKind.SshKey) return k;
            if (UserName.Length > 0 || Password.Length > 0 || Url.Length > 0) return ItemKind.Login;
            var names = Element.Elements("String").Select(s => s.Element("Key")?.Value ?? "").Where(n => n.Length > 0)
                .Where(n => Get(n).Length > 0).ToList();
            if (names.Any(n => n.StartsWith(ItemParts.CardPrefix, StringComparison.Ordinal))) return ItemKind.Card;
            if (names.Any(n => n.StartsWith(ItemParts.IdentityPrefix, StringComparison.Ordinal))) return ItemKind.Identity;
            if (names.Any(n => n.StartsWith(ItemParts.SshPrefix, StringComparison.Ordinal))) return ItemKind.SshKey;
            return ItemKind.Note;
        }
    }

    /// <summary>One field of a card, an identity or a key: <c>Part(ItemKind.Card, "number")</c>.</summary>
    public string Part(ItemKind kind, string key) => ItemParts.PrefixOf(kind) is { } prefix ? Get(prefix + key) : "";

    /// <summary>The fields the person added, without those of the card, identity or key the item is.</summary>
    public IReadOnlyList<CustomField> ExtraFields =>
        ItemParts.PrefixOf(Kind) is { } prefix ? CustomFields.Where(f => !f.Name.StartsWith(prefix, StringComparison.Ordinal)).ToList() : CustomFields;

    public string Get(string key) =>
        Element.Elements("String").FirstOrDefault(s => s.Element("Key")?.Value == key)?.Element("Value")?.Value ?? "";

    /// <summary>The passkey kept in this account (KeePassXC's fields), or null.</summary>
    public Browser.Passkey? Passkey =>
        Browser.Passkey.From(k => Element.Elements("String").FirstOrDefault(s => s.Element("Key")?.Value == k)?.Element("Value")?.Value);

    public IReadOnlyList<CustomField> CustomFields =>
        Element.Elements("String")
            .Where(s => !StandardFields.Contains(s.Element("Key")?.Value))
            .Select(s => new CustomField(s.Element("Key")?.Value ?? "", s.Element("Value")?.Value ?? "",
                string.Equals((string?)s.Element("Value")?.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase)))
            .ToList();

    public IReadOnlyList<string> Tags =>
        (Element.Element("Tags")?.Value ?? "").Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public bool IsFavorite => Tags.Contains(FavoriteTag, StringComparer.OrdinalIgnoreCase);

    public DateTime Created => Time("CreationTime");
    public DateTime Modified => Time("LastModificationTime");
    public bool Expires => string.Equals(Element.Element("Times")?.Element("Expires")?.Value, "True", StringComparison.OrdinalIgnoreCase);
    public DateTime ExpiryTime => Time("ExpiryTime");

    public IReadOnlyList<Attachment> Attachments =>
        Element.Elements("Binary").Select(b =>
        {
            var name = b.Element("Key")?.Value ?? "";
            var data = int.TryParse((string?)b.Element("Value")?.Attribute("Ref"), out var i) ? _db.Binary(i) : null;
            return new Attachment(name, data?.Length ?? 0);
        }).ToList();

    public byte[]? AttachmentData(string name)
    {
        var b = Element.Elements("Binary").FirstOrDefault(b => b.Element("Key")?.Value == name);
        return int.TryParse((string?)b?.Element("Value")?.Attribute("Ref"), out var i) ? _db.Binary(i) : null;
    }

    /// <summary>The old versions, oldest first.</summary>
    public IReadOnlyList<VaultEntry> History =>
        Element.Element("History")?.Elements("Entry").Select(e => new VaultEntry(_db, e)).ToList() ?? [];

    private DateTime Time(string name) =>
        Element.Element("Times")?.Element(name)?.Value is { Length: > 0 } v ? KdbxFile.ParseTime(v) : DateTime.MinValue;

    // ------------------------------------------------------------ changes

    /// <summary>
    /// Changes the entry. The version before the change is kept in its history, as KeePass does, so
    /// that a password overwritten by mistake can be recovered.
    /// </summary>
    public void Edit(Action<Editor> change) => Edit(change, keepHistory: true);

    /// <summary>
    /// A change that is not worth a version of its own (the favourite star): the entry is marked as changed,
    /// so that another copy of the archive takes it, but no old version is kept.
    /// </summary>
    public void EditWithoutHistory(Action<Editor> change) => Edit(change, keepHistory: false);

    private void Edit(Action<Editor> change, bool keepHistory)
    {
        var snapshot = new XElement(Element);
        snapshot.Element("History")?.Remove();
        var editor = new Editor(this);
        change(editor);
        if (!editor.Changed) return;
        if (!keepHistory) { Touch(); return; }
        var history = Element.Element("History");
        if (history is null)
        {
            history = new XElement("History");
            Element.Add(history);
        }
        history.Add(snapshot);
        TrimHistory(history);
        if (_db.Store?.OldPasswordsKept is { } kept) KeepOnlyOldPasswords(kept);
        Touch();
    }

    internal void Touch()
    {
        var now = VaultDatabase.Now();
        var times = Element.Element("Times") ?? AddTimes();
        VaultDatabase.SetChild(times, "LastModificationTime", now);
        VaultDatabase.SetChild(times, "LastAccessTime", now);
    }

    private XElement AddTimes()
    {
        var t = VaultDatabase.NewTimes();
        Element.Add(t);
        return t;
    }

    /// <summary>
    /// Keeps only the versions with an old password, the newest for each, at most <paramref name="max"/>:
    /// what a company server holds (Bitwarden's password history). Without it the list would shrink at the next sign-in.
    /// </summary>
    internal void KeepOnlyOldPasswords(int max)
    {
        if (Element.Element("History") is not { } history) return;
        var current = Password;
        var keep = history.Elements("Entry").Select(x => new VaultEntry(_db, x))
            .Where(v => v.Password.Length > 0 && v.Password != current)
            .GroupBy(v => v.Password).Select(g => g.MaxBy(v => v.Modified)!)
            .OrderByDescending(v => v.Modified).Take(max).Select(v => v.Element).ToHashSet();
        foreach (var x in history.Elements("Entry").Where(x => !keep.Contains(x)).ToList()) x.Remove();
    }

    /// <summary>Keeps at most the number of old versions, and the total size, the archive allows.</summary>
    private void TrimHistory(XElement history)
    {
        var max = _db.HistoryMaxItems;
        if (max >= 0)
            while (history.Elements("Entry").Count() > max) history.Elements("Entry").First().Remove();
        var maxSize = _db.HistoryMaxSize;
        if (maxSize >= 0)
            while (history.Elements("Entry").Any() && Encoding.UTF8.GetByteCount(history.ToString()) > maxSize)
                history.Elements("Entry").First().Remove();
    }

    /// <summary>Moves the entry to the recycle bin, or deletes it for good when it is there already (or there is none).</summary>
    public void Delete()
    {
        if (_db.RecycleBinEnabled && !IsInRecycleBin)
        {
            MoveTo(new VaultGroup(_db, _db.EnsureRecycleBin()));
            return;
        }
        Element.Remove();
        _db.RecordDeletion(Uuid);
    }

    public void MoveTo(VaultGroup group)
    {
        Element.Remove();
        group.Element.Add(Element);
        var times = Element.Element("Times") ?? AddTimes();
        VaultDatabase.SetChild(times, "LocationChanged", VaultDatabase.Now());
    }

    /// <summary>Puts back an old version: the current one goes into the history in turn.</summary>
    public void Restore(VaultEntry oldVersion)
    {
        Edit(e =>
        {
            foreach (var s in Element.Elements("String").ToList()) s.Remove();
            foreach (var b in Element.Elements("Binary").ToList()) b.Remove();
            var anchor = Element.Element("AutoType") ?? Element.Element("History");
            foreach (var s in oldVersion.Element.Elements("String").Concat(oldVersion.Element.Elements("Binary")))
            {
                var copy = new XElement(s);
                if (anchor is not null) anchor.AddBeforeSelf(copy); else Element.Add(copy);
            }
            e.MarkChanged();
        });
    }

    /// <summary>The changes allowed on an entry; used inside <see cref="Edit"/>.</summary>
    public sealed class Editor
    {
        private readonly VaultEntry _entry;
        internal bool Changed { get; private set; }

        internal Editor(VaultEntry entry) => _entry = entry;

        internal void MarkChanged() => Changed = true;

        public string Title { set => Set("Title", value); }
        public string UserName { set => Set("UserName", value); }
        public string Password { set => Set("Password", value); }
        public string Url { set => Set("URL", value); }
        public string Notes { set => Set("Notes", value); }

        public void Set(string key, string value, bool? protect = null)
        {
            var e = _entry.Element;
            var s = e.Elements("String").FirstOrDefault(x => x.Element("Key")?.Value == key);
            var shouldProtect = protect ?? (s is not null ? IsProtected(s) : _entry._db.Protects(key));
            if (s is null)
            {
                // A new field goes after the last one, before the binaries, auto-type and history.
                s = new XElement("String", new XElement("Key", key), new XElement("Value", ""));
                var last = e.Elements("String").LastOrDefault();
                if (last is not null) last.AddAfterSelf(s);
                else if ((e.Element("Binary") ?? e.Element("AutoType") ?? e.Element("History")) is { } before) before.AddBeforeSelf(s);
                else e.Add(s);
            }
            else if (s.Element("Value")!.Value == value && IsProtected(s) == shouldProtect) return;
            var v = s.Element("Value")!;
            v.Value = value;
            if (shouldProtect) v.SetAttributeValue("Protected", "True"); else v.Attribute("Protected")?.Remove();
            Changed = true;
        }

        /// <summary>
        /// Makes the item a card, an identity or a key. Written in the entry's custom data, which the other KeePass
        /// apps keep and do not show: the fields alone say it too, once one is filled.
        /// </summary>
        public void SetKind(ItemKind kind)
        {
            var e = _entry.Element;
            var data = e.Element("CustomData");
            var item = data?.Elements("Item").FirstOrDefault(i => i.Element("Key")?.Value == ItemParts.KindDataKey);
            if (kind is not (ItemKind.Card or ItemKind.Identity or ItemKind.SshKey))
            {
                if (item is null) return;
                item.Remove();
                if (data is not null && !data.HasElements) data.Remove();
                Changed = true;
                return;
            }
            if (item?.Element("Value")?.Value == kind.ToString()) return;
            if (data is null)
            {
                data = new XElement("CustomData");
                // KeePass writes it after the times, before the fields.
                if (e.Element("Times") is { } times) times.AddAfterSelf(data);
                else if (e.Element("String") is { } first) first.AddBeforeSelf(data);
                else e.Add(data);
            }
            item?.Remove();
            data.Add(new XElement("Item", new XElement("Key", ItemParts.KindDataKey), new XElement("Value", kind.ToString())));
            Changed = true;
        }

        /// <summary>Sets one field of a card, an identity or a key; an empty value removes it.</summary>
        public void SetPart(ItemKind kind, string key, string value)
        {
            var prefix = ItemParts.PrefixOf(kind) ?? throw new ArgumentException("Not a card, an identity or a key.", nameof(kind));
            if (value.Length == 0) Remove(prefix + key);
            else Set(prefix + key, value, ItemParts.IsSecret(prefix + key));
        }

        /// <summary>Puts a passkey in the account, replacing the one it had.</summary>
        public void SetPasskey(Browser.Passkey key)
        {
            RemovePasskey();
            foreach (var (name, value, protect) in key.Fields()) Set(name, value, protect);
            // The tag KeePassXC and KeePassDX put on an account with a passkey (KeePassDX looks for it).
            if (!_entry.Tags.Contains("Passkey", StringComparer.OrdinalIgnoreCase)) Tags = _entry.Tags.Append("Passkey").ToList();
        }

        public void RemovePasskey()
        {
            foreach (var name in _entry.CustomFields.Select(f => f.Name)
                         .Where(n => n.StartsWith(Browser.Passkey.Prefix, StringComparison.Ordinal)).ToList())
                Remove(name);
            if (_entry.Tags.Contains("Passkey", StringComparer.OrdinalIgnoreCase))
                Tags = _entry.Tags.Where(t => !string.Equals(t, "Passkey", StringComparison.OrdinalIgnoreCase)).ToList();
        }

        public void Remove(string key)
        {
            if (VaultEntry.StandardFields.Contains(key)) { Set(key, ""); return; }
            var s = _entry.Element.Elements("String").FirstOrDefault(x => x.Element("Key")?.Value == key);
            if (s is null) return;
            s.Remove();
            Changed = true;
        }

        public bool Favorite
        {
            set
            {
                var tags = _entry.Tags.Where(t => !t.Equals(FavoriteTag, StringComparison.OrdinalIgnoreCase)).ToList();
                if (value) tags.Add(FavoriteTag);
                var joined = string.Join(";", tags);
                if ((_entry.Element.Element("Tags")?.Value ?? "") == joined) return;
                VaultDatabase.SetChild(_entry.Element, "Tags", joined);
                Changed = true;
            }
        }

        /// <summary>Replaces the tags (the favourite star is one of them).</summary>
        public IEnumerable<string> Tags
        {
            set
            {
                var joined = string.Join(";", value.Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase));
                if ((_entry.Element.Element("Tags")?.Value ?? "") == joined) return;
                VaultDatabase.SetChild(_entry.Element, "Tags", joined);
                Changed = true;
            }
        }

        public void SetExpiry(DateTime? when)
        {
            var times = _entry.Element.Element("Times") ?? _entry.AddTimes();
            VaultDatabase.SetChild(times, "Expires", when is null ? "False" : "True");
            if (when is { } w) VaultDatabase.SetChild(times, "ExpiryTime", KdbxFile.FormatTime(w));
            Changed = true;
        }

        public void AddAttachment(string name, byte[] data)
        {
            RemoveAttachment(name);
            var index = _entry._db.AddBinary(data);
            var b = new XElement("Binary", new XElement("Key", name), new XElement("Value", new XAttribute("Ref", index.ToString(CultureInfo.InvariantCulture))));
            var after = _entry.Element.Elements("Binary").LastOrDefault() ?? _entry.Element.Elements("String").LastOrDefault();
            if (after is not null) after.AddAfterSelf(b); else _entry.Element.Add(b);
            Changed = true;
        }

        public void RemoveAttachment(string name)
        {
            var b = _entry.Element.Elements("Binary").FirstOrDefault(x => x.Element("Key")?.Value == name);
            if (b is null) return;
            b.Remove();
            Changed = true;
        }

        private static bool IsProtected(XElement s) =>
            string.Equals((string?)s.Element("Value")?.Attribute("Protected"), "True", StringComparison.OrdinalIgnoreCase);
    }
}
