// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Xml.Linq;

namespace Vault.Core.Model;

/// <summary>A folder of entries: a view on a Group element of the KeePass XML.</summary>
public sealed class VaultGroup
{
    private readonly VaultDatabase _db;
    public XElement Element { get; }

    internal VaultGroup(VaultDatabase db, XElement element)
    {
        _db = db;
        Element = element;
    }

    public string Uuid => Element.Element("UUID")?.Value ?? "";
    public string Name => Element.Element("Name")?.Value ?? "";
    public bool IsRoot => Element.Parent?.Name == "Root";
    public bool IsRecycleBin => _db.RecycleBinElement() == Element;
    public VaultGroup? Parent => Element.Parent?.Name == "Group" ? new VaultGroup(_db, Element.Parent) : null;

    public IEnumerable<VaultGroup> Groups => Element.Elements("Group").Select(g => new VaultGroup(_db, g));
    public IEnumerable<VaultEntry> Entries => Element.Elements("Entry").Select(e => new VaultEntry(_db, e));

    /// <summary>Entries in this group and in all the groups inside it.</summary>
    public IEnumerable<VaultEntry> AllEntries =>
        Element.Descendants("Entry").Where(e => e.Parent?.Name != "History").Select(e => new VaultEntry(_db, e));

    public void Rename(string name)
    {
        VaultDatabase.SetChild(Element, "Name", name);
        if (Element.Element("Times") is { } t) VaultDatabase.SetChild(t, "LastModificationTime", VaultDatabase.Now());
    }

    public VaultGroup AddGroup(string name)
    {
        var g = VaultDatabase.NewGroupElement(name);
        // KeePass writes the entries of a group before its subgroups.
        if (Element.Elements("Group").LastOrDefault() is { } lastGroup) lastGroup.AddAfterSelf(g);
        else Element.Add(g);
        return new VaultGroup(_db, g);
    }

    /// <summary>A new account in this group, with the standard fields; the password is protected as the archive wants.</summary>
    public VaultEntry AddEntry(string title, string userName = "", string password = "", string url = "", string notes = "")
    {
        var e = new XElement("Entry",
            new XElement("UUID", VaultDatabase.NewUuid()),
            new XElement("IconID", 0),
            new XElement("ForegroundColor", ""),
            new XElement("BackgroundColor", ""),
            new XElement("OverrideURL", ""),
            new XElement("Tags", ""),
            VaultDatabase.NewTimes());
        foreach (var (key, value) in new[] { ("Title", title), ("UserName", userName), ("Password", password), ("URL", url), ("Notes", notes) })
        {
            var v = new XElement("Value", value);
            if (_db.Protects(key)) v.SetAttributeValue("Protected", "True");
            e.Add(new XElement("String", new XElement("Key", key), v));
        }
        e.Add(new XElement("AutoType",
            new XElement("Enabled", "True"),
            new XElement("DataTransferObfuscation", 0)));   // no window association: KeePass adds none to a new entry
        e.Add(new XElement("History"));
        // Entries come before the subgroups, as KeePass writes them.
        var lastEntry = Element.Elements("Entry").LastOrDefault();
        if (lastEntry is not null) lastEntry.AddAfterSelf(e);
        else if (Element.Element("Group") is { } firstGroup) firstGroup.AddBeforeSelf(e);
        else Element.Add(e);
        return new VaultEntry(_db, e);
    }

    /// <summary>Moves the group to the recycle bin, or deletes it with everything inside when it is there already.</summary>
    public void Delete()
    {
        if (IsRoot) throw new InvalidOperationException("The root group cannot be deleted");
        if (_db.RecycleBinEnabled && !IsRecycleBin && !Element.Ancestors("Group").Contains(_db.RecycleBinElement() ?? new XElement("x")))
        {
            Element.Remove();
            _db.EnsureRecycleBin().Add(Element);
            return;
        }
        foreach (var id in Element.DescendantsAndSelf().Where(x => x.Name == "Group" || (x.Name == "Entry" && x.Parent?.Name != "History")).Select(x => x.Element("UUID")?.Value).OfType<string>().ToList())
            _db.RecordDeletion(id);
        Element.Remove();
    }
}
