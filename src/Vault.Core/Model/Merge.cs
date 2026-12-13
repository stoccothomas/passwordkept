// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Xml.Linq;
using Vault.Core.Kdbx;

namespace Vault.Core.Model;

/// <summary>
/// Joins another copy of the same archive into this one, as KeePass "synchronize" does: the copy
/// on disk changed by another computer (a synced folder) or another program while this one was open.
/// Nothing is lost: for an account changed on both sides the newer version wins and the other one
/// goes into its history; accounts and folders added on either side are kept; a deletion on either
/// side wins over a version older than the deletion.
/// </summary>
public static class Merge
{
    public static void Into(VaultDatabase local, VaultDatabase remote)
    {
        var localRoot = local.File.Xml.Root!.Element("Root")!;
        var remoteRoot = remote.File.Xml.Root!.Element("Root")!;

        // 0. Archive custom data the other side added (a browser linked from KeePassXC, for one).
        var localData = local.CustomData;
        foreach (var (key, value) in remote.CustomData)
            if (!localData.ContainsKey(key)) local.SetCustomData(key, value);

        // 1. Deletions known on either side.
        var deleted = DeletedObjects(localRoot);
        foreach (var (id, when) in DeletedObjects(remoteRoot))
            if (!deleted.TryGetValue(id, out var t) || when > t) deleted[id] = when;

        // 2. Groups: missing ones are created under the same parent; renamed ones take the newer name.
        var localGroups = Index(localRoot, "Group");
        foreach (var rg in remoteRoot.Descendants("Group"))
        {
            var id = Uuid(rg);
            if (localGroups.TryGetValue(id, out var lg))
            {
                if (Modified(rg) > Modified(lg))
                    foreach (var name in new[] { "Name", "Notes", "IconID" })
                        if (rg.Element(name) is { } v) VaultDatabase.SetChild(lg, name, v.Value);
                continue;
            }
            if (deleted.TryGetValue(id, out var del) && del >= Modified(rg)) continue;
            var parent = rg.Parent?.Name == "Group" && localGroups.TryGetValue(Uuid(rg.Parent), out var p) ? p : localRoot.Element("Group")!;
            var copy = new XElement(rg);
            copy.Elements("Group").Remove();
            copy.Elements("Entry").Remove();
            AddGroup(parent, copy);
            localGroups[id] = copy;
        }

        // 3. Entries.
        var localEntries = Index(localRoot, "Entry");
        var binaryMap = new Dictionary<int, int>();
        int MapBinary(int remoteIndex)
        {
            if (!binaryMap.TryGetValue(remoteIndex, out var n))
                binaryMap[remoteIndex] = n = remoteIndex < remote.File.Binaries.Count ? local.AddBinary(remote.File.Binaries[remoteIndex].Data) : remoteIndex;
            return n;
        }
        XElement Import(XElement remoteEntry)
        {
            var copy = new XElement(remoteEntry);
            foreach (var r in copy.Descendants("Binary").Select(b => b.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
                if (int.TryParse(r.Value, out var i)) r.Value = MapBinary(i).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return copy;
        }

        foreach (var re in remoteRoot.Descendants("Entry").Where(e => e.Parent?.Name != "History").ToList())
        {
            var id = Uuid(re);
            var remoteGroup = re.Parent is { } rp && localGroups.TryGetValue(Uuid(rp), out var g) ? g : localRoot.Element("Group")!;
            if (!localEntries.TryGetValue(id, out var le))
            {
                if (deleted.TryGetValue(id, out var del) && del >= Modified(re)) continue;
                var copy = Import(re);
                AddEntry(remoteGroup, copy);
                localEntries[id] = copy;
                continue;
            }
            var incoming = Import(re);
            // Times have a resolution of one second: on a tie, the side with more history was edited after the other.
            var newerRemote = Modified(re) > Modified(le) || (Modified(re) == Modified(le) && HistoryOf(re).Count() > HistoryOf(le).Count());
            var current = newerRemote ? incoming : le;
            var other = newerRemote ? le : incoming;
            // Every version of both sides, once, oldest first, within the limits.
            // The winning side's history first: versions saved in the same second keep its order.
            var versions = HistoryOf(current).Concat(HistoryOf(other)).Append(Snapshot(other))
                .Where(v => Modified(v) != Modified(current) || Content(v, local) != Content(current, local))
                .GroupBy(v => (Modified(v), Content(v, local))).Select(gr => gr.First())
                .OrderBy(Modified).ToList();
            if (newerRemote)
            {
                le.ReplaceNodes(incoming.Nodes());
            }
            var history = le.Element("History");
            if (history is null) { history = new XElement("History"); le.Add(history); }
            history.RemoveNodes();
            foreach (var v in versions) history.Add(new XElement(v));
            var max = local.HistoryMaxItems;
            while (max >= 0 && history.Elements("Entry").Count() > max) history.Elements("Entry").First().Remove();
            // The newer move wins.
            if (Time(re, "LocationChanged") > Time(le, "LocationChanged") && le.Parent != remoteGroup)
            {
                le.Remove();
                AddEntry(remoteGroup, le);
            }
        }

        // 4. Deletions applied, and remembered on this side.
        foreach (var e in localRoot.Descendants("Entry").Where(e => e.Parent?.Name != "History").ToList())
            if (deleted.TryGetValue(Uuid(e), out var when) && when >= Modified(e)) e.Remove();
        foreach (var g in localRoot.Descendants("Group").ToList())
            if (deleted.TryGetValue(Uuid(g), out var when) && when >= Modified(g) && !g.Descendants("Entry").Any() && g.Parent?.Name == "Group") g.Remove();
        var list = localRoot.Element("DeletedObjects");
        if (list is null) { list = new XElement("DeletedObjects"); localRoot.Add(list); }
        list.RemoveNodes();
        foreach (var (id, when) in deleted)
            list.Add(new XElement("DeletedObject", new XElement("UUID", id), new XElement("DeletionTime", KdbxFile.FormatTime(when))));
    }

    /// <summary>
    /// What the archive holds, independent of how the file was written: entries with their history,
    /// folders, deletions and archive data. Two archives with the same fingerprint need no write to agree.
    /// </summary>
    public static string Fingerprint(VaultDatabase db)
    {
        var root = db.File.Xml.Root!.Element("Root")!;
        var sb = new System.Text.StringBuilder();
        foreach (var g in root.Descendants("Group").OrderBy(Uuid, StringComparer.Ordinal))
            sb.Append("G|").Append(Uuid(g)).Append('|').Append(g.Parent?.Name == "Group" ? Uuid(g.Parent) : "").Append('|')
              .Append(g.Element("Name")?.Value).Append('|').Append(g.Element("Notes")?.Value).Append('\n');
        foreach (var e in root.Descendants("Entry").Where(e => e.Parent?.Name != "History").OrderBy(Uuid, StringComparer.Ordinal))
        {
            sb.Append("E|").Append(Uuid(e)).Append('|').Append(e.Parent is { } p ? Uuid(p) : "").Append('|')
              .Append(Modified(e).Ticks).Append('|').Append(Content(e, db)).Append('\n');
            foreach (var h in HistoryOf(e)) sb.Append(" H|").Append(Modified(h).Ticks).Append('|').Append(Content(h, db)).Append('\n');
        }
        foreach (var (id, when) in DeletedObjects(root).OrderBy(d => d.Key, StringComparer.Ordinal))
            sb.Append("D|").Append(id).Append('|').Append(when.Ticks).Append('\n');
        foreach (var (key, value) in db.CustomData.OrderBy(d => d.Key, StringComparer.Ordinal))
            sb.Append("C|").Append(key).Append('|').Append(value).Append('\n');
        return sb.ToString();
    }

    private static Dictionary<string, DateTime> DeletedObjects(XElement root) =>
        root.Element("DeletedObjects")?.Elements("DeletedObject")
            .Select(d => (Id: d.Element("UUID")?.Value ?? "", When: d.Element("DeletionTime")?.Value is { Length: > 0 } t ? KdbxFile.ParseTime(t) : DateTime.MinValue))
            .Where(d => d.Id.Length > 0).GroupBy(d => d.Id).ToDictionary(g => g.Key, g => g.Max(d => d.When)) ?? [];

    private static Dictionary<string, XElement> Index(XElement root, string name) =>
        root.Descendants(name).Where(e => e.Parent?.Name != "History").GroupBy(Uuid).ToDictionary(g => g.Key, g => g.First());

    private static string Uuid(XElement e) => e.Element("UUID")?.Value ?? "";
    private static DateTime Modified(XElement e) => Time(e, "LastModificationTime");
    private static DateTime Time(XElement e, string name) =>
        e.Element("Times")?.Element(name)?.Value is { Length: > 0 } v ? KdbxFile.ParseTime(v) : DateTime.MinValue;

    private static IEnumerable<XElement> HistoryOf(XElement entry) => entry.Element("History")?.Elements("Entry") ?? [];

    private static XElement Snapshot(XElement entry)
    {
        var s = new XElement(entry);
        s.Element("History")?.Remove();
        return s;
    }

    /// <summary>
    /// What an entry holds, independent of how the file was written: fields sorted by name, empty values
    /// as empty text (KeePass writes &lt;Value /&gt;, a new entry has &lt;Value&gt;&lt;/Value&gt;), attachments by
    /// their bytes and not by their number in the file. Two programs writing the same entry give the same text.
    /// </summary>
    private static string Content(XElement entry, VaultDatabase db)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var (key, value) in entry.Elements("String")
                     .Select(s => (Key: s.Element("Key")?.Value ?? "", Value: s.Element("Value")?.Value ?? ""))
                     .Where(s => s.Value.Length > 0 || IsStandard(s.Key))
                     .OrderBy(s => s.Key, StringComparer.Ordinal))
            sb.Append('S').Append(key.Length).Append(':').Append(key).Append(value.Length).Append(':').Append(value);
        foreach (var (key, data) in entry.Elements("Binary")
                     .Select(b => (Key: b.Element("Key")?.Value ?? "",
                                   Data: int.TryParse(b.Element("Value")?.Attribute("Ref")?.Value, out var i) ? db.Binary(i) : null))
                     .OrderBy(b => b.Key, StringComparer.Ordinal))
            sb.Append('B').Append(key.Length).Append(':').Append(key)
              .Append(data is null ? "-" : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)));
        return sb.ToString();
    }

    private static bool IsStandard(string key) => key is "Title" or "UserName" or "Password" or "URL" or "Notes";

    private static void AddEntry(XElement group, XElement entry)
    {
        var last = group.Elements("Entry").LastOrDefault();
        if (last is not null) last.AddAfterSelf(entry);
        else if (group.Element("Group") is { } firstGroup) firstGroup.AddBeforeSelf(entry);
        else group.Add(entry);
    }

    private static void AddGroup(XElement parent, XElement group)
    {
        if (parent.Elements("Group").LastOrDefault() is { } last) last.AddAfterSelf(group); else parent.Add(group);
    }
}
