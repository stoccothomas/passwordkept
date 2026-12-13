// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Security.Cryptography;
using System.Xml.Linq;
using Vault.Core.Kdbx;

namespace Vault.Core.Model;

/// <summary>Where an archive goes when it is saved, instead of a file: a Passwordkept Server, for one.</summary>
public interface IVaultStore
{
    void Save(VaultDatabase db);
    /// <summary>When set, an account keeps only this many old versions, each with an old password (a company server).</summary>
    int? OldPasswordsKept => null;
}

/// <summary>
/// An open password archive. The entries and groups are views on the XML of the KeePass file: what
/// they do not know (auto-type, custom data, icons, plugin fields) stays where it is.
/// </summary>
public sealed class VaultDatabase
{
    public const string GeneratorName = "Passwordkept";
    private static readonly string ZeroUuid = Convert.ToBase64String(new byte[16]);

    public KdbxFile File { get; }
    public string? Path { get; private set; }
    /// <summary>Set for an archive that lives on a server: saving sends the changes there, no file is written.</summary>
    public IVaultStore? Store { get; set; }
    private CompositeKey _key;

    /// <summary>A view on a file already read, without a key: for tools and tests that only look.</summary>
    public VaultDatabase(KdbxFile file) : this(file, new CompositeKey("\0"), null) { }

    private VaultDatabase(KdbxFile file, CompositeKey key, string? path)
    {
        File = file;
        _key = key;
        Path = path;
    }

    private XElement Meta => File.Xml.Root!.Element("Meta")!;

    /// <summary>A custom icon of the archive (KeePass "Meta/CustomIcons/Icon"), by its UUID.</summary>
    internal XElement? CustomIcon(string uuid) =>
        Meta.Element("CustomIcons")?.Elements("Icon").FirstOrDefault(i => i.Element("UUID")?.Value == uuid);

    /// <summary>Adds a custom icon read from another archive, unless one with its UUID is here already.</summary>
    internal void AddCustomIcon(XElement icon)
    {
        if (icon.Element("UUID")?.Value is not { Length: > 0 } uuid || CustomIcon(uuid) is not null) return;
        var icons = Meta.Element("CustomIcons");
        if (icons is null)
        {
            icons = new XElement("CustomIcons");
            if (Meta.Element("RecycleBinEnabled") is { } before) before.AddBeforeSelf(icons); else Meta.Add(icons);
        }
        icons.Add(new XElement(icon));
    }

    // ------------------------------------------------------------ custom data of the archive

    /// <summary>The archive's own custom data (KeePass "Meta/CustomData"): where KeePassXC keeps the browser links, for one.</summary>
    public IReadOnlyDictionary<string, string> CustomData =>
        (Meta.Element("CustomData")?.Elements("Item") ?? [])
            .Select(i => (Key: i.Element("Key")?.Value ?? "", Value: i.Element("Value")?.Value ?? ""))
            .Where(i => i.Key.Length > 0)
            .GroupBy(i => i.Key).ToDictionary(g => g.Key, g => g.Last().Value);

    public void SetCustomData(string key, string? value)
    {
        var data = Meta.Element("CustomData");
        if (data is null)
        {
            data = new XElement("CustomData");
            Meta.Add(data);
        }
        foreach (var old in data.Elements("Item").Where(i => i.Element("Key")?.Value == key).ToList()) old.Remove();
        if (value is not null) data.Add(new XElement("Item", new XElement("Key", key), new XElement("Value", value)));
    }
    public VaultGroup Root => new(this, File.Xml.Root!.Element("Root")!.Element("Group")!);

    public string Name
    {
        get => Meta.Element("DatabaseName")?.Value ?? "";
        set
        {
            SetChild(Meta, "DatabaseName", value);
            SetChild(Meta, "DatabaseNameChanged", Now());
        }
    }

    // ------------------------------------------------------------ open, create, save

    public static VaultDatabase Open(string path, CompositeKey key)
    {
        var bytes = System.IO.File.ReadAllBytes(path);
        return new VaultDatabase(KdbxFile.Read(new MemoryStream(bytes), key), key, path) { _diskHash = SHA256.HashData(bytes) };
    }

    /// <summary>The hash of the file as last read or written: a different one on disk means another program changed it.</summary>
    private byte[]? _diskHash;

    /// <summary>Whether the file on disk is no longer the one this archive read or wrote last.</summary>
    public bool HasChangedOnDisk()
    {
        if (Path is null || _diskHash is null || !System.IO.File.Exists(Path)) return false;
        try { return !SHA256.HashData(System.IO.File.ReadAllBytes(Path)).AsSpan().SequenceEqual(_diskHash); }
        catch (IOException) { return false; } // being written by the other program: next time
    }

    /// <summary>True when the last save had to join changes made by someone else to the file on disk.</summary>
    public bool MergedOnLastSave { get; private set; }

    public static VaultDatabase Open(Stream stream, CompositeKey key) => new(KdbxFile.Read(stream, key), key, null);

    /// <summary>A new, empty archive in the KDBX 4 format, as KeePass would create it.</summary>
    public static VaultDatabase Create(string name, CompositeKey key, VariantDictionary? kdf = null)
    {
        var now = Now();
        var xml = new XDocument(new XDeclaration("1.0", "utf-8", "yes"),
            new XElement("KeePassFile",
                new XElement("Meta",
                    new XElement("Generator", GeneratorName),
                    new XElement("DatabaseName", name),
                    new XElement("DatabaseNameChanged", now),
                    new XElement("DatabaseDescription", ""),
                    new XElement("DatabaseDescriptionChanged", now),
                    new XElement("DefaultUserName", ""),
                    new XElement("DefaultUserNameChanged", now),
                    new XElement("MaintenanceHistoryDays", 365),
                    new XElement("Color", ""),
                    new XElement("MasterKeyChanged", now),
                    new XElement("MasterKeyChangeRec", -1),
                    new XElement("MasterKeyChangeForce", -1),
                    new XElement("MemoryProtection",
                        new XElement("ProtectTitle", "False"),
                        new XElement("ProtectUserName", "False"),
                        new XElement("ProtectPassword", "True"),
                        new XElement("ProtectURL", "False"),
                        new XElement("ProtectNotes", "False")),
                    new XElement("CustomIcons"),
                    new XElement("RecycleBinEnabled", "True"),
                    new XElement("RecycleBinUUID", ZeroUuid),
                    new XElement("RecycleBinChanged", now),
                    new XElement("EntryTemplatesGroup", ZeroUuid),
                    new XElement("EntryTemplatesGroupChanged", now),
                    new XElement("HistoryMaxItems", 10),
                    new XElement("HistoryMaxSize", 6291456),
                    new XElement("LastSelectedGroup", ZeroUuid),
                    new XElement("LastTopVisibleGroup", ZeroUuid),
                    new XElement("CustomData")),
                new XElement("Root",
                    NewGroupElement(name, iconId: 49),
                    new XElement("DeletedObjects"))));
        var file = new KdbxFile { Xml = xml, KdfParameters = kdf ?? Kdf.NewArgon2id() };
        return new VaultDatabase(file, key, null);
    }

    /// <summary>
    /// Saves to <paramref name="path"/>, or to the file it was opened from. The new contents are
    /// written to a temporary file first and moved over the old one only when complete: a crash or a
    /// full disk never leaves a half-written archive.
    /// </summary>
    public void Save(string? path = null)
    {
        if (path is null && Store is not null)
        {
            Store.Save(this);
            return;
        }
        path ??= Path ?? throw new InvalidOperationException("No file to save to");
        MergedOnLastSave = false;
        // Changed on disk by another computer or program since we read it: join its changes first.
        if (path == Path && _diskHash is not null && System.IO.File.Exists(path))
        {
            var onDisk = System.IO.File.ReadAllBytes(path);
            if (!SHA256.HashData(onDisk).AsSpan().SequenceEqual(_diskHash))
            {
                var other = new VaultDatabase(KdbxFile.Read(new MemoryStream(onDisk), _key), _key, path);
                Merge.Into(this, other);
                MergedOnLastSave = true;
            }
        }
        CompactBinaries();
        var tmp = path + ".tmp";
        using (var ms = new MemoryStream())
        {
            File.Write(ms, _key);
            var bytes = ms.ToArray();
            using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                f.Write(bytes);
                f.Flush(flushToDisk: true);
            }
            _diskHash = SHA256.HashData(bytes);
        }
        System.IO.File.Move(tmp, path, overwrite: true);
        Path = path;
    }

    /// <summary>
    /// Joins in the changes another program or computer made to the file on disk. The file is written
    /// only if this side holds something the file does not: when the other program saved the latest of
    /// everything, the archive is read and the file left as it is, so the other program finds no conflict.
    /// Returns true when something changed here.
    /// </summary>
    public bool JoinChangesOnDisk()
    {
        if (Path is null || _diskHash is null || !System.IO.File.Exists(Path)) return false;
        var onDisk = System.IO.File.ReadAllBytes(Path);
        var hash = SHA256.HashData(onDisk);
        if (hash.AsSpan().SequenceEqual(_diskHash)) return false;
        var other = new VaultDatabase(KdbxFile.Read(new MemoryStream(onDisk), _key), _key, Path);
        var before = Merge.Fingerprint(this);
        Merge.Into(this, other);
        var after = Merge.Fingerprint(this);
        if (after == Merge.Fingerprint(other)) _diskHash = hash;
        else Save();
        return after != before;
    }

    public void Save(Stream stream)
    {
        CompactBinaries();
        File.Write(stream, _key);
    }

    /// <summary>Changes the master password (and key file). Takes effect at the next save.</summary>
    public void ChangeKey(CompositeKey key)
    {
        _key = key;
        SetChild(Meta, "MasterKeyChanged", Now());
    }

    // ------------------------------------------------------------ queries

    /// <summary>Every entry, outside the recycle bin unless asked; never the old versions kept in history.</summary>
    public IEnumerable<VaultEntry> Entries(bool includeRecycleBin = false)
    {
        var bin = RecycleBinElement();
        foreach (var e in File.Xml.Root!.Element("Root")!.Descendants("Entry"))
        {
            if (e.Parent?.Name == "History") continue;
            if (!includeRecycleBin && bin is not null && e.Ancestors("Group").Contains(bin)) continue;
            yield return new VaultEntry(this, e);
        }
    }

    public IEnumerable<VaultGroup> Groups() =>
        File.Xml.Root!.Element("Root")!.Descendants("Group").Select(g => new VaultGroup(this, g));

    public VaultEntry? FindEntry(string uuid) => Entries(includeRecycleBin: true).FirstOrDefault(e => e.Uuid == uuid);
    public VaultGroup? FindGroup(string uuid) => Groups().FirstOrDefault(g => g.Uuid == uuid);

    // ------------------------------------------------------------ recycle bin

    public bool RecycleBinEnabled => !string.Equals(Meta.Element("RecycleBinEnabled")?.Value, "False", StringComparison.OrdinalIgnoreCase);

    internal XElement? RecycleBinElement()
    {
        var id = Meta.Element("RecycleBinUUID")?.Value;
        if (string.IsNullOrEmpty(id) || id == ZeroUuid) return null;
        return File.Xml.Root!.Element("Root")!.Descendants("Group").FirstOrDefault(g => g.Element("UUID")?.Value == id);
    }

    public VaultGroup? RecycleBin => RecycleBinElement() is { } e ? new VaultGroup(this, e) : null;

    internal XElement EnsureRecycleBin()
    {
        if (RecycleBinElement() is { } bin) return bin;
        var g = NewGroupElement("Recycle Bin", iconId: 43);
        SetChild(g, "EnableAutoType", "false");
        SetChild(g, "EnableSearching", "false");
        Root.Element.Add(g);
        SetChild(Meta, "RecycleBinUUID", g.Element("UUID")!.Value);
        SetChild(Meta, "RecycleBinChanged", Now());
        return g;
    }

    internal void RecordDeletion(string uuid) =>
        File.Xml.Root!.Element("Root")!.Element("DeletedObjects")?.Add(
            new XElement("DeletedObject", new XElement("UUID", uuid), new XElement("DeletionTime", Now())));

    // ------------------------------------------------------------ settings read by the entries

    internal bool Protects(string field) => field switch
    {
        "Title" => Flag("ProtectTitle"),
        "UserName" => Flag("ProtectUserName"),
        "Password" => Flag("ProtectPassword", true),
        "URL" => Flag("ProtectURL"),
        "Notes" => Flag("ProtectNotes"),
        _ => false,
    };

    private bool Flag(string name, bool fallback = false) =>
        Meta.Element("MemoryProtection")?.Element(name)?.Value is { } v ? string.Equals(v, "True", StringComparison.OrdinalIgnoreCase) : fallback;

    internal int HistoryMaxItems => int.TryParse(Meta.Element("HistoryMaxItems")?.Value, out var n) ? n : 10;
    internal long HistoryMaxSize => long.TryParse(Meta.Element("HistoryMaxSize")?.Value, out var n) ? n : 6291456;

    // ------------------------------------------------------------ attachments

    internal int AddBinary(byte[] data)
    {
        for (var i = 0; i < File.Binaries.Count; i++)
            if (File.Binaries[i].Data.AsSpan().SequenceEqual(data)) return i;
        File.Binaries.Add(new KdbxBinary(data, Protected: true));
        return File.Binaries.Count - 1;
    }

    internal byte[]? Binary(int index) => index >= 0 && index < File.Binaries.Count ? File.Binaries[index].Data : null;

    /// <summary>Drops the attachments no entry (nor any old version) refers to any more, and renumbers the rest.</summary>
    private void CompactBinaries()
    {
        var refs = File.Xml.Descendants("Binary").Select(b => b.Element("Value")?.Attribute("Ref")).OfType<XAttribute>().ToList();
        var used = refs.Select(r => int.TryParse(r.Value, out var i) ? i : -1).Where(i => i >= 0 && i < File.Binaries.Count).Distinct().Order().ToList();
        if (used.Count == File.Binaries.Count) return;
        var map = used.Select((old, @new) => (old, @new)).ToDictionary(p => p.old, p => p.@new);
        var kept = used.Select(i => File.Binaries[i]).ToList();
        File.Binaries.Clear();
        File.Binaries.AddRange(kept);
        foreach (var r in refs)
            if (int.TryParse(r.Value, out var i) && map.TryGetValue(i, out var n)) r.Value = n.ToString(CultureInfo.InvariantCulture);
    }

    // ------------------------------------------------------------ helpers

    internal static string Now() => KdbxFile.FormatTime(DateTime.UtcNow);
    internal static string NewUuid() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));

    internal static XElement NewTimes()
    {
        var now = Now();
        return new XElement("Times",
            new XElement("LastModificationTime", now),
            new XElement("CreationTime", now),
            new XElement("LastAccessTime", now),
            new XElement("ExpiryTime", now),
            new XElement("Expires", "False"),
            new XElement("UsageCount", 0),
            new XElement("LocationChanged", now));
    }

    internal static XElement NewGroupElement(string name, int iconId = 48) =>
        new("Group",
            new XElement("UUID", NewUuid()),
            new XElement("Name", name),
            new XElement("Notes", ""),
            new XElement("IconID", iconId),
            NewTimes(),
            new XElement("IsExpanded", "True"),
            new XElement("DefaultAutoTypeSequence", ""),
            new XElement("EnableAutoType", "null"),
            new XElement("EnableSearching", "null"),
            new XElement("LastTopVisibleEntry", ZeroUuid));

    internal static void SetChild(XElement parent, string name, string value)
    {
        if (parent.Element(name) is { } e) e.Value = value; else parent.Add(new XElement(name, value));
    }
}
