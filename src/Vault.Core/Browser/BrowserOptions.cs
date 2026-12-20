// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.RegularExpressions;
using System.Xml.Linq;
using Vault.Core.Model;

namespace Vault.Core.Browser;

/// <summary>
/// What KeePassXC keeps for the browser in an archive, read as KeePassXC reads it: the per-entry and per-folder options
/// ("BrowserHideEntry", "BrowserSkipAutoSubmit", "BrowserOnlyHttpAuth", "BrowserNotHttpAuth") and the references to
/// another entry's user name or password ("{REF:P@I:uuid}").
/// </summary>
public static partial class BrowserOptions
{
    public const string HideEntry = "BrowserHideEntry", SkipAutoSubmit = "BrowserSkipAutoSubmit",
        OnlyHttpAuth = "BrowserOnlyHttpAuth", NotHttpAuth = "BrowserNotHttpAuth";

    private static string? CustomData(XElement element, string key) =>
        element.Element("CustomData")?.Elements("Item").FirstOrDefault(i => i.Element("Key")?.Value == key)?.Element("Value")?.Value;

    /// <summary>
    /// The option for an entry: a folder that says "true" or "false" decides (the nearest one), otherwise the entry's own
    /// value; off when nobody says.
    /// </summary>
    public static bool IsOn(VaultEntry entry, string key)
    {
        for (var g = entry.Element.Parent; g is not null && g.Name == "Group"; g = g.Parent)
            if (CustomData(g, key) is ("true" or "false") and var v) return v == "true";
        return CustomData(entry.Element, key) == "true";
    }

    /// <summary>"Auto-submit or not" when the archive says it, null when it says nothing (the extension's own setting then).</summary>
    public static bool? SkipsAutoSubmit(VaultEntry entry)
    {
        for (var g = entry.Element.Parent; g is not null && g.Name == "Group"; g = g.Parent)
            if (CustomData(g, SkipAutoSubmit) is ("true" or "false") and var v) return v == "true";
        return CustomData(entry.Element, SkipAutoSubmit) switch { "true" => true, "false" => false, _ => null };
    }

    [GeneratedRegex(@"^\{REF:([UP])@I:([0-9A-Fa-f]{32})\}$")]
    private static partial Regex Reference();

    /// <summary>
    /// A value that is a reference to another entry's user name or password, as KeePassXC writes it when an entry is cloned
    /// with references, gives that value; anything else stays as it is. One level only: a reference to a reference stays.
    /// </summary>
    public static string Resolve(VaultDatabase db, string value)
    {
        if (Reference().Match(value) is not { Success: true } m || LoginUpdate.ArchiveId(m.Groups[2].Value) is not { } id
            || db.FindEntry(id) is not { IsInRecycleBin: false } target) return value;
        return m.Groups[1].Value == "U" ? target.UserName : target.Password;
    }

    /// <summary>The fields KeePassHTTP and KeePassXC give the page for its other boxes ("KPH: pin").</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> PageFields(VaultEntry entry) =>
        entry.CustomFields.Where(f => f.Name.StartsWith("KPH: ", StringComparison.Ordinal)).Select(f => KeyValuePair.Create(f.Name, f.Value)).ToList();
}
