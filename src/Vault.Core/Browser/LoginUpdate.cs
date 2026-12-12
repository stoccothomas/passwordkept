// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Browser;

/// <summary>Why a password sent by the browser for an existing item is not written over it.</summary>
public enum LoginUpdateRefusal
{
    None,
    /// <summary>The item id is not 32 hex digits.</summary>
    BadId,
    /// <summary>No item with that id in the archive.</summary>
    NotFound,
    /// <summary>The page is not one of the item's sites: a page may change only its own accounts.</summary>
    OtherSite,
    /// <summary>The item is in a collection of the company: changed in Passwordkept, never silently from a page.</summary>
    Company,
    /// <summary>The person may not change the item, or not see its password.</summary>
    NoRights,
}

/// <summary>The checks before a password from the browser replaces the one of an existing item.</summary>
public static class LoginUpdate
{
    /// <summary>The item id the extension sends (32 hex digits) as the archive keeps it (base64); null when it is not one.</summary>
    public static string? ArchiveId(string hex)
    {
        if (hex.Length != 32) return null;
        try { return Convert.ToBase64String(Convert.FromHexString(hex)); }
        catch (FormatException) { return null; }
    }

    /// <summary>Whether the page at <paramref name="url"/> may change the item with these sites.</summary>
    public static LoginUpdateRefusal Check(IEnumerable<string> itemSites, string url, bool inCompanyCollection, bool mayEdit)
    {
        if (!itemSites.Any(site => SiteMatch.Matches(site, url))) return LoginUpdateRefusal.OtherSite;
        if (inCompanyCollection) return LoginUpdateRefusal.Company;
        if (!mayEdit) return LoginUpdateRefusal.NoRights;
        return LoginUpdateRefusal.None;
    }
}
