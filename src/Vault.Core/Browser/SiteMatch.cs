// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Browser;

/// <summary>
/// Which accounts belong to the page open in the browser. A password is offered only to its own site
/// or a subdomain of it: the account for "banca.it" fills "www.banca.it" and "login.banca.it", never
/// "banca.it.example.com" or "finta-banca.it".
/// </summary>
public static class SiteMatch
{
    /// <summary>The host of an address, lower case, without "www."; also for an address typed without a scheme.</summary>
    public static string? Host(string url)
    {
        url = url.Trim();
        if (url.Length == 0) return null;
        if (!url.Contains("://", StringComparison.Ordinal)) url = "https://" + url;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Host.Length == 0) return null;
        if (u.Scheme is not ("http" or "https")) return null;
        var host = u.IdnHost.ToLowerInvariant().TrimEnd('.');
        return host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;
    }

    /// <summary>
    /// The site of an address, for telling whether two accounts are on the same one: "https://us04web.zoom.us"
    /// and "zoom.us/signin" give "zoom.us"; "azienda.sharepoint.com" stays whole (see <see cref="PublicSuffix.SiteOf"/>).
    /// </summary>
    public static string? Site(string url) => Host(url) is { } host ? PublicSuffix.SiteOf(host) : null;

    /// <summary>True when the page is on the account's site or on a subdomain of it.</summary>
    public static bool Matches(string entryUrl, string pageUrl)
    {
        if (Host(entryUrl) is not { } site || Host(pageUrl) is not { } page) return false;
        return page == site || page.EndsWith("." + site, StringComparison.Ordinal);
    }
}
