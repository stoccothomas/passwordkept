// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Browser;

/// <summary>
/// Which accounts belong to the page open in the browser. A password is offered only to its own site
/// or a subdomain of it: the account for "banca.it" fills "www.banca.it" and "login.banca.it", never
/// "banca.it.example.com" or "finta-banca.it". An account saved for an https address is not offered to
/// a plain http page, an account with a port of its own only to that port, and an account saved for a
/// name anyone can register under ("github.io", "sharepoint.com") only to that very name.
/// </summary>
public static class SiteMatch
{
    /// <summary>The host of an address, lower case, without "www."; also for an address typed without a scheme.</summary>
    public static string? Host(string url) => Parse(url) is { } p ? p.Host : null;

    /// <summary>
    /// The site of an address, for telling whether two accounts are on the same one: "https://us04web.zoom.us"
    /// and "zoom.us/signin" give "zoom.us"; "azienda.sharepoint.com" stays whole (see <see cref="PublicSuffix.SiteOf"/>).
    /// </summary>
    public static string? Site(string url) => Host(url) is { } host ? PublicSuffix.SiteOf(host) : null;

    /// <summary>True when the page is on the account's site or on a subdomain of it.</summary>
    public static bool Matches(string entryUrl, string pageUrl)
    {
        if (Parse(entryUrl) is not { } entry || Parse(pageUrl) is not { } page) return false;
        // A password kept for https is never sent to a page anyone on the network can change.
        if (entry.Scheme == "https" && page.Scheme != "https") return false;
        // An account with a port of its own is a service of its own; 443 and 80 are the same as none.
        if (entry.ExplicitPort is { } port && port != page.Port) return false;
        if (page.Host == entry.Host) return true;
        // A name anyone can register under: "mario.github.io" is not the account of "github.io".
        if (OnlyExact(entry.Host)) return false;
        return page.Host.EndsWith("." + entry.Host, StringComparison.Ordinal);
    }

    private static bool OnlyExact(string host) =>
        PublicSuffix.IsPublicSuffix(host) || PublicSuffix.BuiltInTenants.Contains(host) || PublicSuffix.ExtraTenants.Contains(host);

    /// <summary>Scheme is null when the address was typed without one.</summary>
    private sealed record Address(string? Scheme, string Host, int Port, int? ExplicitPort);

    private static Address? Parse(string url)
    {
        url = url.Trim();
        if (url.Length == 0) return null;
        var typedScheme = url.Contains("://", StringComparison.Ordinal);
        if (!typedScheme) url = "https://" + url;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Host.Length == 0) return null;
        if (u.Scheme is not ("http" or "https")) return null;
        var host = u.IdnHost.ToLowerInvariant().TrimEnd('.');
        if (host.StartsWith("www.", StringComparison.Ordinal)) host = host[4..];
        // "https://banca.it:443" is the same as "https://banca.it": only another port is the account's own.
        int? explicitPort = u.IsDefaultPort ? null : u.Port;
        return new Address(typedScheme ? u.Scheme : null, host, u.Port, explicitPort);
    }
}
