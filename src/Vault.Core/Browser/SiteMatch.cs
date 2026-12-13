// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Browser;

/// <summary>
/// Which accounts belong to the page open in the browser. A password is offered only to its own site
/// or a subdomain of it: the account for "banca.it" fills "www.banca.it" and "login.banca.it", never
/// "banca.it.example.com" or "finta-banca.it". An account saved for an https address, or for a public name
/// typed without a scheme ("banca.it"), is not offered to a plain http page; an account with a port of its own
/// only to that port, one without only to the usual port; an account saved for a name anyone can register under
/// ("github.io", "sharepoint.com") only to that very name. Devices of the local network (an IP address, a name
/// without dots, "localhost", ".local") are often reached over http or another port: for them a scheme or a port
/// not written is not a limit.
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
        var local = IsLocal(entry.Host);
        // A password kept for https (or for a public name typed without a scheme) is never sent to a page anyone on
        // the network can change.
        if ((entry.Scheme ?? (local ? null : "https")) == "https" && page.Scheme != "https") return false;
        // An account with a port of its own is a service of its own; the scheme's usual port is the same as none.
        if (entry.ExplicitPort is { } port && port != page.Port) return false;
        // Without a port, a public site only on its usual port: another port of the same name is another service.
        if (entry.ExplicitPort is null && page.ExplicitPort is not null && !local) return false;
        if (page.Host == entry.Host) return true;
        // A name anyone can register under: "mario.github.io" is not the account of "github.io".
        if (OnlyExact(entry.Host)) return false;
        return page.Host.EndsWith("." + entry.Host, StringComparison.Ordinal);
    }

    /// <summary>
    /// A name of a home or office network: no dots, an ending no one can register on the internet (".lan", ".home",
    /// ".internal", ".corp" and any other not in the Public Suffix List), the reserved ".local" and ".home.arpa", or the
    /// router names of FRITZ!Box (on a ".box" domain its maker holds; other ".box" names are public).
    /// </summary>
    private static bool IsLocal(string host) =>
        // An address is judged by its numbers first: a public IPv6 address has no dots but is not local.
        System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip) ? IsPrivate(ip) :
        !host.Contains('.') || host == "localhost" || host.EndsWith(".localhost", StringComparison.Ordinal)
        || host.EndsWith(".local", StringComparison.Ordinal) || host == "home.arpa" || host.EndsWith(".home.arpa", StringComparison.Ordinal)
        || host == "fritz.box" || host.EndsWith(".fritz.box", StringComparison.Ordinal)
        || !PublicSuffix.IsKnownTopLevel(host[(host.LastIndexOf('.') + 1)..]);

    /// <summary>Addresses of a home or office network (loopback, 10/8, 172.16/12, 192.168/16, link-local, 100.64/10, fc00::/7): a public IP is not.</summary>
    private static bool IsPrivate(System.Net.IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (System.Net.IPAddress.IsLoopback(ip)) return true;
        var b = ip.GetAddressBytes();
        if (b.Length == 4)
            return b[0] == 10 || b[0] == 172 && (b[1] & 0xF0) == 16 || b[0] == 192 && b[1] == 168
                || b[0] == 169 && b[1] == 254 || b[0] == 100 && (b[1] & 0xC0) == 64;
        return ip.IsIPv6LinkLocal || (b[0] & 0xFE) == 0xFC;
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
