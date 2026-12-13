// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;

namespace Vault.Core.Browser;

/// <summary>
/// Where a site ends, from the Public Suffix List the browsers use (https://publicsuffix.org, MPL 2.0):
/// "us04web.zoom.us" and "zoom.us" are the same site, "bbc.co.uk" and "amazon.co.uk" are not, nor are
/// "mario.github.io" and "luca.github.io". The copy inside the program is replaced by a newer one
/// downloaded once a week (<see cref="UpdateAsync"/>).
/// Services where each customer has a name of their own but that are missing from the list (SharePoint,
/// Atlassian...) are in <see cref="BuiltInTenants"/>; a company server adds its own (<see cref="ExtraTenants"/>).
/// </summary>
public static class PublicSuffix
{
    /// <summary>The official address of the list: it asks to be downloaded from here only.</summary>
    public const string Url = "https://publicsuffix.org/list/public_suffix_list.dat";

    private sealed record Rules(HashSet<string> Plain, HashSet<string> Wildcards, HashSet<string> Exceptions, string Version);

    private static Rules? _rules;
    private static Rules Current => _rules ??= EmbeddedRules;

    /// <summary>The version of the list in use ("2026-12-08_20-45-04_UTC"), empty when it has none.</summary>
    public static string Version => Current.Version;

    /// <summary>
    /// Services with one name per customer that the public list does not have: "azienda.sharepoint.com" and
    /// "fiat.sharepoint.com" are two companies. For these the whole name is the site.
    /// </summary>
    public static readonly IReadOnlyList<string> BuiltInTenants =
    [
        "sharepoint.com", "atlassian.net", "jira.com", "my.salesforce.com", "lightning.force.com", "my.site.com",
        "zendesk.com", "freshdesk.com", "freshservice.com", "service-now.com", "okta.com", "oktapreview.com",
        "onelogin.com", "auth0.com", "bamboohr.com", "slack.com", "monday.com", "bitrix24.it", "bitrix24.com",
        "odoo.com", "teamwork.com", "harvestapp.com", "webex.com", "awsapps.com", "signin.aws.amazon.com",
        "kintone.com", "cybozu.com",
    ];

    private static volatile string[] _extra = [];

    /// <summary>The domains with one name per customer added on the company server ("gestionale.example").</summary>
    public static IReadOnlyList<string> ExtraTenants
    {
        get => _extra;
        set => _extra = value.Select(Clean).OfType<string>().Distinct(StringComparer.Ordinal).ToArray();
    }

    /// <summary>A domain as typed in the console ("https://www.gestionale.example/", "*.gestionale.example"), or null when it is not one.</summary>
    public static string? Clean(string? domain)
    {
        var d = (domain ?? "").Trim().ToLowerInvariant();
        if (d.StartsWith("*.", StringComparison.Ordinal)) d = d[2..];
        if (d.Length == 0) return null;
        var host = SiteMatch.Host(d);
        return host is null || !host.Contains('.') || IPAddress.TryParse(host, out _) ? null : host;
    }

    /// <summary>Whether a top-level name ("it", "com", "box") is in the list: one that is not cannot be registered on the internet.</summary>
    public static bool IsKnownTopLevel(string tld) =>
        Current.Plain.Contains(tld) || Current.Wildcards.Contains(tld) || EmbeddedRules.Plain.Contains(tld);

    /// <summary>True for a name anyone can register under: "it", "co.uk", "github.io".</summary>
    public static bool IsPublicSuffix(string name)
    {
        var list = Current;
        if (list.Exceptions.Contains(name)) return false;
        if (list.Plain.Contains(name)) return true;
        var dot = name.IndexOf('.');
        if (dot < 0) return true; // an unknown top-level name counts as one, as the browsers do
        return list.Wildcards.Contains(name[(dot + 1)..]);
    }

    /// <summary>"us04web.zoom.us" gives "zoom.us"; "bbc.co.uk" stays "bbc.co.uk"; a public suffix stays itself.</summary>
    public static string RegistrableDomain(string host)
    {
        var labels = host.Split('.');
        for (var i = 1; i < labels.Length; i++)
            if (IsPublicSuffix(string.Join('.', labels[i..]))) return string.Join('.', labels[(i - 1)..]);
        return host;
    }

    /// <summary>
    /// The site a host belongs to, for telling whether two accounts are on the same site: the registered name,
    /// or the whole host for a service with one name per customer, an IP address or a name without dots.
    /// </summary>
    public static string SiteOf(string host)
    {
        if (!host.Contains('.') || IPAddress.TryParse(host, out _)) return host;
        foreach (var t in BuiltInTenants.Concat(_extra))
            if (host == t || host.EndsWith("." + t, StringComparison.Ordinal)) return host;
        return RegistrableDomain(host);
    }

    /// <summary>
    /// At start: the copy downloaded earlier into <paramref name="folder"/>, when newer than the one inside the program.
    /// </summary>
    public static void LoadSaved(string folder)
    {
        try
        {
            var file = Path.Combine(folder, "public_suffix_list.dat");
            if (!File.Exists(file)) return;
            var saved = Parse(File.ReadAllText(file));
            if (IsAcceptable(saved, DateTime.UtcNow) && IsNewer(saved, Current)) _rules = saved;
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>
    /// Downloads the list from publicsuffix.org once a week into <paramref name="folder"/> and uses it.
    /// Nothing about the user is sent: it is the same file for everyone. True when a newer list is now in use.
    /// </summary>
    public static async Task<bool> UpdateAsync(string folder, HttpMessageHandler? handler = null, CancellationToken ct = default)
    {
        var file = Path.Combine(folder, "public_suffix_list.dat");
        try
        {
            if (File.Exists(file) && File.GetLastWriteTimeUtc(file) > DateTime.UtcNow.AddDays(-7)) return false;
            using var http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
            http.Timeout = TimeSpan.FromMinutes(1);
            var text = await http.GetStringAsync(Url, ct);
            var fresh = Parse(text);
            if (!IsAcceptable(fresh, DateTime.UtcNow)) return false;
            Directory.CreateDirectory(folder);
            var tmp = file + ".tmp";
            await File.WriteAllTextAsync(tmp, text, ct);
            File.Move(tmp, file, overwrite: true);
            if (!IsNewer(fresh, Current)) return false;
            _rules = fresh;
            return true;
        }
        catch (Exception e) when (e is HttpRequestException or IOException or UnauthorizedAccessException or TaskCanceledException)
        {
            return false;
        }
    }

    /// <summary>
    /// True when a downloaded list can be used: a version stamp in the list's own form, not from the future,
    /// and nearly all the rules of the list inside the program (rules are added over time, seldom removed).
    /// A captive portal page, a cut download or a list made up to drop some names fails here.
    /// </summary>
    public static bool IsAcceptable(string text, DateTime utcNow) => IsAcceptable(Parse(text), utcNow);

    private static bool IsAcceptable(Rules r, DateTime utcNow)
    {
        if (VersionTime(r.Version) is not { } when || when > utcNow.AddDays(1)) return false;
        if (!r.Plain.Contains("com") || !r.Plain.Contains("co.uk") || !r.Plain.Contains("github.io")) return false;
        var inside = EmbeddedRules;
        // An exception the list inside the program does not have could cancel a rule ("!github.io" would make every
        // github.io page one site): exceptions are added very rarely, so a new one is refused. Rules may go only a few.
        if (r.Exceptions.Any(e => !inside.Exceptions.Contains(e))) return false;
        var kept = inside.Plain.Count(r.Plain.Contains) + inside.Wildcards.Count(r.Wildcards.Contains) + inside.Exceptions.Count(r.Exceptions.Contains);
        var all = inside.Plain.Count + inside.Wildcards.Count + inside.Exceptions.Count;
        return kept * 1000L >= all * 998L;
    }

    private static bool IsNewer(Rules candidate, Rules current) =>
        VersionTime(candidate.Version) is { } a && (VersionTime(current.Version) is not { } b || a > b);

    /// <summary>The time of a version stamp such as "2026-12-08_20-45-04_UTC"; null for anything else.</summary>
    private static DateTime? VersionTime(string version) =>
        DateTime.TryParseExact(version, "yyyy-MM-dd_HH-mm-ss_'UTC'", System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? t : null;

    private static Rules? _embedded;
    private static Rules EmbeddedRules => _embedded ??= Parse(Embedded());

    private static string Embedded()
    {
        using var stream = typeof(PublicSuffix).Assembly.GetManifestResourceStream("public_suffix_list.dat")
            ?? throw new InvalidOperationException("public_suffix_list.dat missing");
        using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static Rules Parse(string text)
    {
        var list = new Rules(new(StringComparer.Ordinal), new(StringComparer.Ordinal), new(StringComparer.Ordinal), "");
        var version = "";
        var idn = new System.Globalization.IdnMapping();
        foreach (var raw in text.Split('\n'))
        {
            var rule = raw.Trim();
            if (rule.StartsWith("// VERSION:", StringComparison.Ordinal)) version = rule["// VERSION:".Length..].Trim();
            if (rule.Length == 0 || rule.StartsWith("//", StringComparison.Ordinal)) continue;
            var set = list.Plain;
            if (rule.StartsWith('!')) { set = list.Exceptions; rule = rule[1..]; }
            else if (rule.StartsWith("*.", StringComparison.Ordinal)) { set = list.Wildcards; rule = rule[2..]; }
            try { set.Add(idn.GetAscii(rule.ToLowerInvariant())); }
            catch (ArgumentException) { }
        }
        return list with { Version = version };
    }
}
