// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace Vault.Core.Updates;

/// <summary>A newer Passwordkept: its version, the file for this system (or the release page) and the release page.</summary>
public sealed record AppRelease(Version Version, string Tag, string DownloadUrl, string PageUrl);

/// <summary>
/// Looks for a newer version of the program among the public GitHub releases. Only the list of releases is read:
/// nothing about the archive, the account or the server is sent, just the program name and version as User-Agent.
/// On Windows the program then replaces itself (see SelfUpdate); elsewhere the browser downloads the file.
/// </summary>
public static class ReleaseCheck
{
    /// <summary>Every release, test builds too (they are pre-releases, which /releases/latest leaves out).</summary>
    public const string ReleasesApi = "https://api.github.com/repos/stoccothomas/passwordkept/releases?per_page=20";
    public const string ReleasesPage = "https://github.com/stoccothomas/passwordkept/releases";

    /// <summary>The release file for this system (see packaging/package.sh).</summary>
    public static string PackageFor(OSPlatform os, Architecture arch) =>
        os == OSPlatform.Windows ? "Passwordkept-Windows.exe"
        : os == OSPlatform.OSX ? (arch == Architecture.Arm64 ? "Passwordkept-macOS-AppleSilicon.zip" : "Passwordkept-macOS-Intel.zip")
        : "Passwordkept-Linux.tar.gz";

    public static string PackageForThisSystem =>
        PackageFor(OperatingSystem.IsWindows() ? OSPlatform.Windows : OperatingSystem.IsMacOS() ? OSPlatform.OSX : OSPlatform.Linux,
            RuntimeInformation.OSArchitecture);

    /// <summary>Tag prefix of the test builds from 1.2 on. Programs up to 1.1 do not read it as a version, so they never offer them.</summary>
    public const string TestPrefix = "test-";

    /// <summary>"v1.2.0" → 1.2.0, "test-1.2.1" → 1.2.1, "v0.3.14-test" → 0.3.14; null when the tag is not a version.</summary>
    public static Version? Parse(string tag)
    {
        var t = tag.Trim();
        if (t.StartsWith(TestPrefix, StringComparison.OrdinalIgnoreCase)) t = t[TestPrefix.Length..];
        t = t.TrimStart('v', 'V');
        var end = t.IndexOfAny(['-', '+']);
        if (end >= 0) t = t[..end];
        return Version.TryParse(t, out var v) ? new Version(v.Major, v.Minor, Math.Max(v.Build, 0)) : null;
    }

    /// <summary>A test build: marked as pre-release on GitHub, or named "test-1.2.1" or "v1.1.4-test".</summary>
    public static bool IsTest(JsonObject release) =>
        (bool?)release["prerelease"] == true || IsTestTag(release["tag_name"]?.ToString() ?? "");

    public static bool IsTestTag(string tag) =>
        tag.StartsWith(TestPrefix, StringComparison.OrdinalIgnoreCase) || tag.Contains("-test", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The newest release in the GitHub list if it is newer than <paramref name="current"/>, otherwise null. Drafts are skipped;
    /// test builds count only with <paramref name="includeTests"/> (the "Ricevi anche le versioni di prova" setting).
    /// </summary>
    public static AppRelease? Newer(string releasesJson, string current, string package, bool includeTests = false)
    {
        if (Parse(current) is not { } mine) return null;
        JsonArray list;
        try { list = JsonNode.Parse(releasesJson) as JsonArray ?? []; }
        catch (System.Text.Json.JsonException) { return null; }
        var best = list.OfType<JsonObject>()
            .Where(r => (bool?)r["draft"] != true && (includeTests || !IsTest(r)))
            .Select(r => (Release: r, Version: Parse(r["tag_name"]?.ToString() ?? "")))
            .Where(x => x.Version is not null)
            .OrderByDescending(x => x.Version)
            .FirstOrDefault();
        if (best.Release is null || best.Version! <= mine) return null;
        var page = best.Release["html_url"]?.ToString() is { Length: > 0 } p && p.StartsWith("https://github.com/", StringComparison.Ordinal) ? p : ReleasesPage;
        var download = (best.Release["assets"] as JsonArray ?? []).OfType<JsonObject>()
            .Where(a => a["name"]?.ToString() == package)
            .Select(a => a["browser_download_url"]?.ToString())
            .FirstOrDefault(u => u is { Length: > 0 } && u.StartsWith("https://github.com/", StringComparison.Ordinal)) ?? page;
        return new AppRelease(best.Version!, best.Release["tag_name"]!.ToString(), download, page);
    }

    /// <summary>Reads the list from GitHub. Throws on network errors; the caller stays silent about them.</summary>
    public static async Task<AppRelease?> CheckAsync(string current, bool includeTests, CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Passwordkept", current));
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        var json = await http.GetStringAsync(ReleasesApi, ct);
        return Newer(json, current, PackageForThisSystem, includeTests);
    }
}
