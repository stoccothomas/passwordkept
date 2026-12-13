// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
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

    /// <summary>"v0.3.14-test" → 0.3.14; null when the tag is not a version.</summary>
    public static Version? Parse(string tag)
    {
        var t = tag.Trim().TrimStart('v', 'V');
        var end = t.IndexOfAny(['-', '+']);
        if (end >= 0) t = t[..end];
        return Version.TryParse(t, out var v) ? new Version(v.Major, v.Minor, Math.Max(v.Build, 0)) : null;
    }

    /// <summary>The newest release in the GitHub list if it is newer than <paramref name="current"/>, otherwise null. Drafts are skipped.</summary>
    public static AppRelease? Newer(string releasesJson, string current, string package)
    {
        if (Parse(current) is not { } mine) return null;
        JsonArray list;
        try { list = JsonNode.Parse(releasesJson) as JsonArray ?? []; }
        catch (System.Text.Json.JsonException) { return null; }
        var best = list.OfType<JsonObject>()
            .Where(r => (bool?)r["draft"] != true)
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
    public static async Task<AppRelease?> CheckAsync(string current, CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Passwordkept", current));
        http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        var json = await http.GetStringAsync(ReleasesApi, ct);
        return Newer(json, current, PackageForThisSystem);
    }
}
