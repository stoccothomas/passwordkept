// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;

namespace Vault.Server.Services;

/// <summary>
/// Whether a newer server is out, for the notice in the console. It only reads the public list of releases
/// on GitHub (nothing of this server is sent), at most twice a day; PK_UPDATE_CHECK=false turns it off for
/// networks that must not go out. The update itself stays with whoever runs the server.
/// </summary>
public sealed class UpdateCheck(ServerSettings settings)
{
    public const string Releases = "https://api.github.com/repos/stoccothomas/passwordkept/releases?per_page=20";
    public const string ReleasesPage = "https://github.com/stoccothomas/passwordkept/releases";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTime _checked = DateTime.MinValue;
    private (string Tag, Version Version)? _latest;

    /// <summary>For the tests: the list of releases from somewhere else.</summary>
    public Func<Task<string>>? Source { get; set; }

    public static readonly string Current =
        (System.Reflection.Assembly.GetExecutingAssembly().GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "0").Split('+')[0];

    /// <summary>The newer release, or null when this one is the newest, the check is off or GitHub cannot be reached.</summary>
    public async Task<string?> NewerAsync()
    {
        if (!settings.UpdateCheck) return null;
        await _gate.WaitAsync();
        try
        {
            if (DateTime.UtcNow - _checked > TimeSpan.FromHours(12))
            {
                _checked = DateTime.UtcNow;
                try { _latest = Newest(await (Source ?? (() => Download(settings.UpdateUrl)))()); }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException) { }
            }
        }
        finally { _gate.Release(); }
        return _latest is { } l && Parse(Current) is { } mine && l.Version > mine ? l.Tag : null;
    }

    private static async Task<string> Download(string url)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Passwordkept-Server/" + Current);
        return await http.GetStringAsync(url);
    }

    private static (string, Version)? Newest(string json) =>
        (JsonNode.Parse(json) as JsonArray ?? []).OfType<JsonObject>()
            // Released versions only: test versions (pre-releases, test-x.y.z) are for whoever chose to try them.
            .Where(r => (bool?)r["draft"] != true && (bool?)r["prerelease"] != true)
            .Select(r => r["tag_name"]?.ToString() ?? "")
            .Select(t => (Tag: t, Version: Parse(t)))
            .Where(x => x.Version is not null)
            .Select(x => (x.Tag, x.Version!))
            .OrderByDescending(x => x.Item2)
            .Cast<(string, Version)?>()
            .FirstOrDefault();

    /// <summary>"v0.3.2-test" → 0.3.2.</summary>
    public static Version? Parse(string tag)
    {
        var t = tag.TrimStart('v', 'V');
        var end = t.IndexOfAny(['-', '+']);
        if (end >= 0) t = t[..end];
        return Version.TryParse(t, out var v) ? new Version(v.Major, v.Minor, Math.Max(v.Build, 0)) : null;
    }
}
