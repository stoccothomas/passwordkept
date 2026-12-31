// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Vault.Server.Services;

/// <summary>
/// The Update button of the console, for a server installed with install.sh. The server never updates itself: the
/// computer it runs on (pk-server, systemd) looks for new versions and writes what it found in <c>state/</c>, mounted
/// read only; the console only leaves a request in <c>request/</c>, the one folder it may write in. The computer
/// installs only the version it found itself, never a number taken from the request.
/// </summary>
public sealed partial class HostUpdate(ServerSettings settings)
{
    public sealed record CheckState(string? Current, string? Latest, DateTime? CheckedAt, DateTime? LastAttempt, string? Error);
    public sealed record UpdateState(string State, string? Version, DateTime? At);

    private string StateDir => Path.Combine(settings.HostUpdateDirectory, "state");
    private string RequestDir => Path.Combine(settings.HostUpdateDirectory, "request");
    private string RequestFile => Path.Combine(RequestDir, "request.json");

    /// <summary>The folders are mounted: installed with install.sh by a version that has the button.</summary>
    public bool Installed => Directory.Exists(RequestDir) && Directory.Exists(StateDir);

    /// <summary>What the last check of the computer found; null before the first one (pk-server setup not run yet).</summary>
    public CheckState? ReadCheck() => Read("check.json") is { } o
        ? new CheckState(Version(o["current"]), Version(o["latest"]), Date(o["checkedAt"]), Date(o["lastAttempt"]), Code(o["error"]))
        : null;

    /// <summary>The last update asked from the console, as the computer tells it.</summary>
    public UpdateState? ReadUpdate() => Read("update.json") is { } o && Code(o["state"]) is { } state
        ? new UpdateState(state, Version(o["version"]), Date(o["at"]))
        : null;

    /// <summary>The last lines of the output of the last update from the console (a failed one is shown with them).</summary>
    public string? LogTail(int lines = 20)
    {
        try
        {
            var path = Path.Combine(StateDir, "update.log");
            var info = new FileInfo(path);
            if (!info.Exists) return null;
            using var f = File.OpenRead(path);
            var start = Math.Max(0, f.Length - 16_384);
            f.Seek(start, SeekOrigin.Begin);
            var text = new StreamReader(f).ReadToEnd();
            return string.Join("\n", text.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0).TakeLast(lines));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>A request left and not taken yet by the computer.</summary>
    public bool Pending => File.Exists(RequestFile);

    /// <summary>Leaves a request for the computer: a check now, or the update to the version shown. False when it cannot be written.</summary>
    public bool Request(string action, string? version = null)
    {
        if (action is not ("check" or "update") || (version is not null && !VersionPattern().IsMatch(version))) return false;
        var body = new JsonObject { ["action"] = action, ["at"] = DateTime.UtcNow.ToString("O") };
        if (version is not null) body["version"] = version;
        var tmp = Path.Combine(RequestDir, $".request-{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmp, body.ToJsonString());
            File.Move(tmp, RequestFile, overwrite: true);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            try { File.Delete(tmp); } catch (Exception) { }
            return false;
        }
    }

    /// <summary>"1.2.10" later than "1.2.9"; a missing version is earlier than any.</summary>
    public static bool Newer(string? a, string? b) =>
        UpdateCheck.Parse(a ?? "") is { } va && (UpdateCheck.Parse(b ?? "") is not { } vb || va > vb);

    private JsonObject? Read(string name)
    {
        try
        {
            var path = Path.Combine(StateDir, name);
            var info = new FileInfo(path);
            if (!info.Exists || info.Length > 4096) return null;
            return JsonNode.Parse(File.ReadAllText(path)) as JsonObject;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { return null; }
    }

    private static string? Version(JsonNode? n) => n?.GetValueKind() == System.Text.Json.JsonValueKind.String && n.ToString() is var s && VersionPattern().IsMatch(s) ? s : null;
    private static string? Code(JsonNode? n) => n?.GetValueKind() == System.Text.Json.JsonValueKind.String && n.ToString() is var s && CodePattern().IsMatch(s) ? s : null;
    private static DateTime? Date(JsonNode? n) =>
        n?.GetValueKind() == System.Text.Json.JsonValueKind.String
        && DateTime.TryParse(n.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    [GeneratedRegex(@"^\d{1,4}\.\d{1,4}\.\d{1,6}$")] private static partial Regex VersionPattern();
    [GeneratedRegex(@"^[a-z]{1,20}$")] private static partial Regex CodePattern();
}
