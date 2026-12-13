// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Server.Services;

/// <summary>
/// The Passwordkept clients this server works with: from <see cref="MinPasswordkeptClient"/> on. An older one (which sends
/// no version at all) is refused at sign-in and on every request, so that it never writes in a way this server no longer
/// expects. The Bitwarden apps (other client names) are not concerned.
/// </summary>
public static class ClientVersions
{
    /// <summary>The oldest Passwordkept accepted: the one place where it is said.</summary>
    public static readonly Version MinPasswordkeptClient = new(0, 4, 0);

    public const string TooOldMessage = "This server needs Passwordkept 0.4 or later: update the program.";

    /// <summary>"0.4.0", "0.4.0-test" or "0.4.0+abc" → 0.4.0; null when it is not a version.</summary>
    public static Version? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var core = text.Trim().Split('-', '+')[0];
        return Version.TryParse(core, out var v) ? v : null;
    }

    /// <summary>Whether a Passwordkept client of this version is accepted.</summary>
    public static bool Accepted(string? version) => Parse(version) is { } v && v >= MinPasswordkeptClient;

    /// <summary>
    /// Whether the request comes from a Passwordkept client older than <see cref="MinPasswordkeptClient"/>: it names itself
    /// "passwordkept" ("Bitwarden-Client-Name", as every Passwordkept does) and sends no version or an older one.
    /// </summary>
    public static bool TooOld(HttpRequest req) =>
        string.Equals(req.Headers["Bitwarden-Client-Name"].ToString(), "passwordkept", StringComparison.OrdinalIgnoreCase)
        && !Accepted(req.Headers["Bitwarden-Client-Version"].ToString());
}
