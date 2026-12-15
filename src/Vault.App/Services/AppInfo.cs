// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Reflection;

namespace Vault.App.Services;

/// <summary>The version of the program, shown in the window title, on the unlock screen and under the sidebar.</summary>
public static class AppInfo
{
    public static string Version { get; } =
        (typeof(AppInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "")
        .Split('+')[0] is { Length: > 0 } v ? v : typeof(AppInfo).Assembly.GetName().Version?.ToString(3) ?? "";

    /// <summary>"Passwordkept 0.2.3".</summary>
    public static string NameAndVersion { get; } = "Passwordkept " + Version;

    public const string LicenseUrl = "https://www.gnu.org/licenses/gpl-3.0.html";

    /// <summary>The presentation page in the language of the program: Italian at the root, the others in their folder.</summary>
    public static string WebsiteUrl(string language)
    {
        const string root = "https://stoccothomas.github.io/passwordkept/";
        var code = language.Split('-')[0].ToLowerInvariant();
        return code == "it" ? root : root + code + "/";
    }
}
