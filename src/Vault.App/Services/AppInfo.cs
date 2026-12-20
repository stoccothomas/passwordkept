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

    /// <summary>
    /// The licence, its additional terms and the notices of the components, as one text kept inside the program, written
    /// to a file in the temporary folder so the system opens it. Null if it cannot be written.
    /// </summary>
    public static string? WriteLegalText()
    {
        var asm = typeof(AppInfo).Assembly;
        var parts = new[] { "LICENSE-ADDITIONAL-TERMS.md", "THIRD-PARTY-NOTICES.md", "LICENSE" }.Select(name =>
        {
            using var s = asm.GetManifestResourceStream("Vault.App.Legal." + name);
            return s is null ? "" : new StreamReader(s).ReadToEnd();
        });
        try
        {
            var path = Path.Combine(Path.GetTempPath(), "Passwordkept-licence.txt");
            File.WriteAllText(path, NameAndVersion + "\nOriginal project by Thomas Stocco\n\n" + string.Join("\n\n", parts));
            return path;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>The presentation page in the language of the program: Italian at the root, the others in their folder.</summary>
    public static string WebsiteUrl(string language)
    {
        const string root = "https://stoccothomas.github.io/passwordkept/";
        var code = language.Split('-')[0].ToLowerInvariant();
        return code == "it" ? root : root + code + "/";
    }
}
