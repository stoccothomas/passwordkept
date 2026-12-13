// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.App.Services;

/// <summary>
/// Unexpected errors, for the support: type, message and place in the code. Never a value of the archive: what a message
/// quotes ("…" or «…», the title of an item for one) is left out (see <see cref="Redact"/>).
/// </summary>
public static class ErrorLog
{
    /// <summary>A message without what it quotes: "\"Banca\" must be opened" becomes "\"…\" must be opened".</summary>
    public static string Redact(string message) =>
        System.Text.RegularExpressions.Regex.Replace(message, "\"[^\"]*\"|«[^»]*»|“[^”]*”", m => m.Value[0] + "…" + m.Value[^1]);

    public static void Write(Exception e)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.Directory);
            var path = Path.Combine(AppSettings.Directory, "errors.log");
            if (File.Exists(path) && new FileInfo(path).Length > 1_000_000) File.Delete(path);
            File.AppendAllText(path, $"{DateTime.Now:O} {AppInfo.NameAndVersion}\n{e.GetType()}: {Redact(e.Message)}\n{e.StackTrace}\n\n");
        }
        catch (Exception) { }
    }
}
