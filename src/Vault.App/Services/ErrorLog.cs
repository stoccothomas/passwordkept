// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.App.Services;

/// <summary>Unexpected errors, for the support: type, message and place in the code. Never a value of the archive.</summary>
public static class ErrorLog
{
    public static void Write(Exception e)
    {
        try
        {
            Directory.CreateDirectory(AppSettings.Directory);
            var path = Path.Combine(AppSettings.Directory, "errors.log");
            if (File.Exists(path) && new FileInfo(path).Length > 1_000_000) File.Delete(path);
            File.AppendAllText(path, $"{DateTime.Now:O} {AppInfo.NameAndVersion}\n{e.GetType()}: {e.Message}\n{e.StackTrace}\n\n");
        }
        catch (Exception) { }
    }
}
