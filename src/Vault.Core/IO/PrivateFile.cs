// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;

namespace Vault.Core.IO;

/// <summary>Files of the program's own folder that only the user may read (on macOS and Linux, mode 0600).</summary>
public static class PrivateFile
{
    private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    /// <summary>
    /// Writes a file whole or not at all: another file first, made readable by the user only from its first
    /// byte, then renamed over the old one (which takes its rights with it).
    /// </summary>
    public static void WriteAllText(string path, string text)
    {
        var tmp = path + ".tmp";
        if (OperatingSystem.IsWindows())
        {
            File.WriteAllText(tmp, text);
        }
        else
        {
            // A leftover from an earlier try would keep its rights: the mode is set only when a file is made.
            File.Delete(tmp);
            using (var f = new FileStream(tmp, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = OwnerOnly }))
                f.Write(new UTF8Encoding(false).GetBytes(text));
            File.SetUnixFileMode(tmp, OwnerOnly);
        }
        File.Move(tmp, path, overwrite: true);
    }
}
