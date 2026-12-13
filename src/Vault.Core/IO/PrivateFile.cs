// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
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
        // A name of its own each time: two saves at the same moment never write into the same file.
        var tmp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            if (OperatingSystem.IsWindows()) File.WriteAllText(tmp, text);
            else
            {
                using (var f = new FileStream(tmp, new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = OwnerOnly }))
                    f.Write(new UTF8Encoding(false).GetBytes(text));
                File.SetUnixFileMode(tmp, OwnerOnly);
            }
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            Quietly(() => File.Delete(tmp));
            throw;
        }
        // The fixed name earlier versions used: a leftover there is not needed any more.
        Quietly(() => File.Delete(path + ".tmp"));
    }

    private static void Quietly(Action a)
    {
        try { a(); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
