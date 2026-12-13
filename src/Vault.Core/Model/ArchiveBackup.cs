// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;

namespace Vault.Core.Model;

/// <summary>
/// A copy of the archive file as it is, still encrypted with the same password, in a "Backup" folder next
/// to it (or, when that folder cannot be written, in <paramref name="fallbackFolder"/>). Only the newest
/// <see cref="Keep"/> copies of each archive are kept.
/// </summary>
public static class ArchiveBackup
{
    public const int Keep = 20;
    public const string FolderName = "Backup Passwordkept";

    /// <summary>Makes the copy and returns its path, or null when it could not be made anywhere.</summary>
    public static string? Make(string archive, string fallbackFolder, DateTime? now = null)
    {
        if (!File.Exists(archive)) return null;
        var name = Path.GetFileNameWithoutExtension(archive);
        var ext = Path.GetExtension(archive);
        var stamp = (now ?? DateTime.Now).ToString("yyyy-MM-dd HHmmss", CultureInfo.InvariantCulture);
        var besideArchive = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(archive))!, FolderName);
        foreach (var folder in new[] { besideArchive, Path.Combine(fallbackFolder, "Backup") })
        {
            try
            {
                Directory.CreateDirectory(folder);
                var target = Path.Combine(folder, $"{name} {stamp}{ext}");
                var tmp = target + ".part";
                File.Copy(archive, tmp, overwrite: true);
                File.Move(tmp, target, overwrite: true);
                Prune(folder, name, ext);
                return target;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return null;
    }

    /// <summary>The copies of one archive in a folder, newest first.</summary>
    public static List<string> Copies(string folder, string name, string ext) =>
        Directory.Exists(folder)
            ? Directory.GetFiles(folder, name + " ????-??-?? ??????" + ext).OrderByDescending(f => Path.GetFileName(f), StringComparer.Ordinal).ToList()
            : [];

    private static void Prune(string folder, string name, string ext)
    {
        foreach (var old in Copies(folder, name, ext).Skip(Keep))
        {
            try { File.Delete(old); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }
}
