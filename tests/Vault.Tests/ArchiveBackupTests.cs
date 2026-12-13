// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.Core.Model;
using Xunit;

namespace Vault.Tests;

public class ArchiveBackupTests
{
    [Fact]
    public void A_copy_goes_next_to_the_archive_and_only_the_newest_are_kept()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var archive = Path.Combine(dir, "Personale.kdbx");
        File.WriteAllBytes(archive, [1, 2, 3]);
        var start = new DateTime(2026, 12, 4, 10, 0, 0);
        string? first = null;
        for (var i = 0; i < ArchiveBackup.Keep + 5; i++)
        {
            var copy = ArchiveBackup.Make(archive, Path.Combine(dir, "app"), start.AddMinutes(i));
            first ??= copy;
            Assert.NotNull(copy);
            Assert.Equal(Path.Combine(dir, ArchiveBackup.FolderName), Path.GetDirectoryName(copy));
            Assert.Equal([1, 2, 3], File.ReadAllBytes(copy!));
        }
        var copies = ArchiveBackup.Copies(Path.Combine(dir, ArchiveBackup.FolderName), "Personale", ".kdbx");
        Assert.Equal(ArchiveBackup.Keep, copies.Count);
        Assert.False(File.Exists(first));
        Assert.EndsWith("Personale 2026-12-04 102400.kdbx", copies[0]);
        Assert.Empty(Directory.GetFiles(Path.Combine(dir, ArchiveBackup.FolderName), "*.part"));
    }

    [Fact]
    public void No_archive_no_copy() =>
        Assert.Null(ArchiveBackup.Make(Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".kdbx"), Path.GetTempPath()));
}
