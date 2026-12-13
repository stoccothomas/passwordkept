// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;

namespace Vault.Core.Security;

/// <summary>
/// The marks put on the clipboard next to a copied password, so that the system and the clipboard managers
/// that follow them keep it out of their history and off other devices:
/// Windows ("ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory" and
/// "CanUploadToCloudClipboard" set to 0: Win+V and the cloud clipboard), macOS ("org.nspasteboard.ConcealedType",
/// see nspasteboard.org: Maccy, Paste, Alfred, Raycast...) and KDE on Linux ("x-kde-passwordManagerHint").
/// </summary>
public static class ClipboardPrivacy
{
    public enum Platform { Windows, MacOS, Linux, Other }

    public static Platform Current =>
        OperatingSystem.IsWindows() ? Platform.Windows : OperatingSystem.IsMacOS() ? Platform.MacOS : OperatingSystem.IsLinux() ? Platform.Linux : Platform.Other;

    /// <summary>The extra formats and their contents, for the platform given.</summary>
    public static IReadOnlyList<(string Format, byte[] Data)> Marks(Platform platform)
    {
        var zero = BitConverter.GetBytes(0); // a DWORD set to 0
        return platform switch
        {
            Platform.Windows =>
            [
                ("ExcludeClipboardContentFromMonitorProcessing", zero),
                ("CanIncludeInClipboardHistory", zero),
                ("CanUploadToCloudClipboard", zero),
            ],
            Platform.MacOS => [("org.nspasteboard.ConcealedType", [])],
            Platform.Linux => [("x-kde-passwordManagerHint", Encoding.ASCII.GetBytes("secret"))],
            _ => [],
        };
    }

    /// <summary>Waits for <paramref name="task"/> at most <paramref name="limit"/>; true when it finished in time.</summary>
    public static async Task<bool> WaitAtMostAsync(Task task, TimeSpan limit)
    {
        if (task.IsCompleted) return true;
        var done = await Task.WhenAny(task, Task.Delay(limit));
        return done == task;
    }
}
