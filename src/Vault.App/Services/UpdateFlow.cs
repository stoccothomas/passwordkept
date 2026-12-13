// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.Core.Updates;

namespace Vault.App.Services;

/// <summary>
/// "Aggiorna ora", the same wherever it is pressed (the sidebar, the settings, the unlock screen): where the program can
/// replace itself (see SelfUpdate.Supported) the new version is downloaded, its signature and version checked, put in the
/// place of this one, and started; when it cannot, or something fails, the download page is offered.
/// </summary>
public static class UpdateFlow
{
    /// <summary>What the flow needs from the screen it runs on.</summary>
    public interface IHost
    {
        /// <summary>A question with one button besides "Annulla": true when the person chose it.</summary>
        Task<bool> AskAsync(string text, string button);
        /// <summary>What is going on (downloading, replacing), or null when nothing is.</summary>
        void Status(string? text);
    }

    /// <summary>
    /// Updates to <paramref name="release"/>, asking first when <paramref name="confirm"/> (the button pressed is the question
    /// otherwise). <paramref name="openPage"/> opens the download page, <paramref name="restart"/> starts the program put in
    /// place and closes this one.
    /// </summary>
    public static async Task RunAsync(AppRelease release, IHost host, bool confirm, Action openPage, Action<string> restart)
    {
        var version = release.Version.ToString(3);
        if (!SelfUpdate.Supported || Environment.ProcessPath is not { } exe)
        {
            if (!confirm || await host.AskAsync(Loc.Instance.Format("Update_Confirm", version, AppInfo.Version), Loc.Instance["Update_Download"])) openPage();
            return;
        }
        if (confirm && !await host.AskAsync(Loc.Instance.Format("Update_ConfirmInPlace", version, AppInfo.Version), Loc.Instance["Update_Install"])) return;
        async Task Fallback(string text)
        {
            host.Status(null);
            if (await host.AskAsync(text, Loc.Instance["Update_Manual"])) openPage();
        }
        string fresh;
        try
        {
            host.Status(Loc.Instance.Format("Update_Downloading", version, 0));
            var progress = new Progress<double>(f => host.Status(Loc.Instance.Format("Update_Downloading", version, (int)(f * 100))));
            fresh = await SelfUpdate.DownloadAsync(release, exe, AppInfo.Version, progress);
        }
        catch (UnauthorizedAccessException) { await Fallback(Loc.Instance["Update_NoWrite"]); return; }
        // Not signed with the maintainer's key: never installed by itself.
        catch (SelfUpdate.UnsignedException) { await Fallback(Loc.Instance["Update_Unsigned"]); return; }
        catch (Exception e) when (e is HttpRequestException or IOException or TaskCanceledException)
        {
            await Fallback(Loc.Instance.Format("Update_DownloadFailed", e.Message));
            return;
        }
        host.Status(Loc.Instance["Update_Swapping"]);
        while (true)
        {
            try
            {
                SelfUpdate.Swap(fresh, exe);
                break;
            }
            catch (SelfUpdate.InUseException)
            {
                if (await host.AskAsync(Loc.Instance["Update_InUse"], Loc.Instance["Update_Retry"])) continue;
                SelfUpdate.Discard(fresh);
                host.Status(null);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                SelfUpdate.Discard(fresh);
                await Fallback(Loc.Instance.Format("Update_DownloadFailed", e.Message));
                return;
            }
        }
        restart(exe);
    }
}
