// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using Vault.App.Services;
using Vault.Core.Model;
using Vault.Core.Updates;

namespace Vault.App.ViewModels;

/// <summary>The window: which page is shown, the settings, the lock after a while without use.</summary>
public sealed partial class ShellViewModel : ViewModelBase
{
    public AppSettings Settings { get; }
    public LeakService Leaks { get; } = new();
    private DateTime _lastActivity = DateTime.UtcNow;
    private readonly Timer _lockTimer;

    [ObservableProperty] public partial ViewModelBase CurrentPage { get; set; }

    /// <summary>The link with the browser extension, while it is turned on in the settings.</summary>
    public BrowserLink? Browser { get; private set; }

    public void SetBrowserIntegration(bool on)
    {
        Settings.BrowserIntegration = on;
        Settings.Save();
        if (on)
        {
            BrowserRegistration.Register();
            Browser ??= new BrowserLink(this);
        }
        else
        {
            BrowserRegistration.Unregister();
            Browser?.Dispose();
            Browser = null;
        }
    }

    partial void OnCurrentPageChanged(ViewModelBase value)
    {
        Browser?.PageChanged(value is MainViewModel);
        // Back on the sign-in screen (locked, signed out): asked again if the last answer is old, so a version published
        // meanwhile can be installed before signing in.
        if (value is UnlockViewModel && DateTime.UtcNow - _lastUpdateCheck > TimeSpan.FromHours(1))
            Dispatcher.UIThread.Post(async () => await AutoCheckUpdateAsync());
    }

    private DateTime _lastUpdateCheck = DateTime.MinValue;

    public ShellViewModel()
    {
        Settings = AppSettings.Load();
        Loc.Instance.SetLanguage(Settings.Language);
        Vault.Core.Server.ServerAccount.OwnKeysChangedText = () => Loc.Instance["Server_OwnKeysChanged"];
        CurrentPage = new UnlockViewModel(this, Settings.LastFile);
        _lockTimer = new Timer(_ => Dispatcher.UIThread.Post(() => LockIfIdle()), null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
        // The program may have moved since the last time: tell the browsers where it is now.
        if (Settings.BrowserIntegration && Environment.GetEnvironmentVariable("VAULT_NO_BROWSER") != "1") SetBrowserIntegration(true);
        // A newer version: looked for shortly after the start, then every 12 hours, unless turned off in the settings.
        _updateTimer = new Timer(_ => Dispatcher.UIThread.Post(async () => await AutoCheckUpdateAsync()), null, TimeSpan.FromSeconds(2), TimeSpan.FromHours(12));
    }

    private readonly Timer _updateTimer;

    /// <summary>The newer version found, or null: the sidebar shows the "Aggiorna" button while it is set.</summary>
    [ObservableProperty] public partial AppRelease? NewRelease { get; set; }

    private async Task AutoCheckUpdateAsync()
    {
        if (!Settings.CheckUpdates || Environment.GetEnvironmentVariable("VAULT_NO_UPDATE_CHECK") == "1") return;
        if (CurrentPage is MainViewModel { UpdatesManaged: true }) return; // the administrator updates the clients
        try { await CheckUpdateAsync(); } catch (Exception) { } // silent: no network, GitHub down, rate limit
    }

    /// <summary>Asks GitHub now. Throws when the list cannot be read, so the settings can say so.</summary>
    public async Task<AppRelease?> CheckUpdateAsync()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var release = await ReleaseCheck.CheckAsync(AppInfo.Version, Settings.TestVersions, cts.Token);
        _lastUpdateCheck = DateTime.UtcNow;
        NewRelease = release;
        return release;
    }

    /// <summary>Opens the download page in the browser (where the program cannot replace itself).</summary>
    public void OpenNewRelease() => Ui.OpenUrl(NewRelease?.PageUrl ?? ReleaseCheck.ReleasesPage);

    /// <summary>The program was replaced on disk: the new one is started (it waits for this one to end) and this one closes.</summary>
    public void RestartUpdated(string exe)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe)! };
        psi.ArgumentList.Add(Program.AfterUpdateArg);
        psi.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        System.Diagnostics.Process.Start(psi);
        if (Avalonia.Application.Current?.ApplicationLifetime is Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime desktop)
            desktop.Shutdown();
        else Environment.Exit(0);
    }

    /// <summary>Locks after the minutes set without use. Public so that it can be checked without waiting.</summary>
    public void LockIfIdle(DateTime? now = null)
    {
        if (Settings.AutoLockMinutes > 0 && CurrentPage is MainViewModel && (now ?? DateTime.UtcNow) - _lastActivity > TimeSpan.FromMinutes(Settings.AutoLockMinutes))
            Lock();
    }

    /// <summary>Called by the window on every key and pointer event.</summary>
    public void Activity() => _lastActivity = DateTime.UtcNow;

    public void ShowUnlock(string? path) => CurrentPage = new UnlockViewModel(this, path);
    public void ShowCreate() => CurrentPage = new CreateViewModel(this);

    /// <summary>The archives already copied since the program started: one backup per archive and start.</summary>
    private readonly HashSet<string> _backedUp = new(StringComparer.OrdinalIgnoreCase);

    public void ShowMain(VaultDatabase db)
    {
        if (db.Path is { } p)
        {
            Settings.Remember(p);
            if (_backedUp.Add(Path.GetFullPath(p))) _ = Task.Run(() => ArchiveBackup.Make(p, AppSettings.Directory));
        }
        Activity();
        CurrentPage = new MainViewModel(this, db);
    }

    /// <summary>Closes the archive: everything decrypted is dropped, the clipboard is cleared if it holds one of our secrets.</summary>
    public void Lock()
    {
        if (CurrentPage is not MainViewModel main) return;
        var server = main.IsServer;
        main.Close();
        _ = Ui.ClearIfOursAsync();
        CurrentPage = new UnlockViewModel(this, server ? Settings.LastFile : main.Database.Path, server);
        GC.Collect();
    }

    public void OnMinimized()
    {
        if (Settings.LockOnMinimize) Lock();
    }
}
