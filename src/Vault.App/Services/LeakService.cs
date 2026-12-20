// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using Passwordlisted.Core;
using Vault.Core.Security;
using Vault.Core.Server;

namespace Vault.App.Services;

public enum LeakState { Missing, Downloading, Paused, Ready, Failed }

/// <summary>
/// The database of leaked passwords: the same file Passwordlisted uses (its settings decide where),
/// so it is downloaded once for both programs. The check itself never uses the network.
/// </summary>
public sealed partial class LeakService : ObservableObject, IDisposable
{
    private CancellationTokenSource? _cts;

    [ObservableProperty] public partial LeakState State { get; private set; }
    [ObservableProperty] public partial double Progress { get; private set; }
    [ObservableProperty] public partial string? Error { get; private set; }
    public LeakDatabase? Database { get; private set; }

    // ---- the database of the company server
    /// <summary>
    /// Signed in to a server that keeps the database: the server decides, nothing to download or set here.
    /// Off on the server (or no server), this computer's own database works as before.
    /// </summary>
    [ObservableProperty] public partial bool ManagedByServer { get; private set; }
    /// <summary>The server's database can be asked (otherwise it is still being prepared there).</summary>
    [ObservableProperty] public partial bool ServerReady { get; private set; }
    [ObservableProperty] public partial DateTime? ServerDate { get; private set; }
    public ServerLeakChecker? ServerChecker { get; private set; }

    /// <summary>What the checks use: the server's ranges when the server manages it, otherwise the file of this computer.</summary>
    public ILeakChecker? Checker => ManagedByServer ? (ServerReady ? ServerChecker : null) : Database is { } db ? new LocalLeakChecker(db) : null;

    /// <summary>After signing in to a server (null: signed out, back to this computer's database).</summary>
    public void UseServer(ServerAccount? account)
    {
        ServerChecker = account is not null && account.LeakDatabase != "off" ? new ServerLeakChecker(account.Api) : null;
        ServerDate = account?.LeakDatabaseDate;
        ServerReady = account?.LeakDatabase == "ready";
        ManagedByServer = ServerChecker is not null;
        // The server manages it: a download of this computer's own copy is not needed (it can resume when signed out).
        if (ManagedByServer && State == LeakState.Downloading) Pause();
        OnPropertyChanged(nameof(Checker));
    }

    public LeakService() => Refresh();

    public void Refresh()
    {
        Database?.Dispose();
        Database = SecurityCheck.OpenLeakDatabase();
        State = Database is not null ? LeakState.Ready : DatabaseBuilder.HasPartial(AppPaths.DatabasePath) ? LeakState.Paused : LeakState.Missing;
    }

    /// <summary>Downloads the complete database (about 34 GB of transfer, 6 GB on disk), resuming a paused download.</summary>
    public async Task DownloadAsync()
    {
        if (State == LeakState.Downloading) return;
        _cts = new CancellationTokenSource();
        Error = null;
        State = LeakState.Downloading;
        var progress = new Progress<BuildProgress>(p => Progress = p.Fraction);
        try
        {
            using var source = new PwnedPasswordsRangeSource(userAgent: $"Passwordkept/{AppInfo.Version} (+https://github.com/stoccothomas/passwordkept)");
            var builder = new DatabaseBuilder(source, AppPaths.DatabasePath);
            var token = _cts.Token;
            await Task.Run(() => builder.BuildAsync(progress, token), token);
            Refresh();
        }
        catch (OperationCanceledException)
        {
            State = LeakState.Paused;
        }
        catch (NotEnoughSpaceException e)
        {
            Error = Loc.Instance.Format("Leak_NoSpace", e.RequiredBytes / 1e9, e.AvailableBytes / 1e9);
            State = LeakState.Failed;
        }
        catch (Exception e)
        {
            Error = e.Message;
            State = LeakState.Failed;
        }
    }

    public void Pause() => _cts?.Cancel();

    public void Dispose()
    {
        _cts?.Cancel();
        Database?.Dispose();
    }
}
