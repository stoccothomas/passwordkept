// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Passwordlisted.Core;
using Vault.Server.Data;

namespace Vault.Server.Services;

public enum LeakPhase { Off, Starting, Downloading, Ready, Checking, Updating, Failed }

/// <summary>
/// The leaked-password database of the server (Have I Been Pwned, NTLM, the format of Passwordlisted), for the
/// Passwordkept clients that have none of their own: they ask for hash ranges, never send a password or a hash.
/// Driven by one option: on, the server downloads it by itself (resuming after a restart) and checks every week
/// (PK_LEAK_UPDATE_DAYS) whether the lists changed; then it builds the new one aside and swaps it in, so the
/// clients keep working.
/// Off, nothing is downloaded and the clients are told it is not there.
/// The option is in the database (the console's switch); until the console sets it, PK_LEAK_DATABASE decides.
/// </summary>
public sealed class LeakStore(IServiceScopeFactory scopes, ServerSettings settings, ILogger<LeakStore> log) : BackgroundService
{
    private static readonly TimeSpan FirstRetry = TimeSpan.FromMinutes(5), LastRetry = TimeSpan.FromHours(6);

    /// <summary>Where the ranges come from; the tests give a small list instead of the 34 GB of Have I Been Pwned.</summary>
    public Func<IRangeSource> Source { get; set; } = () => new PwnedPasswordsRangeSource(userAgent: $"Passwordkept-Server/{UpdateCheck.Current} (+https://github.com/stoccothomas/passwordkept)");
    /// <summary>For the tests: fewer parallel requests and bigger batches over the empty buckets.</summary>
    public int BatchSize { get; set; } = 4096;

    private readonly SemaphoreSlim _wake = new(0);
    private readonly object _gate = new();
    private LeakDatabase? _db;
    private CancellationTokenSource? _work;
    private bool _forceCheck;
    private int _failures;

    public string Folder => Path.Combine(settings.DataDirectory, "leaks");
    public string FilePath => Path.Combine(Folder, "pwned-passwords-ntlm.pwld");
    private string NextPath => Path.Combine(Folder, "pwned-passwords-ntlm.next.pwld");

    public LeakPhase Phase { get; private set; } = LeakPhase.Off;
    public double Progress { get; private set; }
    public string? Error { get; private set; }
    public DateTime? NextRun { get; private set; }
    public DateTime? LastChecked { get; private set; }
    public LeakDatabase? Database => _db;
    public bool Ready => _db is not null;

    /// <summary>Whether the option is on: the console's choice, or PK_LEAK_DATABASE until the console is used.</summary>
    public async Task<bool> EnabledAsync(VaultDb db) =>
        await ServerOptions.GetFlagAsync(db, ServerOptions.LeakDatabase, settings.LeakDatabase);

    /// <summary>The clients' view: "ready" (ranges can be asked), "building" or "off".</summary>
    public string ClientState(bool enabled) => !enabled ? "off" : Ready ? "ready" : "building";

    /// <summary>The console changed the option (or asked for a check now): the loop looks again at once.</summary>
    public void Wake(bool checkNow = false)
    {
        if (checkNow) _forceCheck = true;
        lock (_gate) _work?.Cancel(); // a download in progress stops (and resumes later if still on)
        _wake.Release();
    }

    /// <summary>The fingerprints of one range, Rice-coded as in the file, or null when the database is not ready.</summary>
    public byte[]? Range(int prefix)
    {
        var db = _db;
        if (db is null || prefix < 0 || prefix >= PasswordHash.BucketCount) return null;
        try { return RiceCoding.Encode(db.ReadBucket(prefix)); }
        catch (ObjectDisposedException) { return _db is { } now && now != db ? RiceCoding.Encode(now.ReadBucket(prefix)) : null; }
    }

    /// <summary>Removes the files (option off): the database, a partial download, a new one being built.</summary>
    public void DeleteFiles()
    {
        Close();
        foreach (var p in new[] { FilePath, NextPath })
        {
            DatabaseBuilder.DeletePartial(p);
            try { File.Delete(p); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        LastChecked = null;
    }

    public long? FileSize => File.Exists(FilePath) ? new FileInfo(FilePath).Length : null;
    public long? FreeBytes => DatabaseBuilder.AvailableFreeBytes(FilePath);
    public DateTime? DataDate => _db?.Header.CreatedUtc;

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        // Let the server start first: the database is not needed to sign in.
        try { await Task.Delay(TimeSpan.FromSeconds(settings.LeakStartDelaySeconds), stop); } catch (OperationCanceledException) { return; }
        while (!stop.IsCancellationRequested)
        {
            TimeSpan wait;
            try { wait = await RunOnceAsync(stop); }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { return; }
            catch (Exception e)
            {
                // A failure (network, disk, a broken file) is shown in the console and tried again later, ever more slowly.
                _failures++;
                Phase = LeakPhase.Failed;
                Error = e is NotEnoughSpaceException ns
                    ? $"Spazio insufficiente sul disco del server: servono {ns.RequiredBytes / 1e9:0.#} GB, ce ne sono {ns.AvailableBytes / 1e9:0.#}."
                    : e.Message;
                wait = TimeSpan.FromTicks(Math.Min(LastRetry.Ticks, FirstRetry.Ticks * (1L << Math.Min(_failures - 1, 10))));
                log.LogWarning("Leaked-password database: {Error}; next try in {Wait}", Error, wait);
            }
            NextRun = wait == Timeout.InfiniteTimeSpan ? null : DateTime.UtcNow + wait;
            try { await _wake.WaitAsync(wait, stop); } catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>One look at the option and the files; the time until the next look.</summary>
    private async Task<TimeSpan> RunOnceAsync(CancellationToken stop)
    {
        bool enabled;
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<VaultDb>();
            enabled = await EnabledAsync(db);
            LastChecked = await ServerOptions.GetDateAsync(db, ServerOptions.LeakDatabaseChecked);
        }
        if (!enabled)
        {
            Close();
            Phase = LeakPhase.Off;
            Error = null;
            _failures = 0;
            return Timeout.InfiniteTimeSpan;
        }
        using var work = CancellationTokenSource.CreateLinkedTokenSource(stop);
        lock (_gate) _work = work;
        try
        {
            if (_db is null && !TryOpen())
            {
                Phase = LeakPhase.Downloading;
                Error = null;
                await BuildAsync(FilePath, work.Token);
                if (!TryOpen()) throw new InvalidDataException("Il database scaricato non si apre.");
                await SaveCheckedAsync();
            }
            var every = TimeSpan.FromDays(settings.LeakUpdateDays);
            var due = settings.LeakUpdateDays > 0 && (LastChecked is not { } last || DateTime.UtcNow - last >= every);
            if (_forceCheck || due)
            {
                _forceCheck = false;
                Phase = LeakPhase.Checking;
                var source = Source();
                bool changed;
                try { changed = await UpdateChecker.IsUpdateAvailableAsync(_db!, source, 64, work.Token); }
                finally { (source as IDisposable)?.Dispose(); }
                if (changed)
                {
                    Phase = LeakPhase.Updating;
                    await BuildAsync(NextPath, work.Token);
                    Swap();
                }
                await SaveCheckedAsync();
            }
            Phase = LeakPhase.Ready;
            Error = null;
            _failures = 0;
            Progress = 1;
            if (settings.LeakUpdateDays == 0) return Timeout.InfiniteTimeSpan;
            return LastChecked is { } l ? Max(l + every - DateTime.UtcNow, TimeSpan.FromMinutes(1)) : every;
        }
        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
        {
            // The console woke the loop (switched off, or a check asked): the partial download stays and resumes.
            Phase = _db is null ? LeakPhase.Starting : LeakPhase.Ready;
            return TimeSpan.Zero;
        }
        finally { lock (_gate) _work = null; }
    }

    private static TimeSpan Max(TimeSpan a, TimeSpan b) => a > b ? a : b;

    private async Task BuildAsync(string target, CancellationToken ct)
    {
        Progress = 0;
        var source = Source();
        try
        {
            var builder = new DatabaseBuilder(source, target) { BatchSize = BatchSize };
            await builder.BuildAsync(new Progress<BuildProgress>(p => Progress = p.Fraction), ct);
        }
        finally { (source as IDisposable)?.Dispose(); }
    }

    private async Task SaveCheckedAsync()
    {
        LastChecked = DateTime.UtcNow;
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<VaultDb>();
        await ServerOptions.SetDateAsync(db, ServerOptions.LeakDatabaseChecked, LastChecked.Value);
        await db.SaveChangesAsync();
    }

    private bool TryOpen()
    {
        if (!File.Exists(FilePath)) return false;
        try { _db = LeakDatabase.Open(FilePath); return true; }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            log.LogWarning("Leaked-password database not usable ({Error}): downloading it again", e.Message);
            try { File.Delete(FilePath); } catch (IOException) { }
            return false;
        }
    }

    /// <summary>The new file takes the place of the old one; requests in flight finish on the old one.</summary>
    private void Swap()
    {
        File.Move(NextPath, FilePath, overwrite: true);
        var old = _db;
        _db = LeakDatabase.Open(FilePath);
        if (old is not null) _ = Task.Delay(TimeSpan.FromSeconds(30)).ContinueWith(_ => old.Dispose());
    }

    private void Close()
    {
        var old = _db;
        _db = null;
        old?.Dispose();
    }

    public override void Dispose()
    {
        Close();
        base.Dispose();
    }
}
