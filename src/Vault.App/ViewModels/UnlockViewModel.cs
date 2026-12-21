// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.App.ViewModels;

public sealed partial class UnlockViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;

    public UnlockViewModel(ShellViewModel shell, string? path, bool? server = null)
    {
        _shell = shell;
        FilePath = path is not null && File.Exists(path) ? path : null;
        ServerMode = server ?? shell.Settings.UseServer;
        ServerUrl = shell.Settings.ServerUrl;
        ServerEmail = shell.Settings.ServerEmail;
        shell.PropertyChanged += OnShellChanged;
    }

    // ------------------------------------------------------------ update without signing in

    private void OnShellChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ShellViewModel.CurrentPage) && _shell.CurrentPage != this) _shell.PropertyChanged -= OnShellChanged;
        if (e.PropertyName != nameof(ShellViewModel.NewRelease)) return;
        OnPropertyChanged(nameof(ShowUpdate));
        OnPropertyChanged(nameof(UpdateText));
        OnPropertyChanged(nameof(ShowCheck));
    }

    /// <summary>No newer version known yet: a link asks GitHub now, so the program can be updated before signing in.</summary>
    public bool ShowCheck => !ShowUpdate && !_shell.Settings.LastAccountUpdatesManaged;

    /// <summary>What the check found: running, up to date, or GitHub not reachable. A newer version shows the update line instead.</summary>
    [ObservableProperty] public partial string? CheckMessage { get; private set; }

    [RelayCommand]
    private async Task CheckUpdateAsync()
    {
        CheckMessage = Loc.Instance["Update_Checking"];
        try
        {
            var release = await _shell.CheckUpdateAsync();
            CheckMessage = release is null ? Loc.Instance.Format("Update_UpToDate", AppInfo.Version) : null;
        }
        catch (Exception) { CheckMessage = Loc.Instance["Update_Failed"]; }
    }

    /// <summary>
    /// A newer Passwordkept is known: said here too, before signing in, unless the last account used on this computer has its
    /// updates managed by the administrator (as last known, see AppSettings.UpdatesManagedAccounts).
    /// </summary>
    public bool ShowUpdate => _shell.NewRelease is not null && !_shell.Settings.LastAccountUpdatesManaged;
    public string UpdateText => UpdateStatus ?? (_shell.NewRelease is { } r ? Loc.Instance.Format("Update_Available", r.Version.ToString(3)) : "");
    /// <summary>"Aggiorna ora" where the program replaces itself, "Scarica" (the download page) elsewhere.</summary>
    public string UpdateButtonText => Loc.Instance[Vault.Core.Updates.SelfUpdate.Supported ? "Update_Button" : "Update_Download"];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UpdateText))]
    public partial string? UpdateStatus { get; private set; }

    /// <summary>What stopped the update (it could not be downloaded or put in place): said under the line, with the download page.</summary>
    [ObservableProperty] public partial string? UpdateProblem { get; private set; }

    /// <summary>The same update as from the sidebar (see UpdateFlow): the button is the question.</summary>
    [RelayCommand]
    private async Task UpdateNowAsync()
    {
        if (_shell.NewRelease is not { } r || UpdateStatus is not null) return;
        UpdateProblem = null;
        await UpdateFlow.RunAsync(r, new UpdateHost(this), confirm: false, _shell.OpenNewRelease, _shell.RestartUpdated);
    }

    [RelayCommand] private void OpenReleasePage() => _shell.OpenNewRelease();

    /// <summary>On this screen a question of the update is said under the line, with the download page next to it.</summary>
    private sealed class UpdateHost(UnlockViewModel page) : UpdateFlow.IHost
    {
        public Task<bool> AskAsync(string text, string button)
        {
            page.UpdateProblem = text;
            return Task.FromResult(false);
        }

        public void Status(string? text) => page.UpdateStatus = text;
    }

    // ------------------------------------------------------------ company server

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileMode), nameof(ShowFileUnlock), nameof(ShowOpenFile))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool ServerMode { get; set; }

    public bool FileMode => !ServerMode;
    public bool ShowFileUnlock => !ServerMode && HasFile;
    public bool ShowOpenFile => !ServerMode && !HasFile;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string ServerUrl { get; set; } = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string ServerEmail { get; set; } = "";

    /// <summary>First time on the server: the account is created (the address must have been invited).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(FeedbackIsProblem), nameof(SignInLabel))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool CreatingAccount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(FeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string RepeatPassword { get; set; } = "";

    /// <summary>The name colleagues see next to the e-mail, asked when the account is created (optional).</summary>
    [ObservableProperty] public partial string ServerName { get; set; } = "";

    /// <summary>The code the administrator gave with the invitation, asked when the account is created.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string InviteCode { get; set; } = "";

    /// <summary>What the check button does, for screen readers: sign in, or create the account.</summary>
    public string SignInLabel => Loc.Instance[ChoosingNewPassword ? "Recovery_SaveNew" : CreatingAccount ? "Server_CreateButton" : "Server_SignIn"];

    /// <summary>The rules for a new master password, while an account is being created.</summary>
    public string Feedback => CreatingAccount ? CreateViewModel.FeedbackFor(Password, RepeatPassword, _shell) : "";

    /// <summary>The password typed does not go: the line is shown in red, so it is not missed.</summary>
    public bool FeedbackIsProblem => CreatingAccount && Password.Length > 0 && Feedback.Length > 0;

    /// <summary>
    /// An administrator recovered this account: the sign-in with the temporary password worked, and a new master
    /// password is asked before the archive opens.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback), nameof(NewFeedbackIsProblem), nameof(SignInLabel), nameof(NotChoosingNewPassword))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool ChoosingNewPassword { get; set; }
    public bool NotChoosingNewPassword => !ChoosingNewPassword;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback), nameof(NewFeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string NewPassword { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback), nameof(NewFeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string RepeatNewPassword { get; set; } = "";

    /// <summary>The rules for the new master password; the temporary one cannot be kept.</summary>
    public string NewFeedback => !ChoosingNewPassword ? ""
        : NewPassword.Length > 0 && NewPassword == Password ? Loc.Instance["Recovery_NotTheTemporary"]
        : CreateViewModel.FeedbackFor(NewPassword, RepeatNewPassword, _shell);

    public bool NewFeedbackIsProblem => ChoosingNewPassword && NewPassword.Length > 0 && NewFeedback.Length > 0;

    private Vault.Core.Server.ServerAccount? _recovered;

    [RelayCommand] private void UseServer() { ServerMode = true; Error = null; }
    [RelayCommand] private void UseFile() { ServerMode = false; CreatingAccount = false; Error = null; }
    [RelayCommand] private void ToggleCreateAccount() { CreatingAccount = !CreatingAccount; RepeatPassword = ""; Error = null; }

    private async Task SignInServerAsync()
    {
        var url = ServerUrl.Trim();
        var email = ServerEmail.Trim().ToLowerInvariant();
        KeysRefused = false;
        CanRemoveServer = false;
        RemovingServer = false;
        // Only the address itself is "not valid": an error of the same kind from deeper down is something else.
        try { Vault.Core.Server.ServerApi.Normalize(url); }
        catch (Exception e) when (e is ArgumentException or FormatException) { Error = Loc.Instance["Server_BadAddress"]; return; }
        // Being removed from this computer (a save of the archive closed for it still ending): not signed in meanwhile.
        if (_shell.Settings.Forgetting(url, email)) { Error = Loc.Instance["Server_RemovingWait"]; return; }
        try
        {
            if (CreatingAccount)
            {
                await Vault.Core.Server.ServerAccount.RegisterAsync(url, email, Password, ServerName, InviteCode);
                CreatingAccount = false;
                RepeatPassword = "";
                InviteCode = "";
            }
            var offlineFile = AppSettings.ServerOfflineFile(url, email);
            var offlineText = File.Exists(offlineFile) ? await File.ReadAllTextAsync(offlineFile) : null;
            var localFile = AppSettings.ServerLocalFile(url, email);
            // Changes made without the server and not sent yet: opened from the copy first, so they are not lost.
            // When the copy does not open with this password (changed on another computer), the server is asked as usual.
            if (_recovered is null && !CreatingAccount && offlineText is not null
                && Vault.Core.Server.ServerVault.ReadOfflineHeader(offlineText) is { Pending: true }
                && await OpenOfflineAsync(url, email, offlineText, offlineFile, localFile, tryServer: true, quietWrongPassword: true))
                return;
            Vault.Core.Server.ServerAccount account;
            if (_recovered is null)
            {
                try { account = await Vault.Core.Server.ServerAccount.SignInAsync(url, email, Password, _shell.Settings.EnsureDeviceId(), Environment.MachineName); }
                catch (Exception e) when (e is HttpRequestException or TaskCanceledException && offlineText is not null
                                          && e is not HttpRequestException { InnerException: System.Security.Authentication.AuthenticationException })
                {
                    // The server does not answer: the copy on this computer, when the administrator allows it.
                    await OpenOfflineAsync(url, email, offlineText!, offlineFile, localFile, tryServer: false);
                    return;
                }
                if (account.MustChangePassword)
                {
                    _recovered = account;
                    ChoosingNewPassword = true;
                    return;
                }
            }
            else
            {
                await _recovered.ChangePasswordAsync(Password, NewPassword);
                account = _recovered;
                _recovered = null;
                ChoosingNewPassword = false;
                // From now on the new password is the one: a later try (if something below stops) signs in with it.
                Password = NewPassword;
                NewPassword = RepeatNewPassword = "";
            }
            var vault = new Vault.Core.Server.ServerVault(account)
            {
                LocalBlob = File.Exists(localFile) ? await File.ReadAllTextAsync(localFile) : null,
                LocalBlobChanged = blob => AppSettings.WriteLocal(localFile, blob),
                OfflineCopyChanged = text => AppSettings.WriteLocalOrThrow(offlineFile, text),
                KeyCheck = KeyPins(_shell.Settings, url),
                ErrorLogged = Services.ErrorLog.Write,
                // Items without a key of their own get one in the background after each reading (see ServerVault.ConvertKeylessAsync).
                ConvertAfterReading = true,
            };
            MadeHereWrittenAtOnce(account);
            // A copy with changes that this password cannot open any more (changed on another computer): kept aside,
            // never overwritten, and said.
            var keptAside = false;
            if (offlineText is not null && Vault.Core.Server.ServerVault.ReadOfflineHeader(offlineText) is { Pending: true })
            {
                try
                {
                    var aside = offlineFile + ".old-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    File.Move(offlineFile, aside, overwrite: false);
                    File.SetLastWriteTimeUtc(aside, DateTime.UtcNow); // the 30 days count from today, not from its last change
                    keptAside = true;
                }
                // Not moved (held by another program): nothing goes on, or the copy would be replaced by the new reading.
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    account.Dispose();
                    Error = Loc.Instance.Format("Offline_CannotPutAside", e.Message);
                    return;
                }
            }
            // Remembered for this account until it opens (also through later tries if this reading fails), with its reason.
            if (keptAside) _keptAside = (url, email, _quietDamaged ? "Offline_KeptAsideDamaged" : "Offline_KeptAside");
            _quietDamaged = false;
            try { await vault.LoadAsync(); }
            catch { account.Dispose(); throw; }
            Opened(vault, url, email);
        }
        catch (Vault.Core.Server.ServerRefusedException e) { Error = ServerErrorText(e.Message); }
        catch (HttpRequestException e) when (e.InnerException is System.Security.Authentication.AuthenticationException)
        {
            Error = Loc.Instance["Server_BadCertificate"];
        }
        catch (HttpRequestException e) { Error = Loc.Instance.Format("Server_Unreachable", e.Message); }
        catch (TaskCanceledException) { Error = Loc.Instance.Format("Server_Unreachable", "timeout"); }
        catch (System.Security.Cryptography.CryptographicException) { Error = Loc.Instance["Server_KeysDamaged"]; }
        catch (Vault.Core.Server.ServerVault.KeysChangedException e) { Error = e.Message; Refused(url, email); }
        // Anything else (a page that is not the server's answer, a copy on the computer that cannot be read): said, and
        // written in the error log, never a button that silently does nothing.
        catch (Exception e)
        {
            Services.ErrorLog.Write(e);
            Error = Loc.Instance.Format("Server_Unexpected", e.Message);
        }
    }

    /// <summary>The message about a copy put aside, to be shown once the account is open; null when none was.</summary>
    private (string Url, string Email, string Text)? _keptAside;
    private bool _quietDamaged;

    /// <summary>
    /// What this computer makes reserved, or the recovery key made here, is pinned at once (not only at the next reading),
    /// wherever it is made from. The organization pinned here is the one used when the server lists more than one.
    /// </summary>
    private void MadeHereWrittenAtOnce(Vault.Core.Server.ServerAccount account)
    {
        var settings = _shell.Settings;
        // Nothing is pinned any more for an account whose server was removed from this computer meanwhile.
        var generation = settings.ForgetGeneration;
        account.MadeHere = a =>
        {
            if (settings.ForgetGeneration == generation) new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save).PinMadeHere(a);
        };
        account.PinnedOrganizations = PinnedOrganizations(settings, account.Api.BaseAddress.ToString(), account.Email);
        var url = account.Api.BaseAddress.ToString();
        account.KeptManifestVersion = org => new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save).KeptManifestVersion(url, account.Email, org);
        // The record of the item keys of this account (see Vault.Core.Server.ItemKeyRecord), kept with the pins.
        account.ReadItemRecord = () => new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save, settings.ItemKeyRecords).ItemRecord(url, account.Email);
        account.WriteItemRecord = record =>
        {
            if (settings.ForgetGeneration == generation)
                new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save, settings.ItemKeyRecords).KeepItemRecord(url, account.Email, record);
        };
    }

    private static Func<IReadOnlySet<Guid>> PinnedOrganizations(AppSettings settings, string url, string email) =>
        () => new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save).PinnedOrganizations(url, email);

    /// <summary>The address as the program uses it: written another way it is still the same server, never a fresh start.</summary>
    private static string PinPrefix(string url, string email) => Vault.Core.Server.OrgKeyPins.Prefix(url, email);

    /// <summary>
    /// A first reserved key was refused (<see cref="Vault.Core.Server.KeysChange.NewReservedKey"/>) and the person may take it
    /// after comparing its fingerprint with whoever administers: only that very key. Nothing else is ever accepted with a
    /// click: changed keys of the organization, a reserved key or a recovery key changed or missing, are refused for good on
    /// this computer, and the way back is to remove this server from this computer (<see cref="CanRemoveServer"/>).
    /// </summary>
    [ObservableProperty] public partial bool KeysRefused { get; private set; }
    /// <summary>What to check before taking the reserved key, and the button that takes it.</summary>
    [ObservableProperty] public partial string KeysAcceptAsk { get; private set; } = "";
    [ObservableProperty] public partial string KeysAcceptLabel { get; private set; } = "";
    private (string Url, string Email, Vault.Core.Server.KeysRefusal Refusal)? _refused;

    /// <summary>
    /// The last refusal of the key check for each server and account, with the text shown for it: a refusal is offered
    /// for acceptance only when it is the one whose text is on screen (the keys of the account itself are refused
    /// elsewhere, with no way to accept them).
    /// </summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Text, Vault.Core.Server.KeysRefusal Refusal)> LastRefusals = new();

    private void Refused(string url, string email)
    {
        _refused = null;
        KeysRefused = false;
        _removable = null;
        CanRemoveServer = false;
        RemovingServer = false;
        if (!LastRefusals.TryRemove(PinPrefix(url, email), out var last) || last.Text != Error) return;
        if (last.Refusal is { Kind: Vault.Core.Server.KeysChange.NewReservedKey, ReservedPin: not null })
        {
            KeysAcceptAsk = Loc.Instance["Server_NewReservedAcceptAsk"];
            KeysAcceptLabel = Loc.Instance["Server_NewReservedAccept"];
            _refused = (url, email, last.Refusal);
            KeysRefused = true;
            return;
        }
        // Never accepted from here: the way back, explained, with a question of its own.
        _alarm = last.Refusal;
        _removable = (url, email);
        CanRemoveServer = true;
    }

    /// <summary>
    /// "Ho verificato con chi amministra": the first reserved key whose fingerprint was shown is remembered (another one given
    /// meanwhile is refused again). Then the sign-in is tried again.
    /// </summary>
    [RelayCommand]
    private async Task AcceptNewKeysAsync()
    {
        // The server and account that were refused, not what the fields hold now.
        if (_refused is not { Refusal: { Kind: Vault.Core.Server.KeysChange.NewReservedKey, ReservedPin: { } reservedPin } } refused) return;
        new Vault.Core.Server.OrgKeyPins(_shell.Settings.OrgKeyPins, _shell.Settings.Save).AcceptReservedKey(refused.Url, refused.Email, refused.Refusal.OrgId, reservedPin);
        _refused = null;
        KeysRefused = false;
        Error = null;
        if (UnlockCommand.CanExecute(null)) await UnlockCommand.ExecuteAsync(null);
    }

    /// <summary>
    /// The keys of this server were refused for good: the person may remove this server from this computer (what was
    /// remembered of its keys and of its collections, the copy for working without the server) and sign in again as the
    /// first time, comparing the fingerprints with whoever administers. Asked first, saying what is removed.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRemoveServer))]
    public partial bool CanRemoveServer { get; private set; }
    /// <summary>The question before removing, on screen.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRemoveServer))]
    public partial bool RemovingServer { get; private set; }
    public bool ShowRemoveServer => CanRemoveServer && !RemovingServer;
    public string RemoveServerAsk => _removable is { } r ? Loc.Instance.Format("Server_RemoveAsk", r.Url, r.Email) : "";
    private (string Url, string Email)? _removable;

    [RelayCommand]
    private void AskRemoveServer()
    {
        if (_removable is null) return;
        OnPropertyChanged(nameof(RemoveServerAsk));
        RemovingServer = true;
    }

    [RelayCommand] private void CancelRemoveServer() => RemovingServer = false;

    // ---- how a refusal for good is shown: a panel of its own in place of the form

    /// <summary>The refusal on screen, for its parts (organization, fingerprints) shown one by one.</summary>
    private Vault.Core.Server.KeysRefusal? _alarm;
    /// <summary>The keys were refused for good: the form gives way to the alarm until the person says they told whoever administers.</summary>
    public bool KeysAlarm => CanRemoveServer || RemovingServer;
    public bool NoKeysAlarm => !KeysAlarm;
    public bool ShowServerForm => ServerMode && !KeysAlarm;
    public bool ShowKeysAlarm => ServerMode && KeysAlarm;
    public string AlarmText => _alarm is not { } r ? "" : r.Kind switch
    {
        Vault.Core.Server.KeysChange.OrgKey when r.OrgFingerprint is null => Loc.Instance["Server_PinnedOrganizationMissing"],
        Vault.Core.Server.KeysChange.OrgKey => Loc.Instance.Format("Server_KeysAlarmText", r.OrgName),
        Vault.Core.Server.KeysChange.ReservedKey => Loc.Instance.Format("Server_ReservedKeyChanged", r.OrgName) + "\n\n" + Loc.Instance["Server_ReservedKeyWayBack"],
        _ => Loc.Instance.Format("Server_RecoveryKeyChanged", r.OrgName),
    };
    public string? AlarmOrgFingerprint => _alarm is { Kind: Vault.Core.Server.KeysChange.OrgKey } r ? r.OrgFingerprint : null;
    public string? AlarmReservedFingerprint => _alarm is { Kind: Vault.Core.Server.KeysChange.OrgKey } r ? r.ReservedFingerprint : null;
    /// <summary>"Chi amministra ha rifatto l'organizzazione?": the way back, closed until asked.</summary>
    [ObservableProperty] public partial bool ShowWayBack { get; set; }
    [RelayCommand] private void ToggleWayBack() => ShowWayBack = !ShowWayBack;

    /// <summary>"Ho avvisato chi amministra": back to the sign-in form, nothing accepted or removed.</summary>
    [RelayCommand]
    private void AlarmDone()
    {
        RemovingServer = false;
        CanRemoveServer = false;
        _removable = null;
        _alarm = null;
        ShowWayBack = false;
        Error = null;
    }

    partial void OnCanRemoveServerChanged(bool value) => AlarmChanged();
    partial void OnRemovingServerChanged(bool value) => AlarmChanged();
    partial void OnServerModeChanged(bool value) => AlarmChanged();
    private void AlarmChanged()
    {
        OnPropertyChanged(nameof(KeysAlarm));
        OnPropertyChanged(nameof(NoKeysAlarm));
        OnPropertyChanged(nameof(ShowServerForm));
        OnPropertyChanged(nameof(ShowKeysAlarm));
        OnPropertyChanged(nameof(AlarmText));
        OnPropertyChanged(nameof(AlarmOrgFingerprint));
        OnPropertyChanged(nameof(AlarmReservedFingerprint));
    }

    /// <summary>Removes the server refused (not what the fields hold now) from this computer, after the question.</summary>
    [RelayCommand]
    private void RemoveServer()
    {
        if (_removable is not { } r || !RemovingServer) return;
        var aside = _shell.Settings.ForgetServer(r.Url, r.Email);
        _removable = null;
        RemovingServer = false;
        CanRemoveServer = false;
        Error = aside is null ? Loc.Instance["Server_Removed"] : Loc.Instance.Format("Server_RemovedKeptAside", aside);
    }

    internal static Func<Vault.Core.Server.ServerAccount, string?> KeyPins(AppSettings settings, string url)
    {
        var generation = settings.ForgetGeneration;
        return account => settings.ForgetGeneration != generation ? Loc.Instance["Server_Removed"] : KeyPinsCore(settings, url, account);
    }

    private static string? KeyPinsCore(AppSettings settings, string url, Vault.Core.Server.ServerAccount account)
    {
        if (new Vault.Core.Server.OrgKeyPins(settings.OrgKeyPins, settings.Save).Check(url, account) is not { } refusal) return null;
        var text = RefusalText(refusal);
        LastRefusals[PinPrefix(url, account.Email)] = (text, refusal);
        return text;
    }

    /// <summary>
    /// What is said when the keys are refused: for a new organization, the fingerprints of the keys the server gives now; for
    /// any refusal but a first reserved key, the way back (removing this server from this computer, only once whoever
    /// administers confirms the change).
    /// </summary>
    internal static string RefusalText(Vault.Core.Server.KeysRefusal r) => r.Kind switch
    {
        Vault.Core.Server.KeysChange.OrgKey when r.OrgFingerprint is null => Loc.Instance["Server_PinnedOrganizationMissing"] + "\n\n" + Loc.Instance["Server_KeysWayBack"],
        Vault.Core.Server.KeysChange.OrgKey => Loc.Instance.Format("Server_KeysChanged", r.OrgName)
                                               + "\n\n" + Loc.Instance.Format("Server_OrgFingerprintNow", r.OrgFingerprint)
                                               + (r.ReservedFingerprint is { } rf ? "\n\n" + Loc.Instance.Format("Server_ReservedFingerprintNow", rf) : "")
                                               + "\n\n" + Loc.Instance["Server_KeysWayBack"],
        Vault.Core.Server.KeysChange.ReservedKey => Loc.Instance.Format("Server_ReservedKeyChanged", r.OrgName) + "\n\n" + Loc.Instance["Server_ReservedKeyWayBack"]
                                                    + "\n\n" + Loc.Instance["Server_KeysWayBack"],
        Vault.Core.Server.KeysChange.NewReservedKey => Loc.Instance.Format("Server_NewReservedKey", r.OrgName, r.ReservedFingerprint ?? "?"),
        _ => Loc.Instance.Format("Server_RecoveryKeyChanged", r.OrgName) + "\n\n" + Loc.Instance["Server_KeysWayBack"],
    };

    private void Opened(Vault.Core.Server.ServerVault vault, string url, string email)
    {
        // Said only for the account the copy was of.
        var keptAside = _keptAside is { } k && k.Url == url && k.Email == email ? k.Text : null;
        if (keptAside is not null) _keptAside = null;
        Password = "";
        _shell.Settings.UseServer = true;
        _shell.Settings.ServerUrl = url;
        _shell.Settings.ServerEmail = email;
        _shell.Settings.Save();
        _shell.Settings.NoteUpdatesManaged(url, email, !vault.Account.ClientUpdateNotices);
        _shell.ShowMain(vault.Database);
        if (_shell.CurrentPage is not MainViewModel main) return;
        // Changes made without the server that this password could not open: the file is kept aside, the person told.
        if (keptAside is not null) _ = main.AskAsync(Loc.Instance[keptAside], Loc.Instance["Recovery_Understood"]);
        _ = main.AfterServerSignInAsync();
    }

    /// <summary>
    /// The account opened from the copy on this computer. With <paramref name="tryServer"/> the server is tried at once,
    /// to send what was changed without it; when it does not answer the work goes on with the copy.
    /// </summary>
    /// <returns>False when the copy did not open with this password and <paramref name="quietWrongPassword"/> lets the caller try the server.</returns>
    private async Task<bool> OpenOfflineAsync(string url, string email, string text, string offlineFile, string localFile, bool tryServer,
        bool quietWrongPassword = false)
    {
        Vault.Core.Server.ServerVault vault;
        try
        {
            vault = await Vault.Core.Server.ServerVault.OpenOfflineAsync(text, url, email, Password, _shell.Settings.EnsureDeviceId(), Environment.MachineName,
                File.Exists(localFile) ? await File.ReadAllTextAsync(localFile) : null, keyCheck: KeyPins(_shell.Settings, url),
                pinnedOrganizations: PinnedOrganizations(_shell.Settings, url, email), configure: MadeHereWrittenAtOnce);
            vault.ConvertAfterReading = true;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            if (quietWrongPassword) return false;
            Error = Loc.Instance["Server_WrongPassword"];
            return true;
        }
        catch (Vault.Core.Server.ServerVault.KeysChangedException e) { Error = e.Message; Refused(url, email); return true; }
        catch (Exception e) when (e is InvalidDataException or System.Text.Json.JsonException or FormatException
                                  or System.Xml.XmlException or InvalidOperationException or NullReferenceException or KeyNotFoundException)
        {
            if (quietWrongPassword) { _quietDamaged = true; return false; }
            Error = Loc.Instance["Offline_Damaged"];
            return true;
        }
        vault.LocalBlobChanged = blob => AppSettings.WriteLocal(localFile, blob);
        vault.OfflineCopyChanged = t => AppSettings.WriteLocalOrThrow(offlineFile, t);
        vault.ErrorLogged = Services.ErrorLog.Write;
        if (tryServer)
        {
            try { await vault.SyncAfterOfflineAsync(); }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { }
            catch (Vault.Core.Server.ServerSaveException) { } // what could not be sent stays in the copy, tried again later
            // Any other refusal (a proxy or firewall answering 403 or 404) is like no server too.
            catch (Vault.Core.Server.ServerRefusedException r) when (!IsAuthRefusal(r)) { }
            catch (Exception e) when (e is Vault.Core.Server.ServerRefusedException or Vault.Core.Server.ServerVault.KeysChangedException)
            {
                // The server does not accept this password any more (changed elsewhere, account disabled), or hands out
                // other keys: nothing stays open; for keys, the way to accept a change checked with the administrator.
                vault.Account.Dispose();
                Error = e is Vault.Core.Server.ServerRefusedException r ? ServerErrorText(r.Message) : e.Message;
                if (e is Vault.Core.Server.ServerVault.KeysChangedException) Refused(url, email);
                return true;
            }
            if (vault.Account.MustChangePassword)
            {
                _recovered = vault.Account;
                ChoosingNewPassword = true;
                return true;
            }
        }
        // A copy kept only because changes were waiting, without the administrator's permission to work offline:
        // it waits for the server, nobody works on it.
        if (vault.Account.IsOffline && !vault.Account.OfflineAllowed)
        {
            vault.Account.Dispose();
            Error = Loc.Instance["Offline_WaitsForServer"];
            return true;
        }
        Opened(vault, url, email);
        return true;
    }

    /// <summary>
    /// The server refuses the sign-in itself (password changed elsewhere, account disabled or locked, session ended),
    /// not just an answer of a proxy in between.
    /// </summary>
    internal static bool IsAuthRefusal(Vault.Core.Server.ServerRefusedException e) =>
        // Named by the sign-in itself, or a session the server ended (a 401 asking for its own token again); any other
        // refusal (a firewall, a proxy asking for its own password, a proxy answering for a server that is down) is not.
        e.Code is "invalid_username_or_password" or Vault.Core.Server.ServerApi.SessionEndedCode;

    /// <summary>The server's messages are in English: the known ones in the user's language.</summary>
    internal static string ServerErrorText(string message) => message switch
    {
        _ when message.StartsWith("Username or password is incorrect", StringComparison.Ordinal) => Loc.Instance["Server_WrongPassword"],
        _ when message.StartsWith("The server asks for key settings", StringComparison.Ordinal) => Loc.Instance["Server_KeyWeak"],
        _ when message.StartsWith("Too many sign-up attempts", StringComparison.Ordinal) => Loc.Instance["Server_TooManySignUps"],
        _ when message.StartsWith("Sign-up needs an invitation and its code", StringComparison.Ordinal) => Loc.Instance["Server_InvitationRefused"],
        _ when message.StartsWith("Too many sign-in attempts from this address", StringComparison.Ordinal) => Loc.Instance["Server_TooManyFromAddress"],
        _ when message.StartsWith("An account with this address exists", StringComparison.Ordinal) => Loc.Instance["Server_AccountExists"],
        _ when message.StartsWith("Too many failed attempts", StringComparison.Ordinal) => Loc.Instance["Server_TooManyAttempts"],
        _ when message.StartsWith("This account is disabled", StringComparison.Ordinal) => Loc.Instance["Server_Disabled"],
        _ when message.StartsWith("This address is not a Passwordkept server", StringComparison.Ordinal) => Loc.Instance["Server_NotAServer"],
        _ when MainViewModel.NeedsNewerClient(message) => Loc.Instance["Server_NeedsNewerClient"],
        _ when message.StartsWith("This server accepts Passwordkept only", StringComparison.Ordinal) => Loc.Instance["Server_Said"].Replace("{0}", message),
        _ => Loc.Instance.Format("Server_Said", message),
    };

    // The key file used last time with this archive comes back with it, also after a lock.
    partial void OnFilePathChanged(string? value) => KeyFilePath = _shell.Settings.KeyFileFor(value);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileName), nameof(HasFile), nameof(ShowFileUnlock), nameof(ShowOpenFile))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string? FilePath { get; set; }

    public string FileName => FilePath is null ? "" : Path.GetFileName(FilePath);
    public bool HasFile => FilePath is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(FeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string Password { get; set; } = "";

    [ObservableProperty] public partial bool Reveal { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(KeyFileName), nameof(HasKeyFile))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string? KeyFilePath { get; set; }

    public string KeyFileName => KeyFilePath is null ? "" : Path.GetFileName(KeyFilePath);
    public bool HasKeyFile => KeyFilePath is not null;

    [ObservableProperty] public partial string? Error { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool IsBusy { get; set; }

    partial void OnPasswordChanged(string value) => Error = null;

    private bool CanUnlock() => !IsBusy && (ChoosingNewPassword
        ? NewPassword.Length > 0 && NewPassword == RepeatNewPassword && NewFeedback.Length == 0
        : ServerMode
        ? ServerUrl.Trim().Length > 0 && ServerEmail.Contains('@') && Password.Length > 0 && (!CreatingAccount || (RepeatPassword == Password && Feedback.Length == 0 && InviteCode.Trim().Length > 0))
        : FilePath is not null && (Password.Length > 0 || KeyFilePath is not null));

    [RelayCommand(CanExecute = nameof(CanUnlock))]
    private async Task UnlockAsync()
    {
        IsBusy = true;
        Error = null;
        if (ServerMode)
        {
            try { await SignInServerAsync(); }
            finally { IsBusy = false; }
            return;
        }
        try
        {
            var path = FilePath!;
            var key = new CompositeKey(Password.Length > 0 ? Password : null, KeyFilePath is null ? null : await File.ReadAllBytesAsync(KeyFilePath));
            // The key derivation takes about a second on purpose: off the interface thread.
            var db = await Task.Run(() => VaultDatabase.Open(path, key));
            Password = "";
            _shell.Settings.RememberKeyFile(path, KeyFilePath);
            if (_shell.Settings.UseServer) { _shell.Settings.UseServer = false; _shell.Settings.Save(); }
            _shell.ShowMain(db);
        }
        catch (InvalidKeyException) { Error = Loc.Instance[KeyFilePath is null ? "Unlock_WrongPasswordNoKey" : "Unlock_WrongKey"]; }
        catch (FileNotFoundException) { Error = Loc.Instance["Unlock_FileMissing"]; }
        catch (Exception e) when (e is InvalidDataException or NotSupportedException or IOException or UnauthorizedAccessException or System.Xml.XmlException)
        {
            Error = OpenErrorText(e);
        }
        finally { IsBusy = false; }
    }

    [RelayCommand] private void ToggleReveal() => Reveal = !Reveal;

    [RelayCommand]
    private async Task ChangeFileAsync()
    {
        if (await Ui.PickArchiveToOpenAsync(Loc.Instance["Unlock_ChooseFile"]) is { } p)
        {
            FilePath = p;
            Error = null;
        }
    }

    [RelayCommand]
    private async Task ChooseKeyFileAsync()
    {
        if (KeyFilePath is not null) { KeyFilePath = null; return; }
        KeyFilePath = await Ui.PickAnyFileAsync(Loc.Instance["Unlock_ChooseKeyFile"]);
    }

    [RelayCommand] private void New() => _shell.ShowCreate();

    /// <summary>Why the file cannot be opened, in the user's language (the library's messages are in English).</summary>
    internal static string OpenErrorText(Exception e) => e switch
    {
        NotSupportedException => Loc.Instance["Unlock_Unsupported"],
        InvalidDataException { Message: "This is not a KeePass file" or "Empty file" } => Loc.Instance["Unlock_NotKeePass"],
        InvalidDataException d when d.Message.StartsWith("KeePass 1", StringComparison.Ordinal) => Loc.Instance["Unlock_Kdb1"],
        InvalidDataException { Message: "The file is truncated" } => Loc.Instance["Unlock_Truncated"],
        InvalidDataException d when d.Message.StartsWith("The key file", StringComparison.Ordinal) => Loc.Instance["Unlock_KeyFileDamaged"],
        InvalidDataException d when Vault.Core.IO.LimitedReadStream.IsTooLarge(d) => Loc.Instance["Unlock_TooLarge"],
        InvalidDataException or System.Xml.XmlException => Loc.Instance["Unlock_Damaged"],
        _ => Loc.Instance.Format("Unlock_CannotRead", e.Message), // the system's own message, already in its language
    };
}
