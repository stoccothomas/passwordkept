// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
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
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(SignInLabel))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool CreatingAccount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback))]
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

    /// <summary>
    /// An administrator recovered this account: the sign-in with the temporary password worked, and a new master
    /// password is asked before the archive opens.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback), nameof(SignInLabel), nameof(NotChoosingNewPassword))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial bool ChoosingNewPassword { get; set; }
    public bool NotChoosingNewPassword => !ChoosingNewPassword;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string NewPassword { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewFeedback))]
    [NotifyCanExecuteChangedFor(nameof(UnlockCommand))]
    public partial string RepeatNewPassword { get; set; } = "";

    /// <summary>The rules for the new master password; the temporary one cannot be kept.</summary>
    public string NewFeedback => !ChoosingNewPassword ? ""
        : NewPassword.Length > 0 && NewPassword == Password ? Loc.Instance["Recovery_NotTheTemporary"]
        : CreateViewModel.FeedbackFor(NewPassword, RepeatNewPassword, _shell);

    private Vault.Core.Server.ServerAccount? _recovered;

    [RelayCommand] private void UseServer() { ServerMode = true; Error = null; }
    [RelayCommand] private void UseFile() { ServerMode = false; CreatingAccount = false; Error = null; }
    [RelayCommand] private void ToggleCreateAccount() { CreatingAccount = !CreatingAccount; RepeatPassword = ""; Error = null; }

    private async Task SignInServerAsync()
    {
        var url = ServerUrl.Trim();
        var email = ServerEmail.Trim().ToLowerInvariant();
        KeysRefused = false;
        try
        {
            Vault.Core.Server.ServerApi.Normalize(url);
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
                NewPassword = RepeatNewPassword = "";
            }
            var vault = new Vault.Core.Server.ServerVault(account)
            {
                LocalBlob = File.Exists(localFile) ? await File.ReadAllTextAsync(localFile) : null,
                LocalBlobChanged = blob => AppSettings.WriteLocal(localFile, blob),
                OfflineCopyChanged = text => AppSettings.WriteLocalOrThrow(offlineFile, text),
                KeyCheck = KeyPins(_shell.Settings, url),
            };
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
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                keptAside = true;
            }
            // Remembered for this account until it opens (also through later tries if this reading fails), with its reason.
            if (keptAside) _keptAside = (url, email, _quietDamaged ? "Offline_KeptAsideDamaged" : "Offline_KeptAside");
            _quietDamaged = false;
            try { await vault.LoadAsync(); }
            catch { account.Dispose(); throw; }
            Opened(vault, url, email);
        }
        catch (Exception e) when (e is ArgumentException or FormatException) { Error = Loc.Instance["Server_BadAddress"]; }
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
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or System.Text.Json.JsonException
                                  or InvalidOperationException or NullReferenceException or System.Xml.XmlException)
        {
            Services.ErrorLog.Write(e);
            Error = Loc.Instance.Format("Server_Unexpected", e.Message);
        }
    }

    /// <summary>The message about a copy put aside, to be shown once the account is open; null when none was.</summary>
    private (string Url, string Email, string Text)? _keptAside;
    private bool _quietDamaged;

    /// <summary>
    /// The keys of each organization, remembered on this computer the first time they are seen: a server that hands out
    /// keys of its own afterwards (to read what is written next) is refused with a message.
    /// </summary>
    /// <summary>The address as the program uses it: written another way it is still the same server, never a fresh start.</summary>
    private static string PinPrefix(string url, string email) =>
        $"{Vault.Core.Server.ServerApi.Normalize(url).ToString().TrimEnd('/').ToLowerInvariant()}|{email.Trim().ToLowerInvariant()}|";

    /// <summary>The keys of the server were refused: the person may accept the new ones after checking with the administrator.</summary>
    [ObservableProperty] public partial bool KeysRefused { get; private set; }
    private (string Url, string Email)? _refused;

    private void Refused(string url, string email)
    {
        _refused = (url, email);
        KeysRefused = true;
    }

    /// <summary>
    /// "Ho verificato con chi amministra": the keys remembered for this server and account are forgotten (an organization
    /// made again, for one) and the sign-in is tried again; the new keys are remembered from now on.
    /// </summary>
    [RelayCommand]
    private async Task AcceptNewKeysAsync()
    {
        // The server and account that were refused, not what the fields hold now.
        if (_refused is not { } refused) return;
        var prefix = PinPrefix(refused.Url, refused.Email);
        foreach (var k in _shell.Settings.OrgKeyPins.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList()) _shell.Settings.OrgKeyPins.Remove(k);
        _shell.Settings.Save();
        KeysRefused = false;
        Error = null;
        if (UnlockCommand.CanExecute(null)) await UnlockCommand.ExecuteAsync(null);
    }

    internal static Func<Vault.Core.Server.ServerAccount, string?> KeyPins(AppSettings settings, string url) => account =>
    {
        var changed = false;
        var prefix = PinPrefix(url, account.Email);
        // Pins of earlier versions, kept under the address as typed: moved under the address as the program uses it,
        // so that they are not lost (and the first use does not start again).
        var typed = $"{url.Trim().TrimEnd('/').ToLowerInvariant()}|{account.Email}|";
        if (typed != prefix)
            foreach (var old in settings.OrgKeyPins.Keys.Where(k => k.StartsWith(typed, StringComparison.Ordinal)).ToList())
            {
                settings.OrgKeyPins.TryAdd(prefix + old[typed.Length..], settings.OrgKeyPins[old]);
                settings.OrgKeyPins.Remove(old);
                changed = true;
            }
        var fingerprints = account.OrgKeyFingerprints();
        // A Passwordkept server has one organization: once one is pinned for this account, another one appearing (with
        // keys of the server's own, in place of the pinned one or next to it) is refused like changed keys.
        var pinned = settings.OrgKeyPins.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToHashSet();
        if (pinned.Count > 0 && fingerprints.Keys.FirstOrDefault(o => !pinned.Contains(prefix + o)) is var other && other != Guid.Empty)
            return Loc.Instance.Format("Server_KeysChanged", account.Orgs.TryGetValue(other, out var oo) ? oo.Name : other.ToString());
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            // "organization key|reserved key|reserved collections": the reserved collections seen so far stay pinned
            // (only with the reserved key: a member without it never sees their items).
            var reservedNow = reserved is null ? [] : info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key);
            if (settings.OrgKeyPins.TryGetValue(id, out var pin))
            {
                var parts = pin.Split('|');
                var pinnedReserved = parts.Length > 1 ? parts[1] : "";
                var pinnedCollections = (parts.Length > 2 ? parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries) : [])
                    .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if (parts[0] != key || (pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && pinnedCollections.Count > 0))
                    return Loc.Instance.Format("Server_KeysChanged", info.Name);
                // A reserved collection seen before and ordinary now, not changed from this computer: its items would go
                // to the organization key, the one the Bitwarden apps get.
                if (pinnedCollections.Any(c => info.CollectionsReserved.TryGetValue(c, out var r) && !r && !info.UnreservedHere.Contains(c)))
                    return Loc.Instance.Format("Server_ReservedChanged", info.Name);
                var value = OrgPin(key, reserved ?? pinnedReserved, pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)).Concat(reservedNow));
                if (value != pin) { settings.OrgKeyPins[id] = value; changed = true; }
            }
            else { settings.OrgKeyPins[id] = OrgPin(key, reserved ?? "", reservedNow); changed = true; }
        }
        if (changed) settings.Save();
        return null;

        static string OrgPin(string key, string reserved, IEnumerable<Guid> collections)
        {
            var list = string.Join(",", collections.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
            return list.Length == 0 ? key + "|" + reserved : key + "|" + reserved + "|" + list;
        }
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
                File.Exists(localFile) ? await File.ReadAllTextAsync(localFile) : null, keyCheck: KeyPins(_shell.Settings, url));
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
        if (tryServer)
        {
            try { await vault.SyncAfterOfflineAsync(); }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { }
            catch (Vault.Core.Server.ServerSaveException) { } // what could not be sent stays in the copy, tried again later
            // A server in trouble (5xx, too many requests) is like no server: the work goes on with the copy.
            catch (Vault.Core.Server.ServerRefusedException r) when ((int)r.Status >= 500 || r.Status == System.Net.HttpStatusCode.TooManyRequests) { }
            // Any other refusal (a proxy or firewall answering 403 or 404) is like no server too.
            catch (Vault.Core.Server.ServerRefusedException r) when (!IsAuthRefusal(r)) { }
            catch (Exception e) when (e is Vault.Core.Server.ServerRefusedException or Vault.Core.Server.ServerVault.KeysChangedException)
            {
                // The server does not accept this password any more (changed elsewhere, account disabled): nothing stays open.
                vault.Account.Dispose();
                Error = e is Vault.Core.Server.ServerRefusedException r ? ServerErrorText(r.Message) : e.Message;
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
        e.Status == System.Net.HttpStatusCode.Unauthorized
        || e.Status == System.Net.HttpStatusCode.BadRequest && (e.Message.StartsWith("Username or password is incorrect", StringComparison.Ordinal)
            || e.Message.StartsWith("This account is disabled", StringComparison.Ordinal) || e.Message.StartsWith("Too many failed attempts", StringComparison.Ordinal));

    /// <summary>The server's messages are in English: the known ones in the user's language.</summary>
    internal static string ServerErrorText(string message) => message switch
    {
        _ when message.StartsWith("Username or password is incorrect", StringComparison.Ordinal) => Loc.Instance["Server_WrongPassword"],
        _ when message.StartsWith("The server asks for key settings", StringComparison.Ordinal) => Loc.Instance["Server_KeyWeak"],
        _ when message.StartsWith("Sign-up needs an invitation and its code", StringComparison.Ordinal) => Loc.Instance["Server_InvitationRefused"],
        _ when message.StartsWith("Sign-up is by invitation only", StringComparison.Ordinal) => Loc.Instance["Server_NotInvited"],
        _ when message.StartsWith("Too many sign-in attempts from this address", StringComparison.Ordinal) => Loc.Instance["Server_TooManyFromAddress"],
        _ when message.StartsWith("An account with this address exists", StringComparison.Ordinal) => Loc.Instance["Server_AccountExists"],
        _ when message.StartsWith("Too many failed attempts", StringComparison.Ordinal) => Loc.Instance["Server_TooManyAttempts"],
        _ when message.StartsWith("This account is disabled", StringComparison.Ordinal) => Loc.Instance["Server_Disabled"],
        _ when message.StartsWith("This address is not a Passwordkept server", StringComparison.Ordinal) => Loc.Instance["Server_NotAServer"],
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
    [NotifyPropertyChangedFor(nameof(Feedback))]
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
