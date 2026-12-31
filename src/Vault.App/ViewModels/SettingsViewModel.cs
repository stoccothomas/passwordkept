// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Import;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.App.ViewModels;

/// <summary>A few settings, and the master password change.</summary>
public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ShellViewModel _shell;
    private readonly MainViewModel _main;

    public SettingsViewModel(ShellViewModel shell, MainViewModel main)
    {
        _shell = shell;
        _main = main;
        AutoLockMinutes = shell.Settings.AutoLockMinutes;
        ClearClipboardSeconds = shell.Settings.ClearClipboardSeconds;
        LockOnMinimize = shell.Settings.LockOnMinimize;
        CheckUpdates = shell.Settings.CheckUpdates;
        TestVersions = shell.Settings.TestVersions;
        _browserIntegration = shell.Settings.BrowserIntegration;
        RefreshLinks();
        SelectedLanguage = Languages.FirstOrDefault(l => l.Code == shell.Settings.Language) ?? Languages[0];
        DisplayName = main.Server?.Account.Name ?? "";
        TenantDomainsText = string.Join("\n", shell.Settings.TenantDomains);
        _recoveryLoading = true;
        RecoveryEnrolled = RecoveryOrg?.RecoveryEnrolled ?? false;
        _recoveryLoading = false;
        Section = s_lastSection == SettingsSection.Account && !IsServer ? SettingsSection.General : s_lastSection;
    }

    // The tabs: one subject at a time. The last one shown comes back while the program runs.
    private static SettingsSection s_lastSection = SettingsSection.General;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OnGeneral), nameof(OnSecurity), nameof(OnAccount), nameof(OnImport), nameof(OnBrowser), nameof(SectionHelp))]
    public partial SettingsSection Section { get; set; }

    partial void OnSectionChanged(SettingsSection value) => s_lastSection = value;

    public bool OnGeneral { get => Section == SettingsSection.General; set { if (value) Section = SettingsSection.General; } }
    public bool OnSecurity { get => Section == SettingsSection.Security; set { if (value) Section = SettingsSection.Security; } }
    public bool OnAccount { get => Section == SettingsSection.Account; set { if (value && IsServer) Section = SettingsSection.Account; } }
    public bool OnImport { get => Section == SettingsSection.Import; set { if (value) Section = SettingsSection.Import; } }
    public bool OnBrowser { get => Section == SettingsSection.Browser; set { if (value) Section = SettingsSection.Browser; } }

    public string SectionHelp => Loc.Instance[Section switch
    {
        SettingsSection.Security => "SettingsTab_SecurityHelp",
        SettingsSection.Account => "SettingsTab_AccountHelp",
        SettingsSection.Import => "SettingsTab_ImportHelp",
        SettingsSection.Browser => "SettingsTab_BrowserHelp",
        _ => "SettingsTab_GeneralHelp",
    }];

    public IReadOnlyList<LanguageInfo> Languages { get; } = [new LanguageInfo("", "Automatica / Auto"), .. Loc.Instance.Available];

    [ObservableProperty] public partial LanguageInfo SelectedLanguage { get; set; }
    [ObservableProperty] public partial int AutoLockMinutes { get; set; }
    [ObservableProperty] public partial int ClearClipboardSeconds { get; set; }
    [ObservableProperty] public partial bool LockOnMinimize { get; set; }

    partial void OnSelectedLanguageChanged(LanguageInfo value) { _shell.Settings.Language = value.Code; Loc.Instance.SetLanguage(value.Code); Save(); RenameTargets(); OnPropertyChanged(nameof(SectionHelp)); }
    partial void OnAutoLockMinutesChanged(int value) { _shell.Settings.AutoLockMinutes = value; Save(); }
    partial void OnClearClipboardSecondsChanged(int value) { _shell.Settings.ClearClipboardSeconds = value; Save(); }
    partial void OnLockOnMinimizeChanged(bool value) { _shell.Settings.LockOnMinimize = value; Save(); }

    private void Save() => _shell.Settings.Save();

    // Program version and updates
    public string VersionText => Loc.Instance.Format("Update_ThisVersion", AppInfo.Version);
    [ObservableProperty] public partial bool CheckUpdates { get; set; }
    [ObservableProperty] public partial string? UpdateMessage { get; set; }
    [ObservableProperty] public partial bool CheckingUpdate { get; set; }
    public bool HasNewRelease => _main.HasNewRelease;
    public bool UpdatesManaged => _main.UpdatesManaged;
    public bool UpdatesFree => !_main.UpdatesManaged;
    partial void OnCheckUpdatesChanged(bool value) { _shell.Settings.CheckUpdates = value; Save(); }
    [ObservableProperty] public partial bool TestVersions { get; set; }
    partial void OnTestVersionsChanged(bool value)
    {
        if (_shell.Settings.TestVersions == value) return;
        _shell.Settings.TestVersions = value;
        Save();
        // A test build offered before is no longer offered once the setting is off.
        if (!value && _shell.NewRelease is { } r && Vault.Core.Updates.ReleaseCheck.IsTestTag(r.Tag))
        {
            _shell.NewRelease = null;
            OnPropertyChanged(nameof(HasNewRelease));
        }
    }

    [RelayCommand]
    private async Task CheckUpdateNowAsync()
    {
        CheckingUpdate = true;
        UpdateMessage = Loc.Instance["Update_Checking"];
        try
        {
            var release = await _shell.CheckUpdateAsync();
            UpdateMessage = release is null
                ? Loc.Instance.Format("Update_UpToDate", AppInfo.Version)
                : Loc.Instance.Format("Update_Available", release.Version.ToString(3));
        }
        catch (Exception) { UpdateMessage = Loc.Instance["Update_Failed"]; }
        finally { CheckingUpdate = false; OnPropertyChanged(nameof(HasNewRelease)); }
    }

    [RelayCommand] private Task DownloadUpdateAsync() => _main.OpenNewReleaseCommand.ExecuteAsync(null);
    [RelayCommand] private void OpenReleasePage() => _main.OpenReleasePageCommand.Execute(null);
    /// <summary>The licence and the components' notices kept in the program; the GPL page on the web if they cannot be shown.</summary>
    [RelayCommand]
    private void OpenLicense()
    {
        if (AppInfo.WriteLegalText() is { } path) Ui.OpenOwnFile(path);
        else Ui.OpenUrl(AppInfo.LicenseUrl);
    }
    [RelayCommand] private void OpenWebsite() => Ui.OpenUrl(AppInfo.WebsiteUrl(Loc.Instance.CurrentCode));
    /// <summary>"Aggiorna" where the program replaces itself (Windows), "Scarica" elsewhere.</summary>
    public string UpdateButtonText => Loc.Instance[Vault.Core.Updates.SelfUpdate.Supported ? "Update_Install" : "Update_Download"];

    // Browser: the KeePassXC-Browser extension
    private bool _browserIntegration;
    public bool BrowserIntegration
    {
        get => _browserIntegration;
        set
        {
            if (!SetProperty(ref _browserIntegration, value)) return;
            OtherProgram = value && Vault.App.Services.BrowserRegistration.OtherProgramRegistered();
            _shell.SetBrowserIntegration(value);
        }
    }

    /// <summary>KeePassXC was linked to the browsers before: now Passwordkept answers in its place.</summary>
    [ObservableProperty] public partial bool OtherProgram { get; set; }

    public System.Collections.ObjectModel.ObservableCollection<BrowserLinkRow> Links { get; } = [];
    public bool HasLinks => Links.Count > 0;

    private void RefreshLinks()
    {
        Links.Clear();
        var data = _main.Database.CustomData;
        foreach (var key in data.Keys.Where(k => k.StartsWith(Vault.Core.Browser.KeePassXcProtocol.LinkPrefix, StringComparison.Ordinal)).Order())
        {
            var name = key[Vault.Core.Browser.KeePassXcProtocol.LinkPrefix.Length..];
            var created = data.GetValueOrDefault("KPXC_CREATED_" + name);
            Links.Add(new BrowserLinkRow(name, created, new AsyncRelayCommand(() => UnlinkAsync(name))));
        }
        OnPropertyChanged(nameof(HasLinks));
    }

    private async Task UnlinkAsync(string name)
    {
        _main.Database.SetCustomData(Vault.Core.Browser.KeePassXcProtocol.LinkPrefix + name, null);
        _main.Database.SetCustomData("KPXC_CREATED_" + name, null);
        await _main.SaveAsync();
        RefreshLinks();
    }

    // Master password change
    [ObservableProperty] public partial string NewPassword { get; set; } = "";
    [ObservableProperty] public partial string RepeatPassword { get; set; } = "";
    [ObservableProperty] public partial string? KeyMessage { get; set; }

    [RelayCommand]
    private async Task ChangePasswordAsync()
    {
        if (NewPassword.Length == 0 || NewPassword != RepeatPassword)
        {
            KeyMessage = Loc.Instance["Create_Mismatch"];
            return;
        }
        _main.Database.ChangeKey(new CompositeKey(NewPassword));
        NewPassword = RepeatPassword = "";
        await _main.SaveAsync();
        KeyMessage = _main.SaveError ?? Loc.Instance["Settings_PasswordChanged"];
    }

    // Import from other programs
    [ObservableProperty] public partial string? ImportMessage { get; set; }
    [ObservableProperty] public partial bool Importing { get; set; }

    // A 1Password vault (OPVault) is read with its password: the file is chosen first, then the password asked here.
    [ObservableProperty] public partial string? OpVaultPath { get; set; }
    [ObservableProperty] public partial string OpVaultPassword { get; set; } = "";
    public bool AskOpVaultPassword => OpVaultPath is not null;
    partial void OnOpVaultPathChanged(string? value) => OnPropertyChanged(nameof(AskOpVaultPassword));

    [RelayCommand]
    private async Task ImportOnePasswordAsync()
    {
        ImportMessage = null;
        OpVaultPath = null;
        if (await Ui.PickAnyFileAsync(Loc.Instance["Import_PickOnePassword"]) is not { } path) return;
        if (OnePasswordOpVault.IsOpVault(path))
        {
            OpVaultPassword = "";
            OpVaultPath = path;
            return;
        }
        await RunImportAsync(() =>
            // 1Password 8 exports .1pux; 1Password 4 to 7 a folder with data.1pif.
            Path.GetExtension(path).Equals(".1pux", StringComparison.OrdinalIgnoreCase)
                ? OnePasswordPux.Read(path, Loc.Instance["Import_GeneratedFolder"], Loc.Instance["Import_ArchivedFolder"])
                : OnePasswordPif.Read(path, Loc.Instance["Import_GeneratedFolder"]));
    }

    [RelayCommand]
    private async Task ImportOpVaultAsync()
    {
        if (OpVaultPath is not { } path || OpVaultPassword.Length == 0) return;
        var password = OpVaultPassword;
        if (await RunImportAsync(() => OnePasswordOpVault.Read(path, password, Loc.Instance["Import_GeneratedFolder"]), exportedFile: false))
        {
            OpVaultPath = null;
            OpVaultPassword = "";
        }
    }

    [RelayCommand]
    private void CancelOpVault()
    {
        OpVaultPath = null;
        OpVaultPassword = "";
        ImportMessage = null;
    }

    /// <summary>The archive is on a company server: no master password of a file to change, imports go to the server.</summary>
    public bool IsServer => _main.IsServer;
    public bool IsFile => !_main.IsServer;

    /// <summary>
    /// Without the server what is kept on it (the name, recovery, the company's domains) is shown as last read and cannot be
    /// changed; what is kept on this computer can.
    /// </summary>
    public bool Offline => _main.ServerOffline;
    public bool CanChangeOnServer => !Offline;
    internal void OfflineChanged()
    {
        OnPropertyChanged(nameof(Offline));
        OnPropertyChanged(nameof(CanChangeOnServer));
        OnPropertyChanged(nameof(RecoveryChoosable));
    }

    // The name colleagues see next to the e-mail (server accounts only).
    [ObservableProperty] public partial string DisplayName { get; set; } = "";
    [ObservableProperty] public partial string? NameMessage { get; set; }

    // Domains with one address per customer, kept on this computer; those of the company server are shown apart.
    [ObservableProperty] public partial string TenantDomainsText { get; set; } = "";
    [ObservableProperty] public partial string? TenantsMessage { get; set; }
    public string? ServerTenantsText => _main.Server?.Account.TenantDomains is { Count: > 0 } list && !CanEditServerTenants
        ? Loc.Instance.Format("Settings_TenantsServer", string.Join(", ", list)) : null;

    /// <summary>Owners and administrators: the domains of the server one per row, each with "Togli".</summary>
    public bool CanEditServerTenants => _main.Server?.Account.CanAddTenantDomains == true;
    public IReadOnlyList<ServerTenantRow> ServerTenants => CanEditServerTenants
        ? _main.Server!.Account.TenantDomains.Select(d => new ServerTenantRow(d, new AsyncRelayCommand(() => RemoveServerTenantAsync(d)))).ToList() : [];
    public bool HasServerTenants => ServerTenants.Count > 0;

    private async Task RemoveServerTenantAsync(string domain)
    {
        if (!await _main.RemoveTenantDomainAsync(domain)) return;
        OnPropertyChanged(nameof(ServerTenants));
        OnPropertyChanged(nameof(HasServerTenants));
        TenantsMessage = Loc.Instance.Format("Settings_TenantRemoved", domain);
    }

    [RelayCommand]
    private void SaveTenantDomains()
    {
        var list = TenantDomainsText.Split(['\n', ',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(Vault.Core.Browser.PublicSuffix.Clean).OfType<string>().Distinct().ToList();
        _shell.Settings.TenantDomains = list;
        _shell.Settings.Save();
        TenantDomainsText = string.Join("\n", list);
        _main.TenantDomainsChanged();
        TenantsMessage = Loc.Instance["Settings_TenantsSaved"];
    }
    public int MaxNameLength => Vault.Core.Server.ServerAccount.MaxNameLength;

    [RelayCommand]
    private async Task SaveNameAsync()
    {
        if (_main.Server is not { } server || Offline) return;
        try
        {
            await server.Account.SetNameAsync(DisplayName);
            DisplayName = server.Account.Name ?? "";
            NameMessage = Loc.Instance[server.Account.Name is null ? "Settings_NameRemoved" : "Settings_NameSaved"];
        }
        catch (Exception e) when (e is HttpRequestException or Vault.Core.Server.ServerRefusedException or TaskCanceledException)
        {
            NameMessage = Loc.Instance.Format("Server_Said", e.Message);
        }
    }

    /// <summary>
    /// "Rimuovi questo server da questo computer": after a question that says what goes, the archive is closed and everything
    /// this computer remembers of this server and e-mail is removed (see AppSettings.ForgetServer). The next sign-in is a
    /// first one, its fingerprints to be compared with whoever administers.
    /// </summary>
    [RelayCommand]
    private async Task RemoveServerAsync()
    {
        if (_main.Server is not { } server) return;
        var url = _shell.Settings.ServerUrl;
        var email = server.Account.Email;
        if (!await _main.AskAsync(Loc.Instance.Format("Server_RemoveAsk", url, email), Loc.Instance["Server_RemoveConfirm"], new AskOptions(Loc.Instance["Server_RemoveTitle"], Danger: true))) return;
        // Closed first, and forgotten only once a save under way ended: it would write again what is removed (a list of
        // collections pinned as made here). What it writes after this is ignored anyway (AppSettings.ForgetGeneration).
        // Signing in to it again waits meanwhile (AppSettings.Forgetting).
        _shell.Settings.BeginForget(url, email);
        string? aside;
        try
        {
            _shell.Lock();
            await _main.Closed;
        }
        finally { aside = _shell.Settings.ForgetServer(url, email); }
        if (_shell.CurrentPage is UnlockViewModel unlock)
            unlock.Error = aside is null ? Loc.Instance["Server_Removed"] : Loc.Instance.Format("Server_RemovedKeptAside", aside);
    }

    // Account recovery (server accounts whose organization has it on): enrolled or not.
    private Vault.Core.Server.OrgInfo? RecoveryOrg =>
        _main.Server?.Account.Orgs.Values.FirstOrDefault(o => o.IsConfirmed && o.RecoveryPolicy != 0 && o.RecoveryPublicKey is not null);
    public bool ShowRecovery => RecoveryOrg is not null;
    public bool RecoveryRequired => RecoveryOrg?.RecoveryPolicy == 2;
    public bool RecoveryChoosable => ShowRecovery && !RecoveryRequired && !Offline;
    public string RecoveryHelp => RecoveryOrg is { } o
        ? Loc.Instance.Format(o.RecoveryPolicy == 2 ? "Recovery_SettingsHelpRequired" : "Recovery_SettingsHelp", o.Name) : "";
    [ObservableProperty] public partial string? RecoveryMessage { get; set; }
    private bool _recoveryLoading;

    [ObservableProperty] public partial bool RecoveryEnrolled { get; set; }

    partial void OnRecoveryEnrolledChanged(bool value)
    {
        if (_recoveryLoading || RecoveryOrg is not { } org || org.RecoveryEnrolled == value) return;
        _ = SetRecoveryAsync(org, value);
    }

    private async Task SetRecoveryAsync(Vault.Core.Server.OrgInfo org, bool value)
    {
        // Joining hands the user key to whoever holds the recovery key: its fingerprint is checked with the administrator first.
        if (value && !await _main.AskAsync(Loc.Instance["Recovery_CheckFingerprintFirst"], Loc.Instance["Recovery_Join"],
                new AskOptions(Loc.Instance["Recovery_Title"], Fingerprint: Vault.Core.Server.ServerAccount.Fingerprint(org.RecoveryPublicKey!),
                    FingerprintLabel: Loc.Instance["Fp_Recovery"])))
        {
            _recoveryLoading = true;
            RecoveryEnrolled = org.RecoveryEnrolled;
            _recoveryLoading = false;
            return;
        }
        try
        {
            await _main.Server!.Account.SetRecoveryAsync(org, value);
            RecoveryMessage = Loc.Instance[value ? "Recovery_Enrolled" : "Recovery_Left"];
        }
        catch (Exception e) when (e is HttpRequestException or Vault.Core.Server.ServerRefusedException or TaskCanceledException)
        {
            RecoveryMessage = Loc.Instance.Format("Server_Said", e.Message);
            _recoveryLoading = true;
            RecoveryEnrolled = org.RecoveryEnrolled;
            _recoveryLoading = false;
        }
    }

    /// <summary>On a server: where the imported accounts go (personal, or a collection of the company).</summary>
    public IReadOnlyList<ImportTarget> ImportTargets => _importTargets ??= BuildTargets();
    private IReadOnlyList<ImportTarget>? _importTargets;
    [ObservableProperty] public partial ImportTarget? SelectedTarget { get; set; }

    private IReadOnlyList<ImportTarget> BuildTargets()
    {
        var list = new List<ImportTarget> { new(Loc.Instance["Import_ToPersonal"], null) };
        if (_main.Server is { } server)
            foreach (var g in _main.AllGroups().Where(g => !g.IsRoot && server.IsOrgGroup(g) && !server.IsOrganizationGroup(g) && server.CanAddTo(g)))
                list.Add(new ImportTarget(PathOf(g), g));
        SelectedTarget ??= list[0];
        return list;
    }

    /// <summary>After a change of language: "Personali" becomes "Personal", the same place stays chosen.</summary>
    private void RenameTargets()
    {
        if (_importTargets is null) return;
        var chosen = SelectedTarget?.Group;
        _importTargets = null;
        var list = ImportTargets;
        // The list first, then the choice in it: a choice outside the list shown would be dropped by the box.
        OnPropertyChanged(nameof(ImportTargets));
        SelectedTarget = list.FirstOrDefault(t => t.Group?.Uuid == chosen?.Uuid) ?? list[0];
    }

    private static string PathOf(VaultGroup g)
    {
        var names = new List<string>();
        for (var x = g; x is not null && !x.IsRoot; x = x.Parent) names.Add(x.Name);
        names.Reverse();
        return string.Join(" › ", names);
    }

    // A KeePass archive is read with its password (and key file): the file is chosen first, then the password asked here.
    [ObservableProperty] public partial string? KeePassPath { get; set; }
    [ObservableProperty] public partial string KeePassPassword { get; set; } = "";
    [ObservableProperty] public partial string? KeePassKeyFile { get; set; }
    public bool AskKeePassPassword => KeePassPath is not null;
    public string KeePassKeyFileName => KeePassKeyFile is null ? Loc.Instance["Unlock_KeyFile"] : Path.GetFileName(KeePassKeyFile);
    partial void OnKeePassPathChanged(string? value) => OnPropertyChanged(nameof(AskKeePassPassword));
    partial void OnKeePassKeyFileChanged(string? value) => OnPropertyChanged(nameof(KeePassKeyFileName));

    [RelayCommand]
    private async Task ImportKeePassAsync()
    {
        ImportMessage = null;
        OpVaultPath = null;
        if (await Ui.PickArchiveToOpenAsync(Loc.Instance["Import_PickKeePass"]) is not { } path) return;
        KeePassPassword = "";
        KeePassKeyFile = null;
        KeePassPath = path;
    }

    [RelayCommand]
    private async Task ChooseKeePassKeyFileAsync()
    {
        if (KeePassKeyFile is not null) { KeePassKeyFile = null; return; }
        KeePassKeyFile = await Ui.PickAnyFileAsync(Loc.Instance["Unlock_ChooseKeyFile"]);
    }

    [RelayCommand]
    private async Task ImportKeePassArchiveAsync()
    {
        if (KeePassPath is not { } path || (KeePassPassword.Length == 0 && KeePassKeyFile is null)) return;
        if (path == _main.Database.Path) { ImportMessage = Loc.Instance["Import_SameArchive"]; return; }
        var password = KeePassPassword;
        var keyFile = KeePassKeyFile;
        if (await RunImportAsync(() => KeePassArchive.Read(path,
                new Vault.Core.Kdbx.CompositeKey(password.Length > 0 ? password : null, keyFile is null ? null : File.ReadAllBytes(keyFile))), exportedFile: false))
        {
            KeePassPath = null;
            KeePassPassword = "";
            KeePassKeyFile = null;
        }
    }

    [RelayCommand]
    private void CancelKeePass()
    {
        KeePassPath = null;
        KeePassPassword = "";
        KeePassKeyFile = null;
        ImportMessage = null;
    }

    [RelayCommand]
    private async Task ImportBrowserAsync()
    {
        ImportMessage = null;
        OpVaultPath = null;
        if (await Ui.PickAnyFileAsync(Loc.Instance["Import_PickBrowser"]) is not { } path) return;
        await RunImportAsync(() => BrowserCsv.Read(path, Loc.Instance["Import_BrowserFolder"]));
    }

    /// <summary>
    /// "Importati: 3 account e 1 nota." with what was skipped and the attachments left behind (a server keeps none), each said
    /// in the singular or the plural; first the exported file to delete.
    /// </summary>
    private string ImportDoneText(ImportResult result, bool exportedFile)
    {
        var loc = Loc.Instance;
        var parts = new List<string>();
        if (exportedFile) parts.Add(loc["Import_DeleteExported"]);
        parts.Add(loc.Format("Import_Summary", loc.Count("Import_Accounts", result.Accounts), loc.Count("Import_Notes", result.Notes)));
        if (result.Skipped > 0) parts.Add(loc.Count("Import_Skipped", result.Skipped));
        if (_main.IsServer && result.Attachments > 0) parts.Add(loc.Count("Import_AttachmentsLeft", result.Attachments));
        return string.Join(" ", parts);
    }

    /// <summary>
    /// Reads and imports; true when the import went through. <paramref name="exportedFile"/>: a file exported in clear (1PUX,
    /// CSV), to be deleted now, said first.
    /// </summary>
    private async Task<bool> RunImportAsync(Func<List<ImportedItem>> read, bool exportedFile = true)
    {
        Importing = true;
        ImportMessage = Loc.Instance["Import_Running"];
        try
        {
            // First the file is read: these are the errors of the file chosen.
            List<ImportedItem> items;
            try { items = await Task.Run(read); }
            catch (OnePasswordWrongPasswordException) { ImportMessage = Loc.Instance["Import_WrongPassword"]; return false; }
            catch (Vault.Core.Kdbx.InvalidKeyException) { ImportMessage = Loc.Instance["Unlock_WrongKey"]; return false; }
            catch (NotSupportedException e) { ImportMessage = UnlockViewModel.OpenErrorText(e); return false; }
            catch (System.Security.Cryptography.CryptographicException) { ImportMessage = Loc.Instance["Import_Damaged"]; return false; }
            catch (InvalidDataException e) when (Vault.Core.IO.LimitedReadStream.IsTooLarge(e)) { ImportMessage = Loc.Instance["Import_TooLarge"]; return false; }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Not a file of that program, damaged, a key file that is not one: never a message left running.
                ImportMessage = Loc.Instance["Import_Invalid"];
                return false;
            }

            // Then into the archive shown now (the server's copy may have been read again since the list was made).
            var into = SelectedTarget?.Group is { } g ? _main.Database.FindGroup(g.Uuid) : null;
            if (SelectedTarget?.Group is not null && into is null) { ImportMessage = Loc.Instance["Import_TargetGone"]; return false; }
            // Into a collection of the company: everything in it, without folders (sub-collections would need their own rights).
            if (into is not null) foreach (var i in items) i.Folder.Clear();
            var result = Importer.Apply(_main.Database, items, into, withAttachments: !_main.IsServer);
            _main.Reload();
            await _main.SaveAsync();   // its errors go to the bar of the window, as for any change
            ImportMessage = _main.SaveError ?? ImportDoneText(result, exportedFile);
            return _main.SaveError is null;
        }
        finally
        {
            Importing = false;
        }
    }

    [RelayCommand] private void Close() => _main.CloseSettings();
}

public sealed record ImportTarget(string Name, VaultGroup? Group)
{
    public override string ToString() => Name;
}

public sealed record BrowserLinkRow(string Name, string? Created, IAsyncRelayCommand Unlink);

public enum SettingsSection { General, Security, Account, Import, Browser }

/// <summary>A domain of the company server in Settings, with the button that takes it off.</summary>
public sealed record ServerTenantRow(string Domain, IAsyncRelayCommand Remove);
