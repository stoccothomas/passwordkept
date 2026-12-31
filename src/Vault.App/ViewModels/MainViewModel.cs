// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using System.ComponentModel;
using Avalonia.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Controls;
using Vault.App.Services;
using Vault.Core.Updates;
using Vault.Core.Browser;
using Vault.Core.Model;
using Vault.Core.Server;
using Vault.Core.Security;

namespace Vault.App.ViewModels;

public enum NavKind { All, Favorites, Notes, Group, Security, Trash }

public sealed partial class NavItem(NavKind kind, string label, Geometry icon, VaultGroup? group = null, int depth = 0) : ObservableObject
{
    public MainViewModel? Owner { get; init; }
    public bool IsGroup => Kind == NavKind.Group;
    /// <summary>A company collection whose people this user can change: right-click offers to open them.</summary>
    public Guid? CollectionId { get; init; }
    public bool HasPeople => CollectionId is not null;
    /// <summary>Accounts dragged over this folder can be dropped here: the row lights up.</summary>
    [ObservableProperty] public partial bool DropHover { get; set; }
    public NavKind Kind { get; } = kind;
    public string Label { get; } = label;
    public Geometry Icon { get; } = icon;
    public VaultGroup? Group { get; } = group;
    public Avalonia.Thickness Indent { get; } = new(depth * 16, 0, 0, 0);
    [ObservableProperty] public partial string Count { get; set; } = "";
    [ObservableProperty] public partial string? Badge { get; set; }
    [ObservableProperty] public partial bool Selected { get; set; }
}

/// <summary>The mark of a row in the list: one, the worst.</summary>
public enum RowMark { None, Leaked, BaseLeaked, Reused }

/// <summary>Which accounts the security view shows.</summary>
public enum SecurityFilter { All, Leaked, BaseLeaked, Reused, Duplicates }

public sealed partial class EntryRow(VaultEntry entry, string subtitle, RowMark mark, string? markTip = null) : ObservableObject
{
    public VaultEntry Entry { get; } = entry;
    public string Title { get; } = entry.Title.Length > 0 ? entry.Title : "—";
    public string Subtitle { get; } = subtitle;
    public RowMark Mark { get; } = mark;
    /// <summary>Red: the password itself is in the leaked lists.</summary>
    public bool IsLeaked => Mark == RowMark.Leaked;
    /// <summary>Orange, filled: its simple form (without the added digits or symbols) is leaked.</summary>
    public bool IsBaseLeaked => Mark == RowMark.BaseLeaked;
    /// <summary>Orange outline: the same password is used by other accounts.</summary>
    public bool IsReused => Mark == RowMark.Reused;
    public string? MarkTip { get; } = markTip;
    [ObservableProperty] public partial bool Selected { get; set; }
    /// <summary>Chosen with others, to move or delete them together.</summary>
    [ObservableProperty] public partial bool Checked { get; set; }
    partial void OnCheckedChanged(bool value) => Owner?.CheckedChanged();
    /// <summary>For screen readers, on the check box of the select mode.</summary>
    public string CheckName => Loc.Instance.Format("Bulk_CheckRow", Title);
    public MainViewModel? Owner { get; init; }
    public bool HasUserName => Entry.UserName.Length > 0;
    public bool HasPassword => Entry.Password.Length > 0;
    /// <summary>The kinds that are not accounts or notes show a small sign in front of the title.</summary>
    public ItemKind Kind { get; } = entry.Kind;
    public bool IsCard => Kind == ItemKind.Card;
    public bool IsIdentity => Kind == ItemKind.Identity;
    public bool IsSshKey => Kind == ItemKind.SshKey;
    public bool HasKindIcon => Kind is ItemKind.Card or ItemKind.Identity or ItemKind.SshKey;
}

/// <summary>One choice of the filter by kind over the list: "Tutti", "Account", "Carte"…</summary>
public sealed partial class KindChip(MainViewModel owner, ItemKind? kind, string label) : ObservableObject
{
    public ItemKind? Kind { get; } = kind;
    public string Label { get; } = label;
    [ObservableProperty] public partial bool Selected { get; set; }
    [RelayCommand] private void Choose() => owner.KindFilter = Kind;
}

/// <summary>The open archive: navigation, list, the account shown or being edited, the security check.</summary>
public sealed partial class MainViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;
    private readonly SemaphoreSlim _saving = new(1, 1);
    private Dictionary<string, EntryCheck> _checks = [];

    public VaultDatabase Database { get; private set; }
    public LeakService Leaks => _shell.Leaks;
    internal ShellViewModel Shell => _shell;
    public AppSettings Settings => _shell.Settings;

    public MainViewModel(ShellViewModel shell, VaultDatabase db)
    {
        _shell = shell;
        Database = db;
        Leaks.UseServer(Server?.Account);
        Leaks.PropertyChanged += OnLeaksChanged;
        ApplyTenantDomains();
        ServerOffline = Server?.Account.IsOffline == true;
        if (Server is { } server) server.Converting += OnConverting;
        RunChecks();
        BuildNav();
        SelectNav(Nav[0]);
        // Changes made to the file by another computer (a synced folder) or program are joined in.
        _watch = new Timer(_ => Avalonia.Threading.Dispatcher.UIThread.Post(async () => await CheckDiskAsync()), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        if (IsServer)
            _settingsPoll = new Timer(_ => Avalonia.Threading.Dispatcher.UIThread.Post(async () => await RefreshServerSettingsAsync()), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
        Loc.Instance.LanguageChanged += OnLanguageChanged;
        _shell.PropertyChanged += OnShellChanged;
        _ = UpdateSuffixesAsync();
    }

    /// <summary>
    /// The Public Suffix List (where a site ends, for the duplicates) downloaded again once a week from publicsuffix.org;
    /// when a newer one arrives the checks run again with it.
    /// </summary>
    private async Task UpdateSuffixesAsync()
    {
        if (Environment.GetEnvironmentVariable("VAULT_NO_UPDATE_CHECK") == "1") return;
        if (!await Task.Run(() => PublicSuffix.UpdateAsync(AppSettings.Directory))) return;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (_closed) return;
            RunChecks();
            RefreshList(SelectedRow?.Entry.Uuid);
        });
    }

    private void OnShellChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(ShellViewModel.NewRelease)) return;
        OnPropertyChanged(nameof(HasNewRelease));
        OnPropertyChanged(nameof(NewReleaseText));
    }

    /// <summary>A newer Passwordkept is out: the "Aggiorna" button in the sidebar.</summary>
    /// <summary>The company server says the administrator updates the clients: no notice of new versions here.</summary>
    public bool UpdatesManaged => Server?.Account.ClientUpdateNotices == false;
    public bool HasNewRelease => _shell.NewRelease is not null && !UpdatesManaged;
    public string NewReleaseText => UpdateStatus ?? (_shell.NewRelease is { } r ? Loc.Instance.Format("Update_Available", r.Version.ToString(3)) : "");

    /// <summary>While the update is downloaded and put in place: under the "Aggiorna" button.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NewReleaseText))]
    public partial string? UpdateStatus { get; private set; }

    /// <summary>
    /// "Aggiorna": the program replaces itself where it can (see UpdateFlow), asking first; elsewhere the download page.
    /// </summary>
    [RelayCommand]
    private async Task OpenNewReleaseAsync()
    {
        if (_shell.NewRelease is not { } r || UpdateStatus is not null) return;
        await UpdateFlow.RunAsync(r, new UpdateHost(this), confirm: true, _shell.OpenNewRelease, _shell.RestartUpdated);
    }

    /// <summary>The questions in the dialogs of this page, the progress under the "Aggiorna" button.</summary>
    private sealed class UpdateHost(MainViewModel main) : UpdateFlow.IHost
    {
        public Task<bool> AskAsync(string text, string button) => main.AskAsync(text, button);
        public void Status(string? text) => main.UpdateStatus = text;
    }

    /// <summary>"Scarica dal sito": the download page in the browser, whatever the update setting.</summary>
    [RelayCommand] private void OpenReleasePage() => _shell.OpenNewRelease();

    /// <summary>The texts built here (sidebar, reasons in the list) follow a change of language at once.</summary>
    private void OnLanguageChanged()
    {
        BuildNav();
        RefreshList();
        if (Editing is null && SelectedRow is { } row) SelectRowCore(Rows.FirstOrDefault(r => r.Entry.Uuid == row.Entry.Uuid));
        OnPropertyChanged(string.Empty);
    }

    private readonly Timer _watch;

    /// <summary>The account on a Passwordkept Server, when the archive is one: saving sends the changes there.</summary>
    public ServerVault? Server => Database.Store as ServerVault;
    public bool IsServer => Server is not null;
    private int _serverTicks;

    /// <summary>
    /// While the items get their key of their own after a reading (see ServerVault.ConvertKeylessAsync): a short note, only
    /// when there are more than fit in one batch (otherwise it is over before anyone could read it).
    /// </summary>
    [ObservableProperty] public partial string? ConvertingNotice { get; private set; }

    private void OnConverting(int done, int total) => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        ConvertingNotice = total > ServerVault.ConvertBatch && done < total ? Loc.Instance.Format("Server_Converting", done, total) : null);

    /// <summary>The server cannot be reached: changes stay here and are sent at the next save that works.</summary>
    [ObservableProperty] public partial bool ServerOffline { get; private set; }
    partial void OnServerOfflineChanged(bool value)
    {
        CompanyPanel?.OfflineChanged();
        SettingsPanel?.OfflineChanged();
    }
    /// <summary>Under the account name: unreachable for a moment, or working on the copy of this computer.</summary>
    public string ServerOfflineText => Server?.Account.IsOffline == true ? Loc.Instance["Offline_Working"] : Loc.Instance["Server_Offline"];

    /// <summary>Another archive replaces the one shown (the server's newer copy).</summary>
    private void ReplaceDatabase(VaultDatabase db)
    {
        var selected = SelectedRow?.Entry.Uuid;
        Database = db;
        BuildNav();
        RunChecks();
        if (CurrentNav is null || !Nav.Contains(CurrentNav)) SelectNav(Nav[0]);
        else RefreshList(selected);
        OnPropertyChanged(nameof(Database));
        OnPropertyChanged(nameof(FileName));
        OnPropertyChanged(nameof(FileSubtitle));
        CompanyPanel?.ServerReloaded();
        _ = RefreshCompanyToConfirmAsync();
    }

    /// <summary>Changes that could not reach the server (no network): sent before anything is read again.</summary>
    private bool _pendingPush;

    /// <summary>An item changed on the server without the archive's date telling it: read again at the next check.</summary>
    private bool _readAgain;

    /// <summary>Now, not at the next tick: the Company page opening must show what an administrator just changed.</summary>
    public Task CatchUpWithServerAsync() => Server is { } s ? CheckServerAsync(s, now: true) : Task.CompletedTask;

    /// <summary>"Riprova ora" in the band shown without the server: the same check, at once.</summary>
    [ObservableProperty] public partial bool RetryingServer { get; private set; }
    [RelayCommand]
    private async Task RetryServerAsync()
    {
        if (RetryingServer) return;
        RetryingServer = true;
        try { await CatchUpWithServerAsync(); }
        finally { RetryingServer = false; }
    }

    /// <summary>Every 30 seconds: whether someone changed something on the server.</summary>
    private async Task CheckServerAsync(ServerVault server, bool now = false)
    {
        if (!now && _serverTicks++ % 6 != 0) return;
        await _saving.WaitAsync();
        try
        {
            if (server.Account.IsOffline)
            {
                // Working on the copy of this computer: when the server answers again, what was changed here is sent
                // (for an item changed on both sides the newer change wins) and everything is read again.
                var busyNow = Editing is not null || SettingsPanel is not null || FolderDialogOpen || ConfirmDialogOpen || LinkDialogOpen;
                if (busyNow) return;
                try { await server.SyncAfterOfflineAsync(); }
                catch (ServerSaveException e) when (!e.Refused)
                {
                    // Signed in and joined, but not all sent: shown as it is, sent again at the next tick.
                    ReplaceDatabase(server.Database);
                    OnPropertyChanged(nameof(ServerOfflineText));
                    return;
                }
                catch (ServerSaveException e) { ShowRefused(e); }
                // In trouble, or a proxy in between answering: as without network. Only a refusal of the sign-in locks.
                catch (ServerRefusedException r) when (!UnlockViewModel.IsAuthRefusal(r)) { return; }
                catch (Exception e) when (e is ServerRefusedException or ServerVault.KeysChangedException)
                {
                    // The server refuses the password kept for this (changed elsewhere, account disabled) or hands out other
                    // keys: never tried again with it (a lockout), the archive is locked; the changes stay in the copy.
                    _shell.Lock();
                    return;
                }
                ReplaceDatabase(server.Database);
                ServerOffline = false;
                OnPropertyChanged(nameof(ServerOfflineText));
                _ = AfterServerSignInAsync();
                return;
            }
            // Changes joined after working without the server and not all sent yet count as changes waiting.
            if (_pendingPush || server.OfflinePending)
            {
                // Reading the server now would throw away what was changed here while it was unreachable.
                try
                {
                    await Task.Run(() => Database.Save());
                    _pendingPush = false;
                    SaveError = null;
                }
                catch (ServerSaveException e) when (!e.Refused) { ServerOffline = true; return; }
                catch (ServerSaveException e)
                {
                    _pendingPush = false;
                    ShowRefused(e);
                    // The server answered: it is reachable again.
                    ServerOffline = false;
                    // What is shown goes back to what the server holds.
                    await server.LoadAsync();
                    ReplaceDatabase(server.Database);
                    return;
                }
            }
            // Not under an open panel or dialog: they hold groups and entries of the copy shown now.
            // The Company page holds none (only what it read from the server), so the list behind it stays current.
            var busy = Editing is not null || SettingsPanel is not null || CompanyPanel is { Busy: true } || FolderDialogOpen || ConfirmDialogOpen || LinkDialogOpen;
            if (!busy && (_readAgain || await server.ChangedOnServerAsync()))
            {
                _readAgain = false;
                await server.LoadAsync();
                ReplaceDatabase(server.Database);
            }
            ServerOffline = false;
        }
        catch (HttpRequestException) { ServerOffline = true; }
        catch (TaskCanceledException) { ServerOffline = true; }
        catch (ServerRefusedException e) when (UnlockViewModel.IsAuthRefusal(e))
        {
            // The session ended (password changed elsewhere, account disabled): sign in again. A proxy asking for a
            // password of its own is not that, and is let pass below as any other refusal.
            _shell.Lock();
        }
        catch (ServerVault.KeysChangedException) { _shell.Lock(); } // signing in again says why
        catch (ServerRefusedException) { }
        catch (ObjectDisposedException) { } // locked meanwhile
        finally { _saving.Release(); }
    }

    /// <summary>Joins in the changes made to the file by someone else, unless an edit or a save is under way.</summary>
    public async Task CheckDiskAsync()
    {
        if (Editing is not null || _saving.CurrentCount == 0) return;
        if (Server is { } server) { await CheckServerAsync(server); return; }
        if (!await Task.Run(Database.HasChangedOnDisk)) return;
        await _saving.WaitAsync();
        try
        {
            var changed = await Task.Run(Database.JoinChangesOnDisk);
            SaveError = null;
            if (changed && Editing is null) Reload();
        }
        catch (Vault.Core.Kdbx.InvalidKeyException)
        {
            // The master password was changed elsewhere: saying so, or nothing would be saved again without a word.
            SaveError = Loc.Instance["Main_KeyChangedOnDisk"];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // Being written by the other program: try again at the next tick.
        }
        finally { _saving.Release(); }
    }

    public string FileName => Server?.Account.Email ?? (Database.Path is { } p ? Path.GetFileName(p) : Database.Name);
    /// <summary>On a server, its name under the account (the two did not fit on one line).</summary>
    public string? FileSubtitle => Server?.Account.Api.BaseAddress.Host;
    public bool HasFileSubtitle => FileSubtitle is not null;

    // ------------------------------------------------------------ navigation

    public ObservableCollection<NavItem> Nav { get; } = [];
    [ObservableProperty] public partial NavItem? CurrentNav { get; private set; }

    /// <summary>"3 elementi non si aprono" when the last reading of the server left items out (see ServerVault.UnreadableItems); null otherwise.</summary>
    [ObservableProperty] public partial string? UnreadableText { get; private set; }

    /// <summary>The items of the server that could not be opened, each with why: said, never left out in silence; the list can be copied for support.</summary>
    [RelayCommand]
    private async Task ShowUnreadableAsync()
    {
        if (Server is not { UnreadableItems: { Count: > 0 } list }) return;
        var loc = Loc.Instance;
        var lines = string.Join("\n", list.Select(u => $"{u.Id?.ToString() ?? "?"}: {loc["Unreadable_" + u.Reason]}"));
        if (await AskAsync(loc["Unreadable_Help"] + "\n\n" + lines, loc["Unreadable_Copy"],
                new AskOptions(loc.Count("Unreadable_Title", list.Count), NoButton: loc["Common_Close"])))
            await CopyAsync(string.Join("\n", list.Select(u => $"{u.Id?.ToString() ?? "?"} {u.Reason}")), secret: false);
    }

    private void BuildNav()
    {
        var selected = CurrentNav;
        UnreadableText = Server is { Unreadable: > 0 and var n } ? Loc.Instance.Count("Unreadable_Title", n) : null;
        Nav.Clear();
        Nav.Add(new NavItem(NavKind.All, Loc.Instance["Nav_All"], Icons.Grid) { Owner = this });
        Nav.Add(new NavItem(NavKind.Favorites, Loc.Instance["Nav_Favorites"], Icons.Star) { Owner = this });
        Nav.Add(new NavItem(NavKind.Notes, Loc.Instance["Nav_Notes"], Icons.Note) { Owner = this });
        void AddGroups(VaultGroup parent, int depth)
        {
            foreach (var g in parent.Groups.Where(g => !g.IsRecycleBin).OrderBy(g => g.Name, StringComparer.CurrentCultureIgnoreCase))
            {
                // On a server: the organization, and its reserved collections (only in Passwordkept, post-quantum).
                var icon = Server is { } sv && sv.IsOrganizationGroup(g) ? Icons.Server : Server?.IsReservedGroup(g) == true ? Icons.Lock : Icons.Folder;
                Nav.Add(new NavItem(NavKind.Group, g.Name, icon, g, depth) { Owner = this, CollectionId = Server?.ManagedCollectionOf(g)?.Collection });
                AddGroups(g, depth + 1);
            }
        }
        AddGroups(Database.Root, 0);
        Nav.Add(new NavItem(NavKind.Security, Loc.Instance["Nav_Security"], Icons.Shield) { Owner = this });
        if (Database.RecycleBin is { } bin && bin.AllEntries.Any()) Nav.Add(new NavItem(NavKind.Trash, Loc.Instance["Nav_Trash"], Icons.Trash, bin) { Owner = this });
        UpdateCounts();
        var again = selected is null ? null : Nav.FirstOrDefault(n => n.Kind == selected.Kind && n.Group?.Uuid == selected.Group?.Uuid);
        if (again is not null) { again.Selected = true; CurrentNav = again; }
    }

    private void UpdateCounts()
    {
        var all = Database.Entries().ToList();
        foreach (var n in Nav)
        {
            n.Count = n.Kind switch
            {
                NavKind.All => all.Count.ToString(),
                NavKind.Favorites => all.Count(e => e.IsFavorite).ToString(),
                NavKind.Notes => all.Count(e => e.IsNote).ToString(),
                NavKind.Group => n.Group!.AllEntries.Count().ToString(),
                NavKind.Trash => n.Group!.AllEntries.Count().ToString(),
                _ => "",
            };
            if (n.Kind == NavKind.Security) n.Badge = _checks.Count > 0 ? _checks.Count.ToString() : null;
        }
    }

    [RelayCommand]
    private void SelectNav(NavItem item)
    {
        if (!LeavePanels(() => SelectNav(item))) return;
        if (!ConfirmLeaveEdit()) return;
        foreach (var n in Nav) n.Selected = n == item;
        CurrentNav = item;
        RefreshList();
    }

    public bool IsSecurityView => CurrentNav?.Kind == NavKind.Security;
    /// <summary>The note on the leaked-password database, only in the security view and only when something is missing.</summary>
    public bool ShowLeakHint => IsSecurityView && LeakHint is not null;
    partial void OnCurrentNavChanged(NavItem? value) { if (IsSecurityView) _ = RefreshServerSettingsAsync(); OnPropertyChanged(nameof(IsSecurityView)); OnPropertyChanged(nameof(ShowLeakHint)); OnPropertyChanged(nameof(ShowMergeAll)); }

    // ------------------------------------------------------------ list

    [ObservableProperty] public partial string Search { get; set; } = "";
    partial void OnSearchChanged(string value) { RefreshList(); OnPropertyChanged(nameof(HasSearch)); }
    public bool HasSearch => Search.Length > 0;
    /// <summary>The × in the search field: everything typed goes in one click.</summary>
    [RelayCommand] private void ClearSearch() => Search = "";

    /// <summary>Set when the editor opens from a click on the name: the name field gets the focus, all selected.</summary>
    public bool FocusNameOnEdit { get; set; }
    public void EditName(VaultEntry entry) { FocusNameOnEdit = true; Edit(entry); }

    /// <summary>The list, replaced as a whole at each refresh: one change for the view instead of one per row.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ListIsEmpty))]
    public partial IReadOnlyList<EntryRow> Rows { get; private set; } = [];
    [ObservableProperty] public partial EntryRow? SelectedRow { get; private set; }
    public bool ListIsEmpty => Rows.Count == 0;

    private IEnumerable<VaultEntry> Scope() => CurrentNav?.Kind switch
    {
        NavKind.Favorites => Database.Entries().Where(e => e.IsFavorite),
        NavKind.Notes => Database.Entries().Where(e => e.IsNote),
        NavKind.Group or NavKind.Trash => CurrentNav.Group!.AllEntries,
        NavKind.Security when Filter == SecurityFilter.Duplicates => _duplicates.SelectMany(g => g),
        NavKind.Security => _checks.Values.Where(c => Filter switch
        {
            SecurityFilter.Leaked => c.Issues.HasFlag(PasswordIssue.Leaked),
            SecurityFilter.BaseLeaked => c.Issues.HasFlag(PasswordIssue.SimpleFormLeaked),
            SecurityFilter.Reused => c.Issues.HasFlag(PasswordIssue.Reused),
            _ => true,
        }).Select(c => c.Entry),
        _ => Database.Entries(),
    };

    /// <summary>Only one kind of item in the list: accounts, notes, cards, identities or SSH keys. Null: all.</summary>
    [ObservableProperty] public partial ItemKind? KindFilter { get; set; }
    partial void OnKindFilterChanged(ItemKind? value) { RefreshList(); OnPropertyChanged(nameof(SelectedKindChip)); }

    /// <summary>The filter by kind, with only the kinds the current section holds; hidden when there is only one.</summary>
    /// <summary>Changed in place, never replaced: the list box keeps the choice it shows.</summary>
    public ObservableCollection<KindChip> KindChips { get; } = [];
    public bool ShowKindChips => KindChips.Count > 2;

    /// <summary>The choice shown in the small list over the rows; choosing one filters.</summary>
    public KindChip? SelectedKindChip
    {
        get => KindChips.FirstOrDefault(c => c.Kind == KindFilter);
        set { if (value is not null && value.Kind != KindFilter) KindFilter = value.Kind; }
    }


    private static readonly ItemKind[] KindOrder = [ItemKind.Login, ItemKind.Note, ItemKind.Card, ItemKind.Identity, ItemKind.SshKey];

    private void RefreshKindChips(IReadOnlyCollection<ItemKind> present)
    {
        if (KindFilter is { } f && !present.Contains(f)) { KindFilter = null; return; } // refreshes again
        var want = new List<(ItemKind? Kind, string Label)> { (null, Loc.Instance["Kind_All"]) };
        if (present.Count > 1) want.AddRange(KindOrder.Where(present.Contains).Select(k => ((ItemKind?)k, Loc.Instance["Kind_" + k])));
        if (KindChips.Count == 0 || KindChips[0].Label != want[0].Label)
        {
            // First time, or another language: built again, and the choice shown again.
            KindChips.Clear();
            foreach (var (k, l) in want) KindChips.Add(new KindChip(this, k, l));
            Avalonia.Threading.Dispatcher.UIThread.Post(() => OnPropertyChanged(nameof(SelectedKindChip)));
        }
        else
        {
            for (var i = KindChips.Count - 1; i >= 1; i--)
                if (!want.Any(w => w.Kind == KindChips[i].Kind)) KindChips.RemoveAt(i);
            for (var i = 1; i < want.Count; i++)
                if (i >= KindChips.Count || KindChips[i].Kind != want[i].Kind) KindChips.Insert(i, new KindChip(this, want[i].Kind, want[i].Label));
        }
        foreach (var c in KindChips) c.Selected = c.Kind == KindFilter;
        OnPropertyChanged(nameof(ShowKindChips));
        OnPropertyChanged(nameof(SelectedKindChip));
    }

    private void RefreshList(string? select = null)
    {
        select ??= SelectedRow?.Entry.Uuid;
        var rows = new List<EntryRow>();
        var words = Search.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var scope = Scope().ToList();
        var present = scope.Select(e => e.Kind).ToHashSet();
        if (KindFilter is { } kf && !present.Contains(kf)) { KindFilter = null; return; }
        RefreshKindChips(present);
        var entries = scope.Where(e => (KindFilter is not { } k || e.Kind == k) && words.All(w => Matches(e, w)));
        if (CurrentNav?.Kind != NavKind.Security) entries = entries.OrderBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase);
        var duplicatesView = CurrentNav?.Kind == NavKind.Security && Filter == SecurityFilter.Duplicates;
        foreach (var e in entries)
        {
            _checks.TryGetValue(e.Uuid, out var check);
            var subtitle = duplicatesView ? DuplicateText(e) ?? ""
                : CurrentNav?.Kind == NavKind.Security && check is not null ? IssueText(check)
                : KindSubtitle(e);
            var mark = MarkOf(check);
            rows.Add(new EntryRow(e, subtitle, mark, mark == RowMark.None ? null : IssueText(check!)) { Owner = this });
        }
        Rows = rows;
        var row = Rows.FirstOrDefault(r => r.Entry.Uuid == select) ?? (Editing is null ? Rows.FirstOrDefault() : null);
        SelectRowCore(row);
    }

    /// <summary>What a note shows under its title in the list: its first line with text.</summary>

    private static bool Matches(VaultEntry e, string word) =>
        e.Title.Contains(word, StringComparison.CurrentCultureIgnoreCase) || e.UserName.Contains(word, StringComparison.CurrentCultureIgnoreCase) ||
        e.Url.Contains(word, StringComparison.CurrentCultureIgnoreCase) || e.Notes.Contains(word, StringComparison.CurrentCultureIgnoreCase) ||
        e.Tags.Any(t => t.Contains(word, StringComparison.CurrentCultureIgnoreCase)) ||
        // The parts of a card, an identity or a key that are not secret: holder, brand, name, e-mail, city, public key…
        e.CustomFields.Any(f => ItemParts.IsPart(f.Name) && !ItemParts.IsSecret(f.Name) && f.Value.Contains(word, StringComparison.CurrentCultureIgnoreCase));

    /// <summary>What a row shows under the title: the user name, or what tells a card, an identity or a key apart.</summary>
    private static string KindSubtitle(VaultEntry e)
    {
        switch (e.Kind)
        {
            case ItemKind.Note:
                return Loc.Instance.Format("List_NoteModified", e.Modified.ToLocalTime().ToString("d", Loc.Instance.Culture)); // never the text: it may be a secret
            case ItemKind.Card:
                return ItemParts.CardSummary(e.Part(ItemKind.Card, "brand"), e.Part(ItemKind.Card, "number")) is { Length: > 0 } card ? card : e.Part(ItemKind.Card, "cardholderName");
            case ItemKind.Identity:
                var name = string.Join(" ", new[] { "firstName", "lastName" }.Select(k => e.Part(ItemKind.Identity, k)).Where(x => x.Length > 0));
                return name.Length > 0 ? name : e.Part(ItemKind.Identity, "email");
            case ItemKind.SshKey:
                var fp = e.Part(ItemKind.SshKey, "keyFingerprint");
                if (fp.Length == 0) fp = SshKeys.FingerprintOfLine(e.Part(ItemKind.SshKey, "publicKey")) ?? "";
                return SshKeys.ShortFingerprint(fp);
            default:
                return e.UserName;
        }
    }

    [RelayCommand]
    private void SelectRow(EntryRow row)
    {
        var (toggle, range) = (ClickToggle, ClickRange);
        ClickToggle = ClickRange = false;
        if (SelectMode || toggle) { ToggleChecked(row); return; }
        if (range) { CheckRange(row); return; }
        if (!LeavePanels(() => SelectRow(row))) return;
        if (!ConfirmLeaveEdit()) return;
        ClearChecks();
        SelectRowCore(row);
        _anchor = row;
    }

    // ------------------------------------------------------------ several rows at once

    /// <summary>Set by the view from the click being made: Ctrl/Cmd adds or removes a row, Shift takes a range.</summary>
    public bool ClickToggle { get; set; }
    public bool ClickRange { get; set; }
    private EntryRow? _anchor;

    /// <summary>"Seleziona": check boxes on the rows, for who uses only the mouse or touch.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowBulkBar))]
    public partial bool SelectMode { get; set; }

    public IReadOnlyList<EntryRow> CheckedRows => Rows.Where(r => r.Checked).ToList();
    public int CheckedCount => Rows.Count(r => r.Checked);
    public bool ShowBulkBar => CheckedCount >= 2 || (SelectMode && CheckedCount >= 1) || BulkBusy || BulkMessage is not null;
    /// <summary>The bar with the actions: only while items are chosen; the summary after a move or delete is a short note of its own.</summary>
    public bool ShowBulkActions => CheckedCount >= 2 || (SelectMode && CheckedCount >= 1) || BulkBusy;
    public bool ShowBulkNote => !ShowBulkActions && BulkMessage is not null;
    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName == nameof(ShowBulkBar))
        {
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(ShowBulkActions)));
            base.OnPropertyChanged(new System.ComponentModel.PropertyChangedEventArgs(nameof(ShowBulkNote)));
        }
    }
    public string BulkText => Loc.Instance.Format(CheckedCount == 1 ? "Bulk_SelectedOne" : "Bulk_Selected", CheckedCount);
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ShowBulkBar))] public partial bool BulkBusy { get; private set; }
    [ObservableProperty] public partial string? BulkProgress { get; private set; }
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(ShowBulkBar))] public partial string? BulkMessage { get; private set; }

    internal void CheckedChanged()
    {
        OnPropertyChanged(nameof(CheckedCount));
        OnPropertyChanged(nameof(BulkText));
        OnPropertyChanged(nameof(ShowBulkBar));
        MoveCheckedCommand.NotifyCanExecuteChanged();
        DeleteCheckedCommand.NotifyCanExecuteChanged();
    }

    private void ToggleChecked(EntryRow row)
    {
        // The row shown so far is the first of the selection, as in a file manager.
        if (!SelectMode && CheckedCount == 0 && SelectedRow is { } shown && shown != row) shown.Checked = true;
        row.Checked = !row.Checked;
        _anchor = row;
        BulkMessage = null;
    }

    private void CheckRange(EntryRow row)
    {
        var from = Rows.ToList().IndexOf(_anchor ?? SelectedRow ?? row);
        var to = Rows.ToList().IndexOf(row);
        if (from < 0) from = to;
        foreach (var r in Rows.Skip(Math.Min(from, to)).Take(Math.Abs(to - from) + 1)) r.Checked = true;
        BulkMessage = null;
    }

    [RelayCommand]
    private void ToggleSelectMode()
    {
        SelectMode = !SelectMode;
        if (!SelectMode) ClearChecks();
    }

    /// <summary>Ctrl/Cmd+A on the list: every row shown.</summary>
    [RelayCommand]
    private void CheckAll()
    {
        foreach (var r in Rows) r.Checked = true;
        BulkMessage = null;
    }

    [RelayCommand]
    private void ClearChecks()
    {
        foreach (var r in Rows.Where(r => r.Checked)) r.Checked = false;
        BulkMessage = null;
    }

    [RelayCommand]
    private void CloseBulk()
    {
        ClearChecks();
        SelectMode = false;
        BulkMessage = null;
    }

    private bool CanBulk() => CheckedCount > 0 && !BulkBusy && Editing is null;

    /// <summary>The places the chosen items can go: personal, folders, the collections this user may write to.</summary>
    internal IReadOnlyList<(VaultGroup Group, string Label)> BulkPlaces() =>
        AllGroups().Where(g => Server is not { } sv || (sv.CanAddTo(g) && !sv.IsOrganizationGroup(g)))
            .Select(g => (g, g.IsRoot ? Loc.Instance[IsServer ? "Bulk_Personal" : "Edit_NoFolder"] : PlacePath(g))).ToList();

    private static string PlacePath(VaultGroup g)
    {
        var names = new List<string>();
        for (var x = g; x is not null && !x.IsRoot; x = x.Parent) names.Insert(0, x.Name);
        return string.Join(" › ", names);
    }

    /// <summary>"Sposta in…": the same places as the editor, then every chosen item there; what cannot go stays, with why.</summary>
    [RelayCommand(CanExecute = nameof(CanBulk))]
    private async Task MoveCheckedAsync()
    {
        var chosen = CheckedRows.Select(r => r.Entry).ToList();
        var places = BulkPlaces();
        var pick = await AskChoiceAsync(Loc.Instance.Count("Bulk_MoveWhere", chosen.Count), places.Select(p => p.Label).ToList(), Loc.Instance["Bulk_Move"]);
        if (pick is not { } i) return;
        await MoveEntriesAsync(chosen, places[i].Group);
    }

    // ------------------------------------------------------------ drag and drop

    /// <summary>What a drag from this row carries: the chosen rows when it is one of them, otherwise only itself.</summary>
    public IReadOnlyList<VaultEntry> DragEntries(EntryRow row) =>
        SelectMode && row.Checked ? CheckedRows.Select(r => r.Entry).ToList() : [row.Entry];

    /// <summary>A folder or collection takes the dragged accounts when they can go there and one at least is elsewhere.</summary>
    public bool CanDropOn(NavItem item, IReadOnlyList<VaultEntry> entries) =>
        item is { Kind: NavKind.Group, Group: { } g } && !BulkBusy && Editing is null && entries.Count > 0
        && entries.Any(e => e.Group.Uuid != g.Uuid)
        && (Server is not { } sv || (sv.CanAddTo(g) && !sv.IsOrganizationGroup(g)));

    /// <summary>Accounts dropped on a folder in the sidebar: moved there like "Sposta in…", with the same summary.</summary>
    public async Task DropOnAsync(NavItem item, IReadOnlyList<VaultEntry> entries)
    {
        if (!CanDropOn(item, entries)) return;
        await MoveEntriesAsync(entries, item.Group!);
        RefreshList();
    }

    /// <summary>
    /// Items leaving their key (personal into the organization, out of the reserved key): the ones to look at (see
    /// ServerVault.LeavingToCheck) read whole, then the person is asked when one of them needs it (see LeavingItem.NeedsLook):
    /// everything that leaves with the ones whose content could not be checked, and every secret also found in an item that
    /// stays, by name. False when the person did not confirm, or they could not be read (said through
    /// <paramref name="problem"/>, by default in <see cref="BulkMessage"/>): what was shown is forgotten, nothing moves.
    /// </summary>
    internal async Task<bool> ConfirmLeavingAsync(IReadOnlyList<VaultEntry> chosen, VaultGroup target, string button, Action<string>? problem = null)
    {
        if (Server is not { } sv || sv.LeavingToCheck(chosen, target) is not { Count: > 0 } toCheck) return true;
        problem ??= text => BulkMessage = text;
        IReadOnlyList<LeavingItem> details;
        BulkBusy = true;
        BulkMessage = null;
        try
        {
            var fetching = new Progress<(int Done, int Total)>(p => BulkProgress = Loc.Instance.Format("Leaving_Fetching", p.Done, p.Total));
            details = await sv.PrepareLeavingAsync(toCheck, fetching);
        }
        catch (TooManyOpensException) { problem(Loc.Instance["Leaving_TooMany"]); return false; }
        catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException)
        {
            problem(Loc.Instance.Format("Server_SaveFailed", e.Message));
            return false;
        }
        catch (ObjectDisposedException) { return false; } // locked meanwhile
        finally { BulkBusy = false; BulkProgress = null; }
        if (LeavingQuestion.Text(details, move: true) is not { } text) return true;
        if (await AskAsync(text, button, new AskOptions(Danger: true))) return true;
        sv.ForgetShownLeaving(toCheck.Select(k => k.Id));
        return false;
    }

    internal async Task MoveEntriesAsync(IReadOnlyList<VaultEntry> chosen, VaultGroup target)
    {
        if (!await ConfirmLeavingAsync(chosen, target, Loc.Instance["Bulk_Move"])) return;
        BulkBusy = true;
        BulkMessage = null;
        BulkProgress = Loc.Instance.Format("Bulk_Moving", 0, chosen.Count);
        try
        {
            IReadOnlyList<MoveRefusal> refused;
            if (Server is { } server)
            {
                var progress = new Progress<(int Done, int Total)>(p => BulkProgress = Loc.Instance.Format("Bulk_Moving", p.Done, p.Total));
                var outcome = await server.MoveAsync(chosen, target, progress);
                refused = outcome.NotMoved;
            }
            else
            {
                foreach (var e in chosen.Where(e => e.Group.Uuid != target.Uuid)) e.MoveTo(target);
                refused = chosen.Where(e => e.Group.Uuid != target.Uuid).Select(e => new MoveRefusal(e, MoveSkip.NotAllowed, null)).ToList();
            }
            var movedCount = chosen.Count - refused.Count;
            var notMoved = refused.Where(r => r.Reason != MoveSkip.AlreadyThere).ToList();
            BulkMessage = notMoved.Count == 0
                ? Loc.Instance.Count("Bulk_Moved", movedCount)
                : Loc.Instance.Format("Bulk_MovedSome", Loc.Instance.Count("Bulk_Moved", movedCount), Loc.Instance.Count("Bulk_NotMoved", notMoved.Count),
                    string.Join("; ", notMoved.GroupBy(r => r.Reason).Select(g => $"{ReasonText(g.Key)}: {string.Join(", ", g.Select(r => r.Entry.Title))}")));
            foreach (var r in Rows) r.Checked = false;
            SelectMode = false; // done: back to the normal list, only the summary stays
            await CommitAsync(SelectedRow?.Entry);
        }
        catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException)
        {
            BulkMessage = Loc.Instance.Format("Server_SaveFailed", e.Message);
        }
        catch (ObjectDisposedException) { } // locked meanwhile
        finally { BulkBusy = false; BulkProgress = null; CheckedChanged(); }
    }

    private static string ReasonText(MoveSkip reason) => Loc.Instance[reason switch
    {
        MoveSkip.ReadOnly => "Bulk_WhyReadOnly",
        MoveSkip.StaysInOrganization => "Bulk_WhyOrganization",
        MoveSkip.NotAllowed => "Bulk_WhyNotAllowed",
        MoveSkip.Offline => "Bulk_WhyOffline",
        _ => "Bulk_WhyRefused",
    }];

    /// <summary>"Elimina": the chosen items go to the recycle bin; those this user cannot change stay.</summary>
    [RelayCommand(CanExecute = nameof(CanBulk))]
    private async Task DeleteCheckedAsync()
    {
        var chosen = CheckedRows.Select(r => r.Entry).ToList();
        var allowed = chosen.Where(e => Server?.Rights(e) is not { CanEdit: false }).ToList();
        if (!await AskAsync(Loc.Instance.Count("Bulk_ConfirmDelete", allowed.Count), Loc.Instance["Bulk_Delete"], new AskOptions(Loc.Instance["Dialog_TitleDeleteChosen"], Danger: true))) return;
        foreach (var e in allowed) e.Delete();
        var kept = chosen.Count - allowed.Count;
        BulkMessage = Loc.Instance.Count("Bulk_Deleted", allowed.Count) + (kept == 0 ? "" : " " + Loc.Instance.Count("Bulk_Kept", kept));
        foreach (var r in Rows) r.Checked = false;
        SelectMode = false;
        await CommitAsync(null);
        LeaveVanishedNav();
        CheckedChanged();
    }

    private void SelectRowCore(EntryRow? row)
    {
        if (SelectedRow is { } old && old != row) old.Selected = false;
        if (row is not null) row.Selected = true;
        SelectedRow = row;
        Detail = row is null ? null : new EntryDetailViewModel(this, row.Entry, _checks.GetValueOrDefault(row.Entry.Uuid));
        if (row is not null && Server is { } server && server.Rights(row.Entry) is { NeedsFetch: true }) _ = FetchAsync(server, row);
    }

    /// <summary>An item of a reserved collection: its secrets come from the server when it is opened (logged there).</summary>
    private async Task FetchAsync(ServerVault server, EntryRow row)
    {
        try
        {
            await server.EnsureFullAsync(row.Entry);
            FetchError = null;
            if (SelectedRow == row && Editing is null) Detail = new EntryDetailViewModel(this, row.Entry, _checks.GetValueOrDefault(row.Entry.Uuid));
        }
        // Changed on the server meanwhile: the archive is read again, where the keys are checked as a whole.
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException)
        {
            FetchError = NeedsNewerClient(e.Message) ? Loc.Instance["Server_NeedsNewerClient"] : Loc.Instance.Format("Server_FetchFailed", e.Message);
            // Changed on the server meanwhile: the archive is read again, where the keys are checked as a whole.
            if (e is ServerRefusedException { Status: System.Net.HttpStatusCode.Conflict })
            {
                _readAgain = true;
                _ = CatchUpWithServerAsync();
            }
        }
        catch (ObjectDisposedException) { } // locked meanwhile
    }

    [ObservableProperty] public partial string? FetchError { get; private set; }

    /// <summary>A short notice at the bottom of the window (the same place as a server that could not be read).</summary>
    public void ShowNotice(string text) => FetchError = text;

    // ------------------------------------------------------------ detail and editing

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetail))]
    public partial EntryDetailViewModel? Detail { get; private set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetail), nameof(IsEditing))]
    public partial EntryEditViewModel? Editing { get; private set; }

    public bool HasDetail => Detail is not null && Editing is null;
    public bool IsEditing => Editing is not null;

    /// <summary>Leaving an edit with changes: the changes are kept only through Save, so leaving just closes the editor.</summary>
    /// <summary>
    /// Choosing an item, a section of the list or "Nuovo" leaves Settings and the company page, as switching views.
    /// The company page asks first when something typed there would be lost, and waits while it is working.
    /// False when the action must not go on now (it is done again after the answer, if the answer is yes).
    /// </summary>
    private bool LeavePanels(Action again)
    {
        SettingsPanel = null;
        if (CompanyPanel is not { } company) return true;
        if (company.Busy) return false;
        if (!company.HasUnsavedInput) { CompanyPanel = null; return true; }
        _ = LeaveCompanyAsync(company, again);
        return false;
    }

    private async Task LeaveCompanyAsync(CompanyViewModel company, Action again)
    {
        if (!await AskAsync(Loc.Instance["Company_LeaveUnsaved"], Loc.Instance["Company_Leave"])) return;
        if (CompanyPanel == company) CompanyPanel = null;
        again();
    }

    private bool ConfirmLeaveEdit()
    {
        Editing = null;
        return true;
    }

    /// <summary>Ctrl+N: a note in the notes view, an account elsewhere.</summary>
    [RelayCommand]
    private void NewEntry() => StartNew(CurrentNav?.Kind == NavKind.Notes ? ItemKind.Note : KindFilter is { } k ? k : ItemKind.Login);

    [RelayCommand] private void NewAccount() => StartNew(ItemKind.Login);
    [RelayCommand] private void NewNote() => StartNew(ItemKind.Note);
    [RelayCommand] private void NewCard() => StartNew(ItemKind.Card);
    [RelayCommand] private void NewIdentity() => StartNew(ItemKind.Identity);
    [RelayCommand] private void NewSshKey() => StartNew(ItemKind.SshKey);

    private void StartNew(ItemKind kind)
    {
        if (!LeavePanels(() => StartNew(kind))) return;
        var group = CurrentNav?.Kind == NavKind.Group ? CurrentNav.Group! : Database.Root;
        // A read-only collection, or the organization itself: the new account is personal.
        if (Server is { } server && !server.CanAddTo(group)) group = Database.Root;
        Editing = new EntryEditViewModel(this, null, group, kind);
    }

    public void Edit(VaultEntry entry)
    {
        if (Server?.Rights(entry) is { CanEdit: false } or { NeedsFetch: true } or { CanViewPassword: false }) return;
        Editing = new EntryEditViewModel(this, entry, entry.Group);
    }

    public void CancelEdit() => Editing = null;

    /// <summary>After a change: save, rebuild the navigation and the list, check again.</summary>
    public async Task CommitAsync(VaultEntry? select, bool closeEditor = true)
    {
        if (closeEditor) Editing = null;
        BuildNav();
        RunChecks();
        RefreshList(select?.Uuid);
        await SaveAsync();
    }

    [ObservableProperty] public partial string? SaveError { get; private set; }

    /// <summary>The message is about something done already (a refused change): nothing to retry, only to read.</summary>
    [ObservableProperty] public partial bool SaveErrorFinal { get; private set; }

    partial void OnSaveErrorChanged(string? value) { if (value is null) SaveErrorFinal = false; }

    /// <summary>The server works only with a newer Passwordkept (it answers 426, see ServerApi): said as such, never as a network problem.</summary>
    internal static bool NeedsNewerClient(string message) => message.Contains("needs Passwordkept 0.4 or later", StringComparison.Ordinal);

    private void ShowRefused(ServerSaveException e)
    {
        SaveError = e.Conflicts.Count > 0
            ? Loc.Instance.Format("Server_Conflict", string.Join(", ", e.Conflicts.Select(t => $"\"{t}\"")))
            : Loc.Instance.Format("Server_Refused", e.Message);
        SaveErrorFinal = true;
    }

    [RelayCommand] private void DismissSaveError() => SaveError = null;

    /// <summary>Every change is saved at once, off the interface thread, one save at a time.</summary>
    public async Task SaveAsync()
    {
        await _saving.WaitAsync();
        try
        {
            await Task.Run(() => Database.Save());
            SaveError = null;
            ServerOffline = Server?.Account.IsOffline == true; // saved on the copy of this computer: still without the server
            _pendingPush = false;
            if (Database.MergedOnLastSave && Editing is null) Reload();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            SaveError = Loc.Instance.Format("Main_SaveFailed", e.Message);
        }
        catch (Exception e) when (e is ServerSaveException or ServerRefusedException && NeedsNewerClient(e.Message))
        {
            SaveError = Loc.Instance["Server_NeedsNewerClient"];
            SaveErrorFinal = true;
        }
        catch (ServerSaveException e)
        {
            if (e.Refused) ShowRefused(e);
            else SaveError = Loc.Instance.Format("Server_SaveFailed", e.Message);
            ServerOffline = !e.Refused;
            _pendingPush = !e.Refused;
            // Refused: what is shown goes back to what the server holds.
            if (e.Refused && Server is { } server)
            {
                try { await server.LoadAsync(); ReplaceDatabase(server.Database); }
                catch (Exception again) when (again is HttpRequestException or ServerRefusedException or TaskCanceledException) { }
            }
        }
        catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException)
        {
            SaveError = Loc.Instance.Format("Server_SaveFailed", e.Message);
            ServerOffline = true;
            _pendingPush = true;
        }
        catch (Vault.Core.Kdbx.InvalidKeyException)
        {
            // Another computer changed the master password of the file: this copy can no longer join its changes.
            SaveError = Loc.Instance["Main_KeyChangedOnDisk"];
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Never a silent failure: the change is still here, the bar says it is not saved.
            SaveError = Loc.Instance.Format("Main_SaveFailed", e.Message);
            Services.ErrorLog.Write(e);
        }
        finally { _saving.Release(); }
    }

    [RelayCommand] private Task RetrySaveAsync() => SaveAsync();

    // ------------------------------------------------------------ security

    private void OnLeaksChanged(object? sender, PropertyChangedEventArgs e)
    {
        if ((e.PropertyName == nameof(LeakService.State) && Leaks.State == LeakState.Ready && !Leaks.ManagedByServer)
            || e.PropertyName == nameof(LeakService.Checker))
        {
            RunChecks();
            RefreshList();
        }
        if (e.PropertyName is nameof(LeakService.State) or nameof(LeakService.Checker))
        {
            OnPropertyChanged(nameof(LeakHint)); OnPropertyChanged(nameof(LeaksDownloading)); OnPropertyChanged(nameof(ShowLeakHint));
            OnPropertyChanged(nameof(ShowLeakButtons));
        }
    }

    private Timer? _settingsPoll;
    private DateTime _settingsReadAt;

    /// <summary>
    /// The options the administrator sets in the console (leaked-password database, notices of new versions),
    /// read again every few minutes and on opening the security view: a change shows without signing in again.
    /// </summary>
    private async Task RefreshServerSettingsAsync()
    {
        if (Server is not { } server || DateTime.UtcNow - _settingsReadAt < TimeSpan.FromSeconds(20)) return;
        _settingsReadAt = DateTime.UtcNow;
        var acc = server.Account;
        var (leak, date, notices, tenants) = (acc.LeakDatabase, acc.LeakDatabaseDate, acc.ClientUpdateNotices, acc.TenantDomains);
        try { await acc.ReadSettingsAsync(); }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or ObjectDisposedException) { return; }
        if (Server != server) return;
        if (acc.LeakDatabase != leak || acc.LeakDatabaseDate != date) Leaks.UseServer(acc);
        if (acc.ClientUpdateNotices != notices)
        {
            OnPropertyChanged(nameof(UpdatesManaged));
            OnPropertyChanged(nameof(HasNewRelease));
            _shell.Settings.NoteUpdatesManaged(acc.Api.BaseAddress.ToString(), acc.Email, !acc.ClientUpdateNotices);
        }
        if (!acc.TenantDomains.SequenceEqual(tenants))
        {
            ApplyTenantDomains();
            RunChecks();
            RefreshList(SelectedRow?.Entry.Uuid);
        }
    }
    private bool _prefetching;

    /// <summary>
    /// With the server's database: the ranges the passwords need, fetched in a few requests, then the check again.
    /// Still being prepared on the server: asked again every few minutes, meanwhile only weak and reused.
    /// </summary>
    private void FollowServerLeaks()
    {
        if (!Leaks.ManagedByServer || Server is not { } server) return;
        if (!Leaks.ServerReady) return; // still being prepared: the settings poll notices when it is ready
        if (_prefetching || Leaks.ServerChecker is not { } checker) return;
        var passwords = Database.Entries().Select(e => e.Password).Where(p => p.Length > 0).Distinct().ToList();
        if (checker.Has(passwords)) return;
        _prefetching = true;
        _ = Task.Run(async () =>
        {
            var ok = await checker.PrefetchAsync(passwords);
            Avalonia.Threading.Dispatcher.UIThread.Post(() =>
            {
                _prefetching = false;
                if (ok) { RunChecks(); RefreshList(); }
                else OnPropertyChanged(nameof(LeakHint));
            });
        });
    }

    private void RunChecks()
    {
        // On a server only the items this user may change and see are merged.
        _duplicates = Duplicates.Find(Database.Entries().Where(e => Server?.Rights(e) is null or { CanEdit: true, CanViewPassword: true, NeedsFetch: false }),
            Server is { } sv ? sv.ScopeOf : null);
        _duplicateOf = _duplicates.SelectMany(g => g.Select(e => (e.Uuid, g))).ToDictionary(x => x.Uuid, x => x.g);
        _checks = SecurityCheck.Run(Database.Entries(), Leaks.Checker).ToDictionary(c => c.Entry.Uuid);
        FollowServerLeaks();
        // Two copies of the same account are a duplicate, not a password used twice: they are not counted as reused.
        foreach (var c in _checks.Values.Where(c => c.Issues.HasFlag(PasswordIssue.Reused)).ToList())
        {
            var group = _duplicateOf.GetValueOrDefault(c.Entry.Uuid);
            var elsewhere = _checks.Values.Any(o => o != c && o.Issues.HasFlag(PasswordIssue.Reused) && o.Entry.Password == c.Entry.Password
                && (group is null || !group.Any(g => g.Uuid == o.Entry.Uuid)));
            if (elsewhere) continue;
            var issues = c.Issues & ~PasswordIssue.Reused;
            if (issues == PasswordIssue.None) _checks.Remove(c.Entry.Uuid);
            else _checks[c.Entry.Uuid] = c with { Issues = issues };
        }
        // For each account whose password is used elsewhere: the other accounts with the same password.
        _sharedWith = _checks.Values.Where(c => c.Issues.HasFlag(PasswordIssue.Reused))
            .GroupBy(c => c.Entry.Password, StringComparer.Ordinal)
            .SelectMany(g => g.Select(c => (c.Entry.Uuid, Others: g.Where(o => o != c && !SameAccount(o.Entry, c.Entry)).Select(o => o.Entry).ToList())))
            .ToDictionary(x => x.Uuid, x => x.Others);
        UpdateCounts();
        OnPropertyChanged(nameof(LeakedCount));
        OnPropertyChanged(nameof(BaseLeakedCount));
        OnPropertyChanged(nameof(ReusedCount));
        OnPropertyChanged(nameof(AllIssuesCount));
        OnPropertyChanged(nameof(DuplicatesCount));
        OnPropertyChanged(nameof(HasDuplicates));
        OnPropertyChanged(nameof(ShowMergeAll));
    }

    // ------------------------------------------------------------ duplicates

    private List<List<VaultEntry>> _duplicates = [];
    private Dictionary<string, List<VaultEntry>> _duplicateOf = [];

    /// <summary>The other copies of this account (same site, user name and password), or none.</summary>
    public IReadOnlyList<VaultEntry> DuplicatesOf(VaultEntry e) =>
        _duplicateOf.GetValueOrDefault(e.Uuid)?.Where(o => o.Uuid != e.Uuid).ToList() ?? [];

    /// <summary>"Doppione di: Amazon (Importati da Edge)".</summary>
    public string? DuplicateText(VaultEntry e)
    {
        var others = DuplicatesOf(e);
        if (others.Count == 0) return null;
        var names = string.Join(", ", others.Take(3).Select(o => (o.Title.Length > 0 ? o.Title : "—") + (o.Group.IsRoot ? "" : $" ({o.Group.Name})")));
        if (others.Count > 3) names += " " + Loc.Instance.Count("Issue_ReusedMore", others.Count - 3);
        return Loc.Instance.Format("Dup_Of", names);
    }

    public int DuplicatesCount => _duplicates.Sum(g => g.Count);
    public bool HasDuplicates => _duplicates.Count > 0;
    public bool FilterDuplicates => Filter == SecurityFilter.Duplicates;
    public bool ShowMergeAll => IsSecurityView && FilterDuplicates && HasDuplicates;

    /// <summary>Merges the copies of one account into the oldest; the others go to the recycle bin.</summary>
    public async Task MergeDuplicatesOfAsync(VaultEntry e)
    {
        if (_duplicateOf.GetValueOrDefault(e.Uuid) is not { } group) return;
        var kept = Duplicates.Merge(group);
        await CommitAsync(kept);
    }

    /// <summary>
    /// The domains with one address per customer known here: those of this computer (Settings) and those of the
    /// company server. Two accounts under them are two sites, never duplicates.
    /// </summary>
    public void ApplyTenantDomains() =>
        PublicSuffix.ExtraTenants = Settings.TenantDomains.Concat(Server?.Account.TenantDomains ?? []).ToList();

    /// <summary>The list of this computer changed in Settings: the checks again.</summary>
    public void TenantDomainsChanged(string? select = null)
    {
        ApplyTenantDomains();
        RunChecks();
        RefreshList(select ?? SelectedRow?.Entry.Uuid);
    }

    /// <summary>
    /// "Tieni separati i siti di azienda.it": the domain of a duplicate whose copies are on different addresses of it
    /// (router.azienda.it, nas.azienda.it), when this user may add it: always on this computer, on a server only
    /// owners and administrators. Null otherwise.
    /// </summary>
    public string? SeparableDomain(VaultEntry e)
    {
        var group = _duplicateOf.GetValueOrDefault(e.Uuid);
        if (group is null || group.Select(x => SiteMatch.Host(x.Url)).Distinct().Count() < 2) return null;
        if (Server is { } s && !s.Account.CanAddTenantDomains) return null;
        return SiteMatch.Site(e.Url) is { } site && PublicSuffix.Clean(site) is { } d ? d : null;
    }

    /// <summary>The domain added to the list (the server's or this computer's), then the checks again.</summary>
    public async Task SeparateDomainAsync(VaultEntry e)
    {
        if (SeparableDomain(e) is not { } domain) return;
        if (Server is { } server)
        {
            try { await server.Account.AddTenantDomainAsync(domain); }
            catch (Exception x) when (x is ServerRefusedException or HttpRequestException or TaskCanceledException)
            {
                FetchError = Loc.Instance.Format("Dup_SeparateFailed", x.Message);
                return;
            }
        }
        else if (!Settings.TenantDomains.Contains(domain))
        {
            Settings.TenantDomains.Add(domain);
            Settings.Save();
        }
        TenantDomainsChanged(e.Uuid);
        // A wrong click is undone here, without looking for the list.
        _undoDomain = domain;
        UndoText = Loc.Instance.Format("Dup_Separated", domain);
        var shown = UndoText;
        _ = Task.Delay(TimeSpan.FromSeconds(12)).ContinueWith(_ => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (UndoText == shown) { UndoText = null; _undoDomain = null; }
        }));
    }

    private string? _undoDomain;
    /// <summary>"azienda.it tenuto separato" with Annulla, for a few seconds after the button.</summary>
    [ObservableProperty] public partial string? UndoText { get; private set; }

    [RelayCommand]
    private async Task UndoSeparateAsync()
    {
        if (_undoDomain is not { } domain) return;
        UndoText = null;
        _undoDomain = null;
        await RemoveTenantDomainAsync(domain);
    }

    /// <summary>A domain off the list: the server's (owners and administrators) or this computer's.</summary>
    public async Task<bool> RemoveTenantDomainAsync(string domain)
    {
        if (Server is { } server && server.Account.TenantDomains.Contains(domain))
        {
            try { await server.Account.RemoveTenantDomainAsync(domain); }
            catch (Exception x) when (x is ServerRefusedException or HttpRequestException or TaskCanceledException)
            {
                FetchError = Loc.Instance.Format("Dup_SeparateFailed", x.Message);
                return false;
            }
        }
        if (Settings.TenantDomains.Remove(domain)) Settings.Save();
        TenantDomainsChanged(SelectedRow?.Entry.Uuid);
        return true;
    }

    [RelayCommand]
    private async Task MergeAllDuplicatesAsync()
    {
        if (_duplicates.Count == 0) return;
        if (!await AskAsync(Loc.Instance.Count("Dup_ConfirmAll", _duplicates.Count), Loc.Instance["Dup_MergeAll"])) return;
        foreach (var group in _duplicates.ToList()) Duplicates.Merge(group);
        await CommitAsync(null);
    }

    private Dictionary<string, List<VaultEntry>> _sharedWith = [];

    /// <summary>Two copies of the same account (duplicates).</summary>
    private bool SameAccount(VaultEntry a, VaultEntry b) =>
        _duplicateOf.GetValueOrDefault(a.Uuid) is { } g && g.Any(x => x.Uuid == b.Uuid);

    /// <summary>The other accounts that use the same password as this one.</summary>
    public IReadOnlyList<VaultEntry> SharedWith(VaultEntry e) => _sharedWith.GetValueOrDefault(e.Uuid) ?? [];

    public static RowMark MarkOf(EntryCheck? c) =>
        c is null ? RowMark.None
        : c.Issues.HasFlag(PasswordIssue.Leaked) ? RowMark.Leaked
        : c.Issues.HasFlag(PasswordIssue.SimpleFormLeaked) ? RowMark.BaseLeaked
        : c.Issues.HasFlag(PasswordIssue.Reused) ? RowMark.Reused
        : RowMark.None;

    public string IssueText(EntryCheck c)
    {
        if (c.Issues.HasFlag(PasswordIssue.Leaked)) return Loc.Instance["Issue_Leaked"];
        if (c.Issues.HasFlag(PasswordIssue.SimpleFormLeaked)) return Loc.Instance.Format("Issue_SimpleLeaked", c.LeakedForm);
        if (c.Issues.HasFlag(PasswordIssue.Reused)) return ReusedText(c.Entry);
        return Loc.Instance["Issue_Weak"];
    }

    /// <summary>"Usata anche in: Amazon, Netflix" (the first five, then how many more).</summary>
    public string ReusedText(VaultEntry e)
    {
        var others = SharedWith(e);
        if (others.Count == 0) return Loc.Instance["Issue_Reused"];
        var names = others.Take(5).Select(o => o.Title.Length > 0 ? o.Title : "—").ToList();
        var list = string.Join(", ", names);
        if (others.Count > 5) list += " " + Loc.Instance.Count("Issue_ReusedMore", others.Count - 5);
        return Loc.Instance.Format("Issue_ReusedWith", list);
    }

    // The filters of the security view, with how many accounts each one shows.
    [ObservableProperty] public partial SecurityFilter Filter { get; private set; } = SecurityFilter.All;
    partial void OnFilterChanged(SecurityFilter value)
    {
        OnPropertyChanged(nameof(FilterAll)); OnPropertyChanged(nameof(FilterLeaked));
        OnPropertyChanged(nameof(FilterDuplicates)); OnPropertyChanged(nameof(ShowMergeAll));
        OnPropertyChanged(nameof(FilterBaseLeaked)); OnPropertyChanged(nameof(FilterReused));
        RefreshList();
    }
    public bool FilterAll => Filter == SecurityFilter.All;
    public bool FilterLeaked => Filter == SecurityFilter.Leaked;
    public bool FilterBaseLeaked => Filter == SecurityFilter.BaseLeaked;
    public bool FilterReused => Filter == SecurityFilter.Reused;
    public int AllIssuesCount => _checks.Count;
    public int LeakedCount => _checks.Values.Count(c => c.Issues.HasFlag(PasswordIssue.Leaked));
    public int BaseLeakedCount => _checks.Values.Count(c => c.Issues.HasFlag(PasswordIssue.SimpleFormLeaked));
    public int ReusedCount => _checks.Values.Count(c => c.Issues.HasFlag(PasswordIssue.Reused));

    [RelayCommand] private void SetFilter(SecurityFilter filter) => Filter = filter;

    /// <summary>Above the security list: why leaked passwords cannot be checked yet, and the way to fix it.</summary>
    /// <summary>Download and pause: only for this computer's database, never when the server manages it.</summary>
    public bool ShowLeakButtons => !Leaks.ManagedByServer;

    public string? LeakHint => Leaks.ManagedByServer
        ? !Leaks.ServerReady ? Loc.Instance["Leak_ServerBuilding"]
        : Leaks.ServerChecker?.Failed == true ? Loc.Instance["Leak_ServerUnreachable"]
        : Leaks.ServerDate is { } d ? Loc.Instance.Format("Leak_ServerDated", d.ToLocalTime().ToString("d"))
        : Loc.Instance["Leak_Server"]
        : Leaks.State switch
    {
        LeakState.Ready => null,
        LeakState.Downloading => Loc.Instance["Leak_Downloading"],
        LeakState.Paused => Loc.Instance["Leak_Paused"],
        LeakState.Failed => Leaks.Error,
        _ => Loc.Instance["Leak_Missing"],
    };

    public bool LeaksDownloading => Leaks.State == LeakState.Downloading;

    [RelayCommand] private Task DownloadLeaksAsync() => Leaks.DownloadAsync();
    [RelayCommand] private void PauseLeaks() => Leaks.Pause();

    // ------------------------------------------------------------ folders

    [ObservableProperty] public partial bool FolderDialogOpen { get; private set; }

    // ------------------------------------------------------------ a browser asks to be linked

    private TaskCompletionSource<string?>? _linkAnswer;
    [ObservableProperty] public partial bool LinkDialogOpen { get; private set; }
    [ObservableProperty] public partial string LinkName { get; set; } = "";

    /// <summary>Asks whether to link the browser; the name of the link, or null.</summary>
    public Task<string?> AskBrowserLinkAsync()
    {
        // A second request while the first is still waiting: said in the dialog, so nobody approves the wrong one.
        LinkNotice = _linkAnswer is { Task.IsCompleted: false } ? Loc.Instance["Link_Replaced"] : null;
        _linkAnswer?.TrySetResult(null);
        _linkAnswer = new TaskCompletionSource<string?>();
        Ui.BringToFront();
        var taken = Database.CustomData.Keys.Where(k => k.StartsWith(Vault.Core.Browser.KeePassXcProtocol.LinkPrefix, StringComparison.Ordinal)).ToHashSet();
        var name = "Browser";
        for (var i = 2; taken.Contains(Vault.Core.Browser.KeePassXcProtocol.LinkPrefix + name); i++) name = $"Browser {i}";
        LinkName = name;
        LinkDialogOpen = true;
        return _linkAnswer.Task;
    }

    [RelayCommand]
    private void ApproveLink()
    {
        var name = LinkName.Trim();
        if (name.Length == 0) return;
        // An existing name would replace that browser's key, and that browser would lose its link.
        if (Vault.App.Services.BrowserLink.IsLinkNameTaken(Database, name)) { LinkNotice = Loc.Instance["Link_NameTaken"]; return; }
        LinkNotice = null;
        LinkDialogOpen = false;
        _linkAnswer?.TrySetResult(name);
    }

    /// <summary>Under the text of the link dialog: a request replaced by a newer one, or a name already used.</summary>
    [ObservableProperty] public partial string? LinkNotice { get; private set; }

    [RelayCommand]
    private void RefuseLink()
    {
        LinkNotice = null;
        LinkDialogOpen = false;
        _linkAnswer?.TrySetResult(null);
    }
    [ObservableProperty] public partial string FolderDialogTitle { get; private set; } = "";
    [ObservableProperty] public partial string FolderName { get; set; } = "";
    private Action<string>? _folderAction;

    private void AskFolderName(string title, string initial, Action<string> action)
    {
        FolderDialogTitle = title;
        FolderName = initial;
        _folderAction = action;
        FolderDialogOpen = true;
    }

    [RelayCommand]
    private void NewFolder()
    {
        var parent = CurrentNav?.Kind == NavKind.Group ? CurrentNav.Group! : Database.Root;
        if (Server is { } sv && !sv.CanCreateGroupIn(parent)) parent = Database.Root;
        AskFolderName(Loc.Instance["Folder_New"], "", name => parent.AddGroup(name));
    }

    /// <summary>From the menu of a sidebar row: inside that folder, or at the top for the other rows.</summary>
    [RelayCommand]
    private void NewSubfolder(NavItem item)
    {
        var parent = item.IsGroup ? item.Group! : Database.Root;
        if (Server is { } sv && !sv.CanCreateGroupIn(parent)) parent = Database.Root;
        AskFolderName(Loc.Instance["Folder_New"], "", name => parent.AddGroup(name));
    }

    [RelayCommand]
    private void RenameFolder(NavItem item)
    {
        if (Server?.IsOrganizationGroup(item.Group!) == true) return; // the organization's name is set on the server
        // A collection whose kind is tied to its name: renamed only by whoever can write the list of collections (see ServerVault.CanRenameGroup).
        if (Server?.CanRenameGroup(item.Group!) == false)
        {
            ShowNotice(Loc.Instance["Folder_RenameKindRefused"]);
            return;
        }
        AskFolderName(Loc.Instance["Folder_Rename"], item.Group!.Name, name => item.Group!.Rename(name));
    }

    // ------------------------------------------------------------ confirmation

    [ObservableProperty] public partial bool ConfirmDialogOpen { get; private set; }
    [ObservableProperty] public partial string ConfirmText { get; private set; } = "";
    [ObservableProperty] public partial string ConfirmButton { get; private set; } = "";
    private TaskCompletionSource<bool>? _confirm;

    /// <summary>Asks before something that cannot be undone, or that moves many accounts at once.</summary>
    /// <summary>
    /// One question at a time: a second one (a passkey from another browser, during a delete) waits for the
    /// first, never replaces it under the person's cursor.
    /// </summary>
    private readonly SemaphoreSlim _dialogs = new(1, 1);
    private bool _closed;

    /// <summary>
    /// After signing in to a server: tells when the organization's rule just enrolled this account in account recovery,
    /// and offers it once when each member chooses.
    /// </summary>
    /// <summary>For an administrator: how many people wait to be confirmed, shown next to "Azienda".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCompanyToConfirm), nameof(CompanyButtonName))]
    public partial int CompanyToConfirm { get; private set; }
    public bool HasCompanyToConfirm => CompanyToConfirm > 0;
    /// <summary>For screen readers: the number is said with the name of the page.</summary>
    public string CompanyButtonName => HasCompanyToConfirm
        ? $"{Loc.Instance["Company_Title"]}, {Loc.Instance["Company_ToConfirmBadge"]}: {CompanyToConfirm}" : Loc.Instance["Company_Title"];

    /// <summary>Read again when the server says something changed (a new person makes the administrators' account change too).</summary>
    public async Task RefreshCompanyToConfirmAsync()
    {
        if (Server is not { } server || server.Account.IsOffline) return;
        var org = server.Account.Orgs.Values.FirstOrDefault(o => o.IsConfirmed && o.Key is not null && o.IsAdmin);
        if (org is null) { CompanyToConfirm = 0; return; }
        try
        {
            var r = await server.Account.Api.GetAsync($"api/organizations/{org.Id}/users");
            // Only who this administrator can confirm: an owner is confirmed by an owner.
            CompanyToConfirm = (r?["data"]?.AsArray() ?? []).OfType<System.Text.Json.Nodes.JsonObject>()
                .Count(m => (int?)m["status"] == 1 && (org.IsOwner || (int?)m["type"] != 0));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or ServerRefusedException
                                       or System.Text.Json.JsonException or InvalidOperationException) { }
    }

    public async Task AfterServerSignInAsync()
    {
        if (Server is not { } server || server.Account.IsOffline) return;
        _ = RefreshCompanyToConfirmAsync();
        var account = server.Account;
        // A new key pair made at this sign-in (the server had none for the account): said once.
        if (account.TakeNewKeysNotice()) await AskAsync(Loc.Instance["Server_NewKeysMade"], Loc.Instance["Recovery_Understood"]);
        // More than one organization listed and none of them the one of this computer: only the personal items are open.
        if (account.OrganizationNotChosen) await AskAsync(Loc.Instance["Server_ManyOrganizations"], Loc.Instance["Recovery_Understood"]);
        // A reserved key made at this sign-in (the server said nobody had one): said once, a split must not go unnoticed.
        foreach (var name in account.TakeReservedKeyNotice())
            await AskAsync(Loc.Instance.Format("Server_ReservedKeyMade", name), Loc.Instance["Recovery_Understood"]);
        // An organization asks everybody to join account recovery: asked here, with the fingerprint of the recovery key to
        // check with the administrator (never joined without asking: the user key goes to whoever holds that key).
        foreach (var org in account.RecoveryRequired)
        {
            if (!await AskAsync(Loc.Instance.Format("Recovery_RequiredAskOrigin", org.Name), Loc.Instance["Recovery_Join"],
                    new AskOptions(Loc.Instance["Recovery_Title"], Fingerprint: ServerAccount.Fingerprint(org.RecoveryPublicKey!), FingerprintLabel: Loc.Instance["Fp_Recovery"]))) continue;
            try { await account.SetRecoveryAsync(org, true); }
            catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException) { }
        }
        var settings = _shell.Settings;
        foreach (var org in account.Orgs.Values.Where(o => o.IsConfirmed && o.RecoveryPolicy == 1 && !o.RecoveryEnrolled && o.RecoveryPublicKey is not null))
        {
            var key = $"{settings.ServerUrl}|{account.Email}|{org.Id}";
            if (settings.RecoveryAsked.Contains(key)) continue;
            settings.RecoveryAsked.Add(key);
            settings.Save();
            // The fingerprint of the recovery key here too: the user key goes to whoever holds that key.
            if (!await AskAsync(Loc.Instance.Format("Recovery_Offer", org.Name) + "\n\n" + Loc.Instance["Recovery_CheckFingerprintFirst"],
                    Loc.Instance["Recovery_Join"],
                    new AskOptions(Loc.Instance["Recovery_Title"], Fingerprint: ServerAccount.Fingerprint(org.RecoveryPublicKey!), FingerprintLabel: Loc.Instance["Fp_Recovery"]))) continue;
            try { await account.SetRecoveryAsync(org, true); }
            catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException) { }
        }
    }

    /// <summary>The server gave keys that are not the ones remembered: the archive is locked (signing in again says why).</summary>
    public void LockForKeys() => _shell.Lock();

    public async Task<bool> AskAsync(string text, string button, AskOptions? options = null) => await AskCoreAsync(text, button, [], options) is not null;

    // How the question looks: a title of its own, red for what cannot be undone, a fingerprint to read together.
    [ObservableProperty] public partial string? ConfirmTitle { get; private set; }
    [ObservableProperty] public partial bool ConfirmIsDanger { get; private set; }
    [ObservableProperty] public partial string? ConfirmFingerprint { get; private set; }
    [ObservableProperty] public partial string? ConfirmFingerprintLabel { get; private set; }
    [ObservableProperty] public partial string? ConfirmQuestion { get; private set; }
    [ObservableProperty] public partial string? ConfirmNote { get; private set; }
    [ObservableProperty] public partial string ConfirmNoButton { get; private set; } = "";

    /// <summary>The choices of the dialog, when it asks to pick one (which passkey, where to keep it).</summary>
    [ObservableProperty] public partial IReadOnlyList<ChoiceItem> ConfirmChoices { get; private set; } = [];
    public bool HasConfirmChoices => ConfirmChoices.Count > 0;
    partial void OnConfirmChoicesChanged(IReadOnlyList<ChoiceItem> value) => OnPropertyChanged(nameof(HasConfirmChoices));

    /// <summary>The choice picked in the dialog; the first one at the start.</summary>
    public int ConfirmChoice
    {
        get => ConfirmChoices.ToList().FindIndex(c => c.IsChecked);
        set { for (var i = 0; i < ConfirmChoices.Count; i++) ConfirmChoices[i].IsChecked = i == value; }
    }

    /// <summary>Asks to pick one of <paramref name="choices"/>; its index, or null when cancelled.</summary>
    public Task<int?> AskChoiceAsync(string text, IReadOnlyList<string> choices, string button) => AskCoreAsync(text, button, choices, null);

    private async Task<int?> AskCoreAsync(string text, string button, IReadOnlyList<string> choices, AskOptions? options)
    {
        await _dialogs.WaitAsync();
        try
        {
            if (_closed) return null;
            var tcs = _confirm = new TaskCompletionSource<bool>();
            ConfirmText = text;
            ConfirmButton = button;
            ConfirmTitle = options?.Title;
            ConfirmIsDanger = options?.Danger == true;
            ConfirmFingerprint = options?.Fingerprint;
            ConfirmFingerprintLabel = options?.FingerprintLabel;
            ConfirmQuestion = options?.Question;
            ConfirmNote = options?.Note;
            ConfirmNoButton = options?.NoButton ?? Loc.Instance["Common_Cancel"];
            ConfirmChoices = choices.Select((c, i) => new ChoiceItem(c) { IsChecked = i == 0 }).ToList();
            ConfirmDialogOpen = true;
            var yes = await tcs.Task;
            var picked = choices.Count == 0 ? 0 : ConfirmChoice;
            ConfirmDialogOpen = false;
            ConfirmChoices = [];
            return yes && (choices.Count == 0 || (picked >= 0 && picked < choices.Count)) ? picked : null;
        }
        finally { _dialogs.Release(); }
    }

    [RelayCommand] private void ConfirmYes() { ConfirmDialogOpen = false; _confirm?.TrySetResult(true); }
    [RelayCommand] private void ConfirmNo() { ConfirmDialogOpen = false; _confirm?.TrySetResult(false); }

    /// <summary>After the recycle bin is emptied its row disappears: go back to all accounts.</summary>
    internal void LeaveVanishedNav()
    {
        if (CurrentNav is null || !Nav.Contains(CurrentNav)) SelectNav(Nav[0]);
    }

    [RelayCommand]
    private async Task DeleteFolderAsync(NavItem item)
    {
        if (Server?.IsOrganizationGroup(item.Group!) == true) return;
        var count = item.Group!.AllEntries.Count();
        if (count > 0 && !await AskAsync(Loc.Instance.Format("Confirm_DeleteFolder", item.Group.Name, Loc.Instance.Count("Confirm_FolderAccounts", count)), Loc.Instance["Folder_Delete"], new AskOptions(Loc.Instance["Dialog_TitleDeleteFolder"], Danger: true))) return;
        item.Group!.Delete();
        if (CurrentNav == item) CurrentNav = null;
        await CommitAsync(null);
        if (CurrentNav is null) SelectNav(Nav[0]);
    }

    [RelayCommand]
    private async Task ConfirmFolderAsync()
    {
        var name = FolderName.Trim();
        if (name.Length == 0 || _folderAction is null) return;
        _folderAction(name);
        FolderDialogOpen = false;
        await CommitAsync(SelectedRow?.Entry);
    }

    [RelayCommand] private void CancelFolder() => FolderDialogOpen = false;

    // ------------------------------------------------------------ window

    [RelayCommand] private void Lock() => _shell.Lock();

    /// <summary>
    /// Ctrl/Cmd+L: locks at once, also with a dialog open. The dialog is closed first, answered "no" (a question, a browser
    /// link, a folder name), so that nothing waits on a locked archive and nothing is confirmed by it.
    /// </summary>
    public void LockNow()
    {
        if (ConfirmDialogOpen) ConfirmNo();
        if (LinkDialogOpen) RefuseLink();
        if (FolderDialogOpen) CancelFolder();
        _shell.Lock();
    }

    [ObservableProperty] public partial SettingsViewModel? SettingsPanel { get; private set; }
    /// <summary>Settings or the Company page open: they take the width of the list too.</summary>
    public bool WidePanel => SettingsPanel is not null || CompanyPanel is not null;
    public bool NotWidePanel => !WidePanel;
    partial void OnSettingsPanelChanged(SettingsViewModel? value) { OnPropertyChanged(nameof(WidePanel)); OnPropertyChanged(nameof(NotWidePanel)); }
    partial void OnCompanyPanelChanged(CompanyViewModel? value)
    {
        OnPropertyChanged(nameof(WidePanel));
        OnPropertyChanged(nameof(NotWidePanel));
        // Closed after confirming someone: the number next to "Azienda" follows.
        if (value is null) _ = RefreshCompanyToConfirmAsync();
    }
    [RelayCommand]
    private void OpenSettings()
    {
        CompanyPanel = null;
        SettingsPanel = SettingsPanel is null ? new SettingsViewModel(_shell, this) : null;
    }

    /// <summary>The organization on the server: members, invitations, collections.</summary>
    [ObservableProperty] public partial CompanyViewModel? CompanyPanel { get; private set; }

    [RelayCommand]
    private void OpenCompany()
    {
        if (Server is not { } s) return;
        SettingsPanel = null;
        if (CompanyPanel is not null) { CompanyPanel = null; return; }
        // Back from an item opened in an exit list: the same page, the list read again.
        if (_parkedCompany is { } parked)
        {
            _parkedCompany = null;
            CompanyPanel = parked;
            _ = parked.ResumeAsync();
            return;
        }
        CompanyPanel = new CompanyViewModel(this, s);
    }

    /// <summary>Right-click on a collection: the company page, with the people of that collection open and in view.</summary>
    [RelayCommand]
    private void OpenCollectionPeople(NavItem? item)
    {
        if (Server is not { } s || item?.CollectionId is not { } id) return;
        SettingsPanel = null;
        _parkedCompany = null;
        if (CompanyPanel is { } open) open.FocusCollection(id);
        else CompanyPanel = new CompanyViewModel(this, s, id);
    }

    /// <summary>The company page set aside while an item of an exit list is changed: "Azienda" brings it back.</summary>
    private CompanyViewModel? _parkedCompany;

    /// <summary>An item of an exit list: shown in the whole list, its editor open, the company page set aside.</summary>
    internal void OpenFromExitList(VaultEntry entry)
    {
        _parkedCompany = CompanyPanel;
        CompanyPanel = null;
        SettingsPanel = null;
        Editing = null;
        var all = Nav.First(n => n.Kind == NavKind.All);
        foreach (var n in Nav) n.Selected = n == all;
        CurrentNav = all;
        if (Search.Length > 0) Search = "";
        RefreshList(entry.Uuid);
        if (SelectedRow?.Entry.Uuid == entry.Uuid && Server?.Rights(entry) is not { CanEdit: false }) Edit(entry);
    }

    public void CloseCompany() => CompanyPanel = null;

    /// <summary>Reads the server again (after an administrator's change) and shows its copy.</summary>
    public Task ReloadFromServerAsync() => RunOnServerAsync(_ => Task.CompletedTask);

    /// <summary>
    /// An operation that rewrites items on the server (a collection made reserved): one at a time with the saves,
    /// then the server's copy is shown.
    /// </summary>
    public async Task RunOnServerAsync(Func<ServerVault, Task> action)
    {
        if (Server is not { } s) return;
        await _saving.WaitAsync();
        try
        {
            try { await action(s); }
            // Changed meanwhile elsewhere: read again already, shown as it is now, and said.
            catch (KindChangedMeanwhileException) { ReplaceDatabase(s.Database); throw; }
            // Not a reading of its own: no key given to items in the background after it (see ServerVault.LoadAsync).
            await s.LoadAsync(convert: false);
            ReplaceDatabase(s.Database);
        }
        finally { _saving.Release(); }
    }
    public void CloseSettings() => SettingsPanel = null;

    /// <summary>Done once the save under way when the archive was closed (if any) ended and the connection closed.</summary>
    public Task Closed { get; private set; } = Task.CompletedTask;

    public void Close()
    {
        _watch.Dispose();
        _shell.PropertyChanged -= OnShellChanged;
        if (Server is { } converting) converting.Converting -= OnConverting;
        // Questions still open (a page waiting for a passkey) are answered "no": nothing waits on a locked archive.
        _closed = true;
        _confirm?.TrySetResult(false);
        _linkAnswer?.TrySetResult(null);
        // The connection closes after a save still under way (a lock can come in the middle of one).
        if (Server is { } server)
            Closed = Task.Run(async () =>
            {
                await _saving.WaitAsync();
                server.Account.Dispose();
                _saving.Release();
            });
        Loc.Instance.LanguageChanged -= OnLanguageChanged;
        Leaks.PropertyChanged -= OnLeaksChanged;
        _settingsPoll?.Dispose();
        Leaks.UseServer(null);
        Editing = null;
        Detail = null;
        Rows = [];
        _checks = [];
    }

    /// <summary>Copies a value; a secret leaves the clipboard after the seconds set.</summary>
    /// <summary>Right-click on a row of the list: copy without opening the account.</summary>
    [RelayCommand] private Task CopyUserNameOfAsync(EntryRow row) => CopyAsync(row.Entry.UserName, false);
    [RelayCommand]
    private Task CopyPasswordOfAsync(EntryRow row) =>
        // A password the company hides from this user is never copied (the browser can still fill it).
        Server?.Rights(row.Entry) is { CanViewPassword: false } ? Task.CompletedTask : CopyAsync(row.Entry.Password, true);

    public Task CopyAsync(string value, bool secret) => Ui.CopyAsync(value, secret, Settings.ClearClipboardSeconds);

    public IReadOnlyList<VaultGroup> AllGroups() =>
        [Database.Root, .. Database.Groups().Where(g => !g.IsRoot && !g.IsRecycleBin && !g.Element.Ancestors("Group").Any(a => Database.RecycleBin?.Element == a))];

    internal void Reload() { BuildNav(); RunChecks(); RefreshList(); }
}

/// <summary>One choice of the dialog, shown as a radio button.</summary>
public sealed partial class ChoiceItem(string text) : ObservableObject
{
    public string Text { get; } = text;
    [ObservableProperty] public partial bool IsChecked { get; set; }
}

/// <summary>How a question looks: its title, red when it cannot be undone, a fingerprint to read together with its question.</summary>
public sealed record AskOptions(string? Title = null, bool Danger = false, string? Fingerprint = null, string? FingerprintLabel = null,
    string? Question = null, string? NoButton = null, string? Note = null);
