// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Server;

namespace Vault.App.ViewModels;

/// <summary>One item of an exit list: what it is, why it counts, whether it was changed.</summary>
public sealed partial class ExitRow : ObservableObject
{
    private readonly ExitListViewModel _owner;
    public ExitItem Item { get; }

    public ExitRow(ExitListViewModel owner, ExitItem item)
    {
        _owner = owner;
        Item = item;
        _marked = item.Marked;
    }

    public string Title => Item.Entry.Title.Length > 0 ? Item.Entry.Title : "?";
    /// <summary>"utente · sito", what tells the item apart.</summary>
    public string Subtitle => string.Join(" · ", new[] { Item.Entry.UserName, Item.Entry.Url }.Where(s => s.Length > 0));
    public bool HasSubtitle => Subtitle.Length > 0;
    public string Where => Item.Collection;
    public string ReasonText
    {
        get
        {
            var loc = Loc.Instance;
            var text = loc[Item.Reason switch
            {
                ExitReason.OpenedReserved => "Exit_ReasonOpened",
                ExitReason.CouldEdit => "Exit_ReasonEdit",
                ExitReason.ReadOnly => "Exit_ReasonRead",
                ExitReason.PasswordHidden => "Exit_ReasonHidden",
                _ => "Exit_ReasonNotOpened",
            }];
            return Item.LastOpened is { } d ? text + " · " + loc.Format("Exit_LastOpened", d.ToLocalTime().ToString("g", loc.Culture)) : text;
        }
    }
    public bool AutoChanged => Item.ChangedSince;
    public bool CanTick => !Item.ChangedSince && Item.Priority != ExitPriority.NoNeed;

    private bool _marked;
    /// <summary>Ticked by hand as changed (kept on the server); an item whose password changed is done by itself.</summary>
    public bool Marked
    {
        get => _marked || Item.ChangedSince;
        set
        {
            if (Item.ChangedSince || value == _marked) return;
            _marked = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(StatusText));
            OnPropertyChanged(nameof(Done));
            _ = _owner.MarkAsync(this, value);
        }
    }
    /// <summary>Put back when the server did not take the tick.</summary>
    internal void Reset(bool value) { _marked = value; OnPropertyChanged(nameof(Marked)); OnPropertyChanged(nameof(StatusText)); OnPropertyChanged(nameof(Done)); }

    public bool Done => Marked;
    public string StatusText => Item.Priority == ExitPriority.NoNeed ? Loc.Instance["Exit_StatusNoNeed"]
        : Item.ChangedSince ? Loc.Instance.Format("Exit_StatusChanged", Item.Changed!.Value.ToLocalTime().ToString("d", Loc.Instance.Culture))
        : _marked ? Loc.Instance["Exit_StatusMarked"] : Loc.Instance["Exit_StatusToChange"];
    public string TickName => Loc.Instance.Format("Exit_TickOf", Title);
    public string OpenName => Loc.Instance.Format("Exit_OpenOf", Title);

    [RelayCommand] private void Open() => _owner.OpenItem(this);
}

/// <summary>
/// The exit list of a member who leaves, on the company page: the items they could reach, the most urgent first,
/// each changed or still to change. Built here with the items this administrator can open; the server has only ids and dates.
/// </summary>
public sealed partial class ExitListViewModel : ObservableObject
{
    private readonly CompanyViewModel _company;
    private readonly ServerVault _server;
    private readonly ServerAdmin _admin;
    private readonly OrgInfo _org;
    public Guid MemberId { get; }

    public ExitListViewModel(CompanyViewModel company, ServerVault server, ServerAdmin admin, OrgInfo org, Guid memberId, string title)
    {
        _company = company;
        _server = server;
        _admin = admin;
        _org = org;
        MemberId = memberId;
        Title = title;
    }

    public string Title { get; private set; }
    [ObservableProperty] public partial string? Message { get; private set; }
    [ObservableProperty] public partial bool Busy { get; private set; }
    [ObservableProperty] public partial ExitList? List { get; private set; }
    [ObservableProperty] public partial bool OnlyToChange { get; set; }
    [ObservableProperty] public partial bool ShowNoNeed { get; set; }
    partial void OnOnlyToChangeChanged(bool value) => Fill();

    public ObservableCollection<ExitRow> Opened { get; } = [];
    public ObservableCollection<ExitRow> Received { get; } = [];
    public ObservableCollection<ExitRow> NoNeed { get; } = [];
    public bool HasOpened => Opened.Count > 0;
    public bool HasReceived => Received.Count > 0;
    public bool HasNoNeed => List?.NoNeed > 0;
    public bool IsEmpty => List is { } l && l.Items.Count == 0;
    public string NoNeedHeader => Loc.Instance.Format("Exit_GroupNoNeed", List?.NoNeed ?? 0);

    public string StatusText => List?.Data is not { } d ? ""
        : d.Status == "removed" && d.Ended is { } e ? Loc.Instance.Format("Exit_Removed", e.ToLocalTime().ToString("g", Loc.Instance.Culture))
        : d.Status == "disabled" ? Loc.Instance["Exit_Disabled"]
        : Loc.Instance["Exit_Active"];
    /// <summary>Still able to sign in: the first thing to do is to disable the account.</summary>
    public bool StillActive => List?.Data.Status == "active";
    public string CountText => List is not { } l ? "" : Loc.Instance.Format("Exit_Counts", l.ToChange, l.Changed, l.NoNeed);
    public string ReferenceText => List?.Data.Reference is { } r ? Loc.Instance.Format("Exit_Reference", r.ToLocalTime().ToString("g", Loc.Instance.Culture)) : "";
    public string? LastSyncText => List?.Data.LastSync is { } s ? Loc.Instance.Format("Exit_LastSync", s.ToLocalTime().ToString("g", Loc.Instance.Culture)) : null;
    public bool HasLastSync => LastSyncText is not null;
    public string? NotVisibleText => List is { NotVisible: > 0 } l ? Loc.Instance.Format("Exit_NotVisible", l.NotVisible) : null;
    public bool HasNotVisible => NotVisibleText is not null;

    /// <summary>Reads the list again from the server and the items of this archive (after a change, or when coming back).</summary>
    [RelayCommand]
    public async Task LoadAsync()
    {
        if (Busy) return;
        Busy = true;
        Message = null;
        try
        {
            var data = await _admin.ExitListAsync(_org, MemberId);
            var names = (await _admin.CollectionsAsync(_org)).ToDictionary(c => c.Id, c => c.Name);
            List = _server.BuildExitList(data, names);
            if (data.Name is { Length: > 0 } n) Title = n;
            else if (data.Email.Length > 0) Title = data.Email;
            Fill();
        }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException)
        {
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        catch (ObjectDisposedException) { }
        finally { Busy = false; OnPropertyChanged(string.Empty); }
    }

    private void Fill()
    {
        Opened.Clear();
        Received.Clear();
        NoNeed.Clear();
        if (List is not { } l) return;
        foreach (var i in l.Items)
        {
            var row = new ExitRow(this, i);
            if (OnlyToChange && (row.Done || i.Priority == ExitPriority.NoNeed)) continue;
            (i.Priority switch { ExitPriority.Opened => Opened, ExitPriority.Received => Received, _ => NoNeed }).Add(row);
        }
        OnPropertyChanged(nameof(HasOpened));
        OnPropertyChanged(nameof(HasReceived));
        OnPropertyChanged(nameof(HasNoNeed));
    }

    internal async Task MarkAsync(ExitRow row, bool value)
    {
        try
        {
            await _admin.SetExitMarkAsync(_org, MemberId, row.Item.CipherId, value);
            List = List! with { Items = List.Items.Select(i => i.CipherId == row.Item.CipherId ? i with { Marked = value } : i).ToList() };
            OnPropertyChanged(nameof(CountText));
            if (OnlyToChange && value) Fill();
        }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException)
        {
            row.Reset(!value);
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        catch (ObjectDisposedException) { }
    }

    /// <summary>"Apri": the item in the list, ready to be changed; the company page comes back from "Azienda".</summary>
    internal void OpenItem(ExitRow row) => _company.Main.OpenFromExitList(row.Item.Entry);

    [RelayCommand] private void ToggleNoNeed() => ShowNoNeed = !ShowNoNeed;
    [RelayCommand] private void Back() => _company.CloseExitList();

    /// <summary>The list as a CSV file, to work offline: titles, users, addresses, no passwords.</summary>
    [RelayCommand]
    private async Task ExportAsync()
    {
        if (List is not { } l) return;
        var name = string.Concat((List.Data.Email.Length > 0 ? List.Data.Email : "membro").Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' or '@' ? c : '-'));
        var path = await Ui.PickSaveAnyAsync(Loc.Instance["Exit_Export"], $"{Loc.Instance["Exit_FileName"]}-{name}.csv");
        if (path is null) return;
        try
        {
            await File.WriteAllTextAsync(path, Csv(l), new System.Text.UTF8Encoding(true));
            Message = Loc.Instance.Format("Exit_Exported", Path.GetFileName(path));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
    }

    public static string Csv(ExitList l) => l.ToCsv(
        i => Loc.Instance[i.Priority switch { ExitPriority.Opened => "Exit_GroupOpened", ExitPriority.Received => "Exit_GroupReceived", _ => "Exit_GroupNoNeedShort" }],
        i => i.Priority == ExitPriority.NoNeed ? Loc.Instance["Exit_StatusNoNeed"] : i.Done ? Loc.Instance["Exit_StatusMarked"] : Loc.Instance["Exit_StatusToChange"]);
}
