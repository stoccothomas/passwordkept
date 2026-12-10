// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Model;
using Vault.Core.Security;

namespace Vault.App.ViewModels;

public sealed partial class FieldRow : ObservableObject
{
    private readonly MainViewModel _main;

    public FieldRow(MainViewModel main, string label, string value, bool secret, bool link = false, bool mono = false, bool locked = false)
    {
        _main = main;
        IsLocked = secret && locked;
        Label = label;
        Value = value;
        IsSecret = secret;
        IsLink = link;
        IsMono = mono || secret;
    }

    public string Label { get; }
    public string Value { get; }
    public bool IsSecret { get; }
    public bool IsLink { get; }
    public bool IsMono { get; }
    /// <summary>A secret the organization hides from this user: filled in by the browser, never shown or copied.</summary>
    public bool IsLocked { get; }
    public bool CanReveal => IsSecret && !IsLocked;
    public bool CanCopy => !IsLocked;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Shown))]
    public partial bool Revealed { get; set; }

    public string Shown => IsSecret && !Revealed ? new string('•', Math.Clamp(Value.Length, 8, 24)) : Value;

    [ObservableProperty] public partial bool Copied { get; private set; }

    [RelayCommand] private void ToggleReveal() => Revealed = !Revealed && !IsLocked;

    [RelayCommand]
    private async Task CopyAsync()
    {
        if (IsLocked) return;
        await _main.CopyAsync(Value, IsSecret);
        Copied = true;
        await Task.Delay(1500);
        Copied = false;
    }

    [RelayCommand] private void Open() => Ui.OpenUrl(Value);
}

public sealed record AttachmentRow(string Name, string Size, IAsyncRelayCommand Save);

public sealed partial class HistoryRow(string when, string userName, string password, IAsyncRelayCommand restore) : ObservableObject
{
    public string When { get; } = when;
    public string UserName { get; } = userName;
    public string Password { get; } = password;
    public IAsyncRelayCommand Restore { get; } = restore;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Shown))]
    public partial bool Revealed { get; set; }
    public string Shown => Revealed ? Password : new string('•', Math.Clamp(Password.Length, 8, 24));
    [RelayCommand] private void ToggleReveal() => Revealed = !Revealed;
}

/// <summary>One account as shown, read-only: fields with copy, reveal and open, the security warning.</summary>
public sealed partial class EntryDetailViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    public VaultEntry Entry { get; }

    public EntryDetailViewModel(MainViewModel main, VaultEntry entry, EntryCheck? check)
    {
        _main = main;
        Entry = entry;
        var loc = Loc.Instance;
        // On a server: what the organization lets this user do with the item.
        var rights = main.Server?.Rights(entry);
        CanEdit = rights?.CanEdit ?? true;
        Locked = rights is { CanViewPassword: false };
        AccessNote = rights is null ? null : string.Join(" · ", new[]
        {
            rights.OrganizationName,
            rights.IsReserved ? loc["Server_ReservedNote"] : null,
            rights.IsShared && !rights.CanEdit ? loc["Server_ReadOnly"] : null,
            Locked ? loc["Server_PasswordHidden"] : null,
            rights.OtherType ? loc["Server_OtherType"] : null,
        }.Where(x => x is not null));
        if (AccessNote?.Length == 0) AccessNote = null;
        var fields = new List<FieldRow>();
        if (entry.UserName.Length > 0) fields.Add(new FieldRow(main, loc["Field_UserName"], entry.UserName, secret: false, mono: true));
        if (entry.Password.Length > 0) fields.Add(new FieldRow(main, loc["Field_Password"], entry.Password, secret: true, locked: Locked));
        if (entry.Url.Length > 0) fields.Add(new FieldRow(main, loc["Field_Url"], entry.Url, secret: false, link: true));
        foreach (var c in entry.CustomFields.Where(c => !c.Name.StartsWith("KP2A_", StringComparison.Ordinal) && !c.Name.StartsWith("KPXC_", StringComparison.Ordinal)
                     && !c.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)))
            fields.Add(new FieldRow(main, c.Name, c.Value, c.Protected, locked: Locked));
        // The passkey as one line: for which site and person. Its key is never shown.
        if (entry.Passkey is { } pk)
            fields.Add(new FieldRow(main, loc["Field_Passkey"], pk.UserName.Length > 0 ? $"{pk.RpId} · {pk.UserName}" : pk.RpId, secret: false));
        Fields = fields;
        Attachments = entry.Attachments.Select(a => new AttachmentRow(a.Name, FormatSize(a.Size), new AsyncRelayCommand(() => SaveAttachmentAsync(a.Name)))).ToList();
        if (check is not null)
        {
            Warning = main.IssueText(check);
            WarningIsSevere = check.Issues.HasFlag(PasswordIssue.Leaked);
            // Leaked (or its simple form) and also used elsewhere: say both.
            if (MainViewModel.MarkOf(check) != RowMark.Reused && check.Issues.HasFlag(PasswordIssue.Reused))
                Warning += "\n" + main.ReusedText(entry);
        }
        if (entry.Expires && entry.ExpiryTime < DateTime.UtcNow) Warning ??= loc["Issue_Expired"];
        Duplicate = entry.IsInRecycleBin ? null : main.DuplicateText(entry);
        History = entry.History.Reverse().Select(h => new HistoryRow(
            h.Modified.ToLocalTime().ToString("g", loc.Culture), h.UserName, h.Password,
            new AsyncRelayCommand(async () => { Entry.Restore(h); await _main.CommitAsync(Entry); }))).ToList();
    }

    /// <summary>The previous versions, newest first.</summary>
    public IReadOnlyList<HistoryRow> History { get; }
    public bool HasHistory => History.Count > 0 && NotInTrash && !Locked && CanEdit;

    /// <summary>False for an item of the organization this user may only read.</summary>
    public bool CanEdit { get; }
    /// <summary>The organization hides the password from this user.</summary>
    public bool Locked { get; }
    public bool CanChange => NotInTrash && CanEdit;
    public bool CanChangeInTrash => InTrash && CanEdit;
    /// <summary>"TECH.TEAM · solo in Passwordkept · sola lettura", for an item of a server.</summary>
    public string? AccessNote { get; }
    public bool HasAccessNote => AccessNote is not null;
    public string HistoryLabel => Loc.Instance.Format("Detail_History", History.Count);
    [ObservableProperty] public partial bool ShowHistory { get; set; }
    [RelayCommand] private void ToggleHistory() => ShowHistory = !ShowHistory;

    public string Title => Entry.Title.Length > 0 ? Entry.Title : "—";
    public string GroupName => Entry.Group.IsRoot ? "" : Entry.Group.IsRecycleBin ? Loc.Instance["Nav_Trash"] : Entry.Group.Name;
    public IReadOnlyList<FieldRow> Fields { get; }
    public bool HasFields => Fields.Count > 0;
    /// <summary>The text without blank lines before and after it.</summary>
    public string Notes => Entry.Notes.Trim('\r', '\n');
    public bool HasNotes => Notes.Length > 0;
    public bool IsNote => Entry.IsNote;
    /// <summary>"Modificato il 22/03/2025 17:57 · creato il 03/09/2017 13:02", in the local time and language.</summary>
    public string DatesText => Loc.Instance.Format("Detail_Dates",
        Entry.Modified.ToLocalTime().ToString("g", Loc.Instance.Culture), Entry.Created.ToLocalTime().ToString("g", Loc.Instance.Culture));
    [ObservableProperty] public partial bool NotesCopied { get; set; }

    [RelayCommand]
    private async Task CopyNotesAsync()
    {
        await _main.CopyAsync(Notes, true); // a note often holds a secret: cleared like a password
        NotesCopied = true;
        await Task.Delay(1500);
        NotesCopied = false;
    }
    public IReadOnlyList<AttachmentRow> Attachments { get; }
    public bool HasAttachments => Attachments.Count > 0;
    public string? Warning { get; }
    public bool HasWarning => Warning is not null;
    public bool WarningIsSevere { get; }
    public bool IsFavorite => Entry.IsFavorite;
    public bool InTrash => Entry.IsInRecycleBin;
    public bool NotInTrash => !InTrash;

    [RelayCommand] private void Edit() => _main.Edit(Entry);

    /// <summary>"Doppione di: Amazon (Importati da Edge)" when the same account is in the archive more than once.</summary>
    public string? Duplicate { get; }
    public bool IsDuplicate => Duplicate is not null;
    [RelayCommand] private Task MergeAsync() => _main.MergeDuplicatesOfAsync(Entry);

    [RelayCommand]
    private async Task ToggleFavoriteAsync()
    {
        var on = !Entry.IsFavorite;
        Entry.EditWithoutHistory(e => e.Favorite = on);
        await _main.CommitAsync(Entry);
    }

    [RelayCommand]
    private async Task RestoreAsync()
    {
        Entry.MoveTo(_main.Server?.RestoreGroup(Entry) ?? _main.Database.Root);
        await _main.CommitAsync(Entry);
    }

    [RelayCommand]
    private async Task DeleteForeverAsync()
    {
        if (!await _main.AskAsync(Loc.Instance.Format("Confirm_DeleteForever", Entry.Title), Loc.Instance["Detail_DeleteForever"])) return;
        Entry.Delete();
        await _main.CommitAsync(null);
        _main.LeaveVanishedNav();
    }

    private async Task SaveAttachmentAsync(string name)
    {
        if (Entry.AttachmentData(name) is not { } data) return;
        if (await Ui.PickSaveAnyAsync(Loc.Instance["Attachment_SaveAs"], name) is { } path)
            await File.WriteAllBytesAsync(path, data);
    }

    private static string FormatSize(int bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        _ => $"{bytes / 1048576.0:0.#} MB",
    };
}
