// Passwordkept - password manager
// Original project by Thomas Stocco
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
    public string Value { get; private set; }

    /// <summary>The two-step sign-in code: the row shows the code of the moment and how long it lasts.</summary>
    public Totp? Otp { get; init; }

    public bool IsOtp => Otp is not null;
    /// <summary>How much of the code's time is left, 1 to 0: the bar under the code.</summary>
    [ObservableProperty] public partial double OtpLeft { get; private set; }
    /// <summary>The last seconds of the code: the bar turns orange.</summary>
    [ObservableProperty] public partial bool OtpExpiring { get; private set; }
    /// <summary>"Cambia tra 12 s", for the pointer: not in the label, which a screen reader would read every second.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ToolTipText))]
    public partial string? OtpTip { get; private set; }
    /// <summary>A word more on the row, for the pointer (what "post-quantum" means).</summary>
    public string? Tip { get; init; }
    public string? ToolTipText => OtpTip ?? Tip;

    /// <summary>For the code row: the code and the time left, again (every second, while the item is shown).</summary>
    public void Tick(DateTimeOffset now)
    {
        if (Otp is null) return;
        var code = Otp.Code(now);
        if (code != Value)
        {
            Value = code;
            OnPropertyChanged(nameof(Value));
            OnPropertyChanged(nameof(Shown));
        }
        var left = Otp.SecondsLeft(now);
        OtpLeft = (double)left / Otp.Period;
        OtpExpiring = left <= 5;
        OtpTip = Loc.Instance.Format("Field_OtpLeft", left);
    }
    public bool IsSecret { get; }
    public bool IsLink { get; }
    public bool IsMono { get; }
    /// <summary>A secret the organization hides from this user: filled in by the browser, never shown or copied.</summary>
    public bool IsLocked { get; }
    public bool CanReveal => IsSecret && !IsLocked;
    public bool CanCopy => !IsLocked && !NoCopy;
    /// <summary>A row that only says something ("hidden by the company"): nothing to copy.</summary>
    public bool NoCopy { get; init; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Shown))]
    public partial bool Revealed { get; set; }

    /// <summary>What a hidden value shows ("•••• •••• •••• 4242" for a card number); dots when not set.</summary>
    public string? MaskedText { get; init; }
    /// <summary>What the value shows when visible, when it is not the value itself (the card number in groups).</summary>
    public string? DisplayText { get; init; }

    public string Shown => Otp is not null ? Totp.Grouped(Value)
        : IsSecret && !Revealed ? MaskedText ?? new string('•', Math.Clamp(Value.Length, 8, 24)) : DisplayText ?? Value;

    [ObservableProperty] public partial bool Copied { get; private set; }

    [RelayCommand] private void ToggleReveal() => Revealed = !Revealed && !IsLocked;

    [RelayCommand]
    private async Task CopyAsync()
    {
        if (IsLocked) return;
        await _main.CopyAsync(Otp?.CodeToCopy(DateTimeOffset.UtcNow) ?? Value, IsSecret || Otp is not null);
        Copied = true;
        await Task.Delay(1500);
        Copied = false;
    }

    [RelayCommand] private void Open() => Ui.OpenUrl(Value);
}

/// <summary>A group of fields under a small heading ("Contatti", "Indirizzo"); the first group of an item has none.</summary>
public sealed record FieldSection(string? Heading, IReadOnlyList<FieldRow> Fields)
{
    public bool HasHeading => Heading is not null;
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
        // Looks odd (see SuspectReason): shown all the same, with a calm word on why it asks before it moves.
        SuspectNote = rights?.Suspect is { } why ? loc["Suspect_" + why] : null;
        var sections = new List<FieldSection>();
        var fields = new List<FieldRow>();
        var kind = entry.Kind;
        Kind = kind;
        if (kind is ItemKind.Card or ItemKind.Identity or ItemKind.SshKey) sections.AddRange(PartSections(main, entry, kind, Locked));
        if (entry.UserName.Length > 0) fields.Add(new FieldRow(main, loc["Field_UserName"], entry.UserName, secret: false, mono: true));
        if (entry.Password.Length > 0) fields.Add(new FieldRow(main, loc["Field_Password"], entry.Password, secret: true, locked: Locked));
        // Never opened as an address when it is the password, the user name or another secret of the item (it would go to a
        // search engine, or a value moved there would be sent out): only copied.
        if (entry.Url.Length > 0)
            fields.Add(new FieldRow(main, loc["Field_Url"], entry.Url, secret: false,
                link: entry.Url != entry.Password && entry.Url != entry.UserName && !entry.CustomFields.Any(c => c.Protected && c.Value == entry.Url)));
        // The two-step sign-in secret: shown as the code of the moment, never as the secret.
        var otp = Totp.Parse(entry.CustomFields.FirstOrDefault(f => Totp.IsField(f.Name))?.Value);
        var otpShown = false;
        foreach (var c in entry.ExtraFields.Where(c => !c.Name.StartsWith("KP2A_", StringComparison.Ordinal) && !c.Name.StartsWith("KPXC_", StringComparison.Ordinal)
                     && !c.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)))
        {
            // The two-step sign-in secret: shown as the code of the moment, never as the secret. Not to who may not see the password.
            if (Totp.IsField(c.Name) && otp is not null)
            {
                if (otpShown) continue;
                otpShown = true;
                // Hidden by the organization: the item has a second step, but its code is not for this user.
                if (Locked) fields.Add(new FieldRow(main, loc["Field_Otp"], loc["Otp_Hidden"], secret: false) { NoCopy = true });
                else fields.Add(_otpRow = new FieldRow(main, loc["Field_Otp"], "", secret: false, mono: true) { Otp = otp });
                continue;
            }
            fields.Add(new FieldRow(main, c.Name, c.Value, c.Protected, locked: Locked));
        }
        // The passkey as one line: for which site and person. Its key is never shown.
        if (entry.Passkey is { } pk)
        {
            // Which kind it is, when it is the one a quantum computer cannot forge.
            var parts = new[] { pk.RpId, pk.UserName, Vault.Core.Browser.WebAuthn.IsPostQuantum(pk) ? loc["Passkey_PostQuantum"] : "" };
            // Nothing to copy: a passkey is not typed anywhere.
            fields.Add(new FieldRow(main, loc["Field_Passkey"], string.Join(" · ", parts.Where(x => x.Length > 0)), secret: false)
            {
                NoCopy = true, Tip = Vault.Core.Browser.WebAuthn.IsPostQuantum(pk) ? loc["Passkey_PostQuantumTip"] : null,
            });
        }
        // The fields the person added: under their own heading after a card, an identity or a key.
        if (fields.Count > 0) sections.Add(new FieldSection(sections.Count > 0 ? loc["Section_Other"] : null, fields));
        Sections = sections;
        if (_otpRow is not null)
        {
            _otpRow.Tick(DateTimeOffset.UtcNow);
            // Every second while this item is the one shown; it stops by itself when another is opened.
            _otpTimer = new Avalonia.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _otpTimer.Tick += (_, _) =>
            {
                if (!ReferenceEquals(_main.Detail, this)) { _otpTimer.Stop(); return; }
                _otpRow.Tick(DateTimeOffset.UtcNow);
            };
            _otpTimer.Start();
        }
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
        SeparateText = Duplicate is not null && main.SeparableDomain(entry) is { } domain ? loc.Format("Dup_Separate", domain) : null;
        History = entry.History.Reverse().Select(h => new HistoryRow(
            h.Modified.ToLocalTime().ToString("g", loc.Culture), h.UserName, h.Password,
            new AsyncRelayCommand(async () => { Entry.Restore(h); await _main.CommitAsync(Entry); }))).ToList();
    }

    private readonly FieldRow? _otpRow;
    private readonly Avalonia.Threading.DispatcherTimer? _otpTimer;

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
    /// <summary>Why the item looks odd, in plain words (see SuspectReason): it is shown, and asks before it moves.</summary>
    public string? SuspectNote { get; }
    public bool HasSuspectNote => SuspectNote is not null;
    public string HistoryLabel => Loc.Instance.Format("Detail_History", History.Count);
    [ObservableProperty] public partial bool ShowHistory { get; set; }
    [RelayCommand] private void ToggleHistory() => ShowHistory = !ShowHistory;

    public string Title => Entry.Title.Length > 0 ? Entry.Title : "—";
    public string GroupName => Entry.Group.IsRoot ? "" : Entry.Group.IsRecycleBin ? Loc.Instance["Nav_Trash"] : Entry.Group.Name;
    public IReadOnlyList<FieldSection> Sections { get; }
    /// <summary>Every field shown, in order, whatever its group.</summary>
    public IReadOnlyList<FieldRow> Fields => Sections.SelectMany(x => x.Fields).ToList();
    public bool HasFields => Sections.Count > 0;
    public ItemKind Kind { get; }

    /// <summary>
    /// The parts of a card, an identity or a key, grouped, and only those filled in: the column stays short.
    /// </summary>
    private static IEnumerable<FieldSection> PartSections(MainViewModel main, VaultEntry e, ItemKind kind, bool locked)
    {
        var loc = Loc.Instance;
        string P(string key) => e.Part(kind, key).Trim();
        FieldRow Row(string label, string value, bool secret = false, bool mono = false) =>
            new(main, label, value, secret, mono: mono, locked: locked);
        IEnumerable<FieldRow> Filled(params (string Label, string Value, bool Secret)[] rows) =>
            rows.Where(r => r.Value.Length > 0).Select(r => Row(r.Label, r.Value, r.Secret));
        FieldSection? Section(string? heading, IEnumerable<FieldRow> rows) => rows.ToList() is { Count: > 0 } list ? new FieldSection(heading, list) : null;

        switch (kind)
        {
            case ItemKind.Card:
            {
                var rows = new List<FieldRow>();
                if (P("cardholderName") is { Length: > 0 } holder) rows.Add(Row(loc["Card_Holder"], holder));
                if (P("number") is { Length: > 0 } number)
                {
                    var digits = new string(number.Where(char.IsDigit).ToArray());
                    rows.Add(new FieldRow(main, loc["Card_Number"], digits.Length > 0 ? digits : number, secret: true, locked: locked)
                    {
                        DisplayText = ItemParts.GroupCardNumber(number),
                        MaskedText = digits.Length >= 4 ? "•••• •••• •••• " + digits[^4..] : null,
                    });
                }
                if (ItemParts.Expiry(P("expMonth"), P("expYear")) is { Length: > 0 } exp) rows.Add(Row(loc["Card_Expiry"], exp, mono: true));
                if (P("code") is { Length: > 0 } code) rows.Add(new FieldRow(main, loc["Card_Code"], code, secret: true, locked: locked) { MaskedText = "•••" });
                if (P("brand") is { Length: > 0 } brand) rows.Add(Row(loc["Card_Brand"], brand));
                if (Section(null, rows) is { } s) yield return s;
                break;
            }
            case ItemKind.Identity:
            {
                var fullName = string.Join(" ", new[] { P("title"), P("firstName"), P("middleName"), P("lastName") }.Where(x => x.Length > 0));
                if (Section(loc["Section_Person"], Filled((loc["Id_Name"], fullName, false), (loc["Id_UserName"], P("username"), false),
                        (loc["Id_Company"], P("company"), false))) is { } person) yield return person;
                if (Section(loc["Section_Contacts"], Filled((loc["Id_Email"], P("email"), false), (loc["Id_Phone"], P("phone"), false))) is { } contacts)
                    yield return contacts;
                var cityLine = string.Join(" ", new[] { P("postalCode"), P("city"), P("state").Length > 0 ? $"({P("state")})" : "" }.Where(x => x.Length > 0));
                var address = string.Join("\n", new[] { P("address1"), P("address2"), P("address3"), cityLine, P("country") }.Where(x => x.Length > 0));
                if (Section(loc["Section_Address"], Filled((loc["Id_Address"], address, false))) is { } addr) yield return addr;
                if (Section(loc["Section_Documents"], Filled((loc["Id_Ssn"], P("ssn"), true), (loc["Id_Passport"], P("passportNumber"), true),
                        (loc["Id_License"], P("licenseNumber"), true))) is { } docs) yield return docs;
                break;
            }
            case ItemKind.SshKey:
            {
                var rows = new List<FieldRow>();
                var pub = P("publicKey");
                if (pub.Length > 0) rows.Add(Row(loc["Ssh_Public"], pub, mono: true));
                var fp = P("keyFingerprint");
                if (fp.Length == 0) fp = SshKeys.FingerprintOfLine(pub) ?? "";
                if (fp.Length > 0) rows.Add(Row(loc["Ssh_Fingerprint"], fp, mono: true));
                if (e.Part(kind, "privateKey") is { Length: > 0 } priv)
                    rows.Add(new FieldRow(main, loc["Ssh_Private"], priv, secret: true, locked: locked) { MaskedText = loc["Ssh_PrivateHidden"] });
                if (Section(null, rows) is { } s) yield return s;
                break;
            }
        }
    }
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
    /// <summary>A click on the big name: the editor, ready to rename.</summary>
    [RelayCommand] private void EditName() => _main.EditName(Entry);

    /// <summary>"Doppione di: Amazon (Importati da Edge)" when the same account is in the archive more than once.</summary>
    public string? Duplicate { get; }
    public bool IsDuplicate => Duplicate is not null;
    [RelayCommand] private Task MergeAsync() => _main.MergeDuplicatesOfAsync(Entry);
    /// <summary>"Tieni separati i siti di azienda.it", or null when it does not apply.</summary>
    public string? SeparateText { get; }
    public bool CanSeparate => SeparateText is not null;
    [RelayCommand] private Task SeparateAsync() => _main.SeparateDomainAsync(Entry);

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
        if (!await _main.AskAsync(Loc.Instance.Format("Confirm_DeleteForever", Entry.Title), Loc.Instance["Detail_DeleteForever"], new AskOptions(Loc.Instance["Dialog_TitleDeleteForever"], Danger: true))) return;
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
