// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Model;
using Vault.Core.Security;
using Vault.Core.Server;

namespace Vault.App.ViewModels;

public sealed partial class CustomFieldRow(EntryEditViewModel owner) : ObservableObject
{
    [ObservableProperty] public partial string Name { get; set; } = "";
    [ObservableProperty] public partial string Value { get; set; } = "";
    [ObservableProperty] public partial bool Protected { get; set; }
    [RelayCommand] private void Remove() => owner.CustomFields.Remove(this);
}

public sealed partial class GroupChoice(VaultGroup group, string label)
{
    public VaultGroup Group { get; } = group;
    public string Label { get; } = label;
    public override string ToString() => Label;
}

/// <summary>A new account or an existing one being changed. Nothing reaches the archive until Save.</summary>
public sealed partial class EntryEditViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly VaultEntry? _entry;
    private readonly List<string> _removedAttachments = [];

    public EntryEditViewModel(MainViewModel main, VaultEntry? entry, VaultGroup group, ItemKind kind = ItemKind.Login)
    {
        _main = main;
        _entry = entry;
        Kind = entry?.Kind ?? kind;
        Groups = main.AllGroups().Where(g => main.Server is not { } sv || sv.CanPlace(entry, g))
            .Select(g => new GroupChoice(g, g.IsRoot ? Loc.Instance["Edit_NoFolder"] : FolderPath(g))).ToList();
        SelectedGroup = Groups.FirstOrDefault(g => g.Group.Uuid == group.Uuid) ?? Groups[0];
        if (entry is not null)
        {
            Title = entry.Title;
            UserName = entry.UserName;
            Password = entry.Password;
            Url = entry.Url;
            Notes = entry.Notes;
            LoadParts(entry);
            Otp = _loadedOtp = entry.ExtraFields.FirstOrDefault(c => Totp.IsField(c.Name))?.Value ?? "";
            ShowOtp = Otp.Length > 0;
            foreach (var c in entry.ExtraFields.Where(c => !c.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal) && !Totp.IsField(c.Name)))
                CustomFields.Add(new CustomFieldRow(this) { Name = c.Name, Value = c.Value, Protected = c.Protected });
            PasskeyText = entry.Passkey is { } pk ? Loc.Instance.Format("Edit_Passkey", pk.UserName.Length > 0 ? $"{pk.RpId} · {pk.UserName}" : pk.RpId) : null;
            foreach (var a in entry.Attachments) Attachments.Add(a.Name);
        }
        Generator = new GeneratorViewModel(main.Settings, main.Leaks, p => { Password = p; ShowGenerator = false; }, p => main.CopyAsync(p, true));
    }

    /// <summary>The server keeps no attachments: on a server account they cannot be added.</summary>
    public bool CanAttach => !_main.IsServer;

    public bool IsNew => _entry is null;
    public bool IsExisting => _entry is not null;
    public string Heading => IsNew ? Loc.Instance[Kind switch
    {
        ItemKind.Note => "Edit_NewNote",
        ItemKind.Card => "Edit_NewCard",
        ItemKind.Identity => "Edit_NewIdentity",
        ItemKind.SshKey => "Edit_NewSshKey",
        _ => "Edit_NewTitle",
    }] : Loc.Instance["Detail_Edit"]; // the name is in the field right below: a second big name above it looked editable

    public ItemKind Kind { get; }
    /// <summary>A note has only a title, a folder, its text, extra fields and attachments.</summary>
    public bool IsNote => Kind == ItemKind.Note;
    /// <summary>An account: user name, password, site.</summary>
    public bool IsAccount => Kind == ItemKind.Login;
    public bool IsCard => Kind == ItemKind.Card;
    public bool IsIdentity => Kind == ItemKind.Identity;
    public bool IsSshKey => Kind == ItemKind.SshKey;
    /// <summary>The notes under the other fields, small: everything but a note, whose text is the item.</summary>
    public bool HasNotesBelow => !IsNote;

    [ObservableProperty] public partial string Title { get; set; } = "";
    [ObservableProperty] public partial string UserName { get; set; } = "";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PasswordHint), nameof(HasPasswordHint))]
    public partial string Password { get; set; } = "";
    [ObservableProperty] public partial string Url { get; set; } = "";
    /// <summary>The two-step sign-in secret: the otpauth:// link under the site's QR code, or the bare secret.</summary>
    [ObservableProperty] public partial string Otp { get; set; } = "";
    [ObservableProperty] public partial string Notes { get; set; } = "";
    [ObservableProperty] public partial bool Reveal { get; set; }
    [ObservableProperty] public partial bool ShowGenerator { get; set; }

    public IReadOnlyList<GroupChoice> Groups { get; }
    [ObservableProperty] public partial GroupChoice SelectedGroup { get; set; }

    public ObservableCollection<CustomFieldRow> CustomFields { get; } = [];
    public ObservableCollection<string> Attachments { get; } = [];
    private readonly Dictionary<string, byte[]> _newAttachments = [];

    public GeneratorViewModel Generator { get; }

    /// <summary>A warning while typing the password: leaked, simple form leaked, too short.</summary>
    public string? PasswordHint
    {
        get
        {
            if (Password.Length == 0) return null;
            var issues = SecurityCheck.CheckOne(Password, _main.Leaks.Checker, out var form);
            FetchRangesFor(Password);
            if (issues.HasFlag(PasswordIssue.Leaked)) return Loc.Instance["Issue_Leaked"];
            if (issues.HasFlag(PasswordIssue.SimpleFormLeaked)) return Loc.Instance.Format("Issue_SimpleLeaked", form);
            if (issues.HasFlag(PasswordIssue.Weak)) return Loc.Instance["Issue_Weak"];
            return null;
        }
    }

    public bool HasPasswordHint => PasswordHint is not null;

    private string? _fetchedFor;

    /// <summary>With the server's database: the ranges of the password being typed, then the warning again.</summary>
    private void FetchRangesFor(string password)
    {
        if (_main.Leaks.Checker is not ServerLeakChecker checker || password == _fetchedFor || checker.Has([password])) return;
        _fetchedFor = password;
        _ = Task.Run(async () =>
        {
            // A short pause: the ranges of the last password typed, not of every letter.
            await Task.Delay(400);
            if (password != Password || !await checker.PrefetchAsync([password])) return;
            Avalonia.Threading.Dispatcher.UIThread.Post(() => { OnPropertyChanged(nameof(PasswordHint)); OnPropertyChanged(nameof(HasPasswordHint)); });
        });
    }

    [RelayCommand] private void ToggleReveal() => Reveal = !Reveal;
    [RelayCommand] private void ToggleGenerator() => ShowGenerator = !ShowGenerator;
    [RelayCommand] private void AddField() => CustomFields.Add(new CustomFieldRow(this));

    /// <summary>What is wrong with the secret (not a key, no QR code in the picture), under the field.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOtpProblem))]
    public partial string? OtpProblem { get; private set; }
    public bool HasOtpProblem => OtpProblem is not null;
    [ObservableProperty] public partial bool RevealOtp { get; set; }
    private readonly string _loadedOtp = "";
    [RelayCommand] private void ToggleRevealOtp() => RevealOtp = !RevealOtp;
    /// <summary>The two-step section stays closed until the entry has a secret or the person asks for it: a new entry shows only the few fields everyone knows.</summary>
    [ObservableProperty] public partial bool ShowOtp { get; set; }
    [RelayCommand] private void AddOtp() => ShowOtp = true;

    /// <summary>
    /// The code of the moment, as soon as the secret is right: it shows the secret works, and the site that is being set up
    /// asks for one to confirm.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOtpNow))]
    public partial string? OtpNow { get; private set; }
    public bool HasOtpNow => OtpNow is not null;
    [ObservableProperty] public partial bool OtpNowCopied { get; private set; }
    private Avalonia.Threading.DispatcherTimer? _otpTimer;

    partial void OnOtpChanged(string value)
    {
        var totp = Totp.Parse(value);
        // Said as soon as it is clear: a whole key or link pasted that is not one. A field being typed is left alone.
        OtpProblem = totp is null && value != _loadedOtp && value.Trim().Length >= 16 ? Loc.Instance["Edit_OtpInvalid"] : null;
        ShowOtpNow();
        if (totp is not null && _otpTimer is null && IsAccount)
        {
            _otpTimer = new Avalonia.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            // Until this editor is closed (it is on screen only after it is made).
            var seen = false;
            _otpTimer.Tick += (_, _) =>
            {
                if (ReferenceEquals(_main.Editing, this)) { seen = true; ShowOtpNow(); }
                else if (seen) _otpTimer.Stop();
            };
            _otpTimer.Start();
        }
    }

    private void ShowOtpNow()
    {
        var code = Totp.Parse(Otp)?.Code(DateTimeOffset.UtcNow);
        OtpNow = code is null ? null : Loc.Instance.Format("Edit_OtpNow", Totp.Grouped(code));
    }

    [RelayCommand]
    private async Task CopyOtpNowAsync()
    {
        if (Totp.Parse(Otp)?.CodeToCopy(DateTimeOffset.UtcNow) is not { } code) return;
        await _main.CopyAsync(code, true);
        OtpNowCopied = true;
        await Task.Delay(1500);
        OtpNowCopied = false;
    }

    /// <summary>The QR code of the site from a picture of it (a screenshot): its otpauth:// link goes in the field.</summary>
    [RelayCommand]
    private async Task ReadQrAsync()
    {
        var path = await Ui.PickImageAsync(Loc.Instance["Edit_OtpQr"]);
        if (path is null) return;
        UseQr(await QrReader.ReadFileAsync(path));
    }

    /// <summary>The same from a screenshot copied (Win+Shift+S, Cmd+Ctrl+Shift+4): nothing to save first.</summary>
    [RelayCommand]
    private async Task PasteQrAsync()
    {
        UseQr(await Ui.ReadQrFromClipboardAsync());
        // The picture of the QR code is the secret itself: not left on the clipboard once it is in Passwordkept.
        if (OtpProblem is null) await Ui.ClearClipboardAsync();
    }

    private void UseQr(string? text)
    {
        if (text is not null && Totp.Parse(text) is not null) Otp = text;
        else OtpProblem = Loc.Instance["Edit_OtpQrNone"];
    }

    /// <summary>The passkey of the account, shown as one line; its fields are not edited one by one.</summary>
    [ObservableProperty] public partial string? PasskeyText { get; private set; }
    private bool _removePasskey;

    [RelayCommand] private void RemovePasskey() { _removePasskey = true; PasskeyText = null; }

    [RelayCommand]
    private async Task AddAttachmentAsync()
    {
        if (await Ui.PickAnyFileAsync(Loc.Instance["Edit_AddAttachment"]) is not { } path) return;
        var name = Path.GetFileName(path);
        _newAttachments[name] = await File.ReadAllBytesAsync(path);
        _removedAttachments.Remove(name);
        if (!Attachments.Contains(name)) Attachments.Add(name);
    }

    [RelayCommand]
    private void RemoveAttachment(string name)
    {
        Attachments.Remove(name);
        _newAttachments.Remove(name);
        _removedAttachments.Add(name);
    }

    [RelayCommand] private void Cancel() => _main.CancelEdit();

    /// <summary>Why the item was not saved where it was going (it could not be read, too many opened): shown under the buttons.</summary>
    [ObservableProperty] public partial string? SaveProblem { get; private set; }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (!CheckParts()) return;
        SaveProblem = null;
        // Only what the person typed is checked: a value from another app that is not read here (Steam's) stays as it was.
        if (IsAccount && Otp != _loadedOtp && Otp.Trim().Length > 0 && Totp.Parse(Otp) is null) { OtpProblem = Loc.Instance["Edit_OtpInvalid"]; return; }
        // Into another folder or collection that takes it out of its key (personal into the organization, out of the
        // reserved key): the same question as a move, with everything that leaves with it, before anything is changed. What
        // stops it is said here, in the editor.
        if (_entry is not null && _entry.Group.Uuid != SelectedGroup.Group.Uuid
            && !await _main.ConfirmLeavingAsync([_entry], SelectedGroup.Group, Loc.Instance["Common_Save"], problem => SaveProblem = problem)) return;
        var entry = _entry ?? SelectedGroup.Group.AddEntry(Title);
        var oldExtra = entry.ExtraFields;
        entry.Edit(e =>
        {
            if (Kind is ItemKind.Card or ItemKind.Identity or ItemKind.SshKey)
            {
                e.SetKind(Kind);
                foreach (var (key, value) in PartValues()) e.SetPart(Kind, key, value);
            }
            e.Title = Title;
            e.UserName = UserName;
            e.Password = Password;
            e.Url = Url;
            e.Notes = Notes;
            var prefix = ItemParts.PrefixOf(Kind);
            var keep = CustomFields.Where(c => c.Name.Trim().Length > 0 && !VaultEntry.StandardFields.Contains(c.Name.Trim())
                                               && !c.Name.Trim().StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)
                                               && !Totp.IsField(c.Name.Trim())
                                               && (prefix is null || !c.Name.Trim().StartsWith(prefix, StringComparison.Ordinal))).ToList();
            foreach (var old in oldExtra.Where(o => keep.All(k => k.Name.Trim() != o.Name)
                                                              && !o.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)))
                e.Remove(old.Name);
            if (_removePasskey) e.RemovePasskey();
            foreach (var c in keep) e.Set(c.Name.Trim(), c.Value, c.Protected);
            if (Otp.Trim().Length > 0) e.Set(Totp.FieldName, Totp.ToStored(Otp, Title, UserName), true);
            foreach (var name in _removedAttachments) e.RemoveAttachment(name);
            foreach (var (name, data) in _newAttachments) e.AddAttachment(name, data);
        });
        // A new entry starts with no history: its first version is not an "old version".
        if (_entry is null) entry.Element.Element("History")?.RemoveNodes();
        if (entry.Group.Uuid != SelectedGroup.Group.Uuid) entry.MoveTo(SelectedGroup.Group);
        await _main.CommitAsync(entry);
    }

    [RelayCommand]
    private async Task DeleteAsync()
    {
        if (_entry is null) return;
        if (!await _main.AskAsync(Loc.Instance.Format("Confirm_DeleteEntry", _entry.Title), Loc.Instance["Edit_Delete"], new AskOptions(Danger: true))) return;
        _entry.Delete();
        await _main.CommitAsync(null);
    }

    // ------------------------------------------------------------ card, identity, SSH key

    [ObservableProperty] public partial string CardholderName { get; set; } = "";
    [ObservableProperty] public partial string CardBrand { get; set; } = "";
    [ObservableProperty] public partial string CardNumber { get; set; } = "";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExpiryHint))]
    public partial string CardExpiry { get; set; } = "";
    [ObservableProperty] public partial string CardCode { get; set; } = "";
    [ObservableProperty] public partial bool RevealCard { get; set; }
    [RelayCommand] private void ToggleRevealCard() => RevealCard = !RevealCard;
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(HasExpiryHint))] public partial string? ExpiryHint { get; private set; }
    public bool HasExpiryHint => ExpiryHint is not null;
    partial void OnCardExpiryChanged(string value) => ExpiryHint = null;

    [ObservableProperty] public partial string IdTitle { get; set; } = "";
    [ObservableProperty] public partial string FirstName { get; set; } = "";
    [ObservableProperty] public partial string MiddleName { get; set; } = "";
    [ObservableProperty] public partial string LastName { get; set; } = "";
    [ObservableProperty] public partial string IdUserName { get; set; } = "";
    [ObservableProperty] public partial string Company { get; set; } = "";
    [ObservableProperty] public partial string Email { get; set; } = "";
    [ObservableProperty] public partial string Phone { get; set; } = "";
    [ObservableProperty] public partial string Address1 { get; set; } = "";
    [ObservableProperty] public partial string Address2 { get; set; } = "";
    [ObservableProperty] public partial string Address3 { get; set; } = "";
    [ObservableProperty] public partial string City { get; set; } = "";
    [ObservableProperty] public partial string State { get; set; } = "";
    [ObservableProperty] public partial string PostalCode { get; set; } = "";
    [ObservableProperty] public partial string Country { get; set; } = "";
    [ObservableProperty] public partial string Ssn { get; set; } = "";
    [ObservableProperty] public partial string Passport { get; set; } = "";
    [ObservableProperty] public partial string License { get; set; } = "";

    /// <summary>The groups of fields that stay closed unless they hold something: the editor shows the essentials first.</summary>
    [ObservableProperty] public partial bool ShowAddress { get; set; }
    [ObservableProperty] public partial bool ShowDocuments { get; set; }
    [ObservableProperty] public partial bool ShowOther { get; set; }
    [RelayCommand] private void ToggleAddress() => ShowAddress = !ShowAddress;
    [RelayCommand] private void ToggleDocuments() => ShowDocuments = !ShowDocuments;
    [RelayCommand] private void ToggleOther() => ShowOther = !ShowOther;

    [ObservableProperty] public partial string SshPrivateKey { get; set; } = "";
    [ObservableProperty] public partial string SshPublicKey { get; set; } = "";
    [ObservableProperty] public partial string SshFingerprint { get; private set; } = "";
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(HasSshHint))] public partial string? SshHint { get; private set; }
    public bool HasSshHint => SshHint is not null;
    [ObservableProperty] public partial bool RevealSsh { get; set; }
    [RelayCommand] private void ToggleRevealSsh() => RevealSsh = !RevealSsh;
    [ObservableProperty] public partial bool PublicCopied { get; private set; }

    /// <summary>A private key pasted: its public key and fingerprint follow, when it is one Passwordkept reads.</summary>
    partial void OnSshPrivateKeyChanged(string value)
    {
        if (_loading) return;
        if (value.Trim().Length == 0) { SshHint = null; return; }
        if (SshKeys.Describe(value) is { } key)
        {
            SshPublicKey = key.PublicKey;
            SshHint = null;
        }
        else SshHint = Loc.Instance["Ssh_Unreadable"];
    }

    partial void OnSshPublicKeyChanged(string value) => SshFingerprint = SshKeys.FingerprintOfLine(value) ?? "";

    [RelayCommand]
    private async Task GenerateSshKeyAsync()
    {
        if (SshPrivateKey.Trim().Length > 0 && !await _main.AskAsync(Loc.Instance["Ssh_ReplaceConfirm"], Loc.Instance["Ssh_Replace"], new AskOptions(Danger: true))) return;
        var key = SshKeys.Generate();
        _loading = true;
        SshPrivateKey = key.PrivateKey;
        _loading = false;
        SshPublicKey = key.PublicKey;
        SshHint = null;
    }

    [RelayCommand]
    private async Task CopyPublicKeyAsync()
    {
        if (SshPublicKey.Length == 0) return;
        await _main.CopyAsync(SshPublicKey, false);
        PublicCopied = true;
        await Task.Delay(1500);
        PublicCopied = false;
    }

    private bool _loading;

    private void LoadParts(VaultEntry entry)
    {
        _loading = true;
        string P(string key) => entry.Part(Kind, key);
        switch (Kind)
        {
            case ItemKind.Card:
                CardholderName = P("cardholderName");
                CardBrand = P("brand");
                CardNumber = P("number");
                CardExpiry = ItemParts.Expiry(P("expMonth"), P("expYear"));
                CardCode = P("code");
                ShowOther = CardBrand.Length > 0;
                break;
            case ItemKind.Identity:
                IdTitle = P("title"); FirstName = P("firstName"); MiddleName = P("middleName"); LastName = P("lastName");
                IdUserName = P("username"); Company = P("company"); Email = P("email"); Phone = P("phone");
                Address1 = P("address1"); Address2 = P("address2"); Address3 = P("address3"); City = P("city");
                State = P("state"); PostalCode = P("postalCode"); Country = P("country");
                Ssn = P("ssn"); Passport = P("passportNumber"); License = P("licenseNumber");
                ShowAddress = new[] { Address1, Address2, Address3, City, State, PostalCode, Country }.Any(x => x.Length > 0);
                ShowDocuments = new[] { Ssn, Passport, License }.Any(x => x.Length > 0);
                ShowOther = new[] { IdTitle, MiddleName, IdUserName, Company }.Any(x => x.Length > 0);
                break;
            case ItemKind.SshKey:
                SshPrivateKey = P("privateKey");
                SshPublicKey = P("publicKey");
                if (SshPublicKey.Length == 0 && SshKeys.Describe(SshPrivateKey) is { } k) SshPublicKey = k.PublicKey;
                break;
        }
        _loading = false;
    }

    /// <summary>The expiry must read as a date: "03/27". The brand is guessed from the number when left empty.</summary>
    private bool CheckParts()
    {
        if (IsCard && ItemParts.ParseExpiry(CardExpiry) is null)
        {
            ExpiryHint = Loc.Instance["Card_ExpiryHint"];
            return false;
        }
        if (IsCard && CardBrand.Trim().Length == 0) CardBrand = GuessBrand(CardNumber);
        return true;
    }

    private IEnumerable<(string Key, string Value)> PartValues()
    {
        switch (Kind)
        {
            case ItemKind.Card:
                var (month, year) = ItemParts.ParseExpiry(CardExpiry) ?? ("", "");
                return [("cardholderName", CardholderName.Trim()), ("brand", CardBrand.Trim()), ("number", CardNumber.Replace(" ", "").Trim()),
                        ("expMonth", month), ("expYear", year), ("code", CardCode.Trim())];
            case ItemKind.Identity:
                return [("title", IdTitle.Trim()), ("firstName", FirstName.Trim()), ("middleName", MiddleName.Trim()), ("lastName", LastName.Trim()),
                        ("username", IdUserName.Trim()), ("company", Company.Trim()), ("email", Email.Trim()), ("phone", Phone.Trim()),
                        ("address1", Address1.Trim()), ("address2", Address2.Trim()), ("address3", Address3.Trim()), ("city", City.Trim()),
                        ("state", State.Trim()), ("postalCode", PostalCode.Trim()), ("country", Country.Trim()),
                        ("ssn", Ssn.Trim()), ("passportNumber", Passport.Trim()), ("licenseNumber", License.Trim())];
            case ItemKind.SshKey:
                var priv = SshPrivateKey.Replace("\r\n", "\n").Trim();
                return [("privateKey", priv.Length > 0 ? priv + "\n" : ""), ("publicKey", SshPublicKey.Trim()), ("keyFingerprint", SshFingerprint)];
            default:
                return [];
        }
    }

    /// <summary>Visa, Mastercard, American Express… from the first digits, as the Bitwarden apps write them.</summary>
    internal static string GuessBrand(string number)
    {
        var d = new string(number.Where(char.IsDigit).ToArray());
        if (d.Length < 2) return "";
        var two = int.Parse(d[..2], System.Globalization.CultureInfo.InvariantCulture);
        var four = d.Length >= 4 ? int.Parse(d[..4], System.Globalization.CultureInfo.InvariantCulture) : 0;
        if (d[0] == '4') return "Visa";
        if (two is >= 51 and <= 55 || four is >= 2221 and <= 2720) return "Mastercard";
        if (two is 34 or 37) return "Amex";
        if (d.StartsWith("6011", StringComparison.Ordinal) || two == 65) return "Discover";
        if (four is >= 3528 and <= 3589) return "JCB";
        if (two is 36 or 38 || four is >= 3000 and <= 3059) return "Diners Club";
        if (two is 50 or (>= 56 and <= 69)) return "Maestro";
        return "";
    }

    /// <summary>"Lavoro › Banca": a subfolder shows where it is.</summary>
    private static string FolderPath(VaultGroup g)
    {
        var names = new List<string>();
        for (var x = g; x is not null && !x.IsRoot; x = x.Parent) names.Insert(0, x.Name);
        return string.Join(" › ", names);
    }
}
