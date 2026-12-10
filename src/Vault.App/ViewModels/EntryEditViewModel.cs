// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Model;
using Vault.Core.Security;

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

    public EntryEditViewModel(MainViewModel main, VaultEntry? entry, VaultGroup group, bool note = false)
    {
        _main = main;
        _entry = entry;
        IsNote = entry?.IsNote ?? note;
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
            foreach (var c in entry.CustomFields.Where(c => !c.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)))
                CustomFields.Add(new CustomFieldRow(this) { Name = c.Name, Value = c.Value, Protected = c.Protected });
            PasskeyText = entry.Passkey is { } pk ? Loc.Instance.Format("Edit_Passkey", pk.UserName.Length > 0 ? $"{pk.RpId} · {pk.UserName}" : pk.RpId) : null;
            foreach (var a in entry.Attachments) Attachments.Add(a.Name);
        }
        Generator = new GeneratorViewModel(main.Settings, main.Leaks, p => { Password = p; ShowGenerator = false; });
    }

    /// <summary>The server keeps no attachments: on a server account they cannot be added.</summary>
    public bool CanAttach => !_main.IsServer;

    public bool IsNew => _entry is null;
    public bool IsExisting => _entry is not null;
    public string Heading => IsNew ? Loc.Instance[IsNote ? "Edit_NewNote" : "Edit_NewTitle"] : _entry!.Title;

    /// <summary>A note has only a title, a folder, its text, extra fields and attachments.</summary>
    public bool IsNote { get; }
    public bool IsAccount => !IsNote;

    [ObservableProperty] public partial string Title { get; set; } = "";
    [ObservableProperty] public partial string UserName { get; set; } = "";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PasswordHint), nameof(HasPasswordHint))]
    public partial string Password { get; set; } = "";
    [ObservableProperty] public partial string Url { get; set; } = "";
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
            var issues = SecurityCheck.CheckOne(Password, _main.Leaks.Database, out var form);
            if (issues.HasFlag(PasswordIssue.Leaked)) return Loc.Instance["Issue_Leaked"];
            if (issues.HasFlag(PasswordIssue.SimpleFormLeaked)) return Loc.Instance.Format("Issue_SimpleLeaked", form);
            if (issues.HasFlag(PasswordIssue.Weak)) return Loc.Instance["Issue_Weak"];
            return null;
        }
    }

    public bool HasPasswordHint => PasswordHint is not null;

    [RelayCommand] private void ToggleReveal() => Reveal = !Reveal;
    [RelayCommand] private void ToggleGenerator() => ShowGenerator = !ShowGenerator;
    [RelayCommand] private void AddField() => CustomFields.Add(new CustomFieldRow(this));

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

    [RelayCommand]
    private async Task SaveAsync()
    {
        var entry = _entry ?? SelectedGroup.Group.AddEntry(Title);
        entry.Edit(e =>
        {
            e.Title = Title;
            e.UserName = UserName;
            e.Password = Password;
            e.Url = Url;
            e.Notes = Notes;
            var keep = CustomFields.Where(c => c.Name.Trim().Length > 0 && !VaultEntry.StandardFields.Contains(c.Name.Trim())
                                               && !c.Name.Trim().StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)).ToList();
            foreach (var old in entry.CustomFields.Where(o => keep.All(k => k.Name.Trim() != o.Name)
                                                              && !o.Name.StartsWith(Vault.Core.Browser.Passkey.Prefix, StringComparison.Ordinal)))
                e.Remove(old.Name);
            if (_removePasskey) e.RemovePasskey();
            foreach (var c in keep) e.Set(c.Name.Trim(), c.Value, c.Protected);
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
        _entry.Delete();
        await _main.CommitAsync(null);
    }

    /// <summary>"Lavoro › Banca": a subfolder shows where it is.</summary>
    private static string FolderPath(VaultGroup g)
    {
        var names = new List<string>();
        for (var x = g; x is not null && !x.IsRoot; x = x.Parent) names.Insert(0, x.Name);
        return string.Join(" › ", names);
    }
}
