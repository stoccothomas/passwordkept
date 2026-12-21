// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.Core;
using Vault.App.Services;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Vault.Core.Security;

namespace Vault.App.ViewModels;

/// <summary>A new archive: the master password, twice, judged by the 2025 rules; then where to save it.</summary>
public sealed partial class CreateViewModel : ViewModelBase
{
    private readonly ShellViewModel _shell;

    public CreateViewModel(ShellViewModel shell) => _shell = shell;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(IsGood), nameof(FeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(CreateCommand))]
    public partial string Password { get; set; } = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Feedback), nameof(IsGood), nameof(FeedbackIsProblem))]
    [NotifyCanExecuteChangedFor(nameof(CreateCommand))]
    public partial string Repeat { get; set; } = "";

    [ObservableProperty] public partial bool Reveal { get; set; }
    [ObservableProperty] public partial string? Error { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CreateCommand))]
    public partial bool IsBusy { get; set; }

    /// <summary>What is still wrong with the master password, in one line; empty when all is fine.</summary>
    public string Feedback => FeedbackFor(Password, Repeat, _shell);

    /// <summary>The password typed does not go: the line is shown in red, so it is not missed.</summary>
    public bool FeedbackIsProblem => Password.Length > 0 && Feedback.Length > 0;

    /// <summary>The same rules for the master password of an archive and of an account on a server.</summary>
    internal static string FeedbackFor(string password, string repeat, ShellViewModel shell)
    {
        if (password.Length == 0) return Loc.Instance.Format("Create_Rule", PasswordStrength.RecommendedLength);
        var issues = SecurityCheck.CheckOne(password, shell.Leaks.Checker, out _);
        if (issues.HasFlag(PasswordIssue.Leaked)) return Loc.Instance["Create_Leaked"];
        if (issues.HasFlag(PasswordIssue.SimpleFormLeaked)) return Loc.Instance["Create_SimpleLeaked"];
        var length = PasswordPatterns.Find(password).RemainingLength;
        if (length < PasswordStrength.RecommendedLength) return Loc.Instance.Format("Create_TooShort", length, PasswordStrength.RecommendedLength);
        if (repeat.Length > 0 && repeat != password) return Loc.Instance["Create_Mismatch"];
        return "";
    }

    public bool IsGood => Password.Length > 0 && Feedback.Length == 0;

    private bool CanCreate() => IsGood && Repeat == Password && !IsBusy;

    [RelayCommand(CanExecute = nameof(CanCreate))]
    private async Task CreateAsync()
    {
        var path = await Ui.PickArchiveToSaveAsync(Loc.Instance["Create_SaveAs"], Loc.Instance["Create_DefaultName"] + ".kdbx");
        if (path is null) return;
        IsBusy = true;
        try
        {
            var name = Path.GetFileNameWithoutExtension(path);
            var key = new CompositeKey(Password);
            var db = await Task.Run(() =>
            {
                var d = VaultDatabase.Create(name, key, KdfCalibration.ForAboutOneSecond());
                d.Save(path);
                return d;
            });
            Password = Repeat = "";
            if (_shell.Settings.UseServer) { _shell.Settings.UseServer = false; _shell.Settings.Save(); }
            _shell.ShowMain(db);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Error = e.Message; }
        finally { IsBusy = false; }
    }

    [RelayCommand] private void ToggleReveal() => Reveal = !Reveal;
    [RelayCommand] private void Back() => _shell.ShowUnlock(_shell.Settings.LastFile);
}
