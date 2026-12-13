// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Passwordlisted.Core;
using Vault.App.Services;
using Vault.Core.Security;

namespace Vault.App.ViewModels;

public enum GeneratedKind { Words, Mixed, NoSymbols }

public sealed partial class GeneratedPassword(GeneratorViewModel owner, GeneratedKind kind) : ObservableObject
{
    public GeneratedKind Kind { get; } = kind;
    [ObservableProperty] public partial string Password { get; private set; } = "";
    [RelayCommand] public void Generate() => Password = owner.Draw(Kind);
    [RelayCommand] private void Use() => owner.Use(Password);
    /// <summary>Copies it, cleared from the clipboard like any copied password.</summary>
    [RelayCommand] private Task CopyAsync() => owner.Copy(Password);
    public bool CanCopy => owner.CanCopy;
}

/// <summary>
/// Three new passwords, one per situation, as in Passwordlisted: words to remember, every kind of
/// character, letters and digits only. Each one is drawn again while it is in the leaked lists or
/// holds a predictable piece.
/// </summary>
public sealed partial class GeneratorViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly LeakService _leaks;
    private readonly Action<string> _use;
    private readonly Func<string, Task>? _copy;

    public GeneratorViewModel(AppSettings settings, LeakService leaks, Action<string> use, Func<string, Task>? copy = null)
    {
        _settings = settings;
        _leaks = leaks;
        _use = use;
        _copy = copy;
        var o = settings.Generator;
        WordCount = Math.Clamp(o.WordCount, 4, 10);
        WordLanguageIndex = Math.Max(0, Array.IndexOf(WordListCodes, o.WordLanguage.Length > 0 ? o.WordLanguage : Loc.Instance.CurrentCode.Split('-')[0]));
        Length = Math.Clamp(o.Length, PasswordStrength.RecommendedLength, 64);
        Symbols = string.IsNullOrEmpty(o.Symbols) ? PasswordGenerator.Symbols : o.Symbols;
        ExcludeLookAlike = o.ExcludeLookAlike;
        Separator = Separators.Contains(o.Separator) ? o.Separator : "-";
        Capitalize = o.Capitalize;
        AddDigit = o.AddDigit;
        UseUppercase = o.UseUppercase;
        UseLowercase = o.UseLowercase;
        UseDigits = o.UseDigits;
        UseSymbols = o.UseSymbols;
        if (!UseUppercase && !UseLowercase && !UseDigits && !UseSymbols) UseLowercase = true;
        UseHex = o.UseHex;
        Words = new GeneratedPassword(this, GeneratedKind.Words);
        Mixed = new GeneratedPassword(this, GeneratedKind.Mixed);
        NoSymbols = new GeneratedPassword(this, GeneratedKind.NoSymbols);
        _ready = true;
        GenerateAll();
    }

    private readonly bool _ready;

    public GeneratedPassword Words { get; }
    public GeneratedPassword Mixed { get; }
    public GeneratedPassword NoSymbols { get; }

    public static readonly string[] WordListCodes = ["it", "en", "sr"];
    public IReadOnlyList<string> WordLanguages => WordListCodes.Select(c => Loc.Instance["Lang_" + c]).ToList();

    [ObservableProperty] public partial int WordCount { get; set; }
    [ObservableProperty] public partial int WordLanguageIndex { get; set; }
    [ObservableProperty] public partial int Length { get; set; }
    [ObservableProperty] public partial string Symbols { get; set; } = PasswordGenerator.Symbols;
    [ObservableProperty] public partial bool ExcludeLookAlike { get; set; }
    [ObservableProperty] public partial bool ShowOptions { get; set; }

    // Words: as in Passwordlisted
    public IReadOnlyList<string> Separators { get; } = ["-", ".", "_", " "];
    [ObservableProperty] public partial string Separator { get; set; } = "-";
    [ObservableProperty] public partial bool Capitalize { get; set; }
    [ObservableProperty] public partial bool AddDigit { get; set; }
    partial void OnSeparatorChanged(string value) => Changed(() => Words.Generate());
    partial void OnCapitalizeChanged(bool value) => Changed(() => Words.Generate());
    partial void OnAddDigitChanged(bool value) => Changed(() => Words.Generate());

    // "Va bene quasi ovunque": the kinds of character, or hexadecimal
    [ObservableProperty] public partial bool UseUppercase { get; set; } = true;
    [ObservableProperty] public partial bool UseLowercase { get; set; } = true;
    [ObservableProperty] public partial bool UseDigits { get; set; } = true;
    [ObservableProperty] public partial bool UseSymbols { get; set; } = true;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(KindsEnabled))]
    public partial bool UseHex { get; set; }
    /// <summary>Hexadecimal is a set of its own: the four kinds do not apply.</summary>
    public bool KindsEnabled => !UseHex;
    partial void OnUseUppercaseChanged(bool value) => KeepOneKind(value);
    partial void OnUseLowercaseChanged(bool value) => KeepOneKind(value);
    partial void OnUseDigitsChanged(bool value) => KeepOneKind(value);
    partial void OnUseSymbolsChanged(bool value) => KeepOneKind(value);
    partial void OnUseHexChanged(bool value) => Changed(() => Mixed.Generate());

    /// <summary>At least one kind stays on: switching off the last one turns lowercase letters back on.</summary>
    private void KeepOneKind(bool value)
    {
        if (!value && !UseUppercase && !UseLowercase && !UseDigits && !UseSymbols) UseLowercase = true;
        else Changed(() => Mixed.Generate());
    }

    /// <summary>Back to the usual symbols.</summary>
    [RelayCommand] private void ResetSymbols() => Symbols = PasswordGenerator.Symbols;

    /// <summary>The kinds switched on; symbols count only while a usable one is left in the box.</summary>
    private CharacterKinds MixedKinds
    {
        get
        {
            var kinds = (UseUppercase ? CharacterKinds.Uppercase : 0) | (UseLowercase ? CharacterKinds.Lowercase : 0) |
                        (UseDigits ? CharacterKinds.Digits : 0) |
                        (UseSymbols && PasswordGenerator.CleanSymbols(Symbols).Length > 0 ? CharacterKinds.Symbols : 0);
            return kinds == CharacterKinds.None ? CharacterKinds.Lowercase : kinds;
        }
    }

    partial void OnWordCountChanged(int value) => Changed(() => Words.Generate());
    partial void OnWordLanguageIndexChanged(int value) => Changed(() => Words.Generate());
    partial void OnLengthChanged(int value) => Changed(() => { Mixed.Generate(); NoSymbols.Generate(); });
    partial void OnSymbolsChanged(string value) => Changed(() => Mixed.Generate());
    partial void OnExcludeLookAlikeChanged(bool value) => Changed(() => { Mixed.Generate(); NoSymbols.Generate(); });

    private void Changed(Action regenerate)
    {
        if (!_ready) return;
        regenerate();
        var o = _settings.Generator;
        o.WordCount = WordCount;
        o.WordLanguage = WordListCodes[Math.Clamp(WordLanguageIndex, 0, WordListCodes.Length - 1)];
        o.Length = Length;
        o.Symbols = Symbols;
        o.ExcludeLookAlike = ExcludeLookAlike;
        o.Separator = Separator;
        o.Capitalize = Capitalize;
        o.AddDigit = AddDigit;
        o.UseUppercase = UseUppercase;
        o.UseLowercase = UseLowercase;
        o.UseDigits = UseDigits;
        o.UseSymbols = UseSymbols;
        o.UseHex = UseHex;
        _settings.Save();
    }

    [RelayCommand]
    public void GenerateAll()
    {
        Words.Generate();
        Mixed.Generate();
        NoSymbols.Generate();
    }

    [RelayCommand] private void ToggleOptions() => ShowOptions = !ShowOptions;

    internal void Use(string password) => _use(password);
    internal bool CanCopy => _copy is not null;
    internal Task Copy(string password) => _copy?.Invoke(password) ?? Task.CompletedTask;

    internal string Draw(GeneratedKind kind)
    {
        var candidate = "";
        for (var attempt = 0; attempt < 50; attempt++)
        {
            candidate = kind switch
            {
                GeneratedKind.Words => PasswordGenerator.Words(WordList(WordListCodes[Math.Clamp(WordLanguageIndex, 0, WordListCodes.Length - 1)]), WordCount, Separator, Capitalize, AddDigit),
                GeneratedKind.NoSymbols => PasswordGenerator.Characters(Length, CharacterKinds.All & ~CharacterKinds.Symbols, ExcludeLookAlike),
                _ when UseHex => PasswordGenerator.Hex(Length),
                _ => PasswordGenerator.Characters(Length, MixedKinds, ExcludeLookAlike, Symbols),
            };
            if (PasswordPatterns.Find(candidate).Kinds != PatternKind.None) continue;
            var issues = SecurityCheck.CheckOne(candidate, _leaks.Checker, out _);
            if ((issues & (PasswordIssue.Leaked | PasswordIssue.SimpleFormLeaked)) == 0) break;
        }
        return candidate;
    }

    private static readonly Dictionary<string, string[]> Lists = [];

    private static string[] WordList(string code)
    {
        lock (Lists)
        {
            if (Lists.TryGetValue(code, out var l)) return l;
            using var s = typeof(GeneratorViewModel).Assembly.GetManifestResourceStream($"Vault.App.Words.{code}.txt")!;
            using var r = new StreamReader(s);
            return Lists[code] = r.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }
    }
}
