// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using Avalonia.Data;

namespace Vault.App.Services;

public sealed record LanguageInfo(string Code, string NativeName)
{
    public override string ToString() => NativeName;
}

/// <summary>
/// Translations from Lang/*.json (embedded). English (en.json) is the reference and the fallback:
/// a key missing in another language shows the English text. Adding a language = adding one file.
/// </summary>
public sealed class Loc : INotifyPropertyChanged
{
    public static Loc Instance { get; } = new();

    private readonly Dictionary<string, Dictionary<string, string>> _languages = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _current;
    private readonly Dictionary<string, string> _fallback;

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action? LanguageChanged;

    /// <summary>How many follow <see cref="LanguageChanged"/> now: a control left subscribed after it left the screen would keep its views alive (checked by the tests).</summary>
    public int LanguageListeners => LanguageChanged?.GetInvocationList().Length ?? 0;

    public string CurrentCode { get; private set; } = "en";
    public CultureInfo Culture { get; private set; } = CultureInfo.GetCultureInfo("en");
    public IReadOnlyList<LanguageInfo> Available { get; }

    private Loc()
    {
        var asm = Assembly.GetExecutingAssembly();
        foreach (var name in asm.GetManifestResourceNames().Where(n => n.EndsWith(".json", StringComparison.Ordinal) && n.Contains(".Lang.")))
        {
            using var stream = asm.GetManifestResourceStream(name)!;
            var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(stream) ?? new();
            var code = Path.GetFileNameWithoutExtension(name[(name.IndexOf(".Lang.", StringComparison.Ordinal) + 6)..]);
            _languages[code] = dict;
        }
        _fallback = _languages.TryGetValue("en", out var en) ? en : new Dictionary<string, string>();
        _current = _fallback;
        Available = _languages
            .Select(kv => new LanguageInfo(kv.Key, kv.Value.GetValueOrDefault("_language", kv.Key)))
            .OrderBy(l => l.Code == "en" ? 0 : 1).ThenBy(l => l.NativeName, StringComparer.CurrentCulture)
            .ToList();
    }

    public string this[string key] =>
        _current.TryGetValue(key, out var value) ? value
        : _fallback.TryGetValue(key, out var fb) ? fb
        : $"[{key}]";

    public string Format(string key, params object?[] args) => string.Format(Culture, this[key], args);

    /// <summary>
    /// "{n} …" in the form the language wants for <paramref name="n"/>: the keys <paramref name="key"/>None (0), One, Few and
    /// Many, each with {0}. Serbian takes One for 1, 21, 31… and Few for 2–4, 22–24…; the others One for 1 only.
    /// </summary>
    public string Count(string key, int n)
    {
        if (n == 0) return this[key + "None"];
        string form;
        if (CurrentCode.StartsWith("sr", StringComparison.Ordinal))
            form = n % 10 == 1 && n % 100 != 11 ? "One" : n % 10 is >= 2 and <= 4 && n % 100 is < 12 or > 14 ? "Few" : "Many";
        else form = n == 1 ? "One" : "Many";
        return Format(key + form, n);
    }

    /// <summary>Sets the language; empty or null follows the operating system.</summary>
    public void SetLanguage(string? code)
    {
        var resolved = Resolve(code);
        CurrentCode = resolved;
        _current = _languages[resolved];
        // English with the dates day first, as in the rest of Europe (en-US would write 12/9 for 9 December).
        var cultureName = resolved == "en" ? "en-GB" : resolved;
        try { Culture = CultureInfo.GetCultureInfo(cultureName); } catch (CultureNotFoundException) { Culture = CultureInfo.InvariantCulture; }
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item"));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs("Item[]"));
        LanguageChanged?.Invoke();
    }

    private string Resolve(string? code)
    {
        if (!string.IsNullOrWhiteSpace(code) && _languages.ContainsKey(code)) return _languages.Keys.First(k => k.Equals(code, StringComparison.OrdinalIgnoreCase));
        // Follow the system: exact culture (sr-Latn), then the language alone (it).
        for (var c = CultureInfo.CurrentUICulture; !string.IsNullOrEmpty(c.Name); c = c.Parent)
        {
            var match = _languages.Keys.FirstOrDefault(k => k.Equals(c.Name, StringComparison.OrdinalIgnoreCase));
            if (match is not null) return match;
        }
        // Same language, other script or country: a Serbian system in Cyrillic (sr-Cyrl-RS) gets sr-Latn.
        var lang = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
        var byLanguage = _languages.Keys.FirstOrDefault(k => k.Split('-')[0].Equals(lang, StringComparison.OrdinalIgnoreCase));
        return byLanguage ?? "en";
    }
}

/// <summary>XAML: Text="{loc:T Check_Title}". Updates live when the language changes.</summary>
public sealed class TExtension
{
    public TExtension(string key) => Key = key;
    public string Key { get; set; }

    public object ProvideValue(IServiceProvider serviceProvider) =>
        new ReflectionBinding($"[{Key}]") { Source = Loc.Instance, Mode = BindingMode.OneWay };
}
