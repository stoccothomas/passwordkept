// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Vault.App.Services;

namespace Vault.App.Controls;

/// <summary>
/// A fingerprint to read aloud with another person: its label above, the groups large and well apart, a Copy button.
/// A screen reader hears the label and then the groups one by one, each character on its own.
/// </summary>
public sealed class FingerprintCard : UserControl
{
    public static readonly StyledProperty<string?> LabelProperty = AvaloniaProperty.Register<FingerprintCard, string?>(nameof(Label));
    public static readonly StyledProperty<string?> ValueProperty = AvaloniaProperty.Register<FingerprintCard, string?>(nameof(Value));
    public static readonly StyledProperty<double> ValueSizeProperty = AvaloniaProperty.Register<FingerprintCard, double>(nameof(ValueSize), 19);
    public static readonly StyledProperty<bool> CanCopyProperty = AvaloniaProperty.Register<FingerprintCard, bool>(nameof(CanCopy), true);

    public string? Label { get => GetValue(LabelProperty); set => SetValue(LabelProperty, value); }
    public string? Value { get => GetValue(ValueProperty); set => SetValue(ValueProperty, value); }
    public double ValueSize { get => GetValue(ValueSizeProperty); set => SetValue(ValueSizeProperty, value); }
    public bool CanCopy { get => GetValue(CanCopyProperty); set => SetValue(CanCopyProperty, value); }

    private readonly TextBlock _label = new() { FontSize = 12.5, TextWrapping = TextWrapping.Wrap };
    private readonly WrapPanel _groups = new() { ItemSpacing = 18, LineSpacing = 4, VerticalAlignment = VerticalAlignment.Center };
    private readonly Button _copy = new() { Padding = new Thickness(12, 0), Height = 36, MinHeight = 36, VerticalAlignment = VerticalAlignment.Center };
    private readonly StrokeIcon _copyIcon = new() { Data = Icons.Copy, Width = 15, Height = 15 };
    private readonly StrokeIcon _copiedIcon = new() { Data = Icons.Check, Width = 15, Height = 15, IsVisible = false };
    private readonly TextBlock _copyText = new() { VerticalAlignment = VerticalAlignment.Center };

    public FingerprintCard()
    {
        if (Application.Current?.TryFindResource("SecondaryButton", out var theme) == true && theme is Avalonia.Styling.ControlTheme t) _copy.Theme = t;
        _label.Foreground = Brush("Muted");
        _copyIcon.Stroke = Brush("Text2");
        _copiedIcon.Stroke = Brush("CleanIcon");
        _copy.Content = new StackPanel
        {
            Orientation = Orientation.Horizontal, Spacing = 6,
            Children = { new Panel { Children = { _copyIcon, _copiedIcon }, VerticalAlignment = VerticalAlignment.Center }, _copyText },
        };
        _copy.Click += async (_, _) =>
        {
            if (Value is not { Length: > 0 } v) return;
            await Ui.CopyAsync(v, secret: false, 0);
            _copyIcon.IsVisible = false;
            _copiedIcon.IsVisible = true;
            await Task.Delay(1500);
            _copyIcon.IsVisible = true;
            _copiedIcon.IsVisible = false;
        };
        var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 12 };
        row.Children.Add(_groups);
        Grid.SetColumn(_copy, 1);
        row.Children.Add(_copy);
        Content = new Border
        {
            Background = Brush("SurfaceSunken"), BorderBrush = Brush("Border1"), BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4), Padding = new Thickness(14, 10, 10, 10),
            Child = new StackPanel { Spacing = 6, Children = { _label, row } },
        };
        Update();
    }

    // The language followed only while on screen: a handler left on the static event would keep this control, and the
    // views around it with the archive they show, alive after the lock.
    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Loc.Instance.LanguageChanged -= Update;
        Loc.Instance.LanguageChanged += Update;
        Update();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        Loc.Instance.LanguageChanged -= Update;
        base.OnDetachedFromVisualTree(e);
    }

    private static IBrush? Brush(string key) =>
        Application.Current?.TryFindResource(key, out var b) == true ? b as IBrush : null;

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == LabelProperty || change.Property == ValueProperty || change.Property == ValueSizeProperty || change.Property == CanCopyProperty) Update();
    }

    private void Update()
    {
        _label.Text = Label;
        _label.IsVisible = !string.IsNullOrEmpty(Label);
        var groups = (Value ?? "").Split(['-', ' '], StringSplitOptions.RemoveEmptyEntries);
        _groups.Children.Clear();
        var mono = Application.Current?.TryFindResource("MonoFont", out var f) == true ? f as FontFamily : null;
        foreach (var g in groups)
            _groups.Children.Add(new TextBlock
            {
                Text = g, FontSize = ValueSize, FontWeight = FontWeight.SemiBold, LetterSpacing = 1.2,
                Foreground = Brush("Text1"), FontFamily = mono ?? FontFamily.Default,
            });
        _copyText.Text = Loc.Instance["Common_Copy"];
        _copy.IsVisible = CanCopy && groups.Length > 0;
        var spoken = SpokenGroups(groups);
        AutomationProperties.SetName(_groups, string.IsNullOrEmpty(Label) ? spoken : Label + ": " + spoken);
        AutomationProperties.SetName(_copy, Loc.Instance.Format("Common_CopyOf", Label ?? ""));
        AutomationProperties.SetName(this, string.IsNullOrEmpty(Label) ? spoken : Label + ": " + spoken);
    }

    /// <summary>"C 2 E 7, D 2 6 4, …": read one group at a time, one character at a time.</summary>
    public static string SpokenGroups(IEnumerable<string> groups) => string.Join(", ", groups.Select(g => string.Join(" ", g.ToCharArray())));
}
