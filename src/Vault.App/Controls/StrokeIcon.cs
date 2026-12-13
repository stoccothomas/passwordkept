// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
namespace Vault.App.Controls;

public class StrokeIcon : Control
{
    public static readonly StyledProperty<Geometry?> DataProperty = AvaloniaProperty.Register<StrokeIcon, Geometry?>(nameof(Data));
    public static readonly StyledProperty<IBrush?> StrokeProperty = AvaloniaProperty.Register<StrokeIcon, IBrush?>(nameof(Stroke), Brushes.White);
    public static readonly StyledProperty<double> StrokeThicknessProperty = AvaloniaProperty.Register<StrokeIcon, double>(nameof(StrokeThickness), 2);
    static StrokeIcon() => AffectsRender<StrokeIcon>(DataProperty, StrokeProperty, StrokeThicknessProperty);
    public Geometry? Data { get => GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public IBrush? Stroke { get => GetValue(StrokeProperty); set => SetValue(StrokeProperty, value); }
    public double StrokeThickness { get => GetValue(StrokeThicknessProperty); set => SetValue(StrokeThicknessProperty, value); }
    protected override Size MeasureOverride(Size availableSize) => new(double.IsNaN(Width) ? 20 : Width, double.IsNaN(Height) ? 20 : Height);
    public override void Render(DrawingContext context)
    {
        if (Data is null || Stroke is null) return;
        var scale = Math.Min(Bounds.Width, Bounds.Height) / 24.0;
        var pen = new Pen(Stroke, StrokeThickness, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        using (context.PushTransform(Matrix.CreateScale(scale, scale))) context.DrawGeometry(null, pen, Data);
    }
}

public static class Icons
{
    static Geometry G(string s) => Geometry.Parse(s);
    public static Geometry Lock { get; } = G("M6 11 L18 11 L18 21 L6 21 Z M8.5 11 L8.5 7.5 C8.5 3.5 15.5 3.5 15.5 7.5 L15.5 11 M12 15 L12 17.5");
    public static Geometry Key { get; } = G("M10.5 12 A4.5 4.5 0 1 1 1.5 12 A4.5 4.5 0 1 1 10.5 12 Z M10.5 12 L22 12 M18 12 L18 16 M21 12 L21 15");
    public static Geometry Note { get; } = G("M6 3 L15 3 L19 7 L19 21 L6 21 Z M15 3 L15 7 L19 7 M9 11 L16 11 M9 14.5 L16 14.5 M9 18 L13 18");
    public static Geometry License { get; } = G("M4 4 L20 4 L20 16 L4 16 Z M8 8 L16 8 M8 11.5 L13 11.5 M15 16 L15 21 L17 19.5 L19 21 L19 16");
    public static Geometry Card { get; } = G("M3 6 L21 6 L21 18 L3 18 Z M3 10 L21 10 M6 14.5 L10 14.5");
    public static Geometry Id { get; } = G("M3 5 L21 5 L21 19 L3 19 Z M10.5 10 A2 2 0 1 1 6.5 10 A2 2 0 1 1 10.5 10 Z M5.5 16 C6 13.5 11 13.5 11.5 16 M14 10 L18.5 10 M14 13.5 L18.5 13.5");
    public static Geometry Terminal { get; } = G("M3 5 L21 5 L21 19 L3 19 Z M7 10 L10 12.5 L7 15 M12.5 15 L17 15");
    public static Geometry ChevronDown { get; } = G("M6 9 L12 15 L18 9");
    public static Geometry ChevronRight { get; } = G("M9 6 L15 12 L9 18");
    public static Geometry Wifi { get; } = G("M2.5 9 C7.5 4.5 16.5 4.5 21.5 9 M5.5 12.5 C9 9.5 15 9.5 18.5 12.5 M8.5 16 C10.5 14.3 13.5 14.3 15.5 16 M12 19.5 L12 19.51");
    public static Geometry Server { get; } = G("M4 4 L20 4 L20 10 L4 10 Z M4 14 L20 14 L20 20 L4 20 Z M7.5 7 L7.51 7 M7.5 17 L7.51 17 M11 7 L16.5 7 M11 17 L16.5 17");
    public static Geometry Star { get; } = G("M12 3 L14.7 8.8 L21 9.5 L16.3 13.8 L17.6 20 L12 16.8 L6.4 20 L7.7 13.8 L3 9.5 L9.3 8.8 Z");
    public static Geometry Grid { get; } = G("M4 4 L10 4 L10 10 L4 10 Z M14 4 L20 4 L20 10 L14 10 Z M4 14 L10 14 L10 20 L4 20 Z M14 14 L20 14 L20 20 L14 20 Z");
    public static Geometry Folder { get; } = G("M3 7 C3 5.9 3.9 5 5 5 L9 5 L11 7 L19 7 C20.1 7 21 7.9 21 9 L21 17 C21 18.1 20.1 19 19 19 L5 19 C3.9 19 3 18.1 3 17 Z");
    public static Geometry Shield { get; } = G("M12 3 L19 6 L19 11 C19 15.5 16 19.3 12 21 C8 19.3 5 15.5 5 11 L5 6 Z M9 12 L11 14 L15 10");
    public static Geometry Search { get; } = G("M17 10.5 A6.5 6.5 0 1 1 4 10.5 A6.5 6.5 0 1 1 17 10.5 Z M15.2 15.2 L20 20");
    public static Geometry Plus { get; } = G("M12 5 L12 19 M5 12 L19 12");
    public static Geometry Copy { get; } = G("M9 9 L20 9 L20 20 L9 20 Z M5 15 L4 15 L4 4 L15 4 L15 5");
    public static Geometry Eye { get; } = G("M2.5 12 C2.5 12 6 5 12 5 C18 5 21.5 12 21.5 12 C21.5 12 18 19 12 19 C6 19 2.5 12 2.5 12 Z M15 12 A3 3 0 1 1 9 12 A3 3 0 1 1 15 12 Z");
    public static Geometry External { get; } = G("M14 4 L20 4 L20 10 M20 4 L11 13 M18 14 L18 20 L4 20 L4 6 L10 6");
    public static Geometry Edit { get; } = G("M4 20 L8 19 L19 8 L16 5 L5 16 Z M14 7 L17 10");
    public static Geometry Check { get; } = G("M20 6 L9 17 L4 12");
    public static Geometry Warning { get; } = G("M12 3 L21.5 20 L2.5 20 Z M12 10 L12 14 M12 17.5 L12 17.51");
    public static Geometry AlertCircle { get; } = G("M12 3 A9 9 0 1 0 12.01 3 Z M12 7.5 L12 13 M12 16.5 L12 16.51");
    public static Geometry Exclamation { get; } = G("M12 5 L12 13.5 M12 18.5 L12 18.51");
    public static Geometry Clock { get; } = G("M21 12 A9 9 0 1 1 3 12 A9 9 0 1 1 21 12 Z M12 7 L12 12 L15.5 14");
    public static Geometry Paperclip { get; } = G("M20 11.5 L12.2 19.3 C10 21.5 6.5 21.5 4.4 19.3 C2.3 17.2 2.3 13.7 4.4 11.6 L12.3 3.7 C13.8 2.2 16.2 2.2 17.7 3.7 C19.2 5.2 19.2 7.6 17.7 9.1 L10 16.8 C9.2 17.6 7.9 17.6 7.2 16.8 C6.4 16 6.4 14.8 7.2 14 L14.3 6.9");
    public static Geometry File { get; } = G("M6 3 L14 3 L19 8 L19 21 L6 21 Z M14 3 L14 8 L19 8");
    public static Geometry Generate { get; } = G("M21 12 A9 9 0 1 1 18.4 5.6 M21 3 L21 9 L15 9");
    public static Geometry FolderPlus { get; } = G("M3 7 C3 5.9 3.9 5 5 5 L9 5 L11 7 L19 7 C20.1 7 21 7.9 21 9 L21 17 C21 18.1 20.1 19 19 19 L5 19 C3.9 19 3 18.1 3 17 Z M12 10 L12 16 M9 13 L15 13");
    public static Geometry Trash { get; } = G("M4 7 L20 7 M9 7 L9 4 L15 4 L15 7 M6 7 L7 20 L17 20 L18 7 M10 11 L10 16 M14 11 L14 16");
    public static Geometry Close { get; } = G("M6 6 L18 18 M18 6 L6 18");
    public static Geometry Back { get; } = G("M15 18 L9 12 L15 6");
    public static Geometry Download { get; } = G("M12 4 L12 15 M7 10 L12 15 L17 10 M5 20 L19 20");
    public static Geometry Restore { get; } = G("M3 12 A9 9 0 1 0 5.6 5.6 M3 3 L3 9 L9 9");
    public static Geometry EyeOff { get; } = G("M3 3 L21 21 M10.6 10.6 A2 2 0 0 0 13.4 13.4 M9.4 5.2 C10.2 5.1 11.1 5 12 5 C18 5 21.5 12 21.5 12 C20.7 13.4 19.7 14.7 18.5 15.8 M6.2 6.7 C3.9 8.3 2.5 12 2.5 12 C2.5 12 6 19 12 19 C13.4 19 14.8 18.7 16 18.1");
    public static Geometry Settings { get; } = G("M4 7 L13 7 M17 7 L20 7 M15 5 L15 9 M4 17 L7 17 M11 17 L20 17 M9 15 L9 19 M4 12 L20 12");
}
