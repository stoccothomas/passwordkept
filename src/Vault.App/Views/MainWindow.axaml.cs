// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Vault.App.Services;
using Vault.App.ViewModels;

namespace Vault.App.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        AvaloniaXamlLoader.Load(this);
        Ui.TopLevel = this;
        AddHandler(KeyDownEvent, (_, _) => Shell?.Activity(), RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(PointerMovedEvent, (_, _) => Shell?.Activity(), RoutingStrategies.Tunnel, handledEventsToo: true);
        Closing += OnClosing;
    }

    private bool _clipboardCleared;

    // The archive locks; a password still on the clipboard is taken off before the program ends (one second at most).
    private async void OnClosing(object? sender, WindowClosingEventArgs e)
    {
        Shell?.Lock();
        if (_clipboardCleared || !Ui.HoldsSecret) return;
        e.Cancel = true;
        _clipboardCleared = true;
        await Ui.ClearBeforeExitAsync();
        Close();
    }

    private ShellViewModel? Shell => DataContext as ShellViewModel;

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == WindowStateProperty && WindowState == WindowState.Minimized) Shell?.OnMinimized();
    }
}
