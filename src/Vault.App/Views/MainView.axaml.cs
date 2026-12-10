// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Vault.App.ViewModels;

namespace Vault.App.Views;

public partial class MainView : UserControl
{
    public MainView()
    {
        AvaloniaXamlLoader.Load(this);
        // Ctrl/Cmd+F: search; Ctrl/Cmd+N: new account; Ctrl/Cmd+L: lock.
        AddHandler(KeyDownEvent, OnKey, RoutingStrategies.Tunnel);
    }

    private MainViewModel? Vm => DataContext as MainViewModel;

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (Vm is { } vm)
            vm.PropertyChanged += (_, a) =>
            {
                if (a.PropertyName == nameof(MainViewModel.FolderDialogOpen) && vm.FolderDialogOpen)
                    Avalonia.Threading.Dispatcher.UIThread.Post(() => this.FindControl<TextBox>("FolderBox")?.Focus());
            };
    }

    private void OnKey(object? sender, KeyEventArgs e)
    {
        if (!e.KeyModifiers.HasFlag(KeyModifiers.Control) && !e.KeyModifiers.HasFlag(KeyModifiers.Meta)) return;
        switch (e.Key)
        {
            case Key.F: this.FindControl<TextBox>("SearchBox")?.Focus(); e.Handled = true; break;
            case Key.N: Vm?.NewEntryCommand.Execute(null); e.Handled = true; break;
            case Key.L: Vm?.LockCommand.Execute(null); e.Handled = true; break;
        }
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        this.FindControl<TextBox>("SearchBox")?.Focus();
    }
}
