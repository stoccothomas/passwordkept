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
        // Ctrl/Cmd+click and Shift+click on a row choose several: the click itself only knows it was a click.
        AddHandler(PointerPressedEvent, (_, e) =>
        {
            if (Vm is not { } vm) return;
            vm.ClickToggle = e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta);
            vm.ClickRange = e.KeyModifiers.HasFlag(KeyModifiers.Shift);
        }, RoutingStrategies.Tunnel, handledEventsToo: true);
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

    /// <summary>A collection asked from the right-click in the sidebar: the company page scrolls to its row.</summary>
    private void OnCollectionRowContext(object? sender, EventArgs e)
    {
        if (sender is not Control box || box.DataContext is not CollectionRow row) return;
        void Show() => Avalonia.Threading.Dispatcher.UIThread.Post(() => box.BringIntoView(), Avalonia.Threading.DispatcherPriority.Background);
        if (row.Focused > 0) Show();
        row.PropertyChanged += (_, a) =>
        {
            if (box.DataContext != row) return;
            if (a.PropertyName == nameof(CollectionRow.Focused)) Show();
            // The people arrive a moment later and make the row taller: shown whole once they are in.
            if (a.PropertyName == nameof(CollectionRow.Expanded) && row.Expanded && row.Focused > 0) Show();
        };
        row.People.CollectionChanged += (_, _) => { if (box.DataContext == row && row.Focused > 0 && row.Expanded) Show(); };
    }

    private void OnKey(object? sender, KeyEventArgs e)
    {
        // A row chosen with the keyboard (Enter, Space): Ctrl/Cmd adds it to the others, Shift takes the range.
        if (Vm is { } kv && e.Key is Key.Enter or Key.Space)
        {
            kv.ClickToggle = e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta);
            kv.ClickRange = e.KeyModifiers.HasFlag(KeyModifiers.Shift);
        }
        if (e.Key == Key.Escape && Vm is { ShowBulkBar: true } ev && TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() is not TextBox)
        {
            ev.CloseBulkCommand.Execute(null);
            e.Handled = true;
            return;
        }
        if (!e.KeyModifiers.HasFlag(KeyModifiers.Control) && !e.KeyModifiers.HasFlag(KeyModifiers.Meta)) return;
        switch (e.Key)
        {
            // Every row of the list, when the focus is not in a text box (there it selects the text).
            case Key.A when TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() is not TextBox:
                Vm?.CheckAllCommand.Execute(null); e.Handled = true; break;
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
