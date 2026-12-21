// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.VisualTree;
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
        // Drag an account (or the chosen ones) onto a folder of the sidebar to move it there.
        AddHandler(PointerPressedEvent, OnDragPress, RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(PointerMovedEvent, OnDragMove, RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(PointerReleasedEvent, (_, _) => _press = null, RoutingStrategies.Tunnel, handledEventsToo: true);
        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        AddHandler(DragDrop.DragLeaveEvent, (_, e) => { if (NavOf(e) is { } n) n.DropHover = false; });
        AddHandler(DragDrop.DropEvent, OnDrop);
    }

    // ---- drag and drop of accounts onto folders

    private static readonly DataFormat<string> EntriesFormat = DataFormat.CreateInProcessFormat<string>("passwordkept-entries");
    private PointerPressedEventArgs? _press;
    private EntryRow? _pressRow;
    private IReadOnlyList<Vault.Core.Model.VaultEntry>? _dragged;

    private void OnDragPress(object? sender, PointerPressedEventArgs e)
    {
        _press = null;
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        if (e.Source is not Avalonia.Visual v || v.FindAncestorOfType<Button>(includeSelf: true) is not { } b || !b.Classes.Contains("entryrow")) return;
        if (b.DataContext is not EntryRow row) return;
        _press = e;
        _pressRow = row;
    }

    private async void OnDragMove(object? sender, PointerEventArgs e)
    {
        if (_press is not { } press || _pressRow is not { } row || Vm is not { } vm) return;
        var d = e.GetPosition(this) - press.GetPosition(this);
        if (Math.Abs(d.X) < 6 && Math.Abs(d.Y) < 6) return;
        _press = null;
        _dragged = vm.DragEntries(row);
        var data = new DataTransfer();
        data.Add(DataTransferItem.Create(EntriesFormat, string.Join(",", _dragged.Select(x => x.Uuid))));
        try { await DragDrop.DoDragDropAsync(press, data, DragDropEffects.Move); }
        finally
        {
            _dragged = null;
            foreach (var n in vm.Nav) n.DropHover = false;
        }
    }

    private static NavItem? NavOf(DragEventArgs e) =>
        (e.Source as Avalonia.Visual)?.FindAncestorOfType<Button>(includeSelf: true)?.DataContext as NavItem;

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        var target = NavOf(e);
        var ok = target is not null && _dragged is { } d && Vm is { } vm && e.DataTransfer.Contains(EntriesFormat) && vm.CanDropOn(target, d);
        if (Vm is { } m) foreach (var n in m.Nav) n.DropHover = ok && n == target;
        e.DragEffects = ok ? DragDropEffects.Move : DragDropEffects.None;
        e.Handled = true;
    }

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (Vm is not { } vm || _dragged is not { } d || NavOf(e) is not { } target) return;
        foreach (var n in vm.Nav) n.DropHover = false;
        e.Handled = true;
        await vm.DropOnAsync(target, d);
    }

    private MainViewModel? Vm => DataContext as MainViewModel;

    private bool IsInside(Control dialog) =>
        TopLevel.GetTopLevel(this)?.FocusManager?.GetFocusedElement() is Avalonia.Visual v && (v == dialog || dialog.IsVisualAncestorOf(v));

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (Vm is { } vm)
            vm.PropertyChanged += (_, a) =>
            {
                // Opened from a click on the name: the name field, all selected, ready to be typed over.
                if (a.PropertyName == nameof(MainViewModel.Editing) && vm.Editing is not null && vm.FocusNameOnEdit)
                {
                    vm.FocusNameOnEdit = false;
                    Avalonia.Threading.Dispatcher.UIThread.Post(() =>
                    {
                        if (this.FindControl<TextBox>("TitleBox") is { } box) { box.Focus(); box.SelectAll(); }
                    }, Avalonia.Threading.DispatcherPriority.Background);
                }
                if (a.PropertyName == nameof(MainViewModel.FolderDialogOpen) && vm.FolderDialogOpen)
                    Avalonia.Threading.Dispatcher.UIThread.Post(() => this.FindControl<TextBox>("FolderBox")?.Focus());
                // A question opens with the focus inside it: on "Annulla" when the answer cannot be undone, else on the answer.
                if (a.PropertyName == nameof(MainViewModel.ConfirmDialogOpen) && vm.ConfirmDialogOpen)
                    Avalonia.Threading.Dispatcher.UIThread.Post(FocusDialog, Avalonia.Threading.DispatcherPriority.Background);
            };
    }

    private bool DialogOpen => Vm is { ConfirmDialogOpen: true } or { FolderDialogOpen: true } or { LinkDialogOpen: true };

    /// <summary>The card of the dialog on screen: the focus stays inside it while it is open.</summary>
    private Control? OpenDialog => Vm switch
    {
        { ConfirmDialogOpen: true } => this.FindControl<Control>("ConfirmCard"),
        { LinkDialogOpen: true } => this.FindControl<Control>("LinkCard"),
        { FolderDialogOpen: true } => this.FindControl<Control>("FolderCard"),
        _ => null,
    };

    private void FocusDialog()
    {
        if (Vm is not { ConfirmDialogOpen: true } vm) return;
        var target = vm.ConfirmIsDanger || vm.ConfirmFingerprint is not null
            ? this.FindControl<Button>("ConfirmNoButton")
            : this.FindControl<Button>("ConfirmYesButton");
        target?.Focus(NavigationMethod.Tab);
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
        // A dialog open: the shortcuts of the page wait, Escape closes the question, the focus stays in the dialog.
        if (DialogOpen)
        {
            if (e.Key == Key.Escape && Vm is { ConfirmDialogOpen: true } cv)
            {
                cv.ConfirmNoCommand.Execute(null);
                e.Handled = true;
                return;
            }
            if (e.Key == Key.Tab && OpenDialog is { } dialog && !IsInside(dialog))
            {
                var first = dialog.GetVisualDescendants().OfType<InputElement>().FirstOrDefault(c => c.Focusable && c.IsEffectivelyVisible && c.IsEffectivelyEnabled);
                if (first is not null) { first.Focus(NavigationMethod.Tab); e.Handled = true; }
                return;
            }
            var command = e.KeyModifiers.HasFlag(KeyModifiers.Control) || e.KeyModifiers.HasFlag(KeyModifiers.Meta);
            // Ctrl/Cmd+L locks also with a dialog open: the dialog is closed (answered "no"), then the archive locked.
            if (command && e.Key == Key.L)
            {
                Vm?.LockNow();
                e.Handled = true;
                return;
            }
            // Ctrl/Cmd+A still selects the text of a field in the dialog: only the shortcuts of the page are held.
            if (command && e.Key is Key.F or Key.N) e.Handled = true;
            return;
        }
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
            case Key.L: Vm?.LockNow(); e.Handled = true; break;
        }
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        this.FindControl<TextBox>("SearchBox")?.Focus();
    }
}
