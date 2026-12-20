// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Vault.App.ViewModels;

namespace Vault.App.Views;

public partial class UnlockView : UserControl
{
    public UnlockView() => AvaloniaXamlLoader.Load(this);
    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        this.FindControl<TextBox>("PasswordBox")?.Focus();
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        // Removing the server cannot be undone: the question opens with the focus on "Annulla".
        if (DataContext is UnlockViewModel vm)
            vm.PropertyChanged += (_, a) =>
            {
                if (a.PropertyName == nameof(UnlockViewModel.RemovingServer) && vm.RemovingServer)
                    Avalonia.Threading.Dispatcher.UIThread.Post(() => this.FindControl<Button>("CancelRemoveButton")?.Focus());
            };
    }
}
