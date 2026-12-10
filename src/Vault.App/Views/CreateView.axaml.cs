using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;

namespace Vault.App.Views;

public partial class CreateView : UserControl
{
    public CreateView() => AvaloniaXamlLoader.Load(this);
    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        this.FindControl<TextBox>("PasswordBox")?.Focus();
    }
}
