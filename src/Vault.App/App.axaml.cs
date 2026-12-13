// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Vault.App.ViewModels;
using Vault.App.Views;

namespace Vault.App;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        // Last line of defence: an error nobody expected is written to a log, the window stays open.
        Avalonia.Threading.Dispatcher.UIThread.UnhandledException += (_, e) =>
        {
            Services.ErrorLog.Write(e.Exception);
            e.Handled = true;
        };
        TaskScheduler.UnobservedTaskException += (_, e) => { Services.ErrorLog.Write(e.Exception); e.SetObserved(); };
        // The list of where sites end, as downloaded last time: the copy inside the program may be months older.
        Vault.Core.Browser.PublicSuffix.LoadSaved(Services.AppSettings.Directory);
        Services.AppSettings.DeleteOldOfflineCopies();
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.MainWindow = new MainWindow { DataContext = new ShellViewModel() };
        base.OnFrameworkInitializationCompleted();
    }
}
