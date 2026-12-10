// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia;

namespace Vault.App;

internal sealed class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Started by Edge or Chrome for the KeePassXC-Browser extension: pass its messages to the open Passwordkept.
        if (args.Length > 0 && args[0].StartsWith("chrome-extension://", StringComparison.Ordinal))
            return Vault.Core.Browser.NativeHost.Run(Console.OpenStandardInput(), Console.OpenStandardOutput());
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
