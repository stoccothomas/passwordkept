// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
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
        // Opened again by an update: the old program is left to close first (it holds the browser link and the window).
        if (args.Length >= 2 && args[0] == AfterUpdateArg)
        {
            if (int.TryParse(args[1], System.Globalization.CultureInfo.InvariantCulture, out var pid))
                try { using var old = System.Diagnostics.Process.GetProcessById(pid); old.WaitForExit(15_000); } catch (ArgumentException) { }
            args = args[2..];
        }
        Vault.Core.Server.ServerApi.ClientVersion = Vault.App.Services.AppInfo.Version;
        if (Vault.Core.Updates.SelfUpdate.Supported) Vault.Core.Updates.SelfUpdate.CleanUp(Environment.ProcessPath!);
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    public const string AfterUpdateArg = "--after-update";

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();
}
