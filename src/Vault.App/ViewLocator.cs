// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Vault.App.ViewModels;
using Vault.App.Views;

namespace Vault.App;

/// <summary>The view of each page, without reflection (the program can be trimmed).</summary>
public sealed class ViewLocator : IDataTemplate
{
    public Control? Build(object? param) => param switch
    {
        UnlockViewModel => new UnlockView(),
        CreateViewModel => new CreateView(),
        MainViewModel => new MainView(),
        _ => null,
    };

    public bool Match(object? data) => data is ViewModelBase;
}
