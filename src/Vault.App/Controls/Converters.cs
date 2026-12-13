// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Avalonia.Data.Converters;
using Vault.App.Services;

namespace Vault.App.Controls;

/// <summary>Small converters for names read by screen readers.</summary>
public static class Converters
{
    /// <summary>The eye button: "Mostra password" while hidden, "Nascondi password" while shown.</summary>
    public static IValueConverter RevealName { get; } = new FuncValueConverter<bool, string>(shown => Loc.Instance[shown ? "Common_HidePassword" : "Common_ShowPassword"]);

    /// <summary>The copy button of a field: "Copia Nome utente".</summary>
    public static IValueConverter CopyName { get; } = new FuncValueConverter<string?, string>(label => Loc.Instance.Format("Common_CopyOf", label ?? ""));

    /// <summary>The eye button of a field: "Mostra Password".</summary>
    public static IValueConverter ShowName { get; } = new FuncValueConverter<string?, string>(label => Loc.Instance.Format("Common_ShowOf", label ?? ""));
}
