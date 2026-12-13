// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.ServerTests;

/// <summary>
/// Reading an item as the server keeps it ("Data" of the row), with an owner key (user, organization or reserved key):
/// through its own item key when it has one ("key", sealed with the owner key), as Bitwarden reads it.
/// </summary>
internal static class ItemKeys
{
    /// <summary>The key its values are sealed with: its item key opened with <paramref name="owner"/>, else the owner key itself; null when the item key does not open with it.</summary>
    public static SymmetricKey? ValuesKey(string data, SymmetricKey owner)
    {
        if (JsonNode.Parse(data)?["key"]?.ToString() is not { Length: > 0 } k) return owner;
        try { return new SymmetricKey(BwCrypto.Decrypt(k, owner)); }
        catch { return null; }
    }

    /// <summary>A value of the item (<paramref name="pick"/>), opened with <paramref name="owner"/>; null when it does not open.</summary>
    public static string? Open(string data, Func<JsonNode, JsonNode?> pick, SymmetricKey owner)
    {
        if (ValuesKey(data, owner) is not { } k || pick(JsonNode.Parse(data)!)?.ToString() is not { } sealedValue) return null;
        try { return BwCrypto.DecryptString(sealedValue, k); }
        catch { return null; }
    }

    public static string? Name(string data, SymmetricKey owner) => Open(data, d => d["name"], owner);

    public static string? Password(string data, SymmetricKey owner) => Open(data, d => d["login"]?["password"], owner);

    /// <summary>Whether the item has a key of its own.</summary>
    public static bool HasKey(string data) => JsonNode.Parse(data)?["key"]?.ToString() is { Length: > 0 };
}
