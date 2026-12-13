// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json;
using Vault.Core.Model;

namespace Vault.Core.Import;

/// <summary>
/// 1Password's credit cards, identities and SSH keys as Passwordkept's: the fields it names ("ccnum", "firstname",
/// "private_key") into the parts of the card, identity or key. What has no place stays an extra field.
/// </summary>
internal static class OnePasswordKinds
{
    /// <summary>By the type name of a .1pif record (also what the OpVault reader writes) or the category of a .1pux item.</summary>
    public static ItemKind Of(string typeOrCategory) => typeOrCategory switch
    {
        "wallet.financial.CreditCard" or "wallet.opvault.002" or "002" => ItemKind.Card,
        "identities.Identity" or "wallet.opvault.004" or "004" => ItemKind.Identity,
        "wallet.opvault.114" or "114" => ItemKind.SshKey,
        _ => ItemKind.Login,
    };

    /// <summary>Puts one field of a section among the parts; false when it has no place there.</summary>
    public static bool TryPart(ImportedItem item, string id, string value, JsonElement raw)
    {
        switch (item.Kind)
        {
            case ItemKind.Card:
                switch (id)
                {
                    case "cardholder": return Set(item, "cardholderName", value);
                    case "type": return Set(item, "brand", Brand(value));
                    case "ccnum": return Set(item, "number", value.Replace(" ", ""));
                    case "cvv": return Set(item, "code", value);
                    case "expiry" when ItemParts.ParseExpiry(value) is { } exp:
                        Set(item, "expMonth", exp.Month);
                        return Set(item, "expYear", exp.Year);
                }
                return false;
            case ItemKind.Identity:
                switch (id)
                {
                    case "firstname": return Set(item, "firstName", value);
                    case "initial": return Set(item, "middleName", value);
                    case "lastname": return Set(item, "lastName", value);
                    case "company": return Set(item, "company", value);
                    case "email": return Set(item, "email", value);
                    case "defphone" or "cellphone" or "homephone" or "busphone" when !item.Parts.ContainsKey("phone"): return Set(item, "phone", value);
                    case "username": return Set(item, "username", value);
                    case "address" when Address(raw) is { } a:
                        foreach (var (k, v) in a) Set(item, k, v);
                        return true;
                }
                return false;
            case ItemKind.SshKey:
                return id switch
                {
                    "private_key" or "privateKey" => Set(item, "privateKey", value),
                    "public_key" or "publicKey" => Set(item, "publicKey", value),
                    "fingerprint" => Set(item, "keyFingerprint", value),
                    _ => false,
                };
            default:
                return false;
        }
    }

    private static bool Set(ImportedItem item, string key, string value)
    {
        if (value.Length > 0) item.Parts[key] = value;
        return true;
    }

    /// <summary>"visa", "mc", "amex" as 1Password keeps them, as the Bitwarden apps write the brand.</summary>
    private static string Brand(string v) => v.ToLowerInvariant() switch
    {
        "visa" => "Visa",
        "mc" or "mastercard" => "Mastercard",
        "amex" or "american express" => "Amex",
        "discover" => "Discover",
        "jcb" => "JCB",
        "diners" or "dinersclub" => "Diners Club",
        "maestro" => "Maestro",
        _ => v,
    };

    /// <summary>An address field: <c>{"street": …, "city": …, "zip": …, "state": …, "country": …}</c>, under "v" or "value.address".</summary>
    private static IEnumerable<(string, string)>? Address(JsonElement f)
    {
        var a = f.TryGetProperty("v", out var v) && v.ValueKind == JsonValueKind.Object ? v
            : f.TryGetProperty("value", out var val) && val.ValueKind == JsonValueKind.Object && val.TryGetProperty("address", out var inner) && inner.ValueKind == JsonValueKind.Object ? inner
            : default;
        if (a.ValueKind != JsonValueKind.Object) return null;
        string S(string n) => a.TryGetProperty(n, out var x) && x.ValueKind == JsonValueKind.String ? x.GetString() ?? "" : "";
        return [("address1", S("street")), ("city", S("city")), ("state", S("state")), ("postalCode", S("zip")), ("country", S("country").ToUpperInvariant())];
    }
}
