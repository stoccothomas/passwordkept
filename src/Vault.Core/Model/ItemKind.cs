// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Model;

/// <summary>What an item is. KeePass has accounts only: the others are accounts with fields of their own.</summary>
public enum ItemKind { Login, Note, Card, Identity, SshKey }

/// <summary>
/// The fields of a card, an identity or an SSH key in a KeePass entry. The names are KeePassXC's for cards and
/// identities ("card_number", "identity_email": what its Bitwarden import writes), followed by Bitwarden's own
/// names, so that nothing changes name on the way between an archive and a company server. SSH keys have no
/// convention among the KeePass apps that keeps them as text: "ssh_privateKey", "ssh_publicKey", "ssh_keyFingerprint".
/// </summary>
public static class ItemParts
{
    public const string CardPrefix = "card_";
    public const string IdentityPrefix = "identity_";
    public const string SshPrefix = "ssh_";

    /// <summary>Where Passwordkept writes what an item is, when its fields do not say it (a card still empty).</summary>
    public const string KindDataKey = "Passwordkept.Kind";

    public static readonly string[] CardKeys = ["cardholderName", "brand", "number", "expMonth", "expYear", "code"];

    public static readonly string[] IdentityKeys =
    [
        "title", "firstName", "middleName", "lastName", "username", "company", "email", "phone",
        "address1", "address2", "address3", "city", "state", "postalCode", "country",
        "ssn", "passportNumber", "licenseNumber",
    ];

    public static readonly string[] SshKeys = ["privateKey", "publicKey", "keyFingerprint"];

    /// <summary>Kept hidden, as a password: card number and code, document numbers, the private key.</summary>
    private static readonly HashSet<string> Secret = new(StringComparer.Ordinal)
    {
        CardPrefix + "number", CardPrefix + "code",
        IdentityPrefix + "ssn", IdentityPrefix + "passportNumber", IdentityPrefix + "licenseNumber",
        SshPrefix + "privateKey",
    };

    public static bool IsSecret(string fieldName) => Secret.Contains(fieldName);

    public static string? PrefixOf(ItemKind kind) => kind switch
    {
        ItemKind.Card => CardPrefix,
        ItemKind.Identity => IdentityPrefix,
        ItemKind.SshKey => SshPrefix,
        _ => null,
    };

    public static IReadOnlyList<string> KeysOf(ItemKind kind) => kind switch
    {
        ItemKind.Card => CardKeys,
        ItemKind.Identity => IdentityKeys,
        ItemKind.SshKey => SshKeys,
        _ => [],
    };

    /// <summary>The part of a Bitwarden item that holds them ("card", "identity", "sshKey"), by Bitwarden's type number.</summary>
    public static (string Part, string Prefix, ItemKind Kind)? OfBitwardenType(int type) => type switch
    {
        3 => ("card", CardPrefix, ItemKind.Card),
        4 => ("identity", IdentityPrefix, ItemKind.Identity),
        5 => ("sshKey", SshPrefix, ItemKind.SshKey),
        _ => null,
    };

    public static int BitwardenType(ItemKind kind) => kind switch
    {
        ItemKind.Note => 2,
        ItemKind.Card => 3,
        ItemKind.Identity => 4,
        ItemKind.SshKey => 5,
        _ => 1,
    };

    /// <summary>True for a field that belongs to a card, an identity or a key, rather than one the person added.</summary>
    public static bool IsPart(string fieldName) =>
        fieldName.StartsWith(CardPrefix, StringComparison.Ordinal) || fieldName.StartsWith(IdentityPrefix, StringComparison.Ordinal)
        || fieldName.StartsWith(SshPrefix, StringComparison.Ordinal);

    /// <summary>"Visa •••• 4242": the brand and the last four digits, never the whole number.</summary>
    public static string CardSummary(string brand, string number)
    {
        var digits = new string(number.Where(char.IsDigit).ToArray());
        var last = digits.Length >= 4 ? "•••• " + digits[^4..] : "";
        return string.Join(" ", new[] { brand.Trim(), last }.Where(x => x.Length > 0));
    }

    /// <summary>"4242 4242 4242 4242": the number in groups of four (American Express 4-6-5).</summary>
    public static string GroupCardNumber(string number)
    {
        var digits = new string(number.Where(char.IsDigit).ToArray());
        if (digits.Length == 0) return number;
        int[] groups = digits.Length == 15 && digits.StartsWith('3') ? [4, 6, 5] : [];
        var parts = new List<string>();
        var at = 0;
        foreach (var g in groups) { if (at >= digits.Length) break; parts.Add(digits.Substring(at, Math.Min(g, digits.Length - at))); at += g; }
        for (; at < digits.Length; at += 4) parts.Add(digits.Substring(at, Math.Min(4, digits.Length - at)));
        return string.Join(" ", parts);
    }

    /// <summary>"03/27" from the month and the year as Bitwarden keeps them ("3", "2027").</summary>
    public static string Expiry(string month, string year)
    {
        month = month.Trim();
        year = year.Trim();
        if (month.Length == 0 && year.Length == 0) return "";
        var mm = int.TryParse(month, out var m) && m is >= 1 and <= 12 ? m.ToString("00", System.Globalization.CultureInfo.InvariantCulture) : month;
        var yy = year.Length == 4 ? year[2..] : year;
        return mm.Length > 0 && yy.Length > 0 ? $"{mm}/{yy}" : mm + yy;
    }

    /// <summary>"03/27", "3/2027", "0327" into month and year as Bitwarden keeps them ("3", "2027"); null if it does not read.</summary>
    public static (string Month, string Year)? ParseExpiry(string text)
    {
        var t = text.Trim();
        if (t.Length == 0) return ("", "");
        string m, y;
        var slash = t.IndexOfAny(['/', '-', '.', ' ']);
        if (slash > 0) { m = t[..slash].Trim(); y = t[(slash + 1)..].Trim(); }
        else if (t.Length is 4 or 6 && t.All(char.IsDigit)) { m = t[..2]; y = t[2..]; }
        else return null;
        if (!int.TryParse(m, out var month) || month is < 1 or > 12) return null;
        if (!int.TryParse(y, out var year)) return null;
        if (y.Length == 2) year += 2000;
        else if (y.Length != 4) return null;
        return (month.ToString(System.Globalization.CultureInfo.InvariantCulture), year.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
}
