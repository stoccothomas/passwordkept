// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// What a collection is (reserved or ordinary) as decided by someone holding the reserved key: a tag the server keeps with
/// the collection and cannot make, nor can whoever holds only the organization key (the Bitwarden apps, a member not yet
/// handed the reserved key). "v1.{time}.{HMAC-SHA256}" over "pk-collection-kind|v1|{organization}|{collection}|{kind}|{time}",
/// with a key derived from the reserved key: the time (milliseconds, growing with each change) tells a newer decision from an
/// older one the server could hand out again.
/// </summary>
public static class CollectionKind
{
    /// <summary>A tag read with the reserved key: its kind and when it was made.</summary>
    public readonly record struct Tag(bool Reserved, long Time);

    private const string Prefix = "v1.";

    /// <summary>The tag of a decision taken now, newer than <paramref name="after"/> (the newest tag known for the collection).</summary>
    public static string Make(SymmetricKey reservedKey, Guid org, Guid collection, bool reserved, long after = 0)
    {
        var time = Math.Max(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), after + 1);
        return Prefix + time.ToString(System.Globalization.CultureInfo.InvariantCulture) + "." + Convert.ToBase64String(Mac(reservedKey, org, collection, reserved, time));
    }

    /// <summary>The tag opened with the reserved key; null when it was not made with it for this collection (altered, or made by someone else).</summary>
    public static Tag? Read(SymmetricKey reservedKey, Guid org, Guid collection, string tag)
    {
        var parts = tag.Split('.');
        if (parts.Length != 3 || parts[0] + "." != Prefix
            || !long.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var time)) return null;
        byte[] mac;
        try { mac = Convert.FromBase64String(parts[2]); }
        catch (FormatException) { return null; }
        foreach (var reserved in new[] { true, false })
            if (CryptographicOperations.FixedTimeEquals(mac, Mac(reservedKey, org, collection, reserved, time))) return new Tag(reserved, time);
        return null;
    }

    private static byte[] Mac(SymmetricKey reservedKey, Guid org, Guid collection, bool reserved, long time)
    {
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, reservedKey.Bytes, 32, info: "passwordkept collection kind v1"u8.ToArray());
        try
        {
            var text = $"pk-collection-kind|v1|{org:D}|{collection:D}|{(reserved ? "reserved" : "ordinary")}|{time.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
            return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
