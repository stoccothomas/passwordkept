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
/// handed the reserved key). "v2.{number}.{HMAC-SHA256}" over
/// "pk-collection-kind|v2|{organization}|{collection}|{kind}|{hash of the name}|{number}", with a key derived from the
/// reserved key. The name (in clear, trimmed, NFC) is part of it: a tag holds only for the collection with that name, so the
/// name of a reserved collection put on an ordinary one by the server leaves that one without a valid tag. The number grows
/// with each decision on the collection (the newest known plus one, never a clock): it tells a newer decision from an older
/// one the server could hand out again. Tags of version 1 (without the name) count as no tag.
/// </summary>
public static class CollectionKind
{
    /// <summary>A tag read with the reserved key: its kind and its number.</summary>
    public readonly record struct Tag(bool Reserved, long Seq);

    private const string Prefix = "v2.";

    /// <summary>
    /// The highest number a tag may carry: far more decisions than any collection gets, and far below what a number can hold.
    /// A tag numbered above it is no tag (one numbered near the top would leave no room for a newer decision).
    /// </summary>
    public const long MaxSeq = 1_000_000_000_000;

    /// <summary>
    /// The number of a highest decision that is not known (see <see cref="Raise"/>): a collection remembered as reserved
    /// without the number of its reserved tag (pins of earlier versions, a number out of range) is reserved at a number
    /// above any, until a reserved tag of it is seen.
    /// </summary>
    public const long Unknown = long.MaxValue;

    /// <summary>
    /// The highest decision remembered for a collection once the decision <paramref name="seen"/> (a tag that opened with
    /// the reserved key) is seen too. It never goes down: an ordinary decision counts only above the highest; a reserved one
    /// raises it, and at the same or a lower number it turns the highest reserved (two decisions numbered alike, or a
    /// reserved one numbered low by a computer that did not know the highest: reserved wins). An unknown highest is
    /// replaced only by a reserved decision.
    /// </summary>
    public static Tag Raise(Tag? highest, Tag seen)
    {
        if (highest is not { } h) return seen;
        if (h.Seq == Unknown) return seen.Reserved ? seen : h;
        if (seen.Reserved) return new Tag(true, Math.Max(h.Seq, seen.Seq));
        return seen.Seq > h.Seq ? seen : h;
    }

    /// <summary>The tag of a decision with number <paramref name="seq"/> (see <see cref="Next"/>).</summary>
    public static string Make(SymmetricKey reservedKey, Guid org, Guid collection, string name, bool reserved, long seq)
    {
        seq = Math.Clamp(seq, 1, MaxSeq);
        return Prefix + seq.ToString(System.Globalization.CultureInfo.InvariantCulture) + "." + Convert.ToBase64String(Mac(reservedKey, org, collection, name, reserved, seq));
    }

    /// <summary>
    /// The tag opened with the reserved key; null when it was not made with it for this collection with this name (altered,
    /// made by someone else, renamed since, or a tag of version 1).
    /// </summary>
    public static Tag? Read(SymmetricKey reservedKey, Guid org, Guid collection, string? name, string? tag)
    {
        if (name is null || tag is null || Seq(tag) is not { } seq) return null;
        byte[] mac;
        try { mac = Convert.FromBase64String(tag.Split('.')[2]); }
        catch (FormatException) { return null; }
        foreach (var reserved in new[] { true, false })
            if (CryptographicOperations.FixedTimeEquals(mac, Mac(reservedKey, org, collection, name, reserved, seq))) return new Tag(reserved, seq);
        return null;
    }

    /// <summary>The number written in a tag of version 2, not checked (only to choose a higher one); null for anything else.</summary>
    public static long? Seq(string? tag)
    {
        var parts = tag?.Split('.');
        if (parts is not { Length: 3 } || parts[0] + "." != Prefix || parts[1].Length is 0 or > 15
            || !long.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var seq)
            || seq is < 1 or > MaxSeq) return null;
        return seq;
    }

    /// <summary>The number of the next decision: one more than the highest known for the collection.</summary>
    public static long Next(long known) => Math.Min(Math.Max(known, 0) + 1, MaxSeq);

    /// <summary>The name as the tag holds it: trimmed and in one Unicode form, so that the same name always makes the same tag.</summary>
    public static string NameHash(string name) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("pk-collection-name|" + name.Trim().Normalize(NormalizationForm.FormC))));

    private static byte[] Mac(SymmetricKey reservedKey, Guid org, Guid collection, string name, bool reserved, long seq)
    {
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, reservedKey.Bytes, 32, info: "passwordkept collection kind v2"u8.ToArray());
        try
        {
            var text = $"pk-collection-kind|v2|{org:D}|{collection:D}|{(reserved ? "reserved" : "ordinary")}|{NameHash(name)}|{seq.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
            return HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(text));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
