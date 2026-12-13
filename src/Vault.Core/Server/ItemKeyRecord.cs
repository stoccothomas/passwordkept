// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// What this computer remembers of the item keys of one account (kept with the pins, see OrgKeyPins.ItemRecord): the ids of
/// the items it ever saw with a key of their own or gave one here (<see cref="Keyed"/>), the ones it gave one here that had
/// none before, with what they held then (<see cref="WasKeyless"/>, a fingerprint under a key of the account), and the ids
/// already said as given without their key (<see cref="Reported"/>). Bound to the account by a code made with a key derived
/// from the user key: a record that does not check out (written by hand, or for another account) is not taken.
/// </summary>
/// <remarks>
/// Once an item was seen with a key of its own, a copy of it without one (an old copy the server kept, into which it can
/// put values of another item sealed with the same owner key) is never opened nor written: see ServerVault.Open.
/// </remarks>
public sealed class ItemKeyRecord
{
    public HashSet<Guid> Keyed { get; } = [];
    public Dictionary<Guid, string> WasKeyless { get; } = [];
    public HashSet<Guid> Reported { get; } = [];

    private const string Version = "pk-item-record-v1";

    /// <summary>The key of the record and of its fingerprints, derived from the user key.</summary>
    public static byte[] KeyOf(SymmetricKey userKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, userKey.Bytes, 32, info: "pk-item-record|v1"u8.ToArray());

    /// <summary>The record written by <see cref="Format"/> with the same key; an empty one when there is none or it does not check out.</summary>
    public static ItemKeyRecord Parse(string? text, byte[] key)
    {
        var r = new ItemKeyRecord();
        if (text is null) return r;
        var parts = text.Split('|');
        if (parts.Length != 5 || parts[0] != Version) return r;
        var body = string.Join("|", parts[..4]);
        byte[] mac;
        try { mac = Convert.FromHexString(parts[4]); }
        catch (FormatException) { return r; }
        if (!CryptographicOperations.FixedTimeEquals(mac, HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)))) return r;
        try
        {
            foreach (var id in Ids(parts[1])) r.Keyed.Add(id);
            foreach (var id in Ids(parts[3])) r.Reported.Add(id);
            foreach (var x in parts[2].Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var kv = x.Split(':');
                if (kv.Length == 2 && Guid.TryParseExact(kv[0], "N", out var g) && kv[1] is { Length: 32 } p && p.All(char.IsAsciiHexDigitLower))
                    r.WasKeyless[g] = p;
            }
        }
        catch (FormatException) { return new ItemKeyRecord(); }
        return r;
    }

    /// <summary>The ids as 16 bytes each, one after the other, in base64: a few thousand items stay small.</summary>
    private static IEnumerable<Guid> Ids(string text)
    {
        var bytes = Convert.FromBase64String(text);
        for (var i = 0; i + 16 <= bytes.Length; i += 16) yield return new Guid(bytes.AsSpan(i, 16));
    }

    private static string Ids(IEnumerable<Guid> ids) => Convert.ToBase64String(ids.Order().SelectMany(g => g.ToByteArray()).ToArray());

    public string Format(byte[] key)
    {
        var body = string.Join("|", Version, Ids(Keyed),
            string.Join(";", WasKeyless.OrderBy(kv => kv.Key).Select(kv => kv.Key.ToString("N") + ":" + kv.Value)), Ids(Reported));
        return body + "|" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)));
    }

    /// <summary>Adds what <paramref name="other"/> holds (the record of this session before the one on the computer was read).</summary>
    public void Add(ItemKeyRecord other)
    {
        Keyed.UnionWith(other.Keyed);
        Reported.UnionWith(other.Reported);
        foreach (var (k, v) in other.WasKeyless) WasKeyless.TryAdd(k, v);
    }
}
