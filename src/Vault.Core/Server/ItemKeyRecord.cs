// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// What this computer remembers of the item keys of one account (kept with the pins, see OrgKeyPins.ItemRecord): whether the
/// first conversion went through to the end (<see cref="FirstDone"/>, see ServerVault.ConvertKeylessAsync), and the items
/// given a key here after it, having none, with what they held then (<see cref="WasKeyless"/>, a fingerprint under a key of
/// the account). Bound to the account by a code made with a key derived from the user key: a record that does not check out
/// (written by hand, by a test build, or for another account) is taken as none.
/// </summary>
/// <remarks>
/// An item in <see cref="WasKeyless"/> arrived without a key after the first conversion (saved by an app that does not keep
/// item keys): what it held then could not be checked, so before it leaves its key everything it holds is shown, as for an
/// item without one (see ServerVault.PrepareLeavingAsync).
/// </remarks>
public sealed class ItemKeyRecord
{
    public bool FirstDone { get; set; }
    public Dictionary<Guid, string> WasKeyless { get; } = [];

    private const string Version = "pk-item-record-v2";

    /// <summary>The key of the record and of its fingerprints, derived from the user key.</summary>
    public static byte[] KeyOf(SymmetricKey userKey) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, userKey.Bytes, 32, info: "pk-item-record|v1"u8.ToArray());

    /// <summary>The record written by <see cref="Format"/> with the same key; an empty one when there is none or it does not check out.</summary>
    public static ItemKeyRecord Parse(string? text, byte[] key)
    {
        var r = new ItemKeyRecord();
        if (text is null) return r;
        var parts = text.Split('|');
        if (parts.Length != 4 || parts[0] != Version || parts[1] is not ("0" or "1")) return r;
        var body = string.Join("|", parts[..3]);
        byte[] mac;
        try { mac = Convert.FromHexString(parts[3]); }
        catch (FormatException) { return r; }
        if (!CryptographicOperations.FixedTimeEquals(mac, HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)))) return r;
        r.FirstDone = parts[1] == "1";
        foreach (var x in parts[2].Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            var kv = x.Split(':');
            if (kv.Length == 2 && Guid.TryParseExact(kv[0], "N", out var g) && kv[1] is { Length: 32 } p && p.All(char.IsAsciiHexDigitLower))
                r.WasKeyless[g] = p;
        }
        return r;
    }

    /// <summary>The record as kept on the computer.</summary>
    public string Format(byte[] key)
    {
        var body = string.Join("|", Version, FirstDone ? "1" : "0",
            string.Join(";", WasKeyless.OrderBy(kv => kv.Key).Select(kv => kv.Key.ToString("N") + ":" + kv.Value)));
        return body + "|" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)));
    }

    /// <summary>Adds what <paramref name="other"/> holds (the record of this session before the one on the computer was read).</summary>
    public void Add(ItemKeyRecord other)
    {
        FirstDone |= other.FirstDone;
        foreach (var (k, v) in other.WasKeyless) WasKeyless.TryAdd(k, v);
    }
}
