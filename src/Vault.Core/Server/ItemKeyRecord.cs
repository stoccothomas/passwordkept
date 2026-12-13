// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// What this computer remembers of the item keys of one account (kept with the pins, see OrgKeyPins.ItemRecord): the ids of
/// the items it saw with a key of their own, or gave one here (<see cref="Keyed"/>, at most <see cref="MaxKeyed"/>, the oldest
/// dropped), and the ones it gave one here that had none before, with what they held then (<see cref="WasKeyless"/>, a
/// fingerprint under a key of the account). Bound to the account by a code made with a key derived from the user key: a record
/// that does not check out (written by hand, or for another account) is not taken.
/// </summary>
/// <remarks>
/// Once an item was seen with a key of its own, a copy of it without one (saved by an app that does not keep item keys, or an
/// old copy the server gives again) is opened like any item without one, said as such (see ServerVault.Open): what it holds
/// is checked against the other items before it leaves its key (see ServerVault.PrepareLeavingAsync).
/// </remarks>
public sealed class ItemKeyRecord
{
    /// <summary>How many ids <see cref="Keyed"/> keeps: past it the oldest are dropped (a record never grows without end).</summary>
    public const int MaxKeyed = 50_000;

    public KeyedIds Keyed { get; } = new();
    public Dictionary<Guid, string> WasKeyless { get; } = [];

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
            foreach (var x in parts[2].Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var kv = x.Split(':');
                if (kv.Length == 2 && Guid.TryParseExact(kv[0], "N", out var g) && kv[1] is { Length: 32 } p && p.All(char.IsAsciiHexDigitLower))
                    r.WasKeyless[g] = p;
            }
            // parts[3]: written by 0.3.54 (items said as given without their key), no longer used.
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

    private static string Ids(IEnumerable<Guid> ids) => Convert.ToBase64String(ids.SelectMany(g => g.ToByteArray()).ToArray());

    /// <summary>The record as kept on the computer: <see cref="Keyed"/> from the oldest to the newest, so the oldest are dropped first.</summary>
    public string Format(byte[] key)
    {
        var body = string.Join("|", Version, Ids(Keyed),
            string.Join(";", WasKeyless.OrderBy(kv => kv.Key).Select(kv => kv.Key.ToString("N") + ":" + kv.Value)), "");
        return body + "|" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)));
    }

    /// <summary>Adds what <paramref name="other"/> holds (the record of this session before the one on the computer was read).</summary>
    public void Add(ItemKeyRecord other)
    {
        foreach (var id in other.Keyed) Keyed.Add(id);
        foreach (var (k, v) in other.WasKeyless) WasKeyless.TryAdd(k, v);
    }

    /// <summary>Ids in the order they were added (one added again goes last), at most <see cref="MaxKeyed"/>: the oldest dropped.</summary>
    public sealed class KeyedIds : IEnumerable<Guid>
    {
        private readonly LinkedList<Guid> _order = new();
        private readonly Dictionary<Guid, LinkedListNode<Guid>> _nodes = [];

        public int Count => _nodes.Count;
        public bool Contains(Guid id) => _nodes.ContainsKey(id);

        /// <summary>True when it was not there; one there already becomes the newest.</summary>
        public bool Add(Guid id)
        {
            if (_nodes.TryGetValue(id, out var node))
            {
                _order.Remove(node);
                _order.AddLast(node);
                return false;
            }
            _nodes[id] = _order.AddLast(id);
            while (_nodes.Count > MaxKeyed)
            {
                _nodes.Remove(_order.First!.Value);
                _order.RemoveFirst();
            }
            return true;
        }

        public IEnumerator<Guid> GetEnumerator() => _order.GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
