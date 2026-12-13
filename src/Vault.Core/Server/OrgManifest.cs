// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// The list of the collections of an organization and the kind of each (reserved or ordinary), one for the whole
/// organization, written only by an owner or administrator holding the reserved key: what the members holding that key go
/// by. The server keeps it as an opaque value with a number (<see cref="Version"/>) and cannot make or change one, nor can
/// whoever holds only the organization key (the Bitwarden apps, a member not yet handed the reserved key).
/// </summary>
/// <remarks>
/// Sealed (AES-256-CBC with HMAC-SHA256, encrypt-then-MAC) with a key derived from the reserved key (HKDF-SHA256, its own
/// label): the server learns neither the kinds nor the names. Inside: the organization, the number, and for each collection
/// its id, its kind and a hash of its name in clear (trimmed, NFC). A collection is ordinary for whoever holds the reserved
/// key only when the list names it ordinary with the name it has now (see <see cref="IsOrdinary"/>); anything else
/// (not listed, renamed since, listed reserved) is reserved. Each list names the sealed list it was made from
/// (<see cref="Prev"/>), and the server keeps the last ones: a computer keeps the highest list it saw, never a lower one,
/// and takes a collection it knows reserved as ordinary only through an unbroken chain of lists (see <see cref="Advance"/>).
/// </remarks>
public sealed class OrgManifest
{
    /// <summary>
    /// What the list says of one collection: its kind, the hash of its name, and the number of the list that decided that
    /// kind (<paramref name="Since"/>: a rename, or a change of another collection, keeps it). <paramref name="Held"/>, only
    /// in the copy kept on a computer: reserved here because a list of the server named it ordinary without a chain of
    /// lists showing that its writer knew it reserved (see <see cref="Advance"/>); it waits for an administrator.
    /// </summary>
    public readonly record struct Entry(bool Reserved, string NameHash, long Since = 0, bool Held = false)
    {
        /// <summary>The same decision (kind and name): what a change of the list is measured by.</summary>
        public bool SameAs(Entry other) => Reserved == other.Reserved && NameHash == other.NameHash;
    }

    public Guid Org { get; }
    /// <summary>The number of this list: one above the list it was made from.</summary>
    public long Version { get; }
    public IReadOnlyDictionary<Guid, Entry> Collections { get; }
    /// <summary>
    /// The link (<see cref="Link"/>) of the sealed list this one was made from, as the server kept it; null for the first
    /// one (and for the lists of 0.3.48, made before the chain).
    /// </summary>
    public string? Prev { get; }

    /// <summary>The highest number a list may carry: far more changes than any organization makes.</summary>
    public const long MaxVersion = 1_000_000_000_000;

    /// <summary>The most collections one list holds (the server refuses a larger value anyway).</summary>
    public const int MaxCollections = 20_000;

    /// <summary>The lists the server keeps behind the last one: the chain a computer checks (see <see cref="ChainHolds"/>).</summary>
    public const int HistoryKept = 1000;

    public OrgManifest(Guid org, long version, IReadOnlyDictionary<Guid, Entry> collections, string? prev = null)
    {
        Org = org;
        Version = version;
        Collections = collections;
        Prev = prev;
    }

    /// <summary>
    /// Whether <paramref name="collection"/>, named <paramref name="name"/> now (in clear), is ordinary: only when listed
    /// ordinary with that very name. Anything else is reserved for whoever holds the reserved key.
    /// </summary>
    public bool IsOrdinary(Guid collection, string? name) =>
        name is not null && Collections.TryGetValue(collection, out var e) && !e.Reserved && e.NameHash == NameHash(name);

    /// <summary>Whether the list names the collection reserved (whatever its name), decided or held here.</summary>
    public bool IsListedReserved(Guid collection) => Collections.TryGetValue(collection, out var e) && e.Reserved;

    /// <summary>Whether the collection is reserved here only because a list of the server could not be trusted on it (see <see cref="Entry.Held"/>).</summary>
    public bool IsHeld(Guid collection) => Collections.TryGetValue(collection, out var e) && e.Held;

    /// <summary>The name as the list holds it: trimmed and in one Unicode form, so that the same name always gives the same hash.</summary>
    public static string NameHash(string name) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("pk-collection-name|" + name.Trim().Normalize(NormalizationForm.FormC))));

    /// <summary>The hash a reserved collection is listed with when its name is not known here (the name of a reserved one is never looked at).</summary>
    public static readonly string UnknownName = new('0', 64);

    /// <summary>What the next list calls a list sealed as <paramref name="sealedValue"/> (its <see cref="Prev"/>).</summary>
    public static string Link(string sealedValue) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("pk-org-manifest-link|" + sealedValue)));

    /// <summary>The same list with a held collection turned into a decision (the base of a list written here).</summary>
    public IReadOnlyDictionary<Guid, Entry> Decided() => Collections.ToDictionary(c => c.Key, c => c.Value with { Held = false });

    /// <summary>The list sealed with the key derived from the reserved key: the value the server keeps.</summary>
    public string Seal(SymmetricKey reservedKey)
    {
        var list = new JsonArray();
        foreach (var (id, e) in Collections.OrderBy(c => c.Key))
        {
            var o = new JsonObject { ["id"] = id.ToString("D"), ["kind"] = e.Reserved ? "reserved" : "ordinary", ["name"] = e.NameHash, ["since"] = e.Since };
            if (e.Held) o["held"] = true;
            list.Add(o);
        }
        var json = new JsonObject { ["type"] = Type, ["org"] = Org.ToString("D"), ["version"] = Version };
        if (Prev is not null) json["prev"] = Prev;
        json["collections"] = list;
        using var key = new DerivedKey(reservedKey);
        return BwCrypto.Encrypt(json.ToJsonString(), key.Key);
    }

    /// <summary>
    /// The list in <paramref name="sealedValue"/>, opened with the reserved key; null when it does not open (altered, made
    /// without that key), is of another organization, or does not read as a list (a collection listed twice, for one).
    /// </summary>
    public static OrgManifest? Open(SymmetricKey reservedKey, Guid org, string? sealedValue)
    {
        if (string.IsNullOrEmpty(sealedValue) || sealedValue.Length > MaxSealedLength) return null;
        string json;
        try
        {
            using var key = new DerivedKey(reservedKey);
            json = BwCrypto.DecryptString(sealedValue, key.Key);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException) { return null; }
        try
        {
            if (JsonNode.Parse(json) is not JsonObject o || o["type"]?.GetValue<string>() != Type) return null;
            if (!Guid.TryParse(o["org"]?.GetValue<string>(), out var g) || g != org) return null;
            if (o["version"] is not JsonValue vv || !vv.TryGetValue<long>(out var version) || version is < 1 or > MaxVersion) return null;
            string? prev = null;
            if (o["prev"] is { } pn)
            {
                if (pn is not JsonValue pv || !pv.TryGetValue<string>(out var p) || p.Length != 64) return null;
                prev = p;
            }
            if (o["collections"] is not JsonArray list || list.Count > MaxCollections) return null;
            var collections = new Dictionary<Guid, Entry>();
            foreach (var n in list)
            {
                if (n is not JsonObject c || !Guid.TryParse(c["id"]?.GetValue<string>(), out var id) || id == Guid.Empty) return null;
                var reserved = c["kind"]?.GetValue<string>() switch { "reserved" => true, "ordinary" => false, _ => (bool?)null };
                var held = c["held"] is JsonValue hv && hv.TryGetValue<bool>(out var h) && h;
                if (reserved is null || c["name"]?.GetValue<string>() is not { Length: 64 } hash || (held && !reserved.Value)
                    || c["since"] is not JsonValue sv || !sv.TryGetValue<long>(out var since) || since < 0 || since > version
                    || !collections.TryAdd(id, new Entry(reserved.Value, hash, since, held))) return null;
            }
            return new OrgManifest(org, version, collections, prev);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or FormatException) { return null; }
    }

    /// <summary>The longest sealed list read (the server refuses longer ones): about the largest list of collections.</summary>
    public const int MaxSealedLength = 4_000_000;

    /// <summary>
    /// Whether <paramref name="chain"/> (sealed lists as the server keeps them, oldest first) leads, link by link, from the
    /// list called <paramref name="fromLink"/> at number <paramref name="fromVersion"/> to <paramref name="toSealed"/>: the
    /// first is that very list, each opens with the reserved key, the numbers follow one another, each names the one before
    /// as the one it was made from, and the last is <paramref name="toSealed"/>. Then each writer had the list before under
    /// their eyes: what the last one decides was decided knowing the first.
    /// </summary>
    public static bool ChainHolds(SymmetricKey reservedKey, Guid org, string fromLink, long fromVersion, IReadOnlyList<string>? chain, string toSealed)
    {
        if (chain is null || chain.Count < 2 || chain.Count > HistoryKept + 1 || Link(chain[0]) != fromLink || chain[^1] != toSealed) return false;
        for (var i = 0; i < chain.Count; i++)
        {
            if (Open(reservedKey, org, chain[i]) is not { } m || m.Version != fromVersion + i) return false;
            if (i > 0 && m.Prev != Link(chain[i - 1])) return false;
        }
        return true;
    }

    /// <summary>
    /// The list to go by after <paramref name="kept"/> (the server's list called <paramref name="keptLink"/>, with what is
    /// held here) when the server gives <paramref name="next"/> (sealed as <paramref name="nextSealed"/>). Reserved always
    /// wins, without any chain: a collection <paramref name="kept"/> names reserved turns ordinary only when
    /// <paramref name="next"/> is newer and <paramref name="chainHolds"/> (see <see cref="ChainHolds"/>); otherwise it stays
    /// reserved here, held (<see cref="Entry.Held"/>), also through every later list, until an administrator decides on it
    /// from this computer. Another list with the same number is a fork: one by one, a collection is reserved when either
    /// list names it so, and held when they disagree. <paramref name="link"/>: what the list gone by is called on the server
    /// from now on. <paramref name="forked"/>: the server showed a list that does not follow from the one kept here.
    /// </summary>
    public static OrgManifest Advance(OrgManifest kept, string keptLink, OrgManifest next, string nextSealed, bool chainHolds,
        out string link, out bool forked)
    {
        link = keptLink;
        forked = false;
        if (next.Version < kept.Version) return kept;
        var nextLink = Link(nextSealed);
        if (next.Version == kept.Version)
        {
            if (nextLink == keptLink) return kept;
            forked = true;
            var both = kept.Collections.ToDictionary();
            foreach (var (c, o) in next.Collections)
                if (!both.TryGetValue(c, out var k)) both[c] = o with { Held = false };
                else if (o.Reserved != k.Reserved) both[c] = (k.Reserved ? k : o) with { Held = true };
            return new OrgManifest(kept.Org, kept.Version, both, kept.Prev);
        }
        link = nextLink;
        var entries = next.Collections.ToDictionary(c => c.Key, c => c.Value with { Held = false });
        var changed = next.Collections.Values.Any(e => e.Held);
        foreach (var (c, k) in kept.Collections)
            if (k.Reserved && entries.TryGetValue(c, out var o) && !o.Reserved && (k.Held || !chainHolds))
            {
                entries[c] = k with { Held = true };
                changed = true;
                if (!chainHolds) forked = true;
            }
        return changed ? new OrgManifest(next.Org, next.Version, entries, next.Prev) : next;
    }

    private const string Type = "pk-org-manifest-v1";

    /// <summary>The key of the list, derived from the reserved key with a label of its own; wiped once used.</summary>
    private sealed class DerivedKey : IDisposable
    {
        private readonly byte[] _bytes;
        public SymmetricKey Key { get; }

        public DerivedKey(SymmetricKey reservedKey)
        {
            _bytes = HKDF.DeriveKey(HashAlgorithmName.SHA256, reservedKey.Bytes, 64, info: "pk-org-manifest|v1"u8.ToArray());
            Key = new SymmetricKey(_bytes);
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_bytes);
            CryptographicOperations.ZeroMemory(Key.EncKey);
            CryptographicOperations.ZeroMemory(Key.MacKey);
        }
    }
}
