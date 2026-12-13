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
/// (not listed, renamed since, listed reserved) is reserved. The number only grows: a computer keeps the highest list it
/// saw, and a list with a lower number is an old one handed out again (see OrgKeyPins).
/// </remarks>
public sealed class OrgManifest
{
    /// <summary>
    /// What the list says of one collection: its kind, the hash of its name, and the number of the list that decided that
    /// kind (<paramref name="Since"/>: a rename, or a change of another collection, keeps it).
    /// </summary>
    public readonly record struct Entry(bool Reserved, string NameHash, long Since = 0);

    public Guid Org { get; }
    /// <summary>The number of this list: one above the list it replaces (and above the one the server kept).</summary>
    public long Version { get; }
    public IReadOnlyDictionary<Guid, Entry> Collections { get; }

    /// <summary>The highest number a list may carry: far more changes than any organization makes.</summary>
    public const long MaxVersion = 1_000_000_000_000;

    /// <summary>The most collections one list holds (the server refuses a larger value anyway).</summary>
    public const int MaxCollections = 20_000;

    public OrgManifest(Guid org, long version, IReadOnlyDictionary<Guid, Entry> collections)
    {
        Org = org;
        Version = version;
        Collections = collections;
    }

    /// <summary>
    /// Whether <paramref name="collection"/>, named <paramref name="name"/> now (in clear), is ordinary: only when listed
    /// ordinary with that very name. Anything else is reserved for whoever holds the reserved key.
    /// </summary>
    public bool IsOrdinary(Guid collection, string? name) =>
        name is not null && Collections.TryGetValue(collection, out var e) && !e.Reserved && e.NameHash == NameHash(name);

    /// <summary>Whether the list names the collection reserved (whatever its name).</summary>
    public bool IsListedReserved(Guid collection) => Collections.TryGetValue(collection, out var e) && e.Reserved;

    /// <summary>The name as the list holds it: trimmed and in one Unicode form, so that the same name always gives the same hash.</summary>
    public static string NameHash(string name) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes("pk-collection-name|" + name.Trim().Normalize(NormalizationForm.FormC))));

    /// <summary>The list sealed with the key derived from the reserved key: the value the server keeps.</summary>
    public string Seal(SymmetricKey reservedKey)
    {
        var list = new JsonArray();
        foreach (var (id, e) in Collections.OrderBy(c => c.Key))
            list.Add(new JsonObject { ["id"] = id.ToString("D"), ["kind"] = e.Reserved ? "reserved" : "ordinary", ["name"] = e.NameHash, ["since"] = e.Since });
        var json = new JsonObject
        {
            ["type"] = Type, ["org"] = Org.ToString("D"), ["version"] = Version, ["collections"] = list,
        }.ToJsonString();
        using var key = new DerivedKey(reservedKey);
        return BwCrypto.Encrypt(json, key.Key);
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
            if (o["collections"] is not JsonArray list || list.Count > MaxCollections) return null;
            var collections = new Dictionary<Guid, Entry>();
            foreach (var n in list)
            {
                if (n is not JsonObject c || !Guid.TryParse(c["id"]?.GetValue<string>(), out var id) || id == Guid.Empty) return null;
                var reserved = c["kind"]?.GetValue<string>() switch { "reserved" => true, "ordinary" => false, _ => (bool?)null };
                if (reserved is null || c["name"]?.GetValue<string>() is not { Length: 64 } hash
                    || c["since"] is not JsonValue sv || !sv.TryGetValue<long>(out var since) || since < 0 || since > version
                    || !collections.TryAdd(id, new Entry(reserved.Value, hash, since))) return null;
            }
            return new OrgManifest(org, version, collections);
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or InvalidOperationException or FormatException) { return null; }
    }

    /// <summary>The longest sealed list read (the server refuses longer ones): about the largest list of collections.</summary>
    public const int MaxSealedLength = 4_000_000;

    /// <summary>
    /// Of the list kept here and another one of the same organization, the one to go by: <paramref name="kept"/> unless the
    /// other has a higher number. Taken, a newer list never turns ordinary a collection that <paramref name="kept"/> names
    /// reserved by a decision it does not know (its entry decided at a number not above the reserved one): a list written by
    /// an administrator to whom the server hid the newer one would otherwise undo, with a change of something else, a
    /// collection made reserved meanwhile. That collection stays reserved, with the decision kept. Equal numbers, two
    /// decisions at once: reserved wins. <paramref name="changed"/>: the list gone by is not <paramref name="other"/> as it
    /// came (it holds a reserved decision kept here).
    /// </summary>
    public static OrgManifest? Merge(OrgManifest? kept, OrgManifest? other, out bool changed)
    {
        changed = false;
        if (kept is null) return other;
        if (other is null || other.Version <= kept.Version) return kept;
        var entries = other.Collections.ToDictionary();
        foreach (var (c, k) in kept.Collections)
            if (k.Reserved && entries.TryGetValue(c, out var o) && !o.Reserved && o.Since <= k.Since)
            {
                entries[c] = k;
                changed = true;
            }
        return changed ? new OrgManifest(other.Org, other.Version, entries) : other;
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
