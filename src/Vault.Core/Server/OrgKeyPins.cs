// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.Server;

/// <summary>What changed in the keys of an organization since they were remembered on this computer.</summary>
public enum KeysChange
{
    /// <summary>The organization key (or another organization in place of the remembered one): the whole organization is new.</summary>
    OrgKey,
    /// <summary>The reserved key is another one, or missing, while the organization key is the same.</summary>
    ReservedKey,
    /// <summary>Collections remembered as reserved are ordinary now, and nobody changed them from this computer.</summary>
    ReservedCollection,
}

/// <summary>
/// Why the keys of the server were refused. <see cref="OrgFingerprint"/> is the fingerprint of the organization key the
/// server gives now (for <see cref="KeysChange.OrgKey"/>): the person compares it with an administrator before accepting.
/// </summary>
public sealed record KeysRefusal(KeysChange Kind, Guid OrgId, string OrgName, string? OrgFingerprint, IReadOnlyList<Guid> Collections);

/// <summary>
/// The keys of each organization, remembered on this computer the first time they are seen
/// ("server|e-mail|organization" → "organization key|reserved key|reserved collections"): a server that hands out keys of
/// its own afterwards (to read what is written next) is refused.
/// </summary>
public sealed class OrgKeyPins(IDictionary<string, string> store, Action? changed = null)
{
    /// <summary>The address as the program uses it: written another way it is still the same server, never a fresh start.</summary>
    public static string Prefix(string url, string email) =>
        $"{ServerApi.Normalize(url).ToString().TrimEnd('/').ToLowerInvariant()}|{email.Trim().ToLowerInvariant()}|";

    /// <summary>Checks the keys of the account against the ones remembered (remembering the new ones); null when they are fine.</summary>
    public KeysRefusal? Check(string url, ServerAccount account)
    {
        var dirty = false;
        try { return CheckCore(url, account, ref dirty); }
        finally { if (dirty) changed?.Invoke(); }
    }

    private KeysRefusal? CheckCore(string url, ServerAccount account, ref bool dirty)
    {
        var prefix = Prefix(url, account.Email);
        // Pins of earlier versions, kept under the address as typed: moved under the address as the program uses it,
        // so that they are not lost (and the first use does not start again).
        var typed = $"{url.Trim().TrimEnd('/').ToLowerInvariant()}|{account.Email}|";
        if (typed != prefix)
            foreach (var old in store.Keys.Where(k => k.StartsWith(typed, StringComparison.Ordinal)).ToList())
            {
                store.TryAdd(prefix + old[typed.Length..], store[old]);
                store.Remove(old);
                dirty = true;
            }
        var fingerprints = account.OrgKeyFingerprints();
        // A Passwordkept server has one organization: once one is pinned for this account, another one appearing (with
        // keys of the server's own, in place of the pinned one or next to it) is refused like changed keys.
        var pinned = store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToHashSet();
        if (pinned.Count > 0 && fingerprints.Keys.FirstOrDefault(o => !pinned.Contains(prefix + o)) is var other && other != Guid.Empty)
            return new KeysRefusal(KeysChange.OrgKey, other, account.Orgs[other].Name, account.Orgs[other].KeyFingerprint, []);
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            // The reserved collections seen so far stay pinned (only with the reserved key: a member without it never sees
            // their items). One made reserved from this computer is pinned at once, whatever the server says of it.
            var reservedNow = reserved is null ? [] : info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key)
                .Concat(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c))).ToList();
            HashSet<Guid> pinnedCollections = [];
            var pinnedReserved = "";
            // "?": an organization accepted after a check with an administrator, remembered from this first reading on.
            if (store.TryGetValue(id, out var pin) && pin != AcceptedNew)
            {
                var parts = pin.Split('|');
                pinnedReserved = parts.Length > 1 ? parts[1] : "";
                pinnedCollections = (parts.Length > 2 ? parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries) : [])
                    .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
                if (parts[0] != key)
                    return new KeysRefusal(KeysChange.OrgKey, org, info.Name, info.KeyFingerprint, []);
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if ((pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && pinnedCollections.Count > 0))
                    return new KeysRefusal(KeysChange.ReservedKey, org, info.Name, null, []);
            }
            if (reserved is not null) pinnedCollections.UnionWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
            // A reserved collection seen before and ordinary now, not changed from this computer: its items would go to
            // the organization key, the one the Bitwarden apps get.
            var turned = pinnedCollections.Where(c => info.CollectionsReserved.TryGetValue(c, out var r) && !r && !info.UnreservedHere.Contains(c))
                .Order().ToList();
            if (turned.Count > 0)
            {
                // What was made reserved here is remembered all the same (and what was made ordinary here is not): the
                // refusal comes back until it is acknowledged.
                Store(id, pin, OrgPin(key, reserved ?? pinnedReserved, pinnedCollections.Where(c => !info.UnreservedHere.Contains(c))), ref dirty);
                return new KeysRefusal(KeysChange.ReservedCollection, org, info.Name, null, turned);
            }
            Store(id, pin, OrgPin(key, reserved ?? pinnedReserved, pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)).Concat(reservedNow)), ref dirty);
        }
        return null;
    }

    private void Store(string id, string? pin, string value, ref bool dirty)
    {
        if (value == pin) return;
        store[id] = value;
        dirty = true;
    }

    private static string OrgPin(string key, string reserved, IEnumerable<Guid> collections)
    {
        var list = string.Join(",", collections.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
        return list.Length == 0 ? key + "|" + reserved : key + "|" + reserved + "|" + list;
    }

    private const string AcceptedNew = "?";

    /// <summary>
    /// The organization <paramref name="org"/> was made again, or is a new one (checked with an administrator, comparing
    /// the fingerprint): only its keys are forgotten, and its new ones are remembered at the next check. The keys of any
    /// other organization stay as they are. Only for <see cref="KeysChange.OrgKey"/>.
    /// </summary>
    public void AcceptNewOrganization(string url, string email, Guid org)
    {
        var id = Prefix(url, email) + org;
        if (store.TryGetValue(id, out var pin) && pin == AcceptedNew) return;
        // Known and changed: forgotten. Never seen: marked, so that it is not taken for one more organization appearing.
        if (pin is not null) store.Remove(id);
        else store[id] = AcceptedNew;
        changed?.Invoke();
    }

    /// <summary>
    /// An administrator made these collections ordinary (checked with them): only they stop being remembered as reserved.
    /// The keys stay remembered, and items sealed with the reserved key keep it until someone moves them here.
    /// </summary>
    public void AcceptUnreserved(string url, string email, Guid org, IEnumerable<Guid> collections)
    {
        var id = Prefix(url, email) + org;
        if (!store.TryGetValue(id, out var pin)) return;
        var parts = pin.Split('|');
        if (parts.Length < 3) return;
        var drop = collections.ToHashSet();
        var keep = parts[2].Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty && !drop.Contains(g));
        var value = OrgPin(parts[0], parts[1], keep);
        if (value == pin) return;
        store[id] = value;
        changed?.Invoke();
    }
}
