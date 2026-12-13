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
    /// <summary>
    /// The recovery public key is another one than the one seen (or made) on this computer: whoever holds its private key
    /// would open the user key of every member who joins recovery. Never accepted from here.
    /// </summary>
    RecoveryKey,
    /// <summary>
    /// A reserved key appears where only the organization key was remembered: the person compares its fingerprint
    /// (<see cref="KeysRefusal.ReservedFingerprint"/>) with an administrator before taking it.
    /// </summary>
    NewReservedKey,
}

/// <summary>
/// Why the keys of the server were refused. <see cref="OrgFingerprint"/> is the fingerprint of the organization key the
/// server gives now (for <see cref="KeysChange.OrgKey"/>), <see cref="ReservedFingerprint"/> the one of the reserved key
/// (for <see cref="KeysChange.NewReservedKey"/>, with <see cref="ReservedPin"/>, what is remembered if it is accepted):
/// the person compares it with an administrator before accepting.
/// </summary>
public sealed record KeysRefusal(KeysChange Kind, Guid OrgId, string OrgName, string? OrgFingerprint, IReadOnlyList<Guid> Collections,
    string? ReservedFingerprint = null, string? ReservedPin = null);

/// <summary>
/// The keys of each organization, remembered on this computer the first time they are seen
/// ("server|e-mail|organization" → "organization key|reserved key|reserved collections|recovery key|1 when the recovery key
/// was made here or compared with whoever turned recovery on|collections made or acknowledged ordinary"): a server that hands
/// out keys of its own afterwards (to read what is written next) is refused. The recovery key is pinned too: its check is
/// sealed with the organization key, which any member or former member holds, so that check alone proves nothing.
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
            HashSet<Guid> pinnedCollections = [];
            HashSet<Guid> ordinary = [];
            var pinnedReserved = "";
            var pinnedRecovery = "";
            var compared = false;
            // "?": an organization accepted after a check with an administrator, remembered from this first reading on.
            if (store.TryGetValue(id, out var pin) && pin != AcceptedNew)
            {
                var parts = pin.Split('|');
                pinnedReserved = parts.Length > 1 ? parts[1] : "";
                pinnedCollections = Collections(parts);
                ordinary = Collections(parts, 5);
                pinnedRecovery = parts.Length > 3 ? parts[3] : "";
                compared = parts.Length > 4 && parts[4] == Compared;
                if (parts[0] != key)
                    return new KeysRefusal(KeysChange.OrgKey, org, info.Name, info.KeyFingerprint, []);
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if ((pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && pinnedCollections.Count > 0))
                    return new KeysRefusal(KeysChange.ReservedKey, org, info.Name, null, []);
                // Only the organization key remembered, and a reserved key now: anyone holding the organization key can seal
                // one for this account. Taken only after its fingerprint was compared, unless it was made here.
                if (pinnedReserved.Length == 0 && reserved is not null
                    && !(account.ReservedMadeHere.TryGetValue(org, out var madeReserved) && madeReserved == reserved))
                    return new KeysRefusal(KeysChange.NewReservedKey, org, info.Name, null, [], info.ReservedKeyFingerprint, reserved);
            }
            // The recovery key made here is the one remembered (written at once by PinMadeHere); any other one the server
            // gives afterwards is refused. One that is missing now is no change: nothing is sealed for a missing key.
            if (account.RecoveryMadeHere.TryGetValue(org, out var made)) { pinnedRecovery = RecoveryPin(made); compared = true; }
            var recoveryNow = info.RecoveryPublicKey is { } rp ? RecoveryPin(rp) : null;
            if (pinnedRecovery.Length > 0 && recoveryNow is not null && recoveryNow != pinnedRecovery)
                return new KeysRefusal(KeysChange.RecoveryKey, org, info.Name, null, []);
            // First seen here: received, not compared (see OrgInfo.RecoveryCompared).
            if (pinnedRecovery.Length == 0) { pinnedRecovery = recoveryNow ?? ""; compared = false; }
            // Made ordinary here, or acknowledged as ordinary: items sealed with the reserved key it still lists (also in another
            // reserved collection) do not make it reserved again. Made reserved again (here, or by an administrator): forgotten.
            ordinary.UnionWith(info.UnreservedHere);
            ordinary.ExceptWith(info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key));
            ordinary.ExceptWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
            // The reserved collections seen so far stay pinned (only with the reserved key: a member without it never sees
            // their items). One made reserved from this computer is pinned at once, whatever the server says of it; one that
            // lists an item sealed with the reserved key too.
            var reservedNow = reserved is null ? [] : info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key)
                .Concat(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)))
                .Concat(info.CollectionsHoldingReserved.Where(c => !ordinary.Contains(c))).ToList();
            if (reserved is not null) pinnedCollections.UnionWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
            // A reserved collection seen before and ordinary now, not changed from this computer: its items would go to
            // the organization key, the one the Bitwarden apps get.
            var turned = pinnedCollections.Where(c => info.CollectionsReserved.TryGetValue(c, out var r) && !r && !info.UnreservedHere.Contains(c))
                .Order().ToList();
            if (turned.Count > 0)
            {
                // What was made reserved here is remembered all the same (and what was made ordinary here is not): the
                // refusal comes back until it is acknowledged.
                Store(id, pin, OrgPin(key, reserved ?? pinnedReserved, pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)), pinnedRecovery, compared, ordinary), ref dirty);
                return new KeysRefusal(KeysChange.ReservedCollection, org, info.Name, null, turned);
            }
            var keep = pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)).Concat(reservedNow).ToHashSet();
            Store(id, pin, OrgPin(key, reserved ?? pinnedReserved, keep, pinnedRecovery, compared, ordinary), ref dirty);
            // What the reading is built with: a collection remembered as reserved stays reserved whatever the server says
            // of it (a copy listed twice, one of them ordinary, for one), and the recovery key remembered.
            info.PinnedReserved = keep;
            info.OrdinaryAccepted = ordinary;
            info.PinnedRecovery = pinnedRecovery.Length > 0 ? pinnedRecovery : null;
            info.RecoveryCompared = pinnedRecovery.Length > 0 && compared;
        }
        return null;
    }

    /// <summary>
    /// Remembers at once what this user made from this computer: reserved collections (<see cref="ServerAccount.ReservedHere"/>)
    /// and the recovery key (<see cref="ServerAccount.RecoveryMadeHere"/>), so that they are not lost when the archive is
    /// locked before the next reading. The keys checked at the last reading are the ones written for an organization not
    /// pinned yet.
    /// </summary>
    public void PinMadeHere(ServerAccount account)
    {
        var prefix = Prefix(account.Api.BaseAddress.ToString(), account.Email);
        var fingerprints = account.OrgKeyFingerprints();
        var dirty = false;
        foreach (var (org, info) in account.Orgs)
        {
            var id = prefix + org;
            var made = account.RecoveryMadeHere.TryGetValue(org, out var rk) ? RecoveryPin(rk) : null;
            var madeReserved = account.ReservedMadeHere.GetValueOrDefault(org);
            List<Guid> collections = info.ReservedKey is null ? [] : account.ReservedHere.ToList();
            if (made is null && madeReserved is null && collections.Count == 0) continue;
            string[] parts;
            if (store.TryGetValue(id, out var pin) && pin != AcceptedNew) parts = pin.Split('|');
            else if (fingerprints.TryGetValue(org, out var f)) parts = [f.Key, f.Reserved ?? ""];
            else continue;
            // A reserved key made here fills only a pin that had none: one remembered before is never replaced from here.
            var reservedPin = parts.Length > 1 && parts[1].Length > 0 ? parts[1] : madeReserved ?? "";
            var value = OrgPin(parts[0], reservedPin, Collections(parts).Concat(collections),
                made ?? (parts.Length > 3 ? parts[3] : ""), made is not null || (parts.Length > 4 && parts[4] == Compared),
                Collections(parts, 5).Where(c => !collections.Contains(c)));
            if (value == pin) continue;
            store[id] = value;
            dirty = true;
        }
        if (dirty) changed?.Invoke();
    }

    private static HashSet<Guid> Collections(string[] parts, int at = 2) =>
        (parts.Length > at ? parts[at].Split(',', StringSplitOptions.RemoveEmptyEntries) : [])
        .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();

    /// <summary>What identifies a recovery public key in a pin (the whole key is hashed, not the short fingerprint people read).</summary>
    internal static string RecoveryPin(byte[] publicKey) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData([.. "passwordkept recovery key pin v1"u8, .. publicKey]))[..32];

    private void Store(string id, string? pin, string value, ref bool dirty)
    {
        if (value == pin) return;
        store[id] = value;
        dirty = true;
    }

    private const string Compared = "1";

    private static string OrgPin(string key, string reserved, IEnumerable<Guid> collections, string recovery, bool compared,
        IEnumerable<Guid>? ordinary = null)
    {
        static string List(IEnumerable<Guid> l) => string.Join(",", l.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
        var parts = new List<string> { key, reserved, List(collections), recovery, recovery.Length > 0 && compared ? Compared : "", List(ordinary ?? []) };
        // Empty parts at the end are left out: a pin without them reads as before.
        while (parts.Count > 2 && parts[^1].Length == 0) parts.RemoveAt(parts.Count - 1);
        return string.Join("|", parts);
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
        var keep = Collections(parts).Where(g => !drop.Contains(g));
        // Remembered as ordinary: items sealed with the reserved key that it still lists do not make it reserved again.
        var value = OrgPin(parts[0], parts[1], keep, parts.Length > 3 ? parts[3] : "", parts.Length > 4 && parts[4] == Compared,
            Collections(parts, 5).Concat(drop));
        if (value == pin) return;
        store[id] = value;
        changed?.Invoke();
    }

    /// <summary>
    /// The reserved key refused as new (<see cref="KeysChange.NewReservedKey"/>) was compared with an administrator: the key
    /// of that refusal (<see cref="KeysRefusal.ReservedPin"/>) is remembered, only where no reserved key was remembered yet.
    /// </summary>
    public void AcceptReservedKey(string url, string email, Guid org, string reservedPin)
    {
        var id = Prefix(url, email) + org;
        if (reservedPin.Length == 0 || reservedPin.Contains('|') || !store.TryGetValue(id, out var pin) || pin == AcceptedNew) return;
        var parts = pin.Split('|');
        if (parts.Length > 1 && parts[1].Length > 0) return;
        if (parts.Length < 2) parts = [parts[0], ""];
        parts[1] = reservedPin;
        store[id] = string.Join("|", parts);
        changed?.Invoke();
    }

    /// <summary>
    /// The fingerprint of the recovery key <paramref name="publicKey"/> was compared with whoever turned recovery on: from
    /// now on this computer shows it as checked (see <see cref="OrgInfo.RecoveryCompared"/>). Only for the key remembered.
    /// </summary>
    public bool ConfirmRecoveryCompared(string url, string email, Guid org, byte[] publicKey)
    {
        var id = Prefix(url, email) + org;
        if (!store.TryGetValue(id, out var pin)) return false;
        var parts = pin.Split('|');
        if (parts.Length < 4 || parts[3] != RecoveryPin(publicKey)) return false;
        var value = OrgPin(parts[0], parts[1], Collections(parts), parts[3], compared: true, Collections(parts, 5));
        if (value != pin)
        {
            store[id] = value;
            changed?.Invoke();
        }
        return true;
    }
}
