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
    /// <summary>
    /// The recovery public key is another one than the one seen (or made) on this computer: whoever holds its private key
    /// would open the user key of every member who joins recovery.
    /// </summary>
    RecoveryKey,
    /// <summary>
    /// A reserved key appears where only the organization key was remembered: the person compares its fingerprint
    /// (<see cref="KeysRefusal.ReservedFingerprint"/>) with an administrator before taking it.
    /// </summary>
    NewReservedKey,
}

/// <summary>
/// Why the keys of the server were refused. <see cref="OrgFingerprint"/> and <see cref="ReservedFingerprint"/> are the
/// fingerprints of the keys the server gives now, said to the person. Only <see cref="KeysChange.NewReservedKey"/> is ever
/// taken from here, bound to the very key whose fingerprint was shown (<see cref="ReservedPin"/>, see
/// <see cref="OrgKeyPins.AcceptReservedKey"/>). Any other refusal is never accepted with a click: the way back is to remove
/// this server from this computer (<see cref="OrgKeyPins.Forget"/>), after which the next sign-in is a first one.
/// </summary>
public sealed record KeysRefusal(KeysChange Kind, Guid OrgId, string OrgName, string? OrgFingerprint,
    string? ReservedFingerprint = null, string? ReservedPin = null);

/// <summary>
/// The keys of the organization, remembered on this computer the first time they are seen
/// ("server|e-mail|organization" → "organization key|reserved key|(empty)|recovery key|1 when the recovery key was made here
/// or compared with whoever turned recovery on|(empty)…|number of the list of collections|that list as the server keeps it,
/// in base64"): a server that hands out keys of its own afterwards (to read what is written next) is refused. A Passwordkept
/// server has one organization: the one pinned here for the server and e-mail is the only one used (see
/// <see cref="ServerAccount.PinnedOrganizations"/>), and it missing while others are listed is refused too. The recovery key
/// is pinned too: its check is sealed with the organization key, which any member or former member holds, so that check
/// alone proves nothing. Every read and write of the pins takes one lock (the store itself).
/// </summary>
/// <remarks>
/// With the reserved key, the computer keeps the highest list of collections (<see cref="OrgManifest"/>) it saw for the
/// organization, a copy of it, never a lower one: a list with a lower number, one that does not open, or none at all, and
/// the copy kept here is the one gone by. What versions before this one remembered of the kinds (reserved collections,
/// numbered decisions, tags) is not read: until a list is seen, every collection is reserved for whoever holds the reserved
/// key (see <see cref="OrgInfo.Classify"/>).
/// </remarks>
public sealed class OrgKeyPins(IDictionary<string, string> store, Action? changed = null)
{
    /// <summary>The address as the program uses it: written another way it is still the same server, never a fresh start.</summary>
    public static string Prefix(string url, string email) =>
        $"{ServerApi.Normalize(url).ToString().TrimEnd('/').ToLowerInvariant()}|{email.Trim().ToLowerInvariant()}|";

    /// <summary>Checks the keys of the account against the ones remembered (remembering the new ones); null when they are fine.</summary>
    public KeysRefusal? Check(string url, ServerAccount account)
    {
        lock (store)
        {
            var dirty = false;
            try { return CheckCore(url, account, ref dirty); }
            finally { if (dirty) changed?.Invoke(); }
        }
    }

    /// <summary>
    /// The organizations pinned on this computer for this server and e-mail (one, as a rule): the server listing more than
    /// one, only such a one is used.
    /// </summary>
    public IReadOnlySet<Guid> PinnedOrganizations(string url, string email)
    {
        var prefix = Prefix(url, email);
        lock (store)
            return store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && Guid.TryParse(k[prefix.Length..], out _))
                .Select(k => Guid.Parse(k[prefix.Length..])).ToHashSet();
    }

    /// <summary>
    /// Everything remembered on this computer for this server and e-mail (the keys of the organization, the list of
    /// collections, the recovery key, the member keys checked there), also under the address as an earlier version wrote it:
    /// the person removed this server from this computer, after a clear question. The next sign-in is a first one, its
    /// fingerprints to be compared with whoever administers. True when something was forgotten.
    /// </summary>
    public bool Forget(string url, string email)
    {
        var prefixes = Prefixes(url, email);
        lock (store)
        {
            var gone = store.Keys.Where(k => prefixes.Any(p => k.StartsWith(p, StringComparison.Ordinal))).ToList();
            foreach (var k in gone) store.Remove(k);
            if (gone.Count > 0) changed?.Invoke();
            return gone.Count > 0;
        }
    }

    /// <summary>The beginnings of every key written for this server and e-mail: as the program uses the address, and as typed.</summary>
    public static IReadOnlyList<string> Prefixes(string url, string email) =>
        [Prefix(url, email), $"{url.Trim().TrimEnd('/').ToLowerInvariant()}|{email.Trim().ToLowerInvariant()}|"];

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
        // A Passwordkept server has one organization: once one is pinned for this account, another one in its place (with
        // keys of the server's own) is refused like changed keys. One listed next to it never got here: the account uses
        // only the pinned one (see ServerAccount.PinnedOrganizations).
        var pinned = store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToHashSet();
        if (pinned.Count > 0 && fingerprints.Keys.FirstOrDefault(o => !pinned.Contains(prefix + o)) is var other && other != Guid.Empty)
            return OrgKeyRefusal(account.Orgs[other]);
        // The organization pinned here missing while others are listed (none of them read, see ServerAccount.IgnoredOrgs):
        // the same as one put in its place, never only a notice.
        if (pinned.Count > 0 && !account.Orgs.Keys.Any(o => pinned.Contains(prefix + o)) && account.IgnoredOrgs.Count > 0)
            return new KeysRefusal(KeysChange.OrgKey, account.IgnoredOrgs.First(), "", null);
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            var hasPin = store.TryGetValue(id, out var pin);
            var known = hasPin ? Pin.Parse(pin!) : null;
            var p = known ?? new Pin { Key = key };
            var pinnedRecovery = p.Recovery;
            var compared = p.Compared;
            if (known is not null)
            {
                if (known.Key != key) return OrgKeyRefusal(info);
                // A reserved key seen before and missing now, or another one, is a change too: the server hides it (to fall
                // back on the key the Bitwarden apps get, or to have a new reserved key made).
                if (known.Reserved.Length > 0 && known.Reserved != reserved)
                    return new KeysRefusal(KeysChange.ReservedKey, org, info.Name, null);
                // Only the organization key remembered, and a reserved key now: anyone holding the organization key can seal
                // one for this account. Taken only after its fingerprint was compared, unless it was made here.
                if (known.Reserved.Length == 0 && reserved is not null
                    && !(account.ReservedMadeHere.TryGetValue(org, out var madeReserved) && madeReserved == reserved))
                    return new KeysRefusal(KeysChange.NewReservedKey, org, info.Name, null, info.ReservedKeyFingerprint, reserved);
            }
            // The recovery key made here is the one remembered (written at once by PinMadeHere); any other one the server
            // gives afterwards is refused. One that is missing now is no change: nothing is sealed for a missing key.
            if (account.RecoveryMadeHere.TryGetValue(org, out var made)) { pinnedRecovery = RecoveryPin(made); compared = true; }
            var recoveryNow = info.RecoveryPublicKey is { } rp ? RecoveryPin(rp) : null;
            if (pinnedRecovery.Length > 0 && recoveryNow is not null && recoveryNow != pinnedRecovery)
                return new KeysRefusal(KeysChange.RecoveryKey, org, info.Name, null);
            // First seen here: received, not compared (see OrgInfo.RecoveryCompared).
            if (pinnedRecovery.Length == 0) { pinnedRecovery = recoveryNow ?? ""; compared = false; }
            // The list of collections, only with the reserved key (the very one pinned, checked above): the highest one seen,
            // never a lower one, whatever the server gives now (see OrgManifest).
            // A newer list never undoes, by itself, a reserved decision kept here that it does not know (see OrgManifest.Merge):
            // then the list gone by is kept here sealed by this computer, with the reserved key.
            (OrgManifest Manifest, string Sealed)? list = null;
            if (info.ReservedKey is { } rk)
                foreach (var (sealedValue, version) in new (string? Sealed, long Version)[]
                         {
                             (p.Sealed, p.ManifestVersion), (account.ManifestMadeHere(org)?.Sealed, 0), (info.ServerManifestSealed, 0),
                         })
                    if (OrgManifest.Open(rk, org, sealedValue) is { } m && (version == 0 || m.Version == version)
                        && OrgManifest.Merge(list?.Manifest, m, out var merged) is { } now && !ReferenceEquals(now, list?.Manifest))
                        list = (now, merged ? now.Seal(rk) : sealedValue!);
            Store(id, pin, new Pin
            {
                Key = key, Reserved = reserved ?? p.Reserved, Recovery = pinnedRecovery, Compared = compared,
                ManifestVersion = list?.Manifest.Version ?? 0, Sealed = list?.Sealed ?? "",
            }.Format(), ref dirty);
            info.Manifest = list?.Manifest;
            info.Classify();
            info.PinnedRecovery = pinnedRecovery.Length > 0 ? pinnedRecovery : null;
            info.RecoveryCompared = pinnedRecovery.Length > 0 && compared;
        }
        return null;
    }

    /// <summary>The refusal of an organization whose keys are not the pinned ones, with the fingerprints of the keys given now.</summary>
    private static KeysRefusal OrgKeyRefusal(OrgInfo info) =>
        new(KeysChange.OrgKey, info.Id, info.Name, info.KeyFingerprint, info.ReservedKeyFingerprint);

    /// <summary>
    /// Remembers at once what this user made from this computer: the list of collections written here
    /// (<see cref="ServerAccount.ManifestMadeHere"/>) and the recovery key (<see cref="ServerAccount.RecoveryMadeHere"/>), so
    /// that they are not lost when the archive is locked, or the reading after them fails, before the next check of the keys.
    /// The keys checked at the last reading are the ones written for an organization not pinned yet.
    /// </summary>
    public void PinMadeHere(ServerAccount account)
    {
        lock (store) PinMadeHereCore(account);
    }

    private void PinMadeHereCore(ServerAccount account)
    {
        var prefix = Prefix(account.Api.BaseAddress.ToString(), account.Email);
        var fingerprints = account.OrgKeyFingerprints();
        var dirty = false;
        foreach (var (org, info) in account.Orgs)
        {
            var id = prefix + org;
            var made = account.RecoveryMadeHere.TryGetValue(org, out var rk) ? RecoveryPin(rk) : null;
            var madeReserved = account.ReservedMadeHere.GetValueOrDefault(org);
            var madeList = info.ReservedKey is null ? null : account.ManifestMadeHere(org);
            if (made is null && madeReserved is null && madeList is null) continue;
            Pin p;
            if (store.TryGetValue(id, out var pin)) p = Pin.Parse(pin);
            // Not pinned yet: only the keys checked at the last reading.
            else if (fingerprints.TryGetValue(org, out var f)) p = new Pin { Key = f.Key, Reserved = f.Reserved ?? "" };
            else continue;
            // A reserved key made here fills only a pin that had none: one remembered before is never replaced from here.
            if (p.Reserved.Length == 0) p.Reserved = madeReserved ?? "";
            // The list written here, only above the copy kept, and only while the reserved key held is the one pinned (the
            // list opens with it).
            if (madeList is { } l && info.ReservedKey is { } key && fingerprints.TryGetValue(org, out var keys) && keys.Reserved == p.Reserved
                && OrgManifest.Open(key, org, l.Sealed) is { } opened && opened.Version > p.ManifestVersion)
            {
                var kept = p.Sealed.Length > 0 ? OrgManifest.Open(key, org, p.Sealed) : null;
                var now = OrgManifest.Merge(kept?.Version == p.ManifestVersion ? kept : null, opened, out var merged)!;
                p.ManifestVersion = now.Version;
                p.Sealed = merged ? now.Seal(key) : l.Sealed;
            }
            if (made is not null) { p.Recovery = made; p.Compared = true; }
            var value = p.Format();
            if (value == pin) continue;
            store[id] = value;
            dirty = true;
        }
        if (dirty) changed?.Invoke();
    }

    /// <summary>What is remembered of one organization (see the class).</summary>
    private sealed class Pin
    {
        public string Key = "", Reserved = "", Recovery = "";
        public bool Compared;
        /// <summary>The number of the list kept here (0: none), and the list itself as the server keeps it (sealed).</summary>
        public long ManifestVersion;
        public string Sealed = "";

        public static Pin Parse(string text)
        {
            var parts = text.Split('|');
            string At(int i) => parts.Length > i ? parts[i] : "";
            // What earlier versions wrote of the kinds (parts 2 and 5 to 9) is not read. A list whose number or encoding does
            // not read is no list.
            var version = long.TryParse(At(10), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v)
                          && v is >= 1 and <= OrgManifest.MaxVersion ? v : 0;
            var sealedValue = "";
            if (version > 0)
                try { sealedValue = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(At(11))); }
                catch (FormatException) { version = 0; }
            if (sealedValue.Length == 0) version = 0;
            return new Pin
            {
                Key = At(0), Reserved = At(1), Recovery = At(3), Compared = At(4) == ComparedMark,
                ManifestVersion = version, Sealed = sealedValue,
            };
        }

        public string Format()
        {
            var list = ManifestVersion > 0 && Sealed.Length > 0;
            var parts = new List<string>
            {
                Key, Reserved, "", Recovery, Recovery.Length > 0 && Compared ? ComparedMark : "", "", "", "", "", "",
                list ? ManifestVersion.ToString(System.Globalization.CultureInfo.InvariantCulture) : "",
                list ? Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Sealed)) : "",
            };
            // Empty parts at the end are left out.
            while (parts.Count > 2 && parts[^1].Length == 0) parts.RemoveAt(parts.Count - 1);
            return string.Join("|", parts);
        }
    }

    /// <summary>What identifies a recovery public key in a pin (the whole key is hashed, not the short fingerprint people read).</summary>
    internal static string RecoveryPin(byte[] publicKey) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData([.. "passwordkept recovery key pin v1"u8, .. publicKey]))[..32];

    private void Store(string id, string? pin, string value, ref bool dirty)
    {
        if (value == pin) return;
        store[id] = value;
        dirty = true;
    }

    private const string ComparedMark = "1";

    /// <summary>
    /// The reserved key refused as new (<see cref="KeysChange.NewReservedKey"/>) was compared with an administrator: the key
    /// of that refusal (<see cref="KeysRefusal.ReservedPin"/>) is remembered, only where no reserved key was remembered yet.
    /// </summary>
    public void AcceptReservedKey(string url, string email, Guid org, string reservedPin)
    {
        var id = Prefix(url, email) + org;
        lock (store)
        {
            if (reservedPin.Length == 0 || reservedPin.Contains('|') || !store.TryGetValue(id, out var pin)) return;
            var parts = pin.Split('|');
            if (parts.Length > 1 && parts[1].Length > 0) return;
            if (parts.Length < 2) parts = [parts[0], ""];
            parts[1] = reservedPin;
            store[id] = string.Join("|", parts);
            changed?.Invoke();
        }
    }

    /// <summary>
    /// The fingerprint of the recovery key <paramref name="publicKey"/> was compared with whoever turned recovery on: from
    /// now on this computer shows it as checked (see <see cref="OrgInfo.RecoveryCompared"/>). Only for the key remembered.
    /// </summary>
    public bool ConfirmRecoveryCompared(string url, string email, Guid org, byte[] publicKey)
    {
        var id = Prefix(url, email) + org;
        lock (store)
        {
            if (!store.TryGetValue(id, out var pin)) return false;
            var p = Pin.Parse(pin);
            if (p.Recovery.Length == 0 || p.Recovery != RecoveryPin(publicKey)) return false;
            p.Compared = true;
            var value = p.Format();
            if (value != pin)
            {
                store[id] = value;
                changed?.Invoke();
            }
            return true;
        }
    }
}
