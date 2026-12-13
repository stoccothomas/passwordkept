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
public sealed record KeysRefusal(KeysChange Kind, Guid OrgId, string OrgName, string? OrgFingerprint,
    string? ReservedFingerprint = null, string? ReservedPin = null);

/// <summary>
/// The keys of each organization, remembered on this computer the first time they are seen
/// ("server|e-mail|organization" → "organization key|reserved key|reserved collections|recovery key|1 when the recovery key
/// was made here or compared with whoever turned recovery on|collections made or acknowledged ordinary|2 once the kinds of
/// the collections are checked by their tags|(empty: used by an earlier version)|collection:number of the newest reserved
/// tag seen|reserved collection:readings in a row it was missing|suspect collection:number of its ordinary tag then|
/// collections remembered as reserved when the numbering started, no reserved tag seen since"): a server that hands out
/// keys of its own afterwards (to read what is written next) is refused.
/// The recovery key is pinned too: its check is sealed with the organization key, which any member or former member holds,
/// so that check alone proves nothing.
/// </summary>
/// <remarks>
/// The kind of a collection (reserved or ordinary) is told by the server, which could tell a reserved one ordinary to have
/// new items sealed with the organization key. With the reserved key, a collection is ordinary only with a tag of someone
/// holding that key (<see cref="CollectionKind"/>) numbered above any reserved one seen here; without a tag, or with a bad
/// one, it is reserved, on every computer alike (see <see cref="Classify"/>). Nothing is taken as made before the tags: an
/// administrator's Passwordkept tags by itself only reserved collections, and an administrator confirms the others as
/// ordinary from the Company page, seeing their names.
/// </remarks>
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
            return new KeysRefusal(KeysChange.OrgKey, other, account.Orgs[other].Name, account.Orgs[other].KeyFingerprint);
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            // "?": an organization accepted after a check with an administrator, remembered from this first reading on.
            var known = store.TryGetValue(id, out var pin) && pin != AcceptedNew ? Pin.Parse(pin) : null;
            var p = known ?? new Pin { Key = key };
            var pinnedCollections = p.Collections;
            // Deleted from this computer: forgotten at once (its absence is no sign of a collection the server hides).
            pinnedCollections.ExceptWith(info.DeletedHere);
            foreach (var c in info.DeletedHere) p.Missing.Remove(c);
            var pinnedBefore = pinnedCollections.ToHashSet();
            var ordinary = p.Ordinary;
            var pinnedReserved = p.Reserved;
            var pinnedRecovery = p.Recovery;
            var compared = p.Compared;
            if (known is not null)
            {
                if (known.Key != key)
                    return new KeysRefusal(KeysChange.OrgKey, org, info.Name, info.KeyFingerprint);
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if ((pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && pinnedCollections.Count > 0))
                    return new KeysRefusal(KeysChange.ReservedKey, org, info.Name, null);
                // Only the organization key remembered, and a reserved key now: anyone holding the organization key can seal
                // one for this account. Taken only after its fingerprint was compared, unless it was made here.
                if (pinnedReserved.Length == 0 && reserved is not null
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
            // Made ordinary here, or acknowledged as ordinary by an earlier version: items sealed with the reserved key it
            // still lists (also in another reserved collection) do not make it reserved again. Made reserved again: forgotten.
            ordinary.UnionWith(info.UnreservedHere);
            ordinary.ExceptWith(info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key));
            ordinary.ExceptWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
            // Before the kinds are decided: they go by it (an OrgInfo is new at every reading).
            info.OrdinaryAccepted = ordinary;
            // The reserved collections seen so far stay pinned (only with the reserved key: a member without it never sees
            // their items). One made reserved from this computer is pinned at once, whatever the server says of it; one that
            // lists an item sealed with the reserved key too.
            var reservedNow = reserved is null ? [] : info.CollectionsReserved.Where(c => c.Value).Select(c => c.Key)
                .Concat(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)))
                .Concat(info.CollectionsHoldingReserved.Where(c => !ordinary.Contains(c))).ToList();
            if (reserved is not null) pinnedCollections.UnionWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
            // A reserved collection told ordinary now without the tag of someone holding the reserved key simply stays
            // reserved (see below): nothing to acknowledge, nothing accepted by a click.
            var keep = pinnedCollections.Where(c => !info.UnreservedHere.Contains(c)).Concat(reservedNow).ToHashSet();
            var view = reserved is null ? null : Kinds(account, info, p, pinnedBefore);
            if (view is { } v)
            {
                // Ordinary by a tag: no longer remembered as reserved. Reserved only for lack of a tag: never remembered as
                // reserved either (that would make it reserved for good, and tagged so by an administrator's Passwordkept).
                keep.ExceptWith(v.Ordinary);
                keep.ExceptWith(v.Unconfirmed);
                keep.UnionWith(v.Reserved.Where(c => !v.Unconfirmed.Contains(c)));
                // Missing for good (see Kinds): no longer remembered as reserved.
                keep.ExceptWith(v.Forgotten);
            }
            Store(id, pin, new Pin
            {
                Key = key, Reserved = reserved ?? pinnedReserved, Collections = keep, Recovery = pinnedRecovery, Compared = compared,
                Ordinary = ordinary, Kinds = p.Kinds, Since = p.Since, Missing = p.Missing, Suspects = p.Suspects,
                Unordered = p.Unordered.Where(keep.Contains).ToHashSet(),
            }.Format(), ref dirty);
            // What the reading is built with: a collection remembered as reserved stays reserved whatever the server says
            // of it (a copy listed twice, one of them ordinary, for one), and the recovery key remembered.
            info.PinnedReserved = keep;
            info.KindOrdinary = view?.Ordinary ?? [];
            info.KindReserved = view?.Reserved ?? [];
            info.KindUnconfirmed = view?.Unconfirmed ?? [];
            info.KindToRetag = view?.Retag ?? [];
            info.KindSince = new Dictionary<Guid, long>(p.Since);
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
            if (made is null && madeReserved is null && collections.Count == 0 && account.DeletedHere.Count == 0) continue;
            Pin p;
            if (store.TryGetValue(id, out var pin) && pin != AcceptedNew) p = Pin.Parse(pin);
            else if (fingerprints.TryGetValue(org, out var f)) p = new Pin { Key = f.Key, Reserved = f.Reserved ?? "" };
            else continue;
            // A reserved key made here fills only a pin that had none: one remembered before is never replaced from here.
            if (p.Reserved.Length == 0) p.Reserved = madeReserved ?? "";
            p.Collections.UnionWith(collections);
            p.Ordinary.ExceptWith(collections);
            // Deleted here: not remembered as reserved any more (see Kinds).
            p.Collections.ExceptWith(account.DeletedHere);
            foreach (var c in account.DeletedHere) p.Missing.Remove(c);
            // Made reserved here: an ordinary tag older than this decision (one handed out again) is not taken.
            foreach (var c in collections)
                if (account.ReservedTagsHere.TryGetValue(c, out var tagged)) p.Since[c] = Math.Max(p.Since.GetValueOrDefault(c), tagged);
            if (made is not null) { p.Recovery = made; p.Compared = true; }
            var value = p.Format();
            if (value == pin) continue;
            store[id] = value;
            dirty = true;
        }
        if (dirty) changed?.Invoke();
    }

    /// <summary>The kinds of the collections of one reading (see <see cref="Classify"/>).</summary>
    internal sealed record KindView(HashSet<Guid> Ordinary, HashSet<Guid> Reserved, HashSet<Guid> Unconfirmed, HashSet<Guid> Retag)
    {
        /// <summary>Reserved collections remembered here and missing for good (see <see cref="Kinds"/>): forgotten.</summary>
        public HashSet<Guid> Forgotten { get; init; } = [];
    }

    /// <summary>
    /// How many readings in a row a reserved collection remembered here must be missing, with nothing suspicious meanwhile,
    /// before it is forgotten (deleted elsewhere, or this user taken out of it).
    /// </summary>
    internal const int MissingReadings = 3;

    /// <summary>
    /// The kinds of the collections listed, by their tags (only with the reserved key), with what this computer remembers
    /// in <paramref name="p"/> (updated: the number of the newest reserved tag seen for each collection).
    /// <paramref name="pinnedBefore"/> is what was remembered as reserved before this reading.
    /// </summary>
    private static KindView Kinds(ServerAccount account, OrgInfo info, Pin p, IReadOnlySet<Guid> pinnedBefore)
    {
        if (!p.Kinds)
        {
            // The first reading of this version (or of this account), or numbers of an earlier version (times, which can
            // not be compared with the numbers of the tags now): what was remembered of the tags starts again. Never the
            // clock of this computer: a decision made elsewhere is ordered only by the numbers of the tags. The collections
            // remembered as reserved then keep their protection all the same (Unordered): until a reserved tag of theirs is
            // seen here, an ordinary tag (one handed out again, perhaps) does not make them ordinary (see Classify).
            p.Kinds = true;
            p.Since.Clear();
            p.Unordered = pinnedBefore.ToHashSet();
        }
        var madeReserved = info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)).ToHashSet();
        foreach (var c in madeReserved)
            if (account.ReservedTagsHere.TryGetValue(c, out var made)) p.Since[c] = Math.Max(p.Since.GetValueOrDefault(c), made);
        foreach (var (c, tag) in info.CollectionTags)
            if (tag is { Reserved: true } t) p.Since[c] = Math.Max(p.Since.GetValueOrDefault(c), t.Seq);
        // A reserved collection remembered here and missing now: its items could be listed in an ordinary one. Such a
        // collection (holding reserved items found in no collection the server marks reserved, not made or acknowledged
        // ordinary here) is a suspect, with the number of the ordinary tag it has now: reserved until a newer decision of
        // an administrator (see Classify). Not a suspect any more: forgotten.
        var gone = pinnedBefore.Where(c => !info.CollectionsReserved.ContainsKey(c)).ToHashSet();
        foreach (var c in info.CollectionsReserved.Keys)
        {
            if (gone.Count > 0 && info.CollectionsHoldingReservedAlone.Contains(c) && !info.OrdinaryAccepted.Contains(c))
            {
                if (!p.Suspects.ContainsKey(c))
                    p.Suspects[c] = info.CollectionTags.GetValueOrDefault(c) is { Reserved: false } t ? t.Seq : 0;
            }
            else p.Suspects.Remove(c);
        }
        foreach (var c in p.Suspects.Keys.Where(c => !info.CollectionsReserved.ContainsKey(c)).ToList()) p.Suspects.Remove(c);
        var evidence = pinnedBefore.Where(c => !info.UnreservedHere.Contains(c)).ToHashSet();
        // A reserved tag seen, made ordinary here, no longer remembered as reserved: ordered again by the numbers.
        p.Unordered.RemoveWhere(c => p.Since.ContainsKey(c) || !evidence.Contains(c));
        var view = Classify(info, evidence, p.Since, madeReserved, p.Suspects, p.Unordered);
        // A reserved collection missing at several readings in a row, while no collection is a suspect still waiting for a
        // decision, is gone for good (deleted, or this user taken out of it): forgotten, so that a collection deleted once
        // does not leave every later reading in doubt. Its number stays (an old ordinary tag of it is refused all the same).
        // A suspect keeps it remembered: it waits on the Company page for an administrator (see KindView.Unconfirmed).
        var doubt = p.Suspects.Keys.Any(view.Unconfirmed.Contains);
        foreach (var c in p.Missing.Keys.Where(c => !gone.Contains(c)).ToList()) p.Missing.Remove(c);
        foreach (var c in gone)
        {
            p.Missing[c] = doubt ? 0 : p.Missing.GetValueOrDefault(c) + 1;
            if (p.Missing[c] < MissingReadings) continue;
            view.Forgotten.Add(c);
            p.Missing.Remove(c);
        }
        return view;
    }

    /// <summary>
    /// The one rule for the kind of a collection, for whoever holds the reserved key (the same on every computer):
    /// <list type="bullet">
    /// <item>ordinary only with a valid ordinary tag (made by someone holding the reserved key, for this collection and its
    /// name), numbered above any reserved tag seen here, with the server saying ordinary too. For a collection remembered
    /// here as reserved when this computer started numbering the decisions (<paramref name="unordered"/>, after the update
    /// from a version without numbers), only once a reserved tag of it was seen here: an ordinary tag of it that this
    /// computer cannot order (one handed out again) is not taken;</item>
    /// <item>reserved otherwise. Without a valid reserved tag, an administrator's Passwordkept tags it reserved by itself
    /// (<see cref="KindView.Retag"/>) when something says reserved: the server, a reserved tag seen before, an ordinary tag
    /// not taken, an item sealed with the reserved key it lists (not acknowledged ordinary here), this computer
    /// (<paramref name="evidence"/>, <paramref name="madeReserved"/>); else it waits for an administrator to confirm it
    /// (<see cref="KindView.Unconfirmed"/>), never tagged ordinary by itself.</item>
    /// </list>
    /// A suspect (<paramref name="suspects"/>: listing reserved items while a reserved collection remembered here is
    /// missing, see Kinds) is reserved whatever its tag, unless its ordinary tag is newer than the one it had when it became a
    /// suspect; it waits for an administrator (never tagged by itself: what it lists is the server's to say).
    /// </summary>
    internal static KindView Classify(OrgInfo info, IReadOnlySet<Guid> evidence, IReadOnlyDictionary<Guid, long> since,
        IReadOnlySet<Guid> madeReserved, IReadOnlyDictionary<Guid, long> suspects, IReadOnlySet<Guid> unordered)
    {
        HashSet<Guid> ordinary = [], reserved = [], unconfirmed = [], retag = [];
        foreach (var (c, flag) in info.CollectionsReserved)
        {
            var tag = info.CollectionTags.GetValueOrDefault(c);
            var suspicious = suspects.TryGetValue(c, out var suspectSeq) && !(tag is { Reserved: false } newer && newer.Seq > suspectSeq);
            var taken = tag is { Reserved: false } t && !flag && !madeReserved.Contains(c) && t.Seq > since.GetValueOrDefault(c)
                        && !(unordered.Contains(c) && !since.ContainsKey(c));
            if (taken && !suspicious)
            {
                ordinary.Add(c);
                continue;
            }
            reserved.Add(c);
            if (tag is { Reserved: true }) continue;
            // Ordinary but for the suspicion: an administrator's decision that the server may be turning against them.
            // An administrator decides again (nothing tagged by itself).
            if (taken) { unconfirmed.Add(c); continue; }
            // An ordinary tag not taken (older than a reserved one seen here, or the server saying reserved) says reserved too.
            if (flag || madeReserved.Contains(c) || evidence.Contains(c) || tag is not null
                || (info.CollectionsHoldingReserved.Contains(c) && !info.OrdinaryAccepted.Contains(c))) retag.Add(c);
            else unconfirmed.Add(c);
        }
        return new KindView(ordinary, reserved, unconfirmed, retag);
    }

    /// <summary>What is remembered of one organization (see the class): parts written only when not empty, read as before by older versions.</summary>
    private sealed class Pin
    {
        public string Key = "", Reserved = "", Recovery = "";
        public bool Compared, Kinds;
        public HashSet<Guid> Collections = [], Ordinary = [];
        /// <summary>Remembered as reserved when the decisions started being numbered here, no reserved tag seen since (see Kinds).</summary>
        public HashSet<Guid> Unordered = [];
        /// <summary>Collection → number of the newest reserved tag seen (see Kinds).</summary>
        public Dictionary<Guid, long> Since = [];
        /// <summary>Reserved collection remembered here → readings in a row it was missing (see Kinds).</summary>
        public Dictionary<Guid, long> Missing = [];
        /// <summary>Suspect collection → number of the ordinary tag it had when it became one (see Kinds).</summary>
        public Dictionary<Guid, long> Suspects = [];

        public static Pin Parse(string text)
        {
            var parts = text.Split('|');
            string At(int i) => parts.Length > i ? parts[i] : "";
            HashSet<Guid> List(int i) => At(i).Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
            // A number above any a tag may carry (written by a version that took one from the server) is left out.
            Dictionary<Guid, long> Numbers(int i)
            {
                var d = new Dictionary<Guid, long>();
                foreach (var e in At(i).Split(',', StringSplitOptions.RemoveEmptyEntries))
                    if (e.Split(':') is [var c, var t] && Guid.TryParse(c, out var g)
                        && long.TryParse(t, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
                        && n <= CollectionKind.MaxSeq)
                        d[g] = n;
                return d;
            }
            var kinds = At(6) == KindsMark;
            return new Pin
            {
                Key = At(0), Reserved = At(1), Collections = List(2), Recovery = At(3), Compared = At(4) == ComparedMark,
                Ordinary = List(5), Kinds = kinds,
                // An earlier version wrote times there, not numbers: left out (see Kinds).
                Since = kinds ? Numbers(8) : [], Missing = Numbers(9), Suspects = Numbers(10), Unordered = List(11),
            };
        }

        public string Format()
        {
            static string List(IEnumerable<Guid> l) => string.Join(",", l.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
            static string Numbers(Dictionary<Guid, long> d) =>
                string.Join(",", d.Select(kv => kv.Key + ":" + kv.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)).Order(StringComparer.Ordinal));
            var parts = new List<string>
            {
                Key, Reserved, List(Collections), Recovery, Recovery.Length > 0 && Compared ? ComparedMark : "", List(Ordinary),
                Kinds ? KindsMark : "", "", Numbers(Since), Numbers(Missing), Numbers(Suspects), List(Unordered),
            };
            // Empty parts at the end are left out: a pin without them reads as before.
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
    /// The kinds are checked by tags of version 2, numbered (see CollectionKind). "1" (version 1, numbered by times) reads
    /// as not checked yet: what was remembered of those tags starts again.
    /// </summary>
    private const string KindsMark = "2";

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
