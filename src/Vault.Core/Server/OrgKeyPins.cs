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
/// it gives now (for <see cref="KeysChange.NewReservedKey"/>, and for <see cref="KeysChange.OrgKey"/> when the account
/// has one): the person compares them with an administrator before accepting. <see cref="OrgPin"/> and
/// <see cref="ReservedPin"/> are those very keys as a pin: what is accepted is bound to them (see
/// <see cref="OrgKeyPins.AcceptNewOrganization"/>, <see cref="OrgKeyPins.AcceptReservedKey"/>). A refusal of
/// <see cref="KeysChange.OrgKey"/> without <see cref="OrgPin"/> (the organization pinned here hidden while others are
/// listed) has nothing to compare and is never accepted.
/// </summary>
public sealed record KeysRefusal(KeysChange Kind, Guid OrgId, string OrgName, string? OrgFingerprint,
    string? ReservedFingerprint = null, string? ReservedPin = null, string? OrgPin = null);

/// <summary>
/// The keys of the organization, remembered on this computer the first time they are seen
/// ("server|e-mail|organization" → "organization key|reserved key|reserved collections|recovery key|1 when the recovery key
/// was made here or compared with whoever turned recovery on|(empty: used by an earlier version)|3 once the kinds of the
/// collections are remembered as this version does|(empty)|the highest decision seen for each collection: collection:number
/// for a reserved one, collection:number:o for an ordinary one|collections remembered as reserved by a pin of an earlier
/// version, see Pin.Legacy"): a server that hands out keys of its own afterwards (to read what is written next) is refused.
/// A Passwordkept server has one organization: the one pinned here for the server and e-mail is the only one used (see
/// <see cref="ServerAccount.PinnedOrganizations"/>), and it missing while others are listed is refused too. What versions
/// before 0.3.44 remembered of the kinds with another mark or other parts is not read: for the kinds such a computer starts
/// as a new one; the keys of their pins are read as before. A pin without any mark nor those parts (0.3.44 and 0.3.45 wrote
/// none without a number) has its reserved collections read as Pin.Legacy.
/// The recovery key is pinned too: its check is sealed with the organization key, which any member or former member holds,
/// so that check alone proves nothing. Every read and write of the pins takes one lock (the store itself): the tagging in
/// the background writes them too.
/// </summary>
/// <remarks>
/// The kind of a collection (reserved or ordinary) is told by the server, which could tell a reserved one ordinary to have
/// new items sealed with the organization key. With the reserved key, three rules decide it (see <see cref="Classify"/>):
/// <list type="number">
/// <item>this computer remembers the highest decision seen for each collection, of either kind, and never lowers or forgets
/// it (<see cref="CollectionKind.Raise"/>): a collection is ordinary only by a valid ordinary tag that is that highest
/// decision, so any tag handed out again, older than one seen here, is refused;</item>
/// <item>a collection remembered as reserved is never forgotten because it is missing from a reading: only deleted here
/// (its highest decision stays), or a newer ordinary decision, change it. Remembered without any number (by a sign of it),
/// an ordinary tag alone never makes it ordinary: it waits for a reserved tag of it seen here, or a decision made here;</item>
/// <item>without a valid tag it is reserved: an administrator's Passwordkept tags it reserved by itself when this computer
/// has reason to (made or remembered reserved here, a reserved decision seen, a reserved item it lists; never the server
/// saying so alone), else an administrator confirms it from the Company page, seeing its name. Never ordinary
/// by itself.</item>
/// </list>
/// What is left to trust on first use: a computer that remembers a collection reserved without a number and is then shown
/// an old reserved tag of it, and after it a slightly newer old ordinary tag (both real decisions of long ago, the reserved
/// one after them never seen here), takes the ordinary one as the newest decision, as a new computer would.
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
    /// The organizations pinned on this computer for this server and e-mail (one, as a rule; an organization accepted after
    /// a check with an administrator too): the server listing more than one, only such a one is used.
    /// </summary>
    public IReadOnlySet<Guid> PinnedOrganizations(string url, string email)
    {
        var prefix = Prefix(url, email);
        lock (store)
            return store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && Guid.TryParse(k[prefix.Length..], out _))
                .Select(k => Guid.Parse(k[prefix.Length..])).ToHashSet();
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
        // A Passwordkept server has one organization: once one is pinned for this account, another one in its place (with
        // keys of the server's own) is refused like changed keys. One listed next to it never got here: the account uses
        // only the pinned one (see ServerAccount.PinnedOrganizations).
        var pinned = store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToHashSet();
        if (pinned.Count > 0 && fingerprints.Keys.FirstOrDefault(o => !pinned.Contains(prefix + o)) is var other && other != Guid.Empty)
            return OrgKeyRefusal(account.Orgs[other], fingerprints[other]);
        // The organization pinned here missing while others are listed (none of them read, see ServerAccount.IgnoredOrgs):
        // the same as one put in its place, never only a notice. Nothing to compare: never accepted from here.
        if (pinned.Count > 0 && !account.Orgs.Keys.Any(o => pinned.Contains(prefix + o)) && account.IgnoredOrgs.Count > 0)
            return new KeysRefusal(KeysChange.OrgKey, account.IgnoredOrgs.First(), "", null);
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            // "?": an organization accepted after a check with an administrator, remembered from this first reading on only
            // with the keys whose fingerprints were compared then (any other ones are refused again).
            var hasPin = store.TryGetValue(id, out var pin);
            if (hasPin && IsAccepted(pin!) && !AcceptedKeys(pin!, key, reserved))
                return OrgKeyRefusal(info, (key, reserved));
            var known = hasPin && !IsAccepted(pin!) ? Pin.Parse(pin!) : null;
            var p = known ?? new Pin { Key = key };
            // Deleted from this computer: no longer remembered as reserved (its highest decision stays).
            p.Collections.ExceptWith(info.DeletedHere);
            p.Legacy.ExceptWith(info.DeletedHere);
            var pinnedReserved = p.Reserved;
            var pinnedRecovery = p.Recovery;
            var compared = p.Compared;
            if (known is not null)
            {
                if (known.Key != key)
                    return OrgKeyRefusal(info, (key, reserved));
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if ((pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && (p.Collections.Count > 0 || p.Legacy.Count > 0)))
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
            // The kinds of the collections, only with the reserved key (a member without it never sees reserved items).
            var view = reserved is null ? null : Remember(p, info, account.KindTagsHereOf(org));
            Store(id, pin, new Pin
            {
                Key = key, Reserved = reserved ?? pinnedReserved, Collections = p.Collections, Legacy = p.Legacy, Recovery = pinnedRecovery,
                Compared = compared, Top = p.Top,
            }.Format(), ref dirty);
            // What the reading is built with: a collection remembered as reserved stays reserved whatever the server says
            // of it (a copy listed twice, one of them ordinary, for one), and the recovery key remembered.
            info.PinnedReserved = p.Collections.Union(p.Legacy).ToHashSet();
            info.KindOrdinary = view?.Ordinary ?? [];
            info.KindReserved = view?.Reserved ?? [];
            info.KindUnconfirmed = view?.Unconfirmed ?? [];
            info.KindToRetag = view?.Retag ?? [];
            info.KindTop = new Dictionary<Guid, CollectionKind.Tag>(p.Top);
            info.PinnedRecovery = pinnedRecovery.Length > 0 ? pinnedRecovery : null;
            info.RecoveryCompared = pinnedRecovery.Length > 0 && compared;
        }
        return null;
    }

    /// <summary>The refusal of an organization whose keys are not the pinned ones, with what to compare and what would be accepted.</summary>
    private static KeysRefusal OrgKeyRefusal(OrgInfo info, (string Key, string? Reserved) pins) =>
        new(KeysChange.OrgKey, info.Id, info.Name, info.KeyFingerprint, info.ReservedKeyFingerprint, pins.Reserved, pins.Key);

    /// <summary>
    /// Remembers at once what this user made from this computer: the decisions on the kinds of collections, reserved or
    /// ordinary (<see cref="ServerAccount.ReservedHereOf"/>, <see cref="ServerAccount.KindTagsHereOf"/>), collections deleted
    /// (<see cref="ServerAccount.DeletedHereOf"/>) and the recovery key (<see cref="ServerAccount.RecoveryMadeHere"/>), so
    /// that they are not lost when the archive is locked, or the reading after them fails, before the next check of the
    /// keys. The keys checked at the last reading are the ones written for an organization not pinned yet.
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
            var collections = info.ReservedKey is null ? [] : account.ReservedHereOf(org);
            var decisions = info.ReservedKey is null ? new Dictionary<Guid, CollectionKind.Tag>() : account.KindTagsHereOf(org);
            var deleted = account.DeletedHereOf(org);
            if (made is null && madeReserved is null && collections.Count == 0 && decisions.Count == 0 && deleted.Count == 0) continue;
            Pin p;
            var hasPin = store.TryGetValue(id, out var pin);
            if (hasPin && !IsAccepted(pin!)) p = Pin.Parse(pin!);
            // Not pinned yet, or accepted: only the keys checked at the last reading, and for an accepted one only the keys
            // whose fingerprints were compared (the check refuses any other ones).
            else if (fingerprints.TryGetValue(org, out var f) && (!hasPin || AcceptedKeys(pin!, f.Key, f.Reserved)))
                p = new Pin { Key = f.Key, Reserved = f.Reserved ?? "" };
            else continue;
            // A reserved key made here fills only a pin that had none: one remembered before is never replaced from here.
            if (p.Reserved.Length == 0) p.Reserved = madeReserved ?? "";
            // Deleted here: not remembered as reserved any more (its highest decision stays).
            p.Collections.ExceptWith(deleted);
            p.Legacy.ExceptWith(deleted);
            // Made reserved here: remembered as reserved. Made ordinary here: no longer. Either with the number of its tag
            // (an older tag of the other kind is not taken).
            // Only an ordinary decision that became the highest one here takes it out (one below a reserved decision
            // remembered here changes nothing).
            p.Collections.UnionWith(collections);
            TakeMade(p.Top, decisions);
            // Decided here: the usual rules from now on (made reserved: remembered with its number; made ordinary: not).
            p.Legacy.ExceptWith(decisions.Keys);
            p.Legacy.ExceptWith(collections);
            p.Collections.ExceptWith(decisions.Where(t => !t.Value.Reserved && !collections.Contains(t.Key) && p.Top.GetValueOrDefault(t.Key) == t.Value)
                .Select(t => t.Key));
            if (made is not null) { p.Recovery = made; p.Compared = true; }
            var value = p.Format();
            if (value == pin) continue;
            store[id] = value;
            dirty = true;
        }
        if (dirty) changed?.Invoke();
    }

    /// <summary>The kinds of the collections of one reading (see <see cref="Classify"/>).</summary>
    internal sealed record KindView(HashSet<Guid> Ordinary, HashSet<Guid> Reserved, HashSet<Guid> Unconfirmed, HashSet<Guid> Retag);

    /// <summary>
    /// The kinds of the collections of one reading, with what this computer remembers in <paramref name="p"/> (updated: the
    /// highest decision of each collection, the collections remembered as reserved).
    /// </summary>
    private static KindView Remember(Pin p, OrgInfo info, IReadOnlyDictionary<Guid, CollectionKind.Tag> madeHere)
    {
        // Made reserved here: remembered at once, whatever the server says of it (also when it leaves it out).
        p.Collections.UnionWith(info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)));
        // Remembered as reserved without any number of a decision (remembered by a sign of it): an ordinary tag alone,
        // however valid, never makes it ordinary, and is not taken as its highest decision (a tag of long ago, handed out
        // again, would be the newest one known here). It stays reserved until a reserved tag
        // of it is seen here (then the usual rules), or this user decides on it from here.
        var unnumbered = p.Collections.Union(p.Legacy).Where(c => !p.Top.ContainsKey(c)).ToHashSet();
        Observe(p.Top, info, madeHere, unnumbered);
        // Remembered by a pin of an earlier version (see Pin.Legacy) and now with a decision known here (a reserved tag seen,
        // or a decision made here): the usual rules, as one remembered by this version.
        foreach (var c in p.Legacy.Where(p.Top.ContainsKey).ToList())
        {
            p.Legacy.Remove(c);
            if (p.Top[c].Reserved) p.Collections.Add(c);
        }
        var view = Classify(info, p.Top, p.Collections, p.Legacy);
        // Ordinary by its highest decision: no longer remembered as reserved (the number stays, see CollectionKind.Raise).
        // Reserved by a valid reserved tag or by a sign of it: remembered. Reserved only for lack of a tag (waiting for an
        // administrator), or only because the server says so against a valid ordinary tag that is the highest decision:
        // not remembered, or it would be reserved for good.
        p.Collections.ExceptWith(view.Ordinary);
        foreach (var c in view.Reserved.Where(c => view.Retag.Contains(c) || info.CollectionTags.GetValueOrDefault(c) is { Reserved: true }))
        {
            p.Collections.Add(c);
            p.Legacy.Remove(c);
            // Remembered as reserved by a sign of it, with a valid tag seen (an ordinary one, not the highest decision or
            // against that sign): reserved at least at the number of that tag, so that the same tag handed out again never
            // makes it ordinary. Not for one remembered without a number: its ordinary tags are not taken (see above).
            if (!unnumbered.Contains(c) && info.CollectionTags.GetValueOrDefault(c) is { Reserved: false } seen)
                p.Top[c] = CollectionKind.Raise(p.Top.TryGetValue(c, out var h) ? h : null, seen with { Reserved = true });
        }
        return view;
    }

    /// <summary>The decisions made on this computer by this user, taken as seen (see <see cref="CollectionKind.Raise"/>).</summary>
    private static void TakeMade(Dictionary<Guid, CollectionKind.Tag> top, IEnumerable<KeyValuePair<Guid, CollectionKind.Tag>> madeHere)
    {
        foreach (var (c, made) in madeHere) top[c] = CollectionKind.Raise(top.TryGetValue(c, out var h) ? h : null, made);
    }

    /// <summary>
    /// The highest decision of each collection in <paramref name="top"/> raised with the decisions made here and the tags of
    /// this reading that open with the reserved key (see <see cref="CollectionKind.Raise"/>), for one organization: both
    /// only of its collections.
    /// </summary>
    /// <remarks>
    /// The ordinary tags of the collections in <paramref name="noOrdinary"/> are not taken (remembered as reserved without a
    /// number, see <see cref="Remember"/>), unless a decision made here gave them one.
    /// </remarks>
    internal static void Observe(Dictionary<Guid, CollectionKind.Tag> top, OrgInfo info, IReadOnlyDictionary<Guid, CollectionKind.Tag> madeHere,
        IReadOnlySet<Guid>? noOrdinary = null)
    {
        TakeMade(top, madeHere);
        foreach (var (c, tag) in info.CollectionTags)
        {
            if (tag is not { } t) continue;
            var known = top.TryGetValue(c, out var h);
            if (!t.Reserved && !known && noOrdinary?.Contains(c) == true) continue;
            top[c] = CollectionKind.Raise(known ? h : null, t);
        }
    }

    /// <summary>
    /// The one rule for the kind of a collection, for whoever holds the reserved key (the same on every computer), with
    /// <paramref name="top"/> already raised with the tags of this reading (see <see cref="Observe"/>):
    /// <list type="bullet">
    /// <item>ordinary only with a valid ordinary tag (made by someone holding the reserved key, for this collection and its
    /// name) that is the highest decision remembered here, with the server saying ordinary too and not made reserved here;</item>
    /// <item>reserved otherwise. Without a valid reserved tag, an administrator's Passwordkept tags it reserved by itself
    /// (<see cref="KindView.Retag"/>) when this computer has reason to: made reserved here, remembered as reserved
    /// (<paramref name="remembered"/>), a highest decision reserved, an item sealed with the reserved key it lists; the
    /// server saying reserved is not enough. Else it waits for an administrator to confirm it (<see cref="KindView.Unconfirmed"/>),
    /// never tagged ordinary by itself. With a valid ordinary tag that is the highest decision, neither the server alone nor what is remembered
    /// from before that decision is reason enough to tag it reserved: reserved for this reading, nothing tagged.</item>
    /// </list>
    /// </summary>
    /// <remarks>
    /// A collection in <paramref name="legacy"/> (remembered as reserved by a pin of an earlier version, see Pin.Legacy) is
    /// reserved here whatever tag the server shows of it, but is no reason to tag it reserved by itself: it waits for an
    /// administrator (see <see cref="KindView.Unconfirmed"/>) unless one of the other reasons holds.
    /// </remarks>
    internal static KindView Classify(OrgInfo info, IReadOnlyDictionary<Guid, CollectionKind.Tag> top, IReadOnlySet<Guid> remembered,
        IReadOnlySet<Guid>? legacy = null)
    {
        HashSet<Guid> ordinary = [], reserved = [], unconfirmed = [], retag = [];
        var madeReserved = info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)).ToHashSet();
        foreach (var (c, flag) in info.CollectionsReserved)
        {
            var tag = info.CollectionTags.GetValueOrDefault(c);
            CollectionKind.Tag? highest = top.TryGetValue(c, out var h) ? h : null;
            var ordinaryTop = tag is { Reserved: false } t && highest == t;
            var old = legacy?.Contains(c) == true && highest is null;
            if (ordinaryTop && !flag && !madeReserved.Contains(c) && !old)
            {
                ordinary.Add(c);
                continue;
            }
            reserved.Add(c);
            if (tag is { Reserved: true }) continue;
            // The server saying reserved is no reason to tag it by itself: only what this computer knows (made or remembered
            // reserved here, a reserved decision seen) or a reserved item it lists. Said reserved by the server alone, without
            // a valid tag, it waits for an administrator like any other.
            if (madeReserved.Contains(c) || highest is { Reserved: true } || info.CollectionsHoldingReserved.Contains(c)
                || (!ordinaryTop && remembered.Contains(c)))
                retag.Add(c);
            else if (!ordinaryTop) unconfirmed.Add(c);
        }
        return new KindView(ordinary, reserved, unconfirmed, retag);
    }

    /// <summary>What is remembered of one organization (see the class): parts written only when not empty, read as before by older versions.</summary>
    private sealed class Pin
    {
        public string Key = "", Reserved = "", Recovery = "";
        public bool Compared;
        public HashSet<Guid> Collections = [];
        /// <summary>
        /// Collections remembered as reserved by a pin without the mark of this version and without the parts versions before
        /// 0.3.44 wrote (0.3.44 and 0.3.45 marked a pin only when it held a number; a pin of an earlier version holding no
        /// kinds reads the same): held reserved on this computer (an ordinary tag alone never makes them ordinary), but never
        /// tagged reserved by themselves for everyone, since the rules that put them there may be older ones (see Classify).
        /// </summary>
        public HashSet<Guid> Legacy = [];
        /// <summary>Collection → the highest decision seen on this computer (see CollectionKind.Raise).</summary>
        public Dictionary<Guid, CollectionKind.Tag> Top = [];

        public static Pin Parse(string text)
        {
            var parts = text.Split('|');
            string At(int i) => parts.Length > i ? parts[i] : "";
            HashSet<Guid> List(int i) => At(i).Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
            var top = new Dictionary<Guid, CollectionKind.Tag>();
            // Written by an earlier version with another mark, or with parts only those versions wrote: neither the reserved
            // collections nor the decisions are read, the kinds start again as on a new computer. Without any mark nor those
            // parts (0.3.44 and 0.3.45 wrote no mark without a number): the reserved collections are read as Legacy. An entry
            // that does not read is left out, for that collection alike; an entry for a collection given twice keeps the
            // highest (see CollectionKind.Raise).
            var kinds = At(6) == KindsMark;
            var unmarked = !kinds && Enumerable.Range(5, Math.Max(0, parts.Length - 5)).All(i => At(i).Length == 0);
            if (kinds)
                foreach (var e in At(8).Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    var f = e.Split(':');
                    if (f.Length is < 2 or > 3 || !Guid.TryParse(f[0], out var g) || (f.Length == 3 && f[2] != "o")
                        || !long.TryParse(f[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
                        || n is < 1 or > CollectionKind.MaxSeq) continue;
                    top[g] = CollectionKind.Raise(top.TryGetValue(g, out var h) ? h : null, new CollectionKind.Tag(f.Length == 2, n));
                }
            return new Pin
            {
                Key = At(0), Reserved = At(1), Collections = kinds ? List(2) : [], Legacy = kinds ? List(9) : unmarked ? List(2) : [],
                Recovery = At(3), Compared = At(4) == ComparedMark, Top = top,
            };
        }

        public string Format()
        {
            static string List(IEnumerable<Guid> l) => string.Join(",", l.Distinct().Select(c => c.ToString()).Order(StringComparer.Ordinal));
            static string Top(Dictionary<Guid, CollectionKind.Tag> d) => string.Join(",", d.Select(kv => kv.Key + ":"
                + kv.Value.Seq.ToString(System.Globalization.CultureInfo.InvariantCulture) + (kv.Value.Reserved ? "" : ":o")).Order(StringComparer.Ordinal));
            var parts = new List<string>
            {
                Key, Reserved, List(Collections), Recovery, Recovery.Length > 0 && Compared ? ComparedMark : "", "",
                this.Top.Count > 0 || Collections.Count > 0 || Legacy.Count > 0 ? KindsMark : "", "", Top(this.Top), List(Legacy.Except(Collections)),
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
    /// The kinds are remembered as this version does (see CollectionKind). The marks of earlier versions ("1", "2"), or none,
    /// read as nothing remembered of the kinds, the reserved collections included: they start again, as on a new computer.
    /// </summary>
    private const string KindsMark = "3";

    /// <summary>An organization accepted after a check with an administrator: "?|organization key|reserved key" (see <see cref="AcceptNewOrganization"/>).</summary>
    private const string AcceptedNew = "?";

    private static bool IsAccepted(string pin) => pin == AcceptedNew || pin.StartsWith(AcceptedNew + "|", StringComparison.Ordinal);

    /// <summary>
    /// Whether the keys given now are the ones accepted: the organization key, and the reserved key (or none) as it was when
    /// its fingerprint was shown. A "?" alone (written by an earlier version) is bound to nothing: never taken.
    /// </summary>
    private static bool AcceptedKeys(string pin, string key, string? reserved)
    {
        var parts = pin.Split('|');
        return parts.Length == 3 && parts[1].Length > 0 && parts[1] == key && parts[2] == (reserved ?? "");
    }

    /// <summary>
    /// The organization <paramref name="org"/> was made again, or is a new one, checked with an administrator by comparing the
    /// fingerprints of the refusal (<see cref="KeysRefusal.OrgPin"/>, <see cref="KeysRefusal.ReservedPin"/>): from the next
    /// check on, it is remembered only with those very keys (any other ones the server gives are refused again). One
    /// organization per server: whatever was pinned for any other one for this server and e-mail is forgotten. Only for
    /// <see cref="KeysChange.OrgKey"/>.
    /// </summary>
    public void AcceptNewOrganization(string url, string email, Guid org, string orgPin, string? reservedPin)
    {
        if (orgPin.Length == 0 || orgPin.Contains('|') || reservedPin?.Contains('|') == true) return;
        var prefix = Prefix(url, email);
        var id = prefix + org;
        var value = $"{AcceptedNew}|{orgPin}|{reservedPin}";
        lock (store)
        {
            var others = store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && k != id).ToList();
            if (others.Count == 0 && store.TryGetValue(id, out var pin) && pin == value) return;
            foreach (var k in others) store.Remove(k);
            store[id] = value;
            changed?.Invoke();
        }
    }

    /// <summary>
    /// The reserved key refused as new (<see cref="KeysChange.NewReservedKey"/>) was compared with an administrator: the key
    /// of that refusal (<see cref="KeysRefusal.ReservedPin"/>) is remembered, only where no reserved key was remembered yet.
    /// </summary>
    public void AcceptReservedKey(string url, string email, Guid org, string reservedPin)
    {
        var id = Prefix(url, email) + org;
        lock (store)
        {
            if (reservedPin.Length == 0 || reservedPin.Contains('|') || !store.TryGetValue(id, out var pin) || IsAccepted(pin)) return;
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
            if (!store.TryGetValue(id, out var pin) || IsAccepted(pin)) return false;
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
