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
/// was made here or compared with whoever turned recovery on|(empty: used by an earlier version)|3 once the kinds of the
/// collections are checked by their tags|(empty)|the highest decision seen for each collection: collection:number for a
/// reserved one, collection:number:o for an ordinary one"): a server that hands out keys of its own afterwards (to read
/// what is written next) is refused. What versions before 0.3.44 remembered of the kinds (another mark, other parts) is
/// not read: for the kinds such a computer starts as a new one; the rest of their pins is read as before.
/// The recovery key is pinned too: its check is sealed with the organization key, which any member or former member holds,
/// so that check alone proves nothing.
/// </summary>
/// <remarks>
/// The kind of a collection (reserved or ordinary) is told by the server, which could tell a reserved one ordinary to have
/// new items sealed with the organization key. With the reserved key, three rules decide it (see <see cref="Classify"/>):
/// <list type="number">
/// <item>this computer remembers the highest decision seen for each collection, of either kind, and never lowers or forgets
/// it (<see cref="CollectionKind.Raise"/>): a collection is ordinary only by a valid ordinary tag that is that highest
/// decision, so any tag handed out again, older than one seen here, is refused;</item>
/// <item>a collection remembered as reserved is never forgotten because it is missing from a reading: only deleted here
/// (its highest decision stays), or a newer ordinary decision, change it. Remembered without any number (by a sign of it,
/// or by a version before 0.3.44), an ordinary tag alone never makes it ordinary: it waits for a reserved tag of it seen
/// here, or a decision made here;</item>
/// <item>without a valid tag it is reserved: an administrator's Passwordkept tags it reserved by itself when this computer
/// has reason to (made or remembered reserved here, a reserved decision seen, a reserved item it lists; never the server
/// saying so alone), else an administrator confirms it as ordinary from the Company page, seeing its name. Never ordinary
/// by itself.</item>
/// </list>
/// A collection is of one organization: listed under another one than the organization that remembers it, it is left out
/// of the reading (see <see cref="LeaveOutMoved"/>).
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
        // The collections each organization pinned for this account remembers (reserved, or with a decision on its kind),
        // with what was made here: one of them listed now under another organization is left out of the reading there.
        var rememberedBy = RememberedCollections(prefix, account);
        foreach (var (org, (key, reserved)) in fingerprints)
        {
            var id = prefix + org;
            var info = account.Orgs[org];
            LeaveOutMoved(info, rememberedBy);
            // "?": an organization accepted after a check with an administrator, remembered from this first reading on.
            var known = store.TryGetValue(id, out var pin) && pin != AcceptedNew ? Pin.Parse(pin) : null;
            var p = known ?? new Pin { Key = key };
            // Deleted from this computer: no longer remembered as reserved (its highest decision stays).
            p.Collections.ExceptWith(info.DeletedHere);
            var pinnedReserved = p.Reserved;
            var pinnedRecovery = p.Recovery;
            var compared = p.Compared;
            if (known is not null)
            {
                if (known.Key != key)
                    return new KeysRefusal(KeysChange.OrgKey, org, info.Name, info.KeyFingerprint);
                // A reserved key seen before and missing now is a change too: the server hides it (to fall back on the
                // key the Bitwarden apps get, or to have a new reserved key made).
                if ((pinnedReserved.Length > 0 && pinnedReserved != reserved) || (reserved is null && p.Collections.Count > 0))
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
                Key = key, Reserved = reserved ?? pinnedReserved, Collections = p.Collections, Recovery = pinnedRecovery,
                Compared = compared, Top = p.Top,
            }.Format(), ref dirty);
            // What the reading is built with: a collection remembered as reserved stays reserved whatever the server says
            // of it (a copy listed twice, one of them ordinary, for one), and the recovery key remembered.
            info.PinnedReserved = p.Collections;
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

    /// <summary>
    /// For each organization pinned for this account (and each one with something made here), the collections it remembers:
    /// as reserved, with a decision on their kind, or made, tagged or deleted here.
    /// </summary>
    private Dictionary<Guid, HashSet<Guid>> RememberedCollections(string prefix, ServerAccount account)
    {
        var by = new Dictionary<Guid, HashSet<Guid>>();
        HashSet<Guid> Of(Guid org) => by.TryGetValue(org, out var set) ? set : by[org] = [];
        foreach (var (k, v) in store)
            if (k.StartsWith(prefix, StringComparison.Ordinal) && Guid.TryParse(k[prefix.Length..], out var org) && v != AcceptedNew)
            {
                var pin = Pin.Parse(v);
                Of(org).UnionWith(pin.Collections);
                Of(org).UnionWith(pin.Top.Keys);
            }
        foreach (var org in account.Orgs.Keys)
        {
            Of(org).UnionWith(account.ReservedHereOf(org));
            Of(org).UnionWith(account.KindTagsHereOf(org).Keys);
            Of(org).UnionWith(account.DeletedHereOf(org));
        }
        return by;
    }

    /// <summary>
    /// A collection is of one organization for good: listed now under <paramref name="info"/> while another organization
    /// remembers it on this computer (reserved there, for one), it is left out of this reading (<see cref="OrgInfo.KindMoved"/>),
    /// like any other id that clashes. Otherwise the server could move a reserved collection under an organization whose
    /// keys it holds, or where it is not remembered as reserved, to have new items sealed there with another key.
    /// </summary>
    private static void LeaveOutMoved(OrgInfo info, Dictionary<Guid, HashSet<Guid>> rememberedBy)
    {
        var moved = info.CollectionsReserved.Keys.Where(c => rememberedBy.Any(r => r.Key != info.Id && r.Value.Contains(c))).ToHashSet();
        info.KindMoved = moved;
        if (moved.Count == 0) return;
        info.CollectionsReserved = info.CollectionsReserved.Where(kv => !moved.Contains(kv.Key)).ToDictionary();
        info.CollectionTags = info.CollectionTags.Where(kv => !moved.Contains(kv.Key)).ToDictionary();
        info.CollectionRawTags = info.CollectionRawTags.Where(kv => !moved.Contains(kv.Key)).ToDictionary();
        info.CollectionNames = info.CollectionNames.Where(kv => !moved.Contains(kv.Key)).ToDictionary();
        info.CollectionsHoldingReserved = info.CollectionsHoldingReserved.Where(c => !moved.Contains(c)).ToHashSet();
    }

    /// <summary>
    /// Remembers at once what this user made from this computer: the decisions on the kinds of collections, reserved or
    /// ordinary (<see cref="ServerAccount.ReservedHere"/>, <see cref="ServerAccount.KindTagsHere"/>), collections deleted
    /// and the recovery key (<see cref="ServerAccount.RecoveryMadeHere"/>), so that they are not lost when the archive is
    /// locked, or the reading after them fails, before the next check of the keys. Each organization gets only what was made
    /// on its own collections. The keys checked at the last reading are the ones written for an organization not pinned yet.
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
            var collections = info.ReservedKey is null ? [] : account.ReservedHereOf(org);
            var decisions = info.ReservedKey is null ? new Dictionary<Guid, CollectionKind.Tag>() : account.KindTagsHereOf(org);
            var deleted = account.DeletedHereOf(org);
            if (made is null && madeReserved is null && collections.Count == 0 && decisions.Count == 0 && deleted.Count == 0) continue;
            Pin p;
            if (store.TryGetValue(id, out var pin) && pin != AcceptedNew) p = Pin.Parse(pin);
            else if (fingerprints.TryGetValue(org, out var f)) p = new Pin { Key = f.Key, Reserved = f.Reserved ?? "" };
            else continue;
            // A reserved key made here fills only a pin that had none: one remembered before is never replaced from here.
            if (p.Reserved.Length == 0) p.Reserved = madeReserved ?? "";
            // Deleted here: not remembered as reserved any more (its highest decision stays).
            p.Collections.ExceptWith(deleted);
            // Made reserved here: remembered as reserved. Made ordinary here: no longer. Either with the number of its tag
            // (an older tag of the other kind is not taken).
            // Only an ordinary decision that became the highest one here takes it out (one below a reserved decision
            // remembered here changes nothing).
            p.Collections.UnionWith(collections);
            TakeMade(p.Top, decisions);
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
        // Remembered as reserved without any number of a decision (remembered by a sign of it, or by a version before
        // 0.3.44): an ordinary tag alone, however valid, never makes it ordinary, and is not taken as its highest decision
        // (a tag of long ago, handed out again, would be the newest one known here). It stays reserved until a reserved tag
        // of it is seen here (then the usual rules), or this user decides on it from here.
        var unnumbered = p.Collections.Where(c => !p.Top.ContainsKey(c)).ToHashSet();
        Observe(p.Top, info, madeHere, unnumbered);
        var view = Classify(info, p.Top, p.Collections);
        // Ordinary by its highest decision: no longer remembered as reserved (the number stays, see CollectionKind.Raise).
        // Reserved by a valid reserved tag or by a sign of it: remembered. Reserved only for lack of a tag (waiting for an
        // administrator), or only because the server says so against a valid ordinary tag that is the highest decision:
        // not remembered, or it would be reserved for good.
        p.Collections.ExceptWith(view.Ordinary);
        foreach (var c in view.Reserved.Where(c => view.Retag.Contains(c) || info.CollectionTags.GetValueOrDefault(c) is { Reserved: true }))
        {
            p.Collections.Add(c);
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
    internal static KindView Classify(OrgInfo info, IReadOnlyDictionary<Guid, CollectionKind.Tag> top, IReadOnlySet<Guid> remembered)
    {
        HashSet<Guid> ordinary = [], reserved = [], unconfirmed = [], retag = [];
        var madeReserved = info.ReservedHere.Where(c => !info.UnreservedHere.Contains(c)).ToHashSet();
        foreach (var (c, flag) in info.CollectionsReserved)
        {
            var tag = info.CollectionTags.GetValueOrDefault(c);
            CollectionKind.Tag? highest = top.TryGetValue(c, out var h) ? h : null;
            var ordinaryTop = tag is { Reserved: false } t && highest == t;
            if (ordinaryTop && !flag && !madeReserved.Contains(c))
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
        /// <summary>Collection → the highest decision seen on this computer (see CollectionKind.Raise).</summary>
        public Dictionary<Guid, CollectionKind.Tag> Top = [];

        public static Pin Parse(string text)
        {
            var parts = text.Split('|');
            string At(int i) => parts.Length > i ? parts[i] : "";
            HashSet<Guid> List(int i) => At(i).Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(c => Guid.TryParse(c, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToHashSet();
            var top = new Dictionary<Guid, CollectionKind.Tag>();
            // Written by an earlier version (another mark): not read, the kinds start again as on a new computer. An entry
            // that does not read is left out, for that collection alike; an entry for a collection given twice keeps the
            // highest (see CollectionKind.Raise).
            if (At(6) == KindsMark)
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
                Key = At(0), Reserved = At(1), Collections = List(2), Recovery = At(3), Compared = At(4) == ComparedMark, Top = top,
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
                this.Top.Count > 0 ? KindsMark : "", "", Top(this.Top),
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
    /// The highest decisions are remembered as this version does (see CollectionKind). The marks of earlier versions ("1",
    /// "2") read as nothing remembered of the kinds: they start again, as on a new computer.
    /// </summary>
    private const string KindsMark = "3";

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
