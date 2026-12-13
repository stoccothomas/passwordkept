// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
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
/// or compared with whoever turned recovery on|number of the list of collections|that list, sealed, in base64|what the
/// server's list it stands on is called"): a server that hands out keys of its own afterwards (to read what is written next) is refused. A Passwordkept
/// server has one organization: the one pinned here for the server and e-mail is the only one used (see
/// <see cref="ServerAccount.PinnedOrganizations"/>), and it missing while others are listed is refused too. The recovery key
/// is pinned too: its check is sealed with the organization key, which any member or former member holds, so that check
/// alone proves nothing. Every read and write of the pins takes one lock (the store itself).
/// </summary>
/// <remarks>
/// With the reserved key, the computer keeps the highest list of collections (<see cref="OrgManifest"/>) it saw for the
/// organization, a copy of it, never a lower one: a list with a lower number, one that does not open, or none at all, and
/// the copy kept here is the one gone by. No list at all is an empty list: every collection is reserved for whoever holds
/// the reserved key, waiting for an administrator (see <see cref="OrgInfo.Classify"/>).
/// </remarks>
/// <remarks>
/// Next to the pins, in a store of its own (<paramref name="items"/>, "server|e-mail|" → record; without one, in memory with
/// this object), the record of the item keys of each account (see <see cref="ItemKeyRecord"/>): forgotten with the pins.
/// </remarks>
public sealed class OrgKeyPins(IDictionary<string, string> store, Action? changed = null, IDictionary<string, string>? items = null)
{
    private readonly IDictionary<string, string> _items = items ?? new Dictionary<string, string>();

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
    /// The number of the list of collections kept here for the organization (0: none), see ServerAccount.KeptManifestVersion;
    /// also from a pin an earlier version wrote under the address as typed (moved at the next check of the keys).
    /// </summary>
    public long KeptManifestVersion(string url, string email, Guid org)
    {
        lock (store) return Effective(Prefix(url, email), LegacyPrefixes(url, email), org)?.ManifestVersion ?? 0;
    }

    /// <summary>
    /// The pin of <paramref name="org"/> as the next check of the keys takes it: the one under the address as the program
    /// uses it, with the list of collections of a pin an earlier version wrote under the address as typed when that one is
    /// higher (see <see cref="Merge"/>). The one rule of <see cref="KeptManifestVersion"/> and of the check, so that the
    /// chain asked for starts at the list the check goes from.
    /// </summary>
    private Pin? Effective(string prefix, IEnumerable<string> legacy, Guid org)
    {
        Pin? p = store.TryGetValue(prefix + org, out var pin) ? Pin.Parse(pin) : null;
        foreach (var l in legacy)
            if (l != prefix && store.TryGetValue(l + org, out var old)) p = p is null ? Pin.Parse(old) : Merge(p, Pin.Parse(old));
        return p;
    }

    /// <summary>
    /// Two pins of one organization (under the address as used and as typed): the first one's keys, the higher list of
    /// collections of the two, the decisions and the collections known reserved of both.
    /// </summary>
    private static Pin Merge(Pin canonical, Pin legacy)
    {
        var m = canonical.Copy();
        if (legacy.ManifestVersion > m.ManifestVersion)
        {
            m.ManifestVersion = legacy.ManifestVersion;
            m.Sealed = legacy.Sealed;
            m.Link = legacy.Link;
        }
        if (m.Reserved.Length == 0 && legacy.Key == m.Key) m.Reserved = legacy.Reserved;
        m.EverReserved = [.. m.EverReserved.Union(legacy.EverReserved)];
        m.Decisions = [.. m.Decisions, .. legacy.Decisions.Where(d => m.Decisions.All(x => x.Collection != d.Collection))];
        return m;
    }

    /// <summary>The record of the item keys of this account on this computer (see <see cref="ItemKeyRecord"/>), as written; null when none.</summary>
    public string? ItemRecord(string url, string email)
    {
        lock (store) return _items.TryGetValue(Prefix(url, email), out var r) ? r : null;
    }

    /// <summary>Writes the record of the item keys of this account (see <see cref="ItemRecord"/>).</summary>
    public void KeepItemRecord(string url, string email, string record)
    {
        lock (store)
        {
            var id = Prefix(url, email);
            if (_items.TryGetValue(id, out var now) && now == record) return;
            _items[id] = record;
            changed?.Invoke();
        }
    }

    /// <summary>The beginnings an earlier version wrote for this server and e-mail (the address as typed, the e-mail as typed or in lower case).</summary>
    private static IEnumerable<string> LegacyPrefixes(string url, string email) =>
        new[] { $"{url.Trim().TrimEnd('/').ToLowerInvariant()}|{email}|", Prefixes(url, email)[1] }.Distinct();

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
            foreach (var k in _items.Keys.Where(k => prefixes.Contains(k)).ToList())
            {
                _items.Remove(k);
                gone.Add(k);
            }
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
        // so that they are not lost (and the first use does not start again). Both there: merged as KeptManifestVersion
        // reads them (see Effective), the higher list of collections kept.
        foreach (var typed in LegacyPrefixes(url, account.Email).Where(t => t != prefix))
            foreach (var old in store.Keys.Where(k => k.StartsWith(typed, StringComparison.Ordinal)).ToList())
            {
                var rest = old[typed.Length..];
                store[prefix + rest] = store.TryGetValue(prefix + rest, out var now) && Guid.TryParse(rest, out _)
                    ? Merge(Pin.Parse(now), Pin.Parse(store[old])).Format()
                    : now ?? store[old];
                store.Remove(old);
                dirty = true;
            }
        var fingerprints = account.OrgKeyFingerprints();
        // A Passwordkept server has one organization: once one is pinned for this account, another one in its place (with
        // keys of the server's own) is refused like changed keys. One listed next to it never got here: the account uses
        // only the pinned one (see ServerAccount.PinnedOrganizations).
        var pinned = store.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && Guid.TryParse(k[prefix.Length..], out _)).ToHashSet();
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
            // never a lower one, whatever the server gives now (see OrgManifest). A newer list turns ordinary a collection
            // kept here as reserved only through an unbroken chain of lists from the one kept (OrgManifest.Advance):
            // otherwise the list gone by is kept here sealed by this computer, with that collection held reserved.
            OrgManifest? list = null, inMemory = null;
            string? listSealed = null, link = null;
            var everReserved = p.EverReserved.ToHashSet();
            if (info.ReservedKey is { } rk)
            {
                if (p.ManifestVersion > 0 && OrgManifest.Open(rk, org, p.Sealed) is { } kept && kept.Version == p.ManifestVersion)
                {
                    list = kept;
                    listSealed = p.Sealed;
                    link = p.Link.Length == 64 ? p.Link : OrgManifest.Link(p.Sealed);
                }
                // Written from this computer since: made from the list kept, with what it held reserved.
                if (account.ManifestMadeHere(org) is { } madeList && OrgManifest.Open(rk, org, madeList.Sealed) is { } m && m.Version == madeList.Version
                    && (list is null || m.Version > list.Version))
                {
                    list = m;
                    listSealed = madeList.Sealed;
                    link = OrgManifest.Link(madeList.Sealed);
                }
                if (info.ServerManifestSealed is { } s && OrgManifest.Open(rk, org, s) is { } server)
                {
                    if (list is null)
                    {
                        list = server;
                        listSealed = s;
                        link = OrgManifest.Link(s);
                    }
                    // A newer list whose chain could not be asked for (the connection failed, or the copy kept for working
                    // without the server): the list kept is gone by and pinned unchanged, nothing held because of it (see
                    // OrgInfo.ManifestChainUnknown). What the newer list names reserved is taken all the same, in memory
                    // only (see OrgManifest.TightenedBy).
                    else if (server.Version > list.Version && info.ManifestChainUnknown)
                        inMemory = OrgManifest.TightenedBy(list, server, everReserved.Concat(list.Collections.Where(e => e.Value.Reserved).Select(e => e.Key)).ToHashSet());
                    else if (server.Version >= list.Version)
                    {
                        foreach (var (c, e) in list.Collections) if (e.Reserved) everReserved.Add(c);
                        var holds = server.Version > list.Version && OrgManifest.ChainHolds(rk, org, link!, list.Version, info.ManifestChain, s);
                        var now = OrgManifest.Advance(list, link!, server, s, holds, out var nowLink, out _,
                            holds ? ServerAccount.HeldIn(rk, org, info.ManifestChain![0]) : null, everReserved, info.CollectionsReserved.Keys.ToHashSet());
                        if (!ReferenceEquals(now, list))
                        {
                            listSealed = ReferenceEquals(now, server) ? s : now.Seal(rk);
                            list = now;
                        }
                        link = nowLink;
                    }
                }
                if (list is not null) foreach (var (c, e) in list.Collections) if (e.Reserved) everReserved.Add(c);
            }
            // The decisions made here (see KindDecision): as loaded in this session, else as pinned; only while the list gone
            // by still carries each one (the same kind, decided in the list it was written in, not held).
            var decisions = (account.KindDecisions(org) ?? p.Decisions)
                .Where(d => list is not null && list.Collections.TryGetValue(d.Collection, out var e) && e.Reserved == d.Reserved && e.Since == d.Version && !e.Held)
                .ToList();
            account.SetKindDecisions(org, decisions, pin: false);
            Store(id, pin, new Pin
            {
                Key = key, Reserved = reserved ?? p.Reserved, Recovery = pinnedRecovery, Compared = compared,
                ManifestVersion = list?.Version ?? 0, Sealed = listSealed ?? "", Link = link ?? "",
                Decisions = decisions, EverReserved = [.. everReserved.Order()],
            }.Format(), ref dirty);
            info.Manifest = inMemory ?? list;
            info.ManifestLink = link;
            info.EverReserved = everReserved;
            // Said when a collection this user reaches is held (see OrgInfo.ManifestForked).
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
            var decisions = account.KindDecisions(org);
            if (made is null && madeReserved is null && madeList is null && decisions is null) continue;
            // Nothing made here changed for this organization since it was last pinned, and its pin is the one written then:
            // not parsed and written again (the pin holds the whole list of collections).
            var signature = string.Join("|", made, madeReserved, madeList?.Version, madeList?.Sealed.Length,
                madeList is { } ml ? OrgManifest.Link(ml.Sealed) : null, decisions is null ? "-" : Pin.FormatDecisions(decisions),
                info.ReservedKey is null ? "" : "R", fingerprints.TryGetValue(org, out var fpNow) ? fpNow.Key + "/" + fpNow.Reserved : "");
            if (_pinnedMade.TryGetValue(id, out var last) && last.Signature == signature && store.TryGetValue(id, out var current)
                && string.Equals(current, last.Stored, StringComparison.Ordinal)) continue;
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
                && OrgManifest.Open(key, org, l.Sealed) is { } opened && opened.Version == l.Version && opened.Version > p.ManifestVersion)
            {
                p.ManifestVersion = opened.Version;
                p.Sealed = l.Sealed;
                p.Link = OrgManifest.Link(l.Sealed);
            }
            if (made is not null) { p.Recovery = made; p.Compared = true; }
            // The decisions made here, as they are now (added, or finished and taken away).
            if (decisions is not null) p.Decisions = [.. decisions];
            var value = p.Format();
            _pinnedMade[id] = (signature, value);
            if (value == pin) continue;
            store[id] = value;
            dirty = true;
        }
        if (dirty) changed?.Invoke();
    }

    /// <summary>For each pin, what was made here when it was last written by <see cref="PinMadeHere"/> and the value written (under the lock of the store).</summary>
    private readonly Dictionary<string, (string Signature, string Stored)> _pinnedMade = [];

    /// <summary>What is remembered of one organization (see the class).</summary>
    private sealed class Pin
    {
        public string Key = "", Reserved = "", Recovery = "";
        public bool Compared;
        /// <summary>The number of the list kept here (0: none), and the list itself as the server keeps it (sealed).</summary>
        public long ManifestVersion;
        public string Sealed = "";
        /// <summary>What the server's list the kept one stands on is called (OrgManifest.Link); empty: the kept list itself.</summary>
        public string Link = "";
        /// <summary>The decisions on kinds made from this computer, not finished or still watched (see KindDecision).</summary>
        public List<KindDecision> Decisions = [];
        /// <summary>The collections this computer ever knew reserved (see OrgInfo.EverReserved).</summary>
        public List<Guid> EverReserved = [];

        public Pin Copy() => new()
        {
            Key = Key, Reserved = Reserved, Recovery = Recovery, Compared = Compared, ManifestVersion = ManifestVersion, Sealed = Sealed,
            Link = Link, Decisions = [.. Decisions], EverReserved = [.. EverReserved],
        };

        public static Pin Parse(string text)
        {
            var parts = text.Split('|');
            string At(int i) => parts.Length > i ? parts[i] : "";
            // A list whose number or encoding does not read is no list.
            var version = long.TryParse(At(5), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v)
                          && v is >= 1 and <= OrgManifest.MaxVersion ? v : 0;
            var sealedValue = "";
            if (version > 0)
                try { sealedValue = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(At(6))); }
                catch (FormatException) { version = 0; }
            if (sealedValue.Length == 0) version = 0;
            return new Pin
            {
                Key = At(0), Reserved = At(1), Recovery = At(3), Compared = At(4) == ComparedMark,
                ManifestVersion = version, Sealed = sealedValue,
                Link = version > 0 && At(7) is { Length: 64 } l && l.All(char.IsAsciiHexDigitLower) ? l : "",
                Decisions = ParseDecisions(At(8)),
                EverReserved = [.. At(9).Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => Guid.TryParseExact(x, "N", out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).Distinct()],
            };
        }

        /// <summary>"collection:number:R|O:item.item…" separated by ";" (ids as 32 hex digits); anything that does not read is left out.</summary>
        private static List<KindDecision> ParseDecisions(string text)
        {
            var list = new List<KindDecision>();
            foreach (var d in text.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                var f = d.Split(':');
                if (f.Length != 4 || !Guid.TryParseExact(f[0], "N", out var c) || c == Guid.Empty
                    || !long.TryParse(f[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var v)
                    || v is < 1 or > OrgManifest.MaxVersion || f[2] is not ("R" or "O") || list.Any(x => x.Collection == c)) continue;
                var items = new List<Guid>();
                var prints = new Dictionary<Guid, string>();
                var contents = new Dictionary<Guid, string>();
                static bool Print(string? x) => x is { Length: 32 } && x.All(char.IsAsciiHexDigitLower);
                // "item", "item~fingerprint" or "item~fingerprint~content" (32 hex digits each, see KindDecision).
                foreach (var i in f[3].Split('.', StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = i.Split('~');
                    if (parts.Length > 3 || !Guid.TryParseExact(parts[0], "N", out var g) || g == Guid.Empty || items.Contains(g)) continue;
                    items.Add(g);
                    if (parts.Length > 1 && Print(parts[1])) prints[g] = parts[1];
                    if (parts.Length > 2 && Print(parts[2])) contents[g] = parts[2];
                }
                list.Add(new KindDecision(c, v, f[2] == "R", items, prints.Count > 0 ? prints : null, contents.Count > 0 ? contents : null));
            }
            return list;
        }

        internal static string FormatDecisions(IEnumerable<KindDecision> decisions) => string.Join(";", decisions.Select(d =>
            $"{d.Collection:N}:{d.Version.ToString(System.Globalization.CultureInfo.InvariantCulture)}:{(d.Reserved ? "R" : "O")}:{string.Join(".", d.Items.Select(i => d.Prints?.GetValueOrDefault(i) is { } p
                ? i.ToString("N") + "~" + p + (d.Contents?.GetValueOrDefault(i) is { } c ? "~" + c : "") : i.ToString("N")))}"));

        public string Format()
        {
            var list = ManifestVersion > 0 && Sealed.Length > 0;
            var parts = new List<string>
            {
                Key, Reserved, "", Recovery, Recovery.Length > 0 && Compared ? ComparedMark : "",
                list ? ManifestVersion.ToString(System.Globalization.CultureInfo.InvariantCulture) : "",
                list ? Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Sealed)) : "",
                list ? Link : "",
                FormatDecisions(Decisions),
                string.Join(",", EverReserved.Select(g => g.ToString("N"))),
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
