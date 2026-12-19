// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Vault.Core.Bitwarden;
using Vault.Core.Kdbx;
using Vault.Core.Model;

namespace Vault.Core.Server;

/// <summary>Why an item was not moved with the others.</summary>
public enum MoveSkip { AlreadyThere, NotAllowed, StaysInOrganization, ReadOnly, Refused, Offline }

public sealed record MoveRefusal(VaultEntry Entry, MoveSkip Reason, string? Detail);

/// <summary>What a move of many items did: the ones moved, and the ones left where they were with the reason.</summary>
public sealed record MoveOutcome(IReadOnlyList<VaultEntry> Moved, IReadOnlyList<MoveRefusal> NotMoved);

/// <summary>
/// Too many items fetched whole in little time (the server's limit, see ServerSettings.MaxDecisionViewsPerMinute): the work
/// stopped before anything was written, never taken as an item changed. What was fetched stays fetched: tried again in a
/// minute, only the rest is fetched.
/// </summary>
public sealed class TooManyOpensException()
    : ServerRefusedException("Too many items opened in little time: nothing was changed. Try again in a minute.", System.Net.HttpStatusCode.TooManyRequests);

/// <summary>
/// A secret value of an item about to leave its key that another item under the same owner key holds too, and that stays
/// where it is (see ServerVault.PrepareLeavingAsync). <paramref name="What"/>: "Password", "OTP", "Passkey", "History" (an
/// old password), "Card", "SshKey", "Notes", or "Field:" and the name of a hidden field. <paramref name="Other"/>: the title
/// of the other item. <paramref name="OtherReserved"/>: the other one is sealed with the reserved key (else it is personal).
/// </summary>
public sealed record SameSecret(string What, string Other, bool OtherReserved);

/// <summary>
/// An item about to leave its key for one more people hold (out of the reserved key, or personal into the organization),
/// as shown to the person before. <paramref name="OwnKey"/>: it has an item key of its own, so what it holds was sealed
/// with it and cannot come from another item. Without one (written by an older Passwordkept or by another app), the person
/// sees everything that leaves: its standard parts (<paramref name="Fields"/>: "UserName", "Password", "URL", "OTP",
/// "Passkey", "Notes", "Card", "Identity", "SshKey", "Other"), its extra fields by their own names apart
/// (<paramref name="CustomFields"/>, "" for one without a name), how many old passwords (<paramref name="History"/>) and how
/// many hidden fields (<paramref name="Hidden"/>) it holds. Null fields: not fetched.
/// <paramref name="KeyGivenHere"/>: it has a key of its own, given on this computer to an item that arrived without one after
/// the first conversion (see ItemKeyRecord.WasKeyless): what it held then could not be checked, so it is shown like one without.
/// <paramref name="Same"/>: its secret values that other items under the same owner key hold too and that stay where they
/// are (see <see cref="SameSecret"/>): legitimately reused, or copied there by the server. The person decides.
/// <paramref name="Suspect"/>: why what it holds looks odd (see <see cref="SuspectReason"/>): shown like one without a key of
/// its own, with the reason.
/// </summary>
public sealed record LeavingItem(Guid Id, string Title, bool OwnKey, IReadOnlyList<string>? Fields, int History, int Hidden, bool KeyGivenHere = false,
    IReadOnlyList<string>? CustomFields = null, IReadOnlyList<SameSecret>? Same = null, string? Suspect = null)
{
    /// <summary>
    /// Whether the person must look at it before it leaves: what it holds could not be checked, it looks odd, or a secret is
    /// in another item too.
    /// </summary>
    public bool NeedsLook => !OwnKey || KeyGivenHere || Suspect is not null || Same is { Count: > 0 };
}

/// <summary>
/// Why an item that opens looks odd (see ServerVault.Open): shown like any other, it never leaves its key without the person
/// looking at it first. A server could write an item so on purpose (a secret moved to where it shows or is opened); real
/// data is often written so too.
/// </summary>
public static class SuspectReason
{
    /// <summary>Its title is one of its secrets (password, hidden field, licence key, card number...).</summary>
    public const string NameIsSecret = "NameIsSecret";
    /// <summary>One of its site addresses is its password or its user name.</summary>
    public const string AddressIsSecret = "AddressIsSecret";
    /// <summary>Its sealed title is the very sealed value of another of its fields.</summary>
    public const string SealedName = "SealedName";
    /// <summary>A sealed value written in another form than the one Passwordkept writes.</summary>
    public const string NotCanonical = "NotCanonical";
    /// <summary>Another item has the same item key (a copy made by a Bitwarden app keeps the key of the original).</summary>
    public const string SharedKey = "SharedKey";
}

/// <summary>Why an item of the server could not be opened at all (see ServerVault.UnreadableItems).</summary>
public static class UnreadableReason
{
    /// <summary>The server lists it more than once: which copy is the real one cannot be told.</summary>
    public const string ListedTwice = "ListedTwice";
    /// <summary>Without an id or a name: altered, or not an item at all.</summary>
    public const string NoIdOrName = "NoIdOrName";
    /// <summary>No key of this account opens it.</summary>
    public const string CannotOpen = "CannotOpen";
    /// <summary>Of an organization this account does not see (yet).</summary>
    public const string NoOrganization = "NoOrganization";
}

/// <summary>An item of the server that could not be opened (see ServerVault.UnreadableItems): its id (null when it has none) and why.</summary>
public sealed record UnreadableItem(Guid? Id, string Reason);

/// <summary>
/// What the organization lets this user do with an item, and <paramref name="Suspect"/>: why what it holds looks odd (see
/// <see cref="SuspectReason"/>), or null.
/// </summary>
public sealed record ServerItemRights(bool CanEdit, bool CanViewPassword, bool IsReserved, bool IsShared, string? OrganizationName, bool NeedsFetch,
    bool OtherType = false, string? Suspect = null);

/// <summary>Someone else changed the item since it was read: the change made here was not saved.</summary>
public sealed class ServerConflictException(string title)
    : ServerRefusedException($"\"{title}\" was changed by someone else meanwhile: the change made here was not saved.", System.Net.HttpStatusCode.BadRequest)
{
    public string Title { get; } = title;
}

/// <summary>
/// Someone else changed the list of collections meanwhile (the server keeps a list only while it is still the one read,
/// see OrgManifest): nothing was changed here, and the person tries again on what is there now.
/// </summary>
public sealed class KindChangedMeanwhileException()
    : ServerRefusedException("The kind of this collection was changed meanwhile elsewhere: nothing was changed here. Look at it again and try again.",
        System.Net.HttpStatusCode.Conflict);

/// <summary>
/// "Completa" did what it could, and the collections in <see cref="Names"/> are still not as the list of collections says:
/// an item there cannot be changed from here (read-only, of a kind Passwordkept does not change, missing from the archive
/// read), or was changed meanwhile. Said to the person with those names, never a button that silently does nothing.
/// </summary>
public sealed class KindsNotCompletedException(IReadOnlyList<string> names)
    : ServerRefusedException("Some collections could not be completed: " + string.Join(", ", names) + ".", System.Net.HttpStatusCode.Conflict)
{
    public IReadOnlyList<string> Names { get; } = names;
}

/// <summary>What a save to the server could not do: the rest was done.</summary>
public sealed class ServerSaveException(string message, bool refused, IReadOnlyList<string>? conflicts = null) : Exception(message)
{
    /// <summary>True when the server refused (the local copy should be read again); false for a network problem.</summary>
    public bool Refused { get; } = refused;
    /// <summary>Items someone else changed meanwhile: the change made here to them was not saved.</summary>
    public IReadOnlyList<string> Conflicts { get; } = conflicts ?? [];
}

/// <summary>
/// The account on the server shown as an ordinary archive, held in memory only: personal folders are
/// groups, each organization a group with its collections inside, the deleted items in the recycle bin.
/// Every screen of Passwordkept works on it as on a file; saving sends to the server only what changed,
/// sealed on this computer. Reserved collections come without their secrets: each item is fetched when opened.
/// </summary>
public sealed class ServerVault : IVaultStore
{
    private enum GroupKind { Folder, Org, Collection }

    /// <summary>
    /// What a group of the archive stands for on the server. For the group of an organization, <paramref name="Element"/> is
    /// the very group made for it when the archive was built: only that group is the organization (see OrgOf), never
    /// another one that happens to carry the same id.
    /// </summary>
    /// <summary>
    /// A group of the archive as the server knows it. <paramref name="Unconfirmed"/>: a collection reserved only because the
    /// list of collections does not say what it is (see OrgInfo.KindUnconfirmed): new items get the reserved key, what it
    /// holds keeps its key.
    /// </summary>
    private sealed record GroupInfo(GroupKind Kind, Guid Id, Guid OrgId, string Path, bool Virtual, bool Reserved = false,
        bool ReadOnly = false, bool HidePasswords = false, bool Manage = false, XElement? Element = null, bool Unconfirmed = false);

    private sealed class ItemInfo
    {
        public Guid Id;
        public Guid? OrgId;
        public List<Guid> Collections = [];
        public Guid? FolderId;
        public bool Favorite;
        public bool Deleted;
        public bool Edit = true;
        public bool ViewPassword = true;
        public bool Reserved;
        public bool Partial;
        public int Type = 1;
        public int Reprompt;
        public DateTime Revision;
        /// <summary>The item opened: every sealed value of the server's copy in clear, with the paths that were sealed.</summary>
        public JsonObject Plain = [];
        public HashSet<string> SealedPaths = [];
        /// <summary>The key of the item itself, when it has one ("key" of the item, sealed with the owner key).</summary>
        public SymmetricKey? ItemKey;
        /// <summary>The key that sealed the item or its item key (user, organization or reserved key).</summary>
        public SymmetricKey? OwnerKey;
        public string Content = "";
        public string Personal = "";
        /// <summary>The collection whose group shows the item (an item can be in several).</summary>
        public Guid? Shown;
        /// <summary>Fields shown under another name (a duplicate, or a name Passwordkept gives a meaning) → their name on the server.</summary>
        public Dictionary<string, string> FieldNames = [];
        /// <summary>
        /// Why what it holds looks odd (see <see cref="SuspectReason"/>), from its content as read: shown like any other, it
        /// never leaves its key without the person looking at it first (see MustBeShown). Null when nothing looks odd.
        /// </summary>
        public string? Suspect;
    }

    public ServerAccount Account { get; }
    public VaultDatabase Database { get; private set; } = null!;
    // Read by the interface while a save runs in the background: concurrent.
    private ConcurrentDictionary<string, GroupInfo> _groups = [];
    private ConcurrentDictionary<string, ItemInfo> _items = [];
    /// <summary>One operation on the server at a time: a read never lands in an archive that was replaced meanwhile.</summary>
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _revision;
    private string _localData = "";

    /// <summary>
    /// The items seen sealed with the reserved key in this session, whatever copy of them is read afterwards: they leave
    /// that key only when this user takes them out of reserved collections (see KeepReserved).
    /// </summary>
    private readonly ConcurrentDictionary<Guid, byte> _sealedReserved = [];

    private static bool SameKey(SymmetricKey? a, SymmetricKey? b) =>
        a is not null && b is not null && CryptographicOperations.FixedTimeEquals(a.Bytes, b.Bytes);

    /// <summary>Items that could not be opened (a key missing, or altered data): left out, never overwritten.</summary>
    public int Unreadable => UnreadableItems.Count;

    /// <summary>
    /// The items of the last reading that could not be opened, with why (see <see cref="UnreadableReason"/>): said to the
    /// person, never left out in silence.
    /// </summary>
    public IReadOnlyList<UnreadableItem> UnreadableItems { get; private set; } = [];

    /// <summary>
    /// The item keys found on more than one item at the last reading (see Build): an item still holding one of them is suspect
    /// (see <see cref="SuspectReason.SharedKey"/>), and gets a key of its own at its next change.
    /// </summary>
    private HashSet<string> _sharedKeys = [];

    /// <summary>Why <paramref name="i"/> looks odd (see <see cref="SuspectReason"/>), or null.</summary>
    private string? SuspectOf(ItemInfo i) =>
        i.Suspect ?? (i.ItemKey is { } k && _sharedKeys.Count > 0 && _sharedKeys.Contains(KeyHash(k)) ? SuspectReason.SharedKey : null);

    /// <summary>Organizations that accepted this user but where no administrator has confirmed them yet.</summary>
    public IReadOnlyList<OrgInfo> WaitingOrgs => Account.Orgs.Values.Where(o => !o.IsConfirmed || o.Key is null).ToList();

    /// <summary>Kept on this computer only, sealed with a key of the account: the browser links, for one.</summary>
    public string? LocalBlob { get; set; }

    /// <summary>Called when <see cref="LocalBlob"/> changes, to write it to disk.</summary>
    public Action<string>? LocalBlobChanged { get; set; }

    public string Title => $"{Account.Email} · {Account.Api.BaseAddress.Host}";

    public ServerVault(ServerAccount account)
    {
        Account = account;
        account.Disposing += ForgetDerivedKeys;
    }

    /// <summary>The archive locked: the keys derived here from the keys of the account (fingerprints, record) are wiped.</summary>
    private void ForgetDerivedKeys()
    {
        lock (_printKeys)
        {
            foreach (var k in _printKeys.Values) CryptographicOperations.ZeroMemory(k.Key);
            _printKeys.Clear();
        }
        lock (_recordLock)
        {
            if (_recordKey is { } rk) CryptographicOperations.ZeroMemory(rk);
            _recordKey = null;
        }
    }

    // ================================================================ reading

    /// <summary>
    /// Downloads everything and builds the archive anew. <paramref name="convert"/>: a reading of its own (not the one after
    /// an operation of an administrator), after which the items without a key of their own get one (see
    /// <see cref="ConvertKeylessAsync"/>), in the background, when the program asks for it (<see cref="ConvertAfterReading"/>).
    /// </summary>
    public async Task<VaultDatabase> LoadAsync(bool convert = true)
    {
        await _gate.WaitAsync();
        VaultDatabase db;
        try { db = await LoadCoreAsync(); }
        finally { _gate.Release(); }
        if (ConvertAfterReading && convert) StartConversion();
        return db;
    }

    /// <summary>
    /// <see cref="ConvertKeylessAsync"/> in the background, one at a time: a reading while it runs (which stops it, see there)
    /// has it start again on that reading as soon as it ends.
    /// </summary>
    private void StartConversion()
    {
        Interlocked.Exchange(ref _convertAgain, 1);
        if (Interlocked.CompareExchange(ref _converting, 1, 0) != 0) return;
        _ = Task.Run(async () =>
        {
            try { while (Interlocked.Exchange(ref _convertAgain, 0) == 1) await ConvertKeylessAsync(); }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException or ObjectDisposedException) { }
            catch (Exception e) when (e is not OutOfMemoryException) { Logged(e); }
            finally { Interlocked.Exchange(ref _converting, 0); }
            if (Volatile.Read(ref _convertAgain) == 1 && !Account.Disposed) StartConversion();
        });
    }

    private async Task<VaultDatabase> LoadCoreAsync()
    {
        // The organizations and what is remembered of their collections are replaced while reading: the kinds are made
        // again from what is there afterwards, also when the reading fails half way (never kept from before it).
        KindsChanged();
        try
        {
            var sync = await Account.Api.GetAsync("api/sync") ?? throw new ServerSaveException("Empty answer", false);
            await Account.ReadProfileAsync(sync["profile"]!.AsObject());
            await Account.ReadManifestChainsAsync();
            NoteCollections(sync);
            CheckKeys();
            NoteHolding(sync);
            Account.ClearMadeHere();
            if (await BootstrapReservedKeyAsync(sync))
            {
                // A reserved key made just now: the kind of each collection is decided again with it (until now it was
                // decided as for whoever has none), and the keys are checked again, the new one pinned as made here.
                NoteCollections(sync);
                CheckKeys();
                NoteHolding(sync);
            }
            await UnlistDeletedAsync();
            _revision = await RevisionAsync();
            _lastSync = sync.ToJsonString();
            Build(sync);
            _syncedAt = DateTime.UtcNow;
            OfflinePending = false;
            KeepOfflineCopy();
            return Database;
        }
        finally { KindsChanged(); }
    }

    /// <summary>
    /// Collections deleted from here whose removal from the list of collections failed (collection → organization): tried
    /// again at each reading while the collection is still gone, so that the list does not name it for ever.
    /// </summary>
    private readonly ConcurrentDictionary<Guid, Guid> _toUnlist = [];

    /// <summary>
    /// Takes out of the list of collections the ones deleted from here whose removal failed (see <see cref="_toUnlist"/>):
    /// only while the reading does not show them (one shown again is left as it is); failed again, tried at the next one.
    /// </summary>
    private async Task UnlistDeletedAsync()
    {
        foreach (var (id, orgId) in _toUnlist.ToList())
        {
            if (!Account.Orgs.TryGetValue(orgId, out var org) || org.CollectionsReserved.ContainsKey(id) || org.Manifest?.Collections.ContainsKey(id) != true)
            {
                _toUnlist.TryRemove(id, out _);
                continue;
            }
            if (!org.CanDecideKinds) continue;
            try
            {
                await Account.EditManifestAsync(org, entries => entries.Remove(id));
                _toUnlist.TryRemove(id, out _);
            }
            catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException) { }
            // Anything else is never the end of the reading either: logged, tried again at the next one.
            catch (Exception e) when (e is not OutOfMemoryException) { Logged(e); }
        }
    }

    /// <summary>The keys checked (<see cref="KeyCheck"/>): it replaces what is remembered of the collections, so the kinds are made again.</summary>
    /// <remarks>Only ever called while reading (<see cref="LoadCoreAsync"/>), which makes the kinds again when it ends.</remarks>
    private void CheckKeys()
    {
        if (KeyCheck?.Invoke(Account) is { } problem) throw new KeysChangedException(problem);
    }

    /// <summary>Whether something changed on the server since the last download.</summary>
    public async Task<bool> ChangedOnServerAsync() => await RevisionAsync() != _revision;

    private async Task<long> RevisionAsync()
    {
        var text = await Account.Api.GetTextAsync("api/accounts/revision-date");
        return long.TryParse(text, out var v) ? v : 0;
    }

    /// <summary>What the synchronization says of the collections, for <see cref="KeyCheck"/> and the kinds: names, flags, reserved items.</summary>
    private void NoteCollections(JsonObject sync)
    {
        // A collection listed twice is left out here and in the archive (see Build): one copy could be ordinary.
        var list = (sync["collections"]?.AsArray() ?? []).OfType<JsonObject>().ToList();
        var twice = Twice(list);
        twice.UnionWith(Clashing(sync));
        var collections = list
            .Select(c => (Org: Guid.TryParse(c["organizationId"]?.ToString(), out var o) ? o : Guid.Empty,
                Id: Guid.TryParse(c["id"]?.ToString(), out var i) ? i : Guid.Empty, Reserved: (bool?)c["reserved"] ?? false, Name: c["name"]))
            .Where(c => c.Id != Guid.Empty && !twice.Contains(c.Id)).ToList();
        foreach (var org in Account.Orgs.Values)
        {
            var mine = new Dictionary<Guid, bool>();
            var names = new Dictionary<Guid, string>();
            foreach (var c in collections.Where(c => c.Org == org.Id))
            {
                mine[c.Id] = c.Reserved;
                if (org.Key is { } k && TryOpen(c.Name, k) is { } name) names[c.Id] = name;
            }
            org.CollectionsReserved = mine;
            org.CollectionNames = names;
            // Without a check of the keys (OrgKeyPins sets the list kept here): the list of this reading.
            org.Classify();
        }
    }

    /// <summary>
    /// After the check of the keys (the list kept here known): the collections waiting for a confirmation that list an item
    /// sealed with the reserved key, the kind suggested to an administrator (see the Company page): every one waiting, as
    /// the list kept here says, whatever the server's list names.
    /// </summary>
    private void NoteHolding(JsonObject sync)
    {
        foreach (var org in Account.Orgs.Values)
        {
            // One trial of each item per reading, shared by both passes, and what it gave kept for the next reading of this
            // organization (by the very values tried): never one organization's trials replacing another's.
            var before = _opens.GetValueOrDefault(org.Id) ?? [];
            var now = new Dictionary<string, Trial>();
            // Made again from what the list says ordinary (never from what an earlier pass held).
            if (org.HoldsUnexpectedReserved.Count > 0)
            {
                org.HoldsUnexpectedReserved = new HashSet<Guid>();
                org.Classify();
            }
            org.HoldsUnexpectedReserved = UnexpectedReserved(sync, org, before, now);
            if (org.HoldsUnexpectedReserved.Count > 0) org.Classify();
            org.CollectionsHoldingReserved = HoldReservedItems(sync, org, org.KindUnconfirmed.ToHashSet(), before, now);
            _opens[org.Id] = now;
        }
        foreach (var gone in _opens.Keys.Where(o => !Account.Orgs.ContainsKey(o)).ToList()) _opens.Remove(gone);
    }

    /// <summary>
    /// For each organization, what the items tried at its last reading opened to with the reserved key (see
    /// UnexpectedReserved and HoldReservedItems), by the values tried.
    /// </summary>
    private readonly Dictionary<Guid, Dictionary<string, Trial>> _opens = [];

    /// <summary>What one item tried with the reserved key gave (see <see cref="_opens"/>): whether it opens, and its fingerprint as listed.</summary>
    private sealed class Trial
    {
        public bool? Opens;
        public bool Printed;
        public string? Print;
    }

    /// <summary>The trial of <paramref name="c"/> (by the very values tried), from this reading or the last one of the organization.</summary>
    private static Trial TrialOf(JsonObject c, string keyPin, Dictionary<string, Trial> before, Dictionary<string, Trial> now)
    {
        var tried = $"{keyPin}|{c["key"]}|{c["name"]}|{c["type"]}";
        if (!now.TryGetValue(tried, out var t)) now[tried] = t = before.GetValueOrDefault(tried) ?? new Trial();
        return t;
    }

    /// <summary>Whether <paramref name="c"/> opens with <paramref name="rk"/>, tried once per reading (see <see cref="_opens"/>).</summary>
    private static bool Opens(JsonObject c, SymmetricKey rk, string keyPin, Dictionary<string, Trial> before, Dictionary<string, Trial> now)
    {
        var t = TrialOf(c, keyPin, before, now);
        return t.Opens ??= OpensWith(c, rk);
    }

    /// <summary>
    /// For an administrator holding the reserved key: the collections the list names ordinary that list an item sealed with
    /// the reserved key (one this user may change, not in the recycle bin, in no reserved collection) that no decision made
    /// on this computer is unsealing there (see KindDecision). The server alone says what a collection holds, and this
    /// computer may not have seen the list that made the collection reserved: such a collection is reserved here, waiting
    /// for an administrator, never unsealed by "Completa" (see OrgInfo.HoldsUnexpectedReserved).
    /// </summary>
    private HashSet<Guid> UnexpectedReserved(JsonObject sync, OrgInfo org, Dictionary<string, Trial> before, Dictionary<string, Trial> now)
    {
        HashSet<Guid> found = [];
        if (!org.CanDecideKinds || org.ReservedKey is not { } rk || org.KindOrdinary.Count == 0) return found;
        var decided = (Account.KindDecisions(org.Id) ?? []).Where(d => !d.Reserved && org.Manifest?.Collections.TryGetValue(d.Collection, out var e) == true
                                                                         && !e.Reserved && e.Since == d.Version && !e.Held)
            .ToDictionary(d => d.Collection, d => d);
        var keyPin = ServerAccount.KeyFingerprint(rk.Bytes);
        // An item a decision made here recorded, as long as it is still what was recorded (see PrintOf): another content
        // given under its id is not of the decision, and keeps the collection waiting like any other reserved item.
        // An item that got its key of its own here (having none) is still the item recorded without it (see MatchesPrint).
        bool Decided(Guid collection, Guid id, JsonObject c) => decided.TryGetValue(collection, out var d) && d.Items.Contains(id)
                                                                && (d.Prints?.GetValueOrDefault(id) is not { } p || ListedPrint(c) == p
                                                                    || (ConvertedHere(id) is not null && PrintOfListed(c, org, rk, keyless: true) == p));
        // Its fingerprint as listed, made once per item and reading (kept with the trials, see Trial).
        string? ListedPrint(JsonObject c)
        {
            var t = TrialOf(c, keyPin, before, now);
            if (!t.Printed) (t.Print, t.Printed) = (PrintOfListed(c, org, rk), true);
            return t.Print;
        }
        foreach (var c in (sync["ciphers"]?.AsArray() ?? []).OfType<JsonObject>())
        {
            if (IdOf(c["organizationId"]) != org.Id || c["deletedDate"] is JsonValue || (bool?)c["edit"] == false || IdOf(c["id"]) is not { } id
                || !Known((int?)c["type"] ?? 1)) continue;
            var cols = (c["collectionIds"] as JsonArray ?? []).Select(x => IdOf(x)).OfType<Guid>().ToList();
            var ordinary = cols.Where(org.KindOrdinary.Contains).Where(x => !found.Contains(x) && !Decided(x, id, c)).ToList();
            if (ordinary.Count == 0 || cols.Any(org.KindReserved.Contains)) continue;
            if (Opens(c, rk, keyPin, before, now)) found.UnionWith(ordinary);
        }
        return found;
    }

    /// <summary>
    /// Ids that the synchronization gives to more than one kind of group (a folder, an organization, a collection): such a
    /// folder or collection is left out (its items go to the level above), the organization stays. Otherwise a folder with
    /// the id of the organization would be taken for it, and what is made inside it sealed with the organization key.
    /// </summary>
    private HashSet<Guid> Clashing(JsonObject sync)
    {
        var folders = (sync["folders"]?.AsArray() ?? []).OfType<JsonObject>().Select(f => IdOf(f["id"])).OfType<Guid>().ToHashSet();
        var collections = (sync["collections"]?.AsArray() ?? []).OfType<JsonObject>().Select(c => IdOf(c["id"])).OfType<Guid>().ToHashSet();
        var orgs = Account.Orgs.Keys.ToHashSet();
        var clash = folders.Where(f => collections.Contains(f) || orgs.Contains(f)).ToHashSet();
        clash.UnionWith(collections.Where(orgs.Contains));
        return clash;
    }

    /// <summary>
    /// Which of <paramref name="wanted"/> list at least one item opening with the reserved key of <paramref name="org"/>
    /// (only an item of a reserved collection is ever sealed with it). Items whose collections are all found already, or
    /// not wanted, are not opened; what an item opened to is kept for the next reading (by the very values tried), so that
    /// each item is tried once, not at every reading.
    /// </summary>
    private HashSet<Guid> HoldReservedItems(JsonObject sync, OrgInfo org, HashSet<Guid> wanted, Dictionary<string, Trial> before, Dictionary<string, Trial> now)
    {
        HashSet<Guid> found = [];
        if (org.ReservedKey is not { } rk || wanted.Count == 0) return found;
        var keyPin = ServerAccount.KeyFingerprint(rk.Bytes);
        foreach (var c in (sync["ciphers"]?.AsArray() ?? []).OfType<JsonObject>())
        {
            if (IdOf(c["organizationId"]) != org.Id) continue;
            var cols = (c["collectionIds"] as JsonArray ?? []).Select(x => IdOf(x)).OfType<Guid>().Where(wanted.Contains).ToList();
            if (cols.All(found.Contains)) continue;
            if (Opens(c, rk, keyPin, before, now)) found.UnionWith(cols);
        }
        return found;
    }

    /// <summary>An organization made before Passwordkept had post-quantum keys: its owner creates the reserved key.</summary>
    /// <summary>True when a reserved key was made now.</summary>
    private async Task<bool> BootstrapReservedKeyAsync(JsonObject sync)
    {
        // A reserved item that the organization key does not open was sealed with a reserved key: one exists, and the
        // server is hiding it. A new one would leave those items unreadable and could be a key the server sets up.
        // Reserved collections or items made before any reserved key (sealed with the organization key) are no sign.
        var candidates = Account.Orgs.Values.Where(o => o.IsConfirmed && o.Key is not null && o.ReservedKey is null && !o.ReservedKeyExists
                                                         && o.Type == 0 && Account.PqPublicKey is not null).ToList();
        if (candidates.Count == 0) return false; // the usual case: nothing to make, nothing to open
        var candidateIds = candidates.Select(o => o.Id).ToHashSet();
        var reservedOrgs = (sync["ciphers"]?.AsArray() ?? []).OfType<JsonObject>().Where(c => (bool?)c["reserved"] == true)
            .Select(c => (Item: c, Org: c["organizationId"]?.ToString() is { } o && Guid.TryParse(o, out var g) ? g : Guid.Empty))
            .Where(x => candidateIds.Contains(x.Org))
            .Where(x => !Account.Orgs.TryGetValue(x.Org, out var org) || org.Key is null || !OpensWith(x.Item, org.Key))
            .Select(x => x.Org).ToHashSet();
        // Only when nobody in the organization has one yet: a second key would split the reserved collections.
        var made = false;
        foreach (var org in Account.Orgs.Values.Where(o => o.IsConfirmed && o.Key is not null && o.ReservedKey is null && !o.ReservedKeyExists
                                                           && o.Type == 0 && Account.PqPublicKey is not null && !reservedOrgs.Contains(o.Id)))
        {
            org.ReservedKey = SymmetricKey.New();
            try
            {
                await Account.Api.PutAsync($"api/pk/organizations/{org.Id}/users/{org.MemberId}/pq-key",
                    new { pqKey = ServerAccount.SealOrgKeys(org, Account.PqPublicKey!) });
            }
            // Another owner (or another computer of this one) made the first reserved key meanwhile: only one is kept by the
            // server. This one is dropped; the key made there is handed over to this user as to any member.
            catch (ServerRefusedException e) when (e.Status == System.Net.HttpStatusCode.Conflict)
            {
                org.ReservedKey = null;
                continue;
            }
            // Not kept by the server: never gone by here as if it were.
            catch
            {
                org.ReservedKey = null;
                throw;
            }
            org.HasPqKeys = true;
            // Made here: remembered on this computer at once (a reserved key first seen later would be asked about).
            Account.ReservedMadeHere[org.Id] = ServerAccount.KeyFingerprint(org.ReservedKey.Bytes);
            Account.NoteMadeHere();
            // Said once to the person: if someone did hold a reserved key, the reserved collections are now split.
            Account.MadeReservedKey(org);
            made = true;
        }
        return made;
    }

    /// <summary>Unexpected errors of work done in the background, for the program's error log: never a value of the archive.</summary>
    public Action<Exception>? ErrorLogged { get; set; }

    private void Logged(Exception e)
    {
        try { ErrorLogged?.Invoke(e); }
        catch (Exception) { } // the log itself failing is never the end of the work
    }

    /// <summary>What was said in the error log in this session by <see cref="LoggedOnce"/>: every reading would say it again.</summary>
    private readonly ConcurrentDictionary<string, byte> _loggedOnce = [];

    private void LoggedOnce(string message)
    {
        if (_loggedOnce.TryAdd(message, 0)) Logged(new InvalidDataException(message));
    }

    /// <summary>Whether an item of the server opens with <paramref name="key"/> (directly, or through its own item key).</summary>
    private static bool OpensWith(JsonObject c, SymmetricKey key)
    {
        try
        {
            var k = c["key"]?.ToString() is { Length: > 0 } itemKey ? new SymmetricKey(BwCrypto.Decrypt(itemKey, key)) : key;
            return c["name"]?.ToString() is not { Length: > 0 } name || TryOpen(name, k) is not null;
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException) { return false; }
    }

    /// <summary>
    /// The ids listed more than once in one list of the synchronization. Every copy of them is left out: which one is the
    /// real one cannot be told, and a copy made by someone who holds the organization key (an item sealed with it in place
    /// of a reserved one, a reserved collection listed ordinary) would have this program write with the wrong key.
    /// </summary>
    private static HashSet<Guid> Twice(IEnumerable<JsonObject> list) =>
        list.Select(o => Guid.TryParse(o["id"]?.ToString(), out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty)
            .GroupBy(g => g).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();

    private static Guid? IdOf(JsonNode? node) => Guid.TryParse(node?.ToString(), out var g) && g != Guid.Empty ? g : null;

    private void Build(JsonObject sync)
    {
        var db = VaultDatabase.Create(Title, new CompositeKey(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))));
        db.Store = this;
        // The same archive at every synchronization and every sign-in: the browser extension knows an archive by it, and
        // a new one each time asked to link the browser again.
        SetUuid(db.Root.Element, RootId(Account.Api.BaseAddress?.ToString() ?? "", Account.UserId));
        var groups = new ConcurrentDictionary<string, GroupInfo>();
        var items = new ConcurrentDictionary<string, ItemInfo>();
        var unreadable = new List<UnreadableItem>();

        // Personal folders: "Lavoro/Banche" is the group Banche inside Lavoro, as in the Bitwarden apps.
        // A folder or collection with an id that does not read as one, or listed twice, is left out (its items go to the
        // level above): never the end of the reading.
        var folderGroups = new Dictionary<Guid, VaultGroup>();
        var folders = (sync["folders"]?.AsArray() ?? []).OfType<JsonObject>().ToList();
        var clashing = Clashing(sync);
        var foldersTwice = Twice(folders);
        foldersTwice.UnionWith(clashing);
        foreach (var f in folders
                     .Select(f => (Id: IdOf(f["id"]) ?? Guid.Empty, Name: TryOpen(f["name"], Account.UserKey)))
                     .Where(f => f.Id != Guid.Empty && !foldersTwice.Contains(f.Id) && f.Name is not null).OrderBy(f => f.Name, StringComparer.Ordinal))
        {
            var g = RealGroup(db.Root, f.Name!, f.Id, groups, path => new GroupInfo(GroupKind.Folder, Guid.Empty, Guid.Empty, path, Virtual: true));
            groups[ToUuid(f.Id)] = new GroupInfo(GroupKind.Folder, f.Id, Guid.Empty, f.Name!, Virtual: false);
            folderGroups[f.Id] = g;
        }

        // Organizations and their collections.
        var orgGroups = new Dictionary<Guid, VaultGroup>();
        var collectionGroups = new Dictionary<Guid, VaultGroup>();
        foreach (var org in Account.Orgs.Values.Where(o => o.IsConfirmed && o.Key is not null).OrderBy(o => o.Name))
        {
            var g = db.Root.AddGroup(org.Name);
            SetUuid(g.Element, org.Id);
            VaultDatabase.SetChild(g.Element, "IconID", "1"); // a network icon, as in KeePass
            groups[ToUuid(org.Id)] = new GroupInfo(GroupKind.Org, org.Id, org.Id, "", Virtual: false, Element: g.Element);
            orgGroups[org.Id] = g;
        }
        var collections = (sync["collections"]?.AsArray() ?? []).OfType<JsonObject>().ToList();
        var collectionsTwice = Twice(collections);
        collectionsTwice.UnionWith(clashing);
        foreach (var c in collections
                     .Select(c => (Json: c, Id: IdOf(c["id"]) ?? Guid.Empty, Org: IdOf(c["organizationId"]) ?? Guid.Empty))
                     .Where(c => c.Id != Guid.Empty && !collectionsTwice.Contains(c.Id) && orgGroups.ContainsKey(c.Org))
                     .Select(c => (c.Json, c.Id, c.Org, Name: TryOpen(c.Json["name"], Account.Orgs[c.Org].Key!)))
                     .Where(c => c.Name is not null).OrderBy(c => c.Name, StringComparer.Ordinal))
        {
            var id = c.Id;
            var org = c.Org;
            var g = RealGroup(orgGroups[org], c.Name!, id, groups, path => new GroupInfo(GroupKind.Collection, Guid.Empty, org, path, Virtual: true));
            // As the list of collections says, with the reserved key (see OrgInfo.Classify); without it, as the server says.
            var oi = Account.Orgs[org];
            groups[ToUuid(id)] = new GroupInfo(GroupKind.Collection, id, org, c.Name!, Virtual: false,
                Reserved: oi.ReservedAsSeen(id, (bool?)c.Json["reserved"] ?? false, c.Name), ReadOnly: (bool?)c.Json["readOnly"] ?? false,
                HidePasswords: (bool?)c.Json["hidePasswords"] ?? false, Manage: (bool?)c.Json["manage"] ?? false,
                Unconfirmed: oi.KindUnconfirmed.Contains(id));
            collectionGroups[id] = g;
        }

        // The items. One listed twice is left out with every copy, counted unreadable, never written.
        var ciphers = (sync["ciphers"]?.AsArray() ?? []).OfType<JsonObject>().ToList();
        var ciphersTwice = Twice(ciphers);
        var opened = new List<(JsonObject C, ItemInfo Info)>();
        foreach (var c in ciphers)
        {
            if (IdOf(c["id"]) is { } listedTwice && ciphersTwice.Contains(listedTwice))
            {
                unreadable.Add(new UnreadableItem(listedTwice, UnreadableReason.ListedTwice));
                continue;
            }
            // An item of an organization left out (one per server, see ServerAccount.PinnedOrganizations): never opened.
            if (IdOf(c["organizationId"]) is { } ofOrg && Account.IgnoredOrgs.Contains(ofOrg)) continue;
            var info = Open(c, out var whyNot);
            if (info is null) unreadable.Add(new UnreadableItem(IdOf(c["id"]), whyNot ?? UnreadableReason.CannotOpen));
            else opened.Add((c, info));
        }
        // One item key on two items (an item copied by a Bitwarden app keeps the key of the original; or an item given again
        // under the id of another, with its values): both shown, both suspect (see SuspectOf). The one changed here gets a key
        // of its own (see UpdateAsync); neither leaves its key without the person looking at it first.
        var sharedKeys = opened.Where(x => x.Info.ItemKey is not null).GroupBy(x => KeyHash(x.Info.ItemKey!))
            .Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
        foreach (var (c, info) in opened)
        {
            VaultGroup target;
            if (info.OrgId is { } o)
            {
                if (!orgGroups.TryGetValue(o, out var og))
                {
                    unreadable.Add(new UnreadableItem(info.Id, UnreadableReason.NoOrganization));
                    continue;
                }
                info.Shown = info.Collections.FirstOrDefault(collectionGroups.ContainsKey);
                target = info.Shown is { } shown && collectionGroups.TryGetValue(shown, out var cg) ? cg : og;
                if (info.Shown == Guid.Empty) info.Shown = null;
            }
            else target = info.FolderId is { } f && folderGroups.TryGetValue(f, out var fg) ? fg : db.Root;
            var entry = AddEntry(target, info, c);
            if (info.Deleted) entry.MoveTo(new VaultGroup(db, db.EnsureRecycleBin()));
            // Where it is since its last change on the server: a move made later without the server is newer.
            VaultDatabase.SetChild(entry.Element.Element("Times")!, "LocationChanged", KdbxFile.FormatTime(info.Revision));
            info.Content = ContentOf(entry);
            info.Personal = PersonalOf(entry);
            items[entry.Uuid] = info;
        }

        // The browser links of this account, kept on this computer.
        if (LocalBlob is { Length: > 0 } blob)
        {
            try
            {
                var data = JsonSerializer.Deserialize<Dictionary<string, string>>(BwCrypto.DecryptString(blob, Account.LocalKey())) ?? [];
                foreach (var (k, v) in data) db.SetCustomData(k, v);
            }
            catch (Exception e) when (e is CryptographicException or JsonException or FormatException) { }
        }
        _localData = LocalDataOf(db);

        Database = db;
        _groups = groups;
        KindsChanged();
        _sharedKeys = sharedKeys;
        _items = items;
        UnreadableItems = unreadable;
        // Said in the error log too, once per session: ids and reasons only, never a title or a value.
        foreach (var u in unreadable) LoggedOnce($"Item {u.Id?.ToString() ?? "without id"} not opened ({u.Reason})");
        foreach (var i in items.Values)
            if (SuspectOf(i) is { } why) LoggedOnce($"Item {i.Id} shown as suspect ({why})");
        AfterReading();
    }

    private static string? TryOpen(JsonNode? sealedValue, SymmetricKey key)
    {
        try { return sealedValue is null ? null : BwCrypto.DecryptString(sealedValue.ToString(), key); }
        catch (Exception e) when (e is CryptographicException or FormatException) { return null; }
    }

    /// <summary>Opens one item of the server: which key seals it, every sealed value in clear.</summary>
    private ItemInfo? Open(JsonObject c) => Open(c, out _);

    /// <summary>
    /// Opens one item of the server: which key seals it, every sealed value in clear. Null only when it cannot be opened at all
    /// (<paramref name="whyNot"/>, see <see cref="UnreadableReason"/>); one that opens but looks odd is opened and marked
    /// suspect (see ItemInfo.Suspect): a genuine item of the person is never left out for looking odd.
    /// </summary>
    private ItemInfo? Open(JsonObject c, out string? whyNot)
    {
        whyNot = UnreadableReason.NoIdOrName;
        // An item without an id or a name (altered, or not an item at all) is counted as unreadable, never the end of the reading.
        if (!Guid.TryParse(c["id"]?.ToString(), out var itemId) || c["name"] is not JsonValue nameNode || !nameNode.TryGetValue<string>(out var sealedName))
            return null;
        whyNot = UnreadableReason.CannotOpen;
        var info = new ItemInfo
        {
            Id = itemId,
            OrgId = Guid.TryParse(c["organizationId"]?.ToString(), out var o) ? o : null,
            FolderId = Guid.TryParse(c["folderId"]?.ToString(), out var f) ? f : null,
            Collections = (c["collectionIds"] as JsonArray ?? []).Select(x => Guid.TryParse(x?.ToString(), out var g) ? g : Guid.Empty)
                .Where(g => g != Guid.Empty).ToList(),
            Favorite = (bool?)c["favorite"] ?? false,
            Deleted = c["deletedDate"] is JsonValue,
            Edit = (bool?)c["edit"] ?? true,
            ViewPassword = (bool?)c["viewPassword"] ?? true,
            Reserved = (bool?)c["reserved"] ?? false,
            Type = (int?)c["type"] ?? 1,
            Reprompt = (int?)c["reprompt"] ?? 0,
            Revision = DateTime.TryParse(c["revisionDate"]?.ToString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var r) ? r : DateTime.UtcNow,
        };
        info.Partial = info.Reserved;
        // Every sealed value in its one form (see BwCrypto.IsCanonical): the same sealed value written another way (a space in
        // its base64, for one) would pass a comparison of the texts. Another app may write an equivalent form: suspect, shown.
        var content = Content(c);
        var sealedValues = SealedStrings(content, "").ToList();
        if (sealedValues.Any(x => !BwCrypto.IsCanonical(x.Value)) || (c["key"]?.ToString() is { Length: > 0 } wrapped && !BwCrypto.IsCanonical(wrapped)))
            info.Suspect = SuspectReason.NotCanonical;
        // Its sealed name is none of its other values (one of its fields given as its name, with its key): suspect, shown.
        if (sealedValues.Any(x => x.Path != "name" && !x.Path.StartsWith("data.", StringComparison.Ordinal) && x.Value == sealedName))
            info.Suspect = SuspectReason.SealedName;
        // The keys that may seal it: the user key, or the organization key (the reserved key for reserved collections).
        List<SymmetricKey> candidates = [];
        if (info.OrgId is { } org)
        {
            if (!Account.Orgs.TryGetValue(org, out var oi)) { whyNot = UnreadableReason.NoOrganization; return null; }
            if (oi.ReservedKey is not null) candidates.Add(oi.ReservedKey);
            if (oi.Key is not null) candidates.Add(oi.Key);
        }
        else candidates.Add(Account.UserKey);
        foreach (var k in candidates)
        {
            try
            {
                SymmetricKey? itemKey = c["key"]?.ToString() is { Length: > 0 } ik ? new SymmetricKey(BwCrypto.Decrypt(ik, k)) : null;
                var plainKey = itemKey ?? k;
                BwCrypto.Decrypt(sealedName, plainKey);
                info.OwnerKey = k;
                info.ItemKey = itemKey;
                info.Plain = (JsonObject)Unseal(content, plainKey, "", info.SealedPaths)!;
                // What it holds says more than how it is written: that reason first.
                info.Suspect = Inconsistency(info.Plain) ?? info.Suspect;
                if (info.OrgId is { } inOrg && Account.Orgs[inOrg].ReservedKey is { } rk && ReferenceEquals(k, rk)) _sealedReserved[itemId] = 0;
                whyNot = null;
                return info;
            }
            catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException) { }
        }
        return null;
    }

    /// <summary>
    /// What an item holds in clear makes sense as one item: its name is none of its secrets (see <see cref="Secrets"/>), and no
    /// site address is its password or its user name. A server that moves sealed values from one field to another inside the
    /// same item (all sealed with its key) could otherwise show a secret as its title, or have it opened as an address.
    /// Genuine items can be written so (a licence key as the title, an address as the user name): such an item is shown,
    /// marked suspect (see <see cref="SuspectReason"/>): it never leaves its key without the person looking at it, and an
    /// address equal to one of its secrets is never opened by the program. Null when it makes sense.
    /// </summary>
    /// <remarks>
    /// A user name and a password swapped with each other cannot be told from an item written that way: the password then
    /// shows where the user name goes, to this user only, in the very item that holds it.
    /// </remarks>
    private static string? Inconsistency(JsonObject plain)
    {
        var name = Str(plain["name"]);
        if (name.Length > 0 && Secrets(plain, notes: false).Any(x => x.Value == name)) return SuspectReason.NameIsSecret;
        if (plain["login"] is not JsonObject login) return null;
        var user = Str(login["username"]);
        var password = Str(login["password"]);
        foreach (var u in login["uris"] as JsonArray ?? [])
            if (Str((u as JsonObject)?["uri"]) is { Length: > 0 } uri && (uri == password || uri == user)) return SuspectReason.AddressIsSecret;
        return null;
    }

    /// <summary>
    /// The secret values an item holds in clear (its whole content as opened, see ItemInfo.Plain), with what each is (see
    /// SameSecret.What): password, one-time code, passkey keys, old passwords, hidden fields, card number and code, SSH private
    /// key, and the notes (unless <paramref name="notes"/> is false). Empty values are none.
    /// </summary>
    internal static IEnumerable<(string What, string Value)> Secrets(JsonObject plain, bool notes = true)
    {
        static IEnumerable<JsonNode?> Items(JsonNode? n) => n as JsonArray ?? [];
        var found = new List<(string, string)>();
        void Add(string what, JsonNode? n) { if (Str(n) is { Length: > 0 } v) found.Add((what, v)); }
        if (plain["login"] is JsonObject login)
        {
            Add("Password", login["password"]);
            Add("OTP", login["totp"]);
            foreach (var f in Items(login["fido2Credentials"])) Add("Passkey", (f as JsonObject)?["keyValue"]);
        }
        foreach (var h in Items(plain["passwordHistory"])) Add("History", (h as JsonObject)?["password"]);
        foreach (var f in Items(plain["fields"]))
            if (f is JsonObject field && (int?)(field["type"] as JsonValue) == 1) Add("Field:" + Str(field["name"]), field["value"]);
        if (plain["card"] is JsonObject card)
        {
            Add("Card", card["number"]);
            Add("Card", card["code"]);
        }
        if (plain["sshKey"] is JsonObject ssh) Add("SshKey", ssh["privateKey"]);
        if (notes) Add("Notes", plain["notes"]);
        return found;
    }

    // Parts of an item the server adds or keeps for itself: not part of what is sealed.
    private static readonly HashSet<string> ServerParts = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "organizationId", "folderId", "favorite", "lastKnownRevisionDate", "collectionIds", "attachments", "attachments2",
        "edit", "viewPassword", "permissions", "revisionDate", "creationDate", "deletedDate", "object", "reserved",
        "organizationUseTotp", "key", "type", "reprompt",
    };

    private static JsonObject Content(JsonObject c)
    {
        var o = new JsonObject();
        foreach (var (k, v) in c) if (!ServerParts.Contains(k)) o[k] = v?.DeepClone();
        return o;
    }

    /// <summary>Every sealed string of <paramref name="node"/> (as the server keeps it) with its path.</summary>
    private static IEnumerable<(string Path, string Value)> SealedStrings(JsonNode? node, string path)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (k, v) in o)
                    foreach (var x in SealedStrings(v, path.Length == 0 ? k : path + "." + k)) yield return x;
                break;
            case JsonArray a:
                foreach (var v in a)
                    foreach (var x in SealedStrings(v, path + "[]")) yield return x;
                break;
            case JsonValue v when v.TryGetValue<string>(out var s) && s.StartsWith("2.", StringComparison.Ordinal):
                yield return (path, s);
                break;
        }
    }

    /// <summary>Every sealed string opened, its path remembered ("login.uris[].uri") to seal it again the same way.</summary>
    private static JsonNode? Unseal(JsonNode? node, SymmetricKey key, string path, HashSet<string> sealedPaths)
    {
        switch (node)
        {
            case JsonObject o:
                var no = new JsonObject();
                foreach (var (k, v) in o) no[k] = Unseal(v, key, path.Length == 0 ? k : path + "." + k, sealedPaths);
                return no;
            case JsonArray a:
                var na = new JsonArray();
                foreach (var v in a) na.Add(Unseal(v, key, path + "[]", sealedPaths));
                return na;
            case JsonValue v when v.TryGetValue<string>(out var s) && s.StartsWith("2.", StringComparison.Ordinal) && BwCrypto.IsEncString(s):
                sealedPaths.Add(path);
                return JsonValue.Create(BwCrypto.DecryptString(s, key));
            default:
                return node?.DeepClone();
        }
    }

    private static JsonNode? Seal(JsonNode? node, SymmetricKey key, string path, HashSet<string> sealedPaths)
    {
        switch (node)
        {
            case JsonObject o:
                var no = new JsonObject();
                foreach (var (k, v) in o) no[k] = Seal(v, key, path.Length == 0 ? k : path + "." + k, sealedPaths);
                return no;
            case JsonArray a:
                var na = new JsonArray();
                foreach (var v in a) na.Add(Seal(v, key, path + "[]", sealedPaths));
                return na;
            case JsonValue v when v.TryGetValue<string>(out var s) && sealedPaths.Contains(path):
                return JsonValue.Create(BwCrypto.Encrypt(s, key));
            default:
                return node?.DeepClone();
        }
    }

    // ---------------------------------------------------------------- item <-> entry

    private const string OtpField = "otp";
    private const string UrlField = "KP2A_URL";

    private VaultEntry AddEntry(VaultGroup group, ItemInfo info, JsonObject c)
    {
        var p = info.Plain;
        var login = p["login"] as JsonObject;
        var uris = (login?["uris"] as JsonArray ?? []).OfType<JsonObject>().Select(u => u["uri"]?.ToString() ?? "").Where(u => u.Length > 0).ToList();
        var entry = group.AddEntry(Str(p["name"]), Str(login?["username"]), Str(login?["password"]), uris.FirstOrDefault() ?? "", Str(p["notes"]));
        SetUuid(entry.Element, info.Id);
        var e = entry.Element;
        void Field(string name, string value, bool protect)
        {
            var v = new XElement("Value", value);
            if (protect) v.SetAttributeValue("Protected", "True");
            e.Element("AutoType")!.AddBeforeSelf(new XElement("String", new XElement("Key", name), v));
        }
        var taken = new HashSet<string>(VaultEntry.StandardFields);
        string Free(string name)
        {
            if (taken.Add(name)) return name;
            for (var i = 2; ; i++) if (taken.Add($"{name} ({i})")) return $"{name} ({i})";
        }
        for (var i = 1; i < uris.Count; i++) Field(Free(i == 1 ? UrlField : $"{UrlField}_{i - 1}"), uris[i], false);
        // As a link: KeePassXC and KeePassDX read only links in "otp" (Bitwarden also keeps bare secrets and steam://).
        if (Str(login?["totp"]) is { Length: > 0 } totp) Field(Free(OtpField), Security.Totp.ToStored(totp, Str(p["name"]), Str(login?["username"])), true);
        // A passkey kept as Bitwarden keeps it becomes KeePassXC's fields.
        var passkey = PasskeyOf(login);
        if (passkey is not null)
            foreach (var (name, value, protect) in passkey.Fields()) Field(Free(name), value, protect);
        // Cards, identities, SSH keys: their parts as the fields a KeePass archive keeps them in ("card_number").
        var parts = ItemParts.OfBitwardenType(info.Type);
        if (parts is { } pt)
        {
            if (p[pt.Part] is JsonObject o)
                foreach (var (k, v) in o)
                    if (v is JsonValue jv && jv.TryGetValue<string>(out var s) && s.Length > 0)
                        Field(Free(pt.Prefix + k), s, ItemParts.IsSecret(pt.Prefix + k));
            // Still empty, or reserved and not opened yet: it is a card all the same.
            var data = new XElement("CustomData", new XElement("Item", new XElement("Key", ItemParts.KindDataKey), new XElement("Value", pt.Kind.ToString())));
            e.Element("Times")!.AddAfterSelf(data);
        }
        info.FieldNames.Clear();
        foreach (var f in (p["fields"] as JsonArray ?? []).OfType<JsonObject>())
        {
            var type = (int?)f["type"] ?? 0;
            if (type == 3) continue; // linked to another field: nothing of its own to show
            var name = Str(f["name"]);
            // A field called like the ones Passwordkept gives a meaning to ("otp", "KP2A_URL") is shown under another name.
            // A passkey field is renamed in front: "... (2)" would still start like one and be taken for the passkey.
            var shown = Free(name.Length == 0 ? "?" : !IsSpecialName(name, passkey is not null) && !ItemParts.IsPart(name) ? name
                : name.StartsWith(Browser.Passkey.Prefix, StringComparison.Ordinal) || ItemParts.IsPart(name) ? "(2) " + name : name + " (2)");
            if (shown != name) info.FieldNames[shown] = name;
            Field(shown, Str(f["value"]), type == 1);
        }
        if (info.Favorite) e.Element("Tags")!.Value = VaultEntry.FavoriteTag;

        var times = e.Element("Times")!;
        if (DateTime.TryParse(c["creationDate"]?.ToString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var created))
            times.Element("CreationTime")!.Value = KdbxFile.FormatTime(created);
        times.Element("LastModificationTime")!.Value = KdbxFile.FormatTime(info.Revision);
        times.Element("LastAccessTime")!.Value = KdbxFile.FormatTime(info.Revision);

        // Old passwords become old versions, as in an archive.
        var history = e.Element("History")!;
        foreach (var h in (p["passwordHistory"] as JsonArray ?? []).OfType<JsonObject>()
                     .Select(h => (Pw: Str(h["password"]), When: DateTime.TryParse(h["lastUsedDate"]?.ToString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var w) ? w : DateTime.MinValue))
                     .Where(h => h.Pw.Length > 0).OrderBy(h => h.When))
        {
            var version = new XElement(e);
            version.Element("History")!.Remove();
            version.Elements("String").First(s => s.Element("Key")!.Value == "Password").Element("Value")!.Value = h.Pw;
            version.Element("Times")!.Element("LastModificationTime")!.Value = KdbxFile.FormatTime(h.When);
            history.Add(version);
        }
        return entry;
    }

    /// <summary>
    /// Names Passwordkept gives a meaning to. The passkey's fields only when the passkey goes where Bitwarden keeps one:
    /// a passkey it cannot keep (Ed25519, RSA, made by KeePassXC) travels as ordinary hidden fields, so it is not lost.
    /// </summary>
    private static bool IsSpecialName(string name, bool passkeyMapped) =>
        name == OtpField || name.StartsWith(UrlField, StringComparison.Ordinal)
        || (passkeyMapped && MappedPasskeyNames.Contains(name));

    /// <summary>
    /// The passkey fields Bitwarden's passkey holds. The others (KeePassDX's PRF secret) travel as hidden fields of the
    /// item, so a site that needs them still works after the server.
    /// </summary>
    private static readonly HashSet<string> MappedPasskeyNames =
    [
        Browser.Passkey.UserNameField, Browser.Passkey.CredentialIdField, Browser.Passkey.PrivateKeyField, Browser.Passkey.RelyingPartyField,
        Browser.Passkey.UserHandleField, Browser.Passkey.FlagBeField, Browser.Passkey.FlagBsField, Browser.Passkey.CounterField,
        // Its value is the passkey's id, which Bitwarden keeps as the credential id.
        Browser.Passkey.GeneratedUserIdField,
    ];

    // ---------------------------------------------------------------- passkeys, as Bitwarden keeps them

    /// <summary>
    /// The first passkey of the item ("login.fido2Credentials"), when it is one Passwordkept can sign with:
    /// ECDSA P-256, the key in PKCS#8. Bitwarden writes the id as a GUID or as "b64." and base64url.
    /// </summary>
    private static Browser.Passkey? PasskeyOf(JsonObject? login)
    {
        if ((login?["fido2Credentials"] as JsonArray)?.FirstOrDefault() is not JsonObject f) return null;
        var algorithm = Str(f["keyAlgorithm"]);
        var der = Browser.WebAuthn.TryDecode(Str(f["keyValue"]));
        var id = CredentialIdFromBitwarden(Str(f["credentialId"]));
        var rp = Str(f["rpId"]);
        if (der is not { Length: > 0 } || id is null || rp.Length == 0) return null;
        string? pem;
        if (algorithm.StartsWith("ML-DSA-", StringComparison.Ordinal) && Str(f["keyCurve"]) == "")
            pem = Browser.WebAuthn.MlDsaPem(der, algorithm);
        else if (algorithm == "ECDSA" && Str(f["keyCurve"]) == "P-256")
        {
            try
            {
                using var ec = ECDsa.Create();
                ec.ImportPkcs8PrivateKey(der, out _);
                pem = ec.ExportPkcs8PrivateKeyPem().ReplaceLineEndings("\n") + "\n";
            }
            catch (CryptographicException) { return null; }
        }
        else return null;
        if (pem is null) return null;
        return new Browser.Passkey(id, pem, rp, Str(f["userName"]), Str(f["userHandle"]))
        {
            Counter = uint.TryParse(Str(f["counter"]), out var counter) ? counter : 0,
        };
    }

    private static string? CredentialIdFromBitwarden(string id)
    {
        if (id.StartsWith("b64.", StringComparison.Ordinal)) return Browser.WebAuthn.TryDecode(id[4..]) is { Length: > 0 } ? id[4..] : null;
        return Guid.TryParse(id, out var g) ? Browser.WebAuthn.B64Url(g.ToByteArray(bigEndian: true)) : null;
    }

    /// <summary>A passkey Bitwarden keeps as a passkey: ES256, or ML-DSA with its seed. The others travel as hidden fields.</summary>
    private static bool FitsBitwarden(Browser.Passkey key) => Browser.WebAuthn.IsEs256(key) || Browser.WebAuthn.MlDsaForBitwarden(key) is not null;

    private static string CredentialIdForBitwarden(string id) =>
        Browser.WebAuthn.TryDecode(id) is { Length: 16 } raw ? new Guid(raw, bigEndian: true).ToString() : "b64." + id;

    /// <summary>
    /// The passkey of the account, written as Bitwarden keeps it. What the server holds already for the same
    /// passkey (its date, counter, names) stays; a passkey Passwordkept cannot read stays as it is.
    /// </summary>
    private static JsonNode? Fido2For(VaultEntry e, JsonObject login)
    {
        var old = login["fido2Credentials"] as JsonArray;
        var oldFirst = old?.FirstOrDefault() as JsonObject;
        // A passkey Passwordkept cannot read stays, unless the person just put a new one in its place.
        if (oldFirst is not null && PasskeyOf(login) is null && !(e.Passkey is { } newer && FitsBitwarden(newer))) return old!.DeepClone();
        if (e.Passkey is not { } pk || !FitsBitwarden(pk)) return null;
        string keyValue, keyAlgorithm = "ECDSA", keyCurve = "P-256";
        if (Browser.WebAuthn.MlDsaForBitwarden(pk) is { } pq)
        {
            keyValue = Browser.WebAuthn.B64Url(pq.SeedOnlyPkcs8);
            keyAlgorithm = pq.Name;
            keyCurve = "";
        }
        else
        {
            using var ec = ECDsa.Create();
            ec.ImportFromPem(pk.PrivateKeyPem);
            keyValue = Browser.WebAuthn.B64Url(ec.ExportPkcs8PrivateKey());
        }
        var same = oldFirst is not null && CredentialIdFromBitwarden(Str(oldFirst["credentialId"])) == pk.CredentialId;
        var f = same ? (JsonObject)oldFirst!.DeepClone() : new JsonObject
        {
            ["counter"] = "0", ["rpName"] = e.Title, ["userDisplayName"] = pk.UserName, ["discoverable"] = "true",
            ["creationDate"] = DateTime.UtcNow.ToString("O"),
        };
        if (!same) f["credentialId"] = CredentialIdForBitwarden(pk.CredentialId);
        f["keyType"] = "public-key";
        f["keyAlgorithm"] = keyAlgorithm;
        f["keyCurve"] = keyCurve;
        f["keyValue"] = keyValue;
        f["rpId"] = pk.RpId;
        f["userHandle"] = pk.UserHandle.Length > 0 ? pk.UserHandle : null;
        f["userName"] = pk.UserName.Length > 0 ? pk.UserName : null;
        // A counting passkey: the count of the last sign-in made here goes to the Bitwarden apps, which go on from it.
        if (pk.Counter > 0) f["counter"] = pk.Counter.ToString();
        return new JsonArray(f);
    }

    /// <summary>Every part of a Bitwarden passkey is sealed, except its date.</summary>
    private static readonly string[] Fido2Paths = ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "rpName",
        "userHandle", "userName", "userDisplayName", "counter", "discoverable"];

    private static string Str(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";

    /// <summary>What is sent when it changes: the parts of an account Passwordkept shows and edits.</summary>
    private static string ContentOf(VaultEntry e) => JsonSerializer.Serialize(new
    {
        e.Title, e.UserName, e.Password, e.Url, e.Notes,
        Fields = e.CustomFields.Select(f => new[] { f.Name, f.Value, f.Protected ? "1" : "0" }),
        // The old passwords: a version joined in from work done without the server is sent too.
        Old = e.History.Select(h => h.Password).Where(p => p.Length > 0 && p != e.Password).Distinct().Order(StringComparer.Ordinal),
    });

    private static string PersonalOf(VaultEntry e) => e.IsFavorite ? "*" : "";

    /// <summary>The item to send: the server's copy with what Passwordkept edits replaced, sealed with <paramref name="key"/>.</summary>
    private JsonObject BuildContent(VaultEntry e, ItemInfo? old, SymmetricKey key)
    {
        var p = old?.Plain.DeepClone().AsObject() ?? new JsonObject();
        var paths = new HashSet<string>(old?.SealedPaths ?? []) { "name", "notes" };
        var type = old?.Type ?? ItemParts.BitwardenType(e.Kind);
        // A note that got a user name, password or site becomes an account.
        if (type == 2 && !e.IsNote)
        {
            type = 1;
            p.Remove("secureNote");
        }
        var names = old?.FieldNames ?? [];
        var passkeyMapped = e.Passkey is { } own && FitsBitwarden(own);
        var parts = ItemParts.OfBitwardenType(type);
        bool IsOwnPart(CustomField f) => parts is { } pt && !names.ContainsKey(f.Name) && f.Name.StartsWith(pt.Prefix, StringComparison.Ordinal);
        bool Special(CustomField f) => !names.ContainsKey(f.Name) && (IsSpecialName(f.Name, passkeyMapped) || IsOwnPart(f));
        p["name"] = e.Title;
        p["notes"] = e.Notes.Length > 0 ? e.Notes : null;
        var custom = e.CustomFields;
        var known = (p["fields"] as JsonArray ?? []).OfType<JsonObject>().ToList();
        if (type == 1)
        {
            var login = p["login"] as JsonObject ?? new JsonObject();
            p["login"] = login;
            login["username"] = e.UserName.Length > 0 ? e.UserName : null;
            login["password"] = e.Password.Length > 0 ? e.Password : null;
            var oldUris = (login["uris"] as JsonArray ?? []).OfType<JsonObject>().ToList();
            var urls = new[] { e.Url }.Concat(custom.Where(f => Special(f) && f.Name.StartsWith(UrlField, StringComparison.Ordinal)).Select(f => f.Value))
                .Where(u => u.Length > 0).ToList();
            login["uris"] = urls.Count == 0 ? null : new JsonArray(urls.Select(u =>
            {
                var match = oldUris.FirstOrDefault(x => Str(x["uri"]) == u)?["match"]?.DeepClone();
                return (JsonNode)new JsonObject
                {
                    ["uri"] = u, ["match"] = match,
                    ["uriChecksum"] = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(u))),
                };
            }).ToArray());
            login["totp"] = custom.FirstOrDefault(f => Special(f) && f.Name == OtpField)?.Value is { Length: > 0 } t ? t : null;
            login["fido2Credentials"] = Fido2For(e, login);
            paths.UnionWith(Fido2Paths.Select(x => "login.fido2Credentials[]." + x));
            paths.UnionWith(["login.username", "login.password", "login.totp", "login.uris[].uri", "login.uris[].uriChecksum"]);
            var history = e.History.Select(h => (h.Password, h.Modified)).Where(h => h.Password.Length > 0 && h.Password != e.Password)
                .GroupBy(h => h.Password).Select(g => g.MaxBy(h => h.Modified)).OrderByDescending(h => h.Modified).Take(MaxOldPasswords).ToList();
            p["passwordHistory"] = history.Count == 0 ? null : new JsonArray(history.Select(h =>
                (JsonNode)new JsonObject { ["password"] = h.Password, ["lastUsedDate"] = h.Modified.ToUniversalTime().ToString("O") }).ToArray());
            paths.Add("passwordHistory[].password");
            if (login["password"] is not null && Str(old?.Plain["login"]?["password"]) != e.Password)
                login["passwordRevisionDate"] = DateTime.UtcNow.ToString("O");
        }
        else if (type == 2) p["secureNote"] ??= new JsonObject { ["type"] = 0 };
        else if (parts is { } pt)
        {
            // The parts of a card, an identity or a key: the ones Passwordkept knows, and any other the item had.
            var obj = p[pt.Part] as JsonObject ?? new JsonObject();
            var values = custom.Where(IsOwnPart).ToDictionary(f => f.Name[pt.Prefix.Length..], f => f.Value);
            foreach (var k in ItemParts.KeysOf(pt.Kind).Concat(obj.Select(x => x.Key)).Concat(values.Keys).Distinct().ToList())
                obj[k] = values.TryGetValue(k, out var v) && v.Length > 0 ? v : null;
            p[pt.Part] = obj;
            paths.UnionWith(obj.Select(x => pt.Part + "." + x.Key));
        }

        // Extra fields, on every kind of item.
        {
            var fields = custom.Where(f => !Special(f)).Select(f =>
            {
                var name = names.GetValueOrDefault(f.Name, f.Name);
                var was = known.FirstOrDefault(k => Str(k["name"]) == name);
                // A passkey's own field (KeePassDX's PRF secret) is hidden whatever the other app wrote.
                var t = (int?)was?["type"] is 2 ? 2 : f.Protected || f.Name.StartsWith(Browser.Passkey.Prefix, StringComparison.Ordinal) ? 1 : 0;
                return (JsonNode)new JsonObject { ["name"] = name, ["value"] = f.Value, ["type"] = t, ["linkedId"] = null };
            }).Concat(known.Where(k => (int?)k["type"] == 3).Select(k => k.DeepClone())).ToArray();
            p["fields"] = fields.Length == 0 ? null : new JsonArray(fields);
            paths.UnionWith(["fields[].name", "fields[].value"]);
        }
        var sealedContent = (JsonObject)Seal(p, key, "", paths)!;
        sealedContent["type"] = type;
        sealedContent["reprompt"] = old?.Reprompt ?? 0;
        return sealedContent;
    }

    // ================================================================ without the server

    /// <summary>The last synchronization read from the server, as it came (sealed values still sealed).</summary>
    private string? _lastSync;
    /// <summary>When the archive shown was last the same as on the server.</summary>
    private DateTime _syncedAt = DateTime.UtcNow;

    /// <summary>Changes made here that the server does not have yet (made without it, or while it did not answer).</summary>
    public bool OfflinePending { get; private set; }

    /// <summary>
    /// The copy of the archive on the computer changed: its new text, to be written; null when it must be deleted
    /// (the administrator did not allow it).
    /// </summary>
    public Action<string?>? OfflineCopyChanged { get; set; }

    /// <summary>
    /// Checks the keys of the organizations after each reading (see <see cref="ServerAccount.OrgKeyFingerprints"/>):
    /// a message when they are not the ones seen before, and then nothing is built from that reading. It also sets the list
    /// of collections gone by on this computer (see OrgKeyPins and <see cref="OrgInfo.Manifest"/>).
    /// </summary>
    public Func<ServerAccount, string?>? KeyCheck { get; set; }

    /// <summary>The keys of an organization are not the ones seen before on this computer: the archive is not opened.</summary>
    public sealed class KeysChangedException(string message) : Exception(message);

    /// <summary>What can be read of a copy on the computer without the password (checked again inside, once opened).</summary>
    public sealed record OfflineHeader(string Url, string Email, KdfSettings Kdf, string Key, string? PrivateKey, DateTime Saved, bool Pending);

    private sealed record OfflineBody(string? Url, string? Email, string? Key, string Sync, string Xml, List<string> Binaries, List<bool> Protected,
        DateTime SyncedAt, bool Pending, List<string> Tenants, bool Allowed = true);

    private int _copyLater;

    /// <summary>
    /// After a save sent to the server the copy on the computer is written again a few seconds later, once for a
    /// series of saves: it never shows a password changed or an item deleted since, and saving stays quick.
    /// </summary>
    private void ScheduleOfflineCopy()
    {
        if (OfflineCopyChanged is null || Interlocked.Exchange(ref _copyLater, 1) == 1) return;
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(3));
            await _gate.WaitAsync();
            try { Interlocked.Exchange(ref _copyLater, 0); if (!Account.IsOffline && !Account.Disposed) KeepOfflineCopy(); }
            finally { _gate.Release(); }
        });
    }

    /// <summary>The copy on the computer written again now (after the master password changed, for one).</summary>
    public void RefreshOfflineCopy() => KeepOfflineCopy();

    private void KeepOfflineCopy()
    {
        if (OfflineCopyChanged is not { } write) return;
        // Only for whoever the administrator allows; a copy left from before is deleted. Changes not on the server yet
        // are kept in any case until they are sent: without permission such a copy only waits for the server
        // (UnlockViewModel does not let anyone work on it).
        if (Account.Disposed) return;
        // The permission not read yet (the server did not answer): the copy is left as it is.
        if (!Account.OfflineKnown && !OfflinePending) return;
        if (!Account.OfflineAllowed && !OfflinePending)
        {
            // A copy that is no longer allowed and cannot be deleted now (held by another program) is tried again later.
            try { write(null); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            return;
        }
        try { write(OfflineCopy()); }
        catch (Exception e) when (e is CryptographicException or JsonException or InvalidOperationException) { }
        // The copy cannot be written (a full disk, a file held by another program). When it holds the only copy of
        // changes (working without the server, or changes waiting) the save is not a success: said, never silent.
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (Account.IsOffline || OfflinePending) throw new ServerSaveException("The copy on this computer cannot be written: " + e.Message, refused: false);
        }
    }

    /// <summary>
    /// The archive as shown, sealed with a key of the account (useless without the master password), with the last
    /// synchronization. Reserved collections are left out: their items stay on the server only.
    /// </summary>
    public string OfflineCopy()
    {
        var reservedIds = _items.Values.Where(i => i.Reserved).Select(i => i.Id.ToString()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var sync = JsonNode.Parse(_lastSync ?? throw new InvalidOperationException("Never read from the server"))!.AsObject();
        if (sync["ciphers"] is JsonArray ciphers)
            foreach (var c in ciphers.OfType<JsonObject>().Where(c => reservedIds.Contains(c["id"]?.ToString() ?? "")).ToList()) ciphers.Remove(c);
        var xml = new XDocument(Database.File.Xml);
        var reservedGroups = _groups.Where(g => g.Value.Reserved).Select(g => g.Key).ToHashSet();
        foreach (var e in xml.Descendants("Entry").Where(e => e.Parent?.Name == "Group").ToList())
        {
            var uuid = e.Element("UUID")?.Value ?? "";
            if ((_items.TryGetValue(uuid, out var i) && i.Reserved) || reservedGroups.Contains(e.Parent!.Element("UUID")?.Value ?? "")) e.Remove();
        }
        // Only the attachments the remaining items use, numbered again.
        var used = new List<KdbxBinary>();
        var map = new Dictionary<int, int>();
        foreach (var r in xml.Descendants("Binary").Select(b => b.Element("Value")?.Attribute("Ref")).OfType<XAttribute>())
        {
            if (!int.TryParse(r.Value, out var n) || n < 0 || n >= Database.File.Binaries.Count) continue;
            if (!map.TryGetValue(n, out var m)) { map[n] = m = used.Count; used.Add(Database.File.Binaries[n]); }
            r.Value = m.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        var url = Account.Api.BaseAddress.ToString();
        var body = new OfflineBody(url, Account.Email, Account.EncryptedUserKey, sync.ToJsonString(), xml.ToString(SaveOptions.DisableFormatting),
            used.Select(b => Convert.ToBase64String(b.Data)).ToList(), used.Select(b => b.Protected).ToList(),
            _syncedAt, OfflinePending, Account.TenantDomains.ToList(), Account.OfflineAllowed);
        var kdf = Account.Kdf;
        return new JsonObject
        {
            ["passwordkeptOffline"] = 2,
            ["url"] = url,
            ["email"] = Account.Email,
            ["kdf"] = (int)kdf.Type, ["kdfIterations"] = kdf.Iterations, ["kdfMemory"] = kdf.MemoryMiB, ["kdfParallelism"] = kdf.Parallelism,
            ["key"] = Account.EncryptedUserKey,
            ["privateKey"] = Account.EncryptedPrivateKey,
            ["saved"] = DateTime.UtcNow.ToString("O"),
            ["pending"] = OfflinePending,
            ["body"] = BwCrypto.Encrypt(JsonSerializer.Serialize(body), Account.OfflineKey()),
        }.ToJsonString();
    }

    /// <summary>The part of a copy on the computer readable without the password, or null when the text is not one.</summary>
    public static OfflineHeader? ReadOfflineHeader(string text)
    {
        try
        {
            if (JsonNode.Parse(text) is not JsonObject o || (int?)o["passwordkeptOffline"] != 2) return null;
            var kdf = new KdfSettings((KdfType)((int?)o["kdf"] ?? 0), (int?)o["kdfIterations"] ?? 600_000, (int?)o["kdfMemory"], (int?)o["kdfParallelism"]);
            return new OfflineHeader(o["url"]!.ToString(), o["email"]!.ToString(), kdf, o["key"]!.ToString(), o["privateKey"]?.ToString(),
                DateTime.TryParse(o["saved"]?.ToString(), null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d : DateTime.MinValue,
                (bool?)o["pending"] ?? false);
        }
        catch (Exception e) when (e is JsonException or NullReferenceException or InvalidOperationException or FormatException) { return null; }
    }

    private static bool SameServer(string a, string b) =>
        string.Equals(a.Trim().TrimEnd('/'), b.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The archive opened from the copy on the computer, without the server: everything as at the last synchronization
    /// plus the changes made since, reserved collections excepted. The copy must be the one of <paramref name="url"/> and
    /// <paramref name="email"/> as the person typed them: the address written in the file is never trusted on its own.
    /// A wrong password: <see cref="CryptographicException"/>; a copy altered or of another account: <see cref="InvalidDataException"/>.
    /// </summary>
    public static async Task<ServerVault> OpenOfflineAsync(string text, string url, string email, string password, string deviceId, string deviceName,
        string? localBlob = null, HttpMessageHandler? handler = null, Func<ServerAccount, string?>? keyCheck = null,
        Func<IReadOnlySet<Guid>>? pinnedOrganizations = null, Action<ServerAccount>? configure = null)
    {
        var h = ReadOfflineHeader(text) ?? throw new InvalidDataException("Not a copy of a Passwordkept archive");
        url = ServerApi.Normalize(url).ToString();
        email = email.Trim().ToLowerInvariant();
        if (!SameServer(h.Url, url) || !string.Equals(h.Email, email, StringComparison.Ordinal))
            throw new InvalidDataException("The copy is of another account");
        var account = await ServerAccount.OpenOfflineAsync(url, email, h.Kdf, h.Key, h.PrivateKey, password, deviceId, deviceName, handler);
        account.PinnedOrganizations = pinnedOrganizations;
        try
        {
            // What the program keeps on this computer for the account (the pins, the record of the item keys) is wired before
            // the archive is built from the copy: what the reading notes is noted there.
            configure?.Invoke(account);
            var sealedBody = JsonNode.Parse(text)!["body"]!.ToString();
            var body = JsonSerializer.Deserialize<OfflineBody>(BwCrypto.DecryptString(sealedBody, account.OfflineKey()))
                       ?? throw new InvalidDataException("Empty copy");
            // What the header says is checked against the sealed part: nobody can point the copy at another server.
            if (body.Url is null || !SameServer(body.Url, url) || body.Email != email || body.Key != h.Key)
                throw new InvalidDataException("The copy was altered");
            account.UseOfflinePermission(body.Allowed);
            account.UseOfflineSettings(body.Tenants);
            var vault = new ServerVault(account) { LocalBlob = localBlob, KeyCheck = keyCheck };
            var sync = JsonNode.Parse(body.Sync)!.AsObject();
            await account.ReadProfileAsync(sync["profile"]!.AsObject());
            // Without the server no chain of lists is read: a newer list in the copy is taken as with a chain that could not be
            // read (nothing held nor pinned because of it, see OrgInfo.ManifestChainUnknown).
            foreach (var o in account.Orgs.Values) o.ManifestChainUnknown = true;
            vault.NoteCollections(sync);
            if (keyCheck?.Invoke(account) is { } problem) throw new KeysChangedException(problem);
            vault.NoteHolding(sync);
            vault._lastSync = body.Sync;
            vault.Build(sync);
            var file = new KdbxFile { Xml = XDocument.Parse(body.Xml) };
            for (var i = 0; i < body.Binaries.Count; i++) file.Binaries.Add(new KdbxBinary(Convert.FromBase64String(body.Binaries[i]), body.Protected.ElementAtOrDefault(i)));
            var db = new VaultDatabase(file) { Store = vault };
            vault.Database = db;
            // The groups of the organizations are the ones of the copy now: the group at the top with its id. A copy written
            // by an older version may hold a personal folder with the same id too: the organization is the one that holds
            // its collections (a personal folder never does); with no way to tell, none.
            foreach (var (uuid, gi) in vault._groups.Where(kv => kv.Value.Kind == GroupKind.Org).ToList())
            {
                var same = db.Root.Groups.Where(x => x.Uuid == uuid).ToList();
                var holding = same.Where(x => x.Groups.Any(c => vault._groups.TryGetValue(c.Uuid, out var ci) && ci.Kind == GroupKind.Collection)).ToList();
                var chosen = same.Count == 1 ? same[0] : holding.Count == 1 ? holding[0] : null;
                vault._groups[uuid] = gi with { Element = chosen?.Element };
            }
            vault._localData = LocalDataOf(db);
            vault._syncedAt = body.SyncedAt;
            vault.OfflinePending = body.Pending;
            return vault;
        }
        catch
        {
            account.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The server is back: signs in, reads everything again and sends what was changed here meanwhile. For an item changed
    /// both here and on the server the newer change wins; the other one goes into its history (old passwords).
    /// Throws when the server still cannot be reached or refuses; the changes stay in the copy on the computer until
    /// they are on the server.
    /// </summary>
    public async Task SyncAfterOfflineAsync()
    {
        await _gate.WaitAsync();
        try
        {
            var mine = Database;
            var baseline = _items;
            var pending = OfflinePending;
            // Everything a reading replaces, put back as it was when the reading or the joining fails: the copy on the
            // computer must never pair the new reading with the old archive (items would come back as new).
            var (groupsBefore, syncBefore, revisionBefore, syncedBefore, orgsBefore) = (_groups, _lastSync, _revision, _syncedAt, Account.Orgs.ToDictionary());
            void PutBack()
            {
                Database = mine; _items = baseline; _groups = groupsBefore; OfflinePending = pending;
                KindsChanged();
                _lastSync = syncBefore; _revision = revisionBefore; _syncedAt = syncedBefore;
                Account.Orgs.Clear();
                foreach (var (id, org) in orgsBefore) Account.Orgs[id] = org;
                Account.BackOffline();
            }
            await Account.ReconnectAsync();
            // The copy on the computer keeps the changes until they are on the server.
            var write = OfflineCopyChanged;
            if (pending) OfflineCopyChanged = null;
            try
            {
                await LoadCoreAsync();
                if (pending) Merge.Into(Database, ChangesMadeHere(mine, baseline, groupsBefore, Database, _groups, _items));
            }
            catch
            {
                // Signed in but not read or not joined: still the copy (and its changes), signed in again at the next try.
                PutBack();
                throw;
            }
            finally { OfflineCopyChanged = write; }
            Account.Reconnected();
            if (!pending) return;
            OfflinePending = true;
            KeepOfflineCopy(); // the joined archive, pending, before sending it
            await PushCoreAsync(Database);
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// What was changed in <paramref name="mine"/> compared with the server's copy it was opened from (<paramref name="baseline"/>),
    /// as an archive that joins into <paramref name="target"/> (the server's copy read again). An item counts as changed
    /// when its content, its place or its favourite star differ from the baseline, or when it is new: the clocks of this
    /// computer and of the server are never compared, so what someone deleted on the server meanwhile stays deleted.
    /// </summary>
    /// <remarks>
    /// Groups take the ids they have in <paramref name="target"/>: by id first, by name only for a group of the same kind
    /// (a personal folder for a personal folder; a collection for a collection of the same organization, its path read from
    /// the organization's group). A personal group (or one made inside a personal group) never becomes a group of an
    /// organization, whatever names the server gives now: without a personal match it is made again as a personal folder.
    /// A personal item the server now lists in an organization is sent as a new personal item.
    /// </remarks>
    private static VaultDatabase ChangesMadeHere(VaultDatabase mine, ConcurrentDictionary<string, ItemInfo> baseline,
        IDictionary<string, GroupInfo> mineGroups, VaultDatabase target, IDictionary<string, GroupInfo> targetGroups,
        IDictionary<string, ItemInfo> targetItems)
    {
        var file = new KdbxFile { Xml = new XDocument(mine.File.Xml) };
        foreach (var b in mine.File.Binaries) file.Binaries.Add(b);
        var top = file.Xml.Root!.Element("Root")!.Element("Group")!;
        var myTop = mine.Root.Uuid;
        var targetTop = target.File.Xml.Root!.Element("Root")!.Element("Group")!;
        var myBin = mine.RecycleBin?.Uuid;

        // Which items changed, read on the archive as it is (before any id is changed below).
        var changed = new HashSet<string>(StringComparer.Ordinal);
        var personal = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in mine.Entries(includeRecycleBin: true))
        {
            if (!baseline.TryGetValue(e.Uuid, out var info))
            {
                if (!e.IsInRecycleBin) changed.Add(e.Uuid);
                if (OrgOf(e.Group, mineGroups) is null) personal.Add(e.Uuid);
                continue;
            }
            if (info.OrgId is null) personal.Add(e.Uuid);
            var where = info.OrgId is { } org ? ToUuid(info.Shown ?? org) : info.FolderId is { } f ? ToUuid(f) : myTop;
            if (info.Content != ContentOf(e) || info.Personal != PersonalOf(e) || e.IsInRecycleBin != info.Deleted
                || (!e.IsInRecycleBin && e.Group.Uuid != where))
                changed.Add(e.Uuid);
        }

        // The kind of each group: personal (null), or the group of an organization, or a collection (made here or not) in it.
        // Read on the archives themselves: only the very group made for an organization is one.
        static (Guid Org, bool IsOrg, XElement OrgGroup)? KindOf(XElement g, IDictionary<string, GroupInfo> groups)
        {
            foreach (var x in g.AncestorsAndSelf("Group"))
                if (IsOrgElement(x, groups) is { } org) return (org, x == g, x);
            return null;
        }
        static string PathOfGroup(XElement g, XElement top) =>
            string.Join("\u001f", g.AncestorsAndSelf("Group").TakeWhile(x => x != top).Reverse().Select(x => x.Element("Name")?.Value ?? ""));
        string Key((Guid Org, bool IsOrg, XElement OrgGroup)? kind, XElement g, XElement personalTop) => kind is { } k
            ? $"{k.Org}|{(k.IsOrg ? "org" : "collection")}|{(k.IsOrg ? "" : PathOfGroup(g, k.OrgGroup))}"
            : "personal||" + PathOfGroup(g, personalTop);

        var targetBin = target.RecycleBin?.Element;
        var targetById = new Dictionary<string, string>(StringComparer.Ordinal);   // uuid → key
        var targetByKey = new Dictionary<string, string>(StringComparer.Ordinal);  // key → uuid
        foreach (var g in targetTop.Descendants("Group"))
        {
            if (targetBin is not null && (g == targetBin || g.Ancestors("Group").Contains(targetBin))) continue;
            var key = Key(KindOf(g, targetGroups), g, targetTop);
            var uuid = g.Element("UUID")!.Value;
            targetById.TryAdd(uuid, key);
            targetByKey.TryAdd(key, uuid);
        }

        // The kinds in this archive, read on its own groups (the copy below has the same groups in the same order).
        var mineKeys = mine.File.Xml.Root!.Element("Root")!.Element("Group")!.Descendants("Group")
            .Select(g => (Uuid: g.Element("UUID")!.Value, Key: Key(KindOf(g, mineGroups), g, mine.Root.Element))).ToList();
        var meta = file.Xml.Root!.Element("Meta")!;
        var known = new HashSet<string>(StringComparer.Ordinal);
        var copies = top.Descendants("Group").ToList();
        for (var i = 0; i < copies.Count; i++)
        {
            var g = copies[i];
            var (uuid, key) = mineKeys[i];
            string? id;
            if (uuid == myBin) id = new VaultGroup(target, target.EnsureRecycleBin()).Uuid;
            else if (targetById.TryGetValue(uuid, out var there) && there.Split('|')[0..2].SequenceEqual(key.Split('|')[0..2])) id = uuid;
            else id = targetByKey.GetValueOrDefault(key);
            if (id is not null) known.Add(g.Element("UUID")!.Value = id);
            // No group of the same kind on the server: made again, with an id of its own (never one the server uses).
            else g.Element("UUID")!.Value = ToUuid(Guid.NewGuid());
            if (uuid == myBin && id is not null) VaultDatabase.SetChild(meta, "RecycleBinUUID", id);
        }
        top.Element("UUID")!.Value = targetTop.Element("UUID")!.Value;

        foreach (var e in top.Descendants("Entry").Where(e => e.Parent?.Name == "Group").ToList())
        {
            var uuid = e.Element("UUID")?.Value ?? "";
            if (!changed.Contains(uuid)) { e.Remove(); continue; }
            // Personal here, of an organization on the server now: sent as a new personal item, never into the organization.
            if (personal.Contains(uuid) && targetItems.TryGetValue(uuid, out var now) && now.OrgId is not null)
                e.Element("UUID")!.Value = ToUuid(Guid.NewGuid());
        }
        // Folders that exist on the server and hold nothing changed are left out (a folder deleted there stays deleted);
        // folders made here are kept, also empty.
        foreach (var g in top.Descendants("Group").Reverse().ToList())
            if (!g.Descendants("Entry").Any() && known.Contains(g.Element("UUID")!.Value)) g.Remove();
        return new VaultDatabase(file);
    }

    // ================================================================ saving

    public void Save(VaultDatabase db) => PushAsync(db).GetAwaiter().GetResult();

    private sealed class Problems
    {
        public readonly List<string> Messages = [];
        public readonly List<string> Conflicts = [];
        public bool Refused;
        public bool Network;
    }

    /// <summary>Sends what changed. Whatever the server refuses is reported; the rest is done anyway.</summary>
    public async Task PushAsync(VaultDatabase db)
    {
        await _gate.WaitAsync();
        try { await PushCoreAsync(db); }
        finally { _gate.Release(); }
    }

    private async Task PushCoreAsync(VaultDatabase db)
    {
        // Read again from the server meanwhile: the change was made on the copy shown before.
        if (db != Database) throw new ServerSaveException("The account was read again from the server: repeat the change.", refused: true);
        // Without the server: kept on the computer, sent when it is back (SyncAfterOfflineAsync).
        if (Account.IsOffline)
        {
            OfflinePending = true;
            KeepOfflineCopy();
            return;
        }
        var problems = new Problems();
        async Task Try(Func<Task> step)
        {
            try { await step(); }
            catch (ServerConflictException e) { problems.Refused = true; problems.Conflicts.Add(e.Title); problems.Messages.Add(e.Message); }
            catch (ServerRefusedException e) { problems.Refused = true; problems.Messages.Add(e.Message); }
            catch (HttpRequestException e) { problems.Network = true; problems.Messages.Add(e.Message); }
            catch (TaskCanceledException) { problems.Network = true; problems.Messages.Add("Timeout"); }
        }

        var bin = db.RecycleBin;
        var liveGroups = db.Groups().Where(g => !g.IsRoot && (bin is null || (!g.IsRecycleBin && !g.Element.Ancestors("Group").Contains(bin.Element)))).ToList();

        // 1. Folders and collections: new ones made, renamed ones renamed.
        foreach (var g in liveGroups)
        {
            var orgId = OrgOf(g, _groups);
            var known = _groups.GetValueOrDefault(g.Uuid);
            if (known?.Kind == GroupKind.Org)
            {
                if (g.Parent?.IsRoot != true || g.Name != Account.Orgs[known.OrgId].Name)
                {
                    problems.Refused = true;
                    problems.Messages.Add("The group of the organization cannot be renamed or moved.");
                }
                continue;
            }
            if (orgId is null)
            {
                var path = PathOf(g, db.Root);
                if (known is { Virtual: false, Kind: GroupKind.Folder } && NormalPath(known.Path) != NormalPath(path))
                    await Try(async () =>
                    {
                        await Account.Api.PutAsync($"api/folders/{known.Id}", new { name = BwCrypto.Encrypt(path, Account.UserKey) });
                        _groups[g.Uuid] = known with { Path = path };
                    });
                else if (known is null || (known.Virtual && g.Entries.Any()))
                    await Try(async () =>
                    {
                        var r = await Account.Api.PostAsync("api/folders", new { name = BwCrypto.Encrypt(path, Account.UserKey) });
                        _groups[g.Uuid] = new GroupInfo(GroupKind.Folder, Guid.Parse(r!["id"]!.ToString()), Guid.Empty, path, Virtual: false);
                    });
                else if (known.Virtual) _groups[g.Uuid] = known with { Path = path };
            }
            else
            {
                var org = Account.Orgs[orgId.Value];
                var path = PathOf(g, OrgGroupOf(g, _groups)!.Value.Group);
                if (known is { Virtual: false, Kind: GroupKind.Collection } && NormalPath(known.Path) != NormalPath(path))
                {
                    // The list of collections holds the name: renamed by someone who cannot write the list, an ordinary
                    // collection would turn reserved (waiting for a confirmation) for every member holding the reserved key.
                    // Not sent (see CanRenameGroup).
                    if (!CanRename(org))
                    {
                        problems.Refused = true;
                        problems.Messages.Add("Only an administrator holding the reserved key can rename this collection: its kind is tied to its name.");
                    }
                    else
                        await Try(async () =>
                        {
                            // The list first (the new name for a collection it names), the name after it: either way round a
                            // failure in between leaves the collection reserved, waiting for a confirmation, never ordinary.
                            if (org.CanDecideKinds && org.Manifest?.Collections.ContainsKey(known.Id) == true)
                                await Account.EditManifestAsync(org, entries =>
                                {
                                    if (!entries.TryGetValue(known.Id, out var e) || e.NameHash == OrgManifest.NameHash(path)) return false;
                                    entries[known.Id] = e with { NameHash = OrgManifest.NameHash(path) };
                                    return true;
                                });
                            await Account.Api.PutAsync($"api/organizations/{org.Id}/collections/{known.Id}", new { name = BwCrypto.Encrypt(path, org.Key!) });
                            _groups[g.Uuid] = known with { Path = path };
                            org.CollectionNames = new Dictionary<Guid, string>(org.CollectionNames) { [known.Id] = path };
                            org.Classify();
                            KindsChanged();
                        });
                }
                else if (known is null || (known.Virtual && g.Entries.Any()))
                    await Try(async () =>
                    {
                        // Ordinary, listed so right after it when this user writes the list (see ServerAdmin.PostCollectionAsync).
                        var id = await ServerAdmin.PostCollectionAsync(Account, org, path, reserved: false);
                        _groups[g.Uuid] = new GroupInfo(GroupKind.Collection, id, org.Id, path, Virtual: false, Manage: true);
                        KindsChanged();
                    });
                else if (known.Virtual) _groups[g.Uuid] = known with { Path = path };
            }
        }

        // 2. Items.
        var present = new HashSet<string>();
        foreach (var e in db.Entries(includeRecycleBin: true))
        {
            present.Add(e.Uuid);
            await Try(() => PushEntryAsync(e, problems));
        }
        foreach (var (uuid, info) in _items.ToList())
            if (!present.Contains(uuid))
                await Try(async () =>
                {
                    await Account.Api.DeleteAsync($"api/ciphers/{info.Id}");
                    _items.TryRemove(uuid, out _);
                });

        // 3. Folders and collections gone (deleted, or in the recycle bin).
        var live = liveGroups.Select(g => g.Uuid).ToHashSet();
        foreach (var (uuid, gi) in _groups.ToList())
        {
            if (live.Contains(uuid) || gi.Virtual || gi.Kind == GroupKind.Org) { if (!live.Contains(uuid) && gi.Virtual) _groups.TryRemove(uuid, out _); continue; }
            await Try(async () =>
            {
                if (gi.Kind == GroupKind.Folder) await Account.Api.DeleteAsync($"api/folders/{gi.Id}");
                else
                {
                    // Deleted on the server first, out of the list only after: refused there (it still holds items, for one),
                    // it stays listed with its kind. Left in the list when that fails: a name of a collection that is gone.
                    await Account.Api.DeleteAsync($"api/organizations/{gi.OrgId}/collections/{gi.Id}");
                    if (Account.Orgs.TryGetValue(gi.OrgId, out var o) && o.CanDecideKinds && o.Manifest?.Collections.ContainsKey(gi.Id) == true)
                        try { await Account.EditManifestAsync(o, entries => entries.Remove(gi.Id)); }
                        // Tried again at the next readings, while the collection stays gone (see UnlistDeletedAsync).
                        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException) { _toUnlist[gi.Id] = gi.OrgId; }
                }
                _groups.TryRemove(uuid, out _);
                KindsChanged();
            });
        }
        // An emptied folder in the recycle bin has done its job.
        if (bin is not null)
            foreach (var g in bin.Groups.ToList()) if (!g.AllEntries.Any()) g.Element.Remove();

        // 4. The data kept on this computer.
        var local = LocalDataOf(db);
        if (local != _localData)
        {
            _localData = local;
            LocalBlob = BwCrypto.Encrypt(local, Account.LocalKey());
            LocalBlobChanged?.Invoke(LocalBlob);
        }

        _revision = await SafeRevisionAsync();
        // What could not reach the server stays in the copy on the computer, also if the program is closed.
        // The copy is written again only when it matters: changes waiting, or just sent. A refusal is told to the person
        // and not tried again.
        var wasPending = OfflinePending;
        if (problems.Network) OfflinePending = true;
        else { OfflinePending = false; _syncedAt = DateTime.UtcNow; }
        if (OfflinePending || wasPending) KeepOfflineCopy();
        else ScheduleOfflineCopy();
        if (problems.Messages.Count > 0)
            throw new ServerSaveException(string.Join("\n", problems.Messages.Distinct()), problems.Refused && !problems.Network, problems.Conflicts);
    }

    private async Task<long> SafeRevisionAsync()
    {
        try { return await RevisionAsync(); }
        catch (HttpRequestException) { return _revision; }
    }

    private static string LocalDataOf(VaultDatabase db) => JsonSerializer.Serialize(db.CustomData.OrderBy(k => k.Key).ToDictionary());

    /// <summary>Where an entry should live on the server, from the group it is in.</summary>
    private (Guid? Org, Guid? Folder, List<Guid> Collections, Guid? Shown, string? Error) Target(VaultEntry e, ItemInfo? old)
    {
        var g = e.Group;
        if (e.IsInRecycleBin)
            return old is null ? (null, null, [], null, null) : (old.OrgId, old.FolderId, old.Collections, old.Shown, null);
        if (OrgOf(g, _groups) is { } org)
        {
            if (!_groups.TryGetValue(g.Uuid, out var gi) || gi.Kind != GroupKind.Collection || gi.Virtual)
                return (org, null, [], null, $"\"{e.Title}\": an item of the organization must be in one of its collections.");
            // Moved from the collection it was shown in to this one; its other collections stay.
            var cols = old?.OrgId == org
                ? old.Collections.Where(c => c != old.Shown).Append(gi.Id).Distinct().ToList()
                : [gi.Id];
            return (org, null, cols, gi.Id, null);
        }
        Guid? folder = g.IsRoot ? null : _groups.TryGetValue(g.Uuid, out var f) && f.Kind == GroupKind.Folder && !f.Virtual ? f.Id : null;
        return (null, folder, [], null, null);
    }

    private bool ReservedAll(List<Guid> cols) =>
        cols.Count > 0 && cols.All(IsReservedCollection);

    /// <summary>
    /// Whether an item already in the organization goes in reserved collections (<paramref name="cols"/>). One sealed with
    /// the organization key does not move to the reserved key only because the list of collections does not name its
    /// collections (see OrgInfo.KindUnconfirmed): the members without the reserved key keep reading it until an administrator confirms
    /// what those collections are. Only new items get the reserved key there.
    /// </summary>
    private bool ReservedFor(ItemInfo old, List<Guid> cols)
    {
        if (!ReservedAll(cols)) return false;
        if (old.OrgId is not { } org || !Account.Orgs.TryGetValue(org, out var oi) || oi.ReservedKey is not { } rk) return true;
        if (SameKey(old.OwnerKey, rk) || _sealedReserved.ContainsKey(old.Id)) return true;
        return cols.Any(c => !IsUnconfirmed(c));
    }

    private bool IsUnconfirmed(Guid c) => Kinds().Unconfirmed.Contains(c);

    /// <summary>
    /// Reserved as this computer sees it (see OrgInfo.ReservedAsSeen). With the reserved key, a collection that is not in the
    /// reading (an item lists it, the server does not show it) is reserved too, unless the list names it ordinary: only what
    /// the list makes ordinary is.
    /// </summary>
    private bool IsReservedCollection(Guid c)
    {
        var k = Kinds();
        if (k.Reserved.Contains(c)) return true;
        if (k.Shown.Contains(c)) return false;
        return Account.Orgs.Values.Any(o => o.ReservedKey is not null && o.Manifest?.Collections.TryGetValue(c, out var e) != true)
               || Account.Orgs.Values.Any(o => o.Manifest?.IsListedReserved(c) == true);
    }

    /// <summary>The collections reserved, shown and waiting for a confirmation, as <see cref="IsReservedCollection"/> and <see cref="IsUnconfirmed"/> say.</summary>
    private sealed record KindIndex(HashSet<Guid> Reserved, HashSet<Guid> Shown, HashSet<Guid> Unconfirmed);
    private KindIndex? _kindIndex;

    /// <summary>
    /// Made once for each reading (the groups), not for each item and collection asked; made again after a change of the
    /// collections here, and whenever a reading or a check of the keys replaces the organizations (<see cref="KindsChanged"/>).
    /// </summary>
    private KindIndex Kinds()
    {
        if (_kindIndex is { } k) return k;
        var collections = _groups.Values.Where(g => g is { Kind: GroupKind.Collection, Virtual: false }).ToList();
        return _kindIndex = new KindIndex(collections.Where(g => g.Reserved).Select(g => g.Id).ToHashSet(), collections.Select(g => g.Id).ToHashSet(),
            collections.Where(g => g.Unconfirmed).Select(g => g.Id).ToHashSet());
    }

    /// <summary>The groups changed: <see cref="Kinds"/> is made again when next asked.</summary>
    private void KindsChanged() => _kindIndex = null;

    /// <summary>
    /// The key an item of the organization keeps when sealed again. An item sealed with the reserved key never moves to the
    /// organization key because of what the server says (a collection told ordinary, the item added to an ordinary one):
    /// only when this user took it out of a reserved collection (<paramref name="leftReserved"/>) or made its collection
    /// ordinary (<see cref="SetCollectionReservedAsync"/>). That holds for any item seen sealed with the reserved key in this
    /// session, also when the copy read now opens with the organization key (a copy made by someone who holds it).
    /// </summary>
    private SymmetricKey KeepReserved(Guid org, ItemInfo info, SymmetricKey want, bool leftReserved) =>
        Account.Orgs[org].ReservedKey is { } rk && (SameKey(info.OwnerKey, rk) || _sealedReserved.ContainsKey(info.Id)) && !SameKey(want, rk) && !leftReserved
            ? rk : want;

    /// <summary>Old passwords kept on the server for each item, as the Bitwarden apps do.</summary>
    private const int MaxOldPasswords = 5;

    /// <summary>The versions an edit keeps are the ones the server keeps (trimmed by the edit, on the interface thread).</summary>
    public int? OldPasswordsKept => MaxOldPasswords;

    private async Task PushEntryAsync(VaultEntry e, Problems problems)
    {
        var old = _items.GetValueOrDefault(e.Uuid);
        var (org, folder, cols, shown, error) = Target(e, old);
        if (error is not null) throw new ServerRefusedException(error, System.Net.HttpStatusCode.BadRequest);
        var content = ContentOf(e);
        var personal = PersonalOf(e);
        var inBin = e.IsInRecycleBin;

        if (old is null)
        {
            if (inBin) return; // made and thrown away before it ever reached the server
            var key = org is { } o ? KeyFor(o, ReservedAll(cols)) : Account.UserKey;
            // Every item made here has a key of its own (see NewItemKey): its values are sealed with it, it with the owner key.
            var itemKey = NewItemKey();
            var body = BuildContent(e, null, itemKey);
            body["organizationId"] = org?.ToString();
            body["folderId"] = folder?.ToString();
            body["favorite"] = e.IsFavorite;
            body["key"] = Wrap(itemKey, key);
            var r = org is null
                ? await Account.Api.PostAsync("api/ciphers", body)
                : await Account.Api.PostAsync("api/ciphers/create", new { cipher = body, collectionIds = cols });
            var info = Open(r!) ?? throw new ServerRefusedException("The server answered with an item that cannot be opened.", System.Net.HttpStatusCode.BadRequest);
            if (info.OrgId != org || !SameKey(info.OwnerKey, key) || !SameKey(info.ItemKey, itemKey))
                throw new ServerRefusedException("The server answered with an item that is not the one sent.", System.Net.HttpStatusCode.BadRequest);
            info.Partial = false;
            info.Content = content;
            info.Personal = personal;
            info.Shown = shown;
            _items[e.Uuid] = info;
            return;
        }

        var id = old.Id;
        if (inBin && !old.Deleted)
        {
            await Account.Api.PutAsync($"api/ciphers/{id}/delete", null);
            old.Deleted = true;
            old.Revision = DateTime.MinValue; // changed on the server: read again before the next update
            return;
        }
        if (!inBin && old.Deleted)
        {
            var restored = await Account.Api.PutAsync($"api/ciphers/{id}/restore", null);
            old.Deleted = false;
            // The restore changes the item's date on the server: an update in the same save must know the new one.
            old.Revision = DateTime.TryParse(restored?["revisionDate"]?.ToString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var rr)
                ? rr : DateTime.MinValue;
        }
        if (inBin) return;

        if (old.OrgId is not null && org is null)
            throw new ServerRefusedException($"\"{e.Title}\" belongs to the organization: it cannot become personal again. Copy it instead.", System.Net.HttpStatusCode.BadRequest);

        var contentChanged = content != old.Content;
        if (contentChanged && old.Partial)
            throw new ServerRefusedException($"\"{e.Title}\" must be opened before it is changed.", System.Net.HttpStatusCode.BadRequest);
        if (contentChanged && !Known(old.Type))
            throw new ServerRefusedException($"\"{e.Title}\" is a kind of item Passwordkept does not know yet: change it in a Bitwarden app.", System.Net.HttpStatusCode.BadRequest);

        // Personal into the organization: its item key wrapped with the organization key (or the reserved key). One without an
        // item key gets one first, still sealed with the user key (see AddItemKeyAsync): never its values as they are.
        if (old.OrgId is null && org is { } target)
        {
            var key = KeyFor(target, ReservedAll(cols));
            old = await LeavingAsync(e, old, requireShown: true);
            var itemKey = old.ItemKey!;
            var body = BuildContent(e, old, itemKey);
            var sent = PlainOf(body, itemKey);
            body["organizationId"] = target.ToString();
            body["key"] = Wrap(itemKey, key);
            body["favorite"] = e.IsFavorite;
            var r = await Account.Api.PutAsync($"api/ciphers/{id}/share", new { cipher = body, collectionIds = cols });
            Refresh(e, r!, content, personal, id, target, key, itemKey, sent);
            Left(id);
            _items[e.Uuid].Shown = shown;
            return;
        }

        if (org is { } orgId)
        {
            var reserved = ReservedFor(old, cols);
            var moved = !cols.ToHashSet().SetEquals(old.Collections);
            var wantKey = KeepReserved(orgId, old, KeyFor(orgId, reserved), old.Collections.Any(c => !cols.Contains(c) && IsReservedCollection(c)));
            reserved = ReferenceEquals(wantKey, Account.Orgs[orgId].ReservedKey);
            // Sealed with the wrong key for where it goes (in or out of a reserved collection, or put there by a Bitwarden app).
            var rekey = !ReferenceEquals(old.OwnerKey, wantKey) && old.Edit && Known(old.Type);
            if (rekey && old.Partial)
            {
                // Its secrets first, or the new seal would hold empty values.
                await EnsureFullCoreAsync(e);
                old = _items[e.Uuid];
                content = ContentOf(e);
                contentChanged = false;
            }
            if (contentChanged || rekey)
            {
                if (!old.Edit) throw new ServerRefusedException($"\"{e.Title}\" is read-only for you.", System.Net.HttpStatusCode.Forbidden);
                // The content before the move: the move changes the item's date on the server, and an update with the
                // date known before it would be refused as a change made by someone else.
                await UpdateAsync(e, old, wantKey, content, personal, folder: null);
                old = _items[e.Uuid];
            }
            if (moved)
            {
                var moved2 = await Account.Api.PutAsync($"api/ciphers/{id}/collections", new { collectionIds = cols });
                old.Collections = cols;
                old.Shown = shown;
                old.Reserved = reserved;
                // The move changes the item's date on the server: the next update must know the new one.
                old.Revision = DateTime.TryParse(moved2?["revisionDate"]?.ToString(), null, System.Globalization.DateTimeStyles.AdjustToUniversal, out var rd)
                    ? rd : DateTime.MinValue;
            }
            if (contentChanged || rekey) return;
        }
        else if (contentChanged)
        {
            await UpdateAsync(e, old, Account.UserKey, content, personal, folder);
            return;
        }
        if (personal != old.Personal || (org is null && folder != old.FolderId))
        {
            await Account.Api.PutAsync($"api/ciphers/{id}/partial", new { folderId = folder?.ToString(), favorite = e.IsFavorite });
            old.Personal = personal;
            old.Favorite = e.IsFavorite;
            old.FolderId = folder;
        }
    }

    /// <summary>How many personal items go into the organization in one request.</summary>
    public const int ShareBatch = 100;

    /// <summary>
    /// Moves many items into <paramref name="target"/> (a folder, the personal root, or a collection): personal items
    /// going into the organization are sealed again with its key (the post-quantum reserved key for a reserved
    /// collection) and sent together; the others one by one. Whatever cannot be moved stays where it was, with the reason.
    /// </summary>
    public async Task<MoveOutcome> MoveAsync(IReadOnlyList<VaultEntry> entries, VaultGroup target, IProgress<(int Done, int Total)>? progress = null)
    {
        await _gate.WaitAsync();
        try { return await MoveCoreAsync(entries, target, progress); }
        finally { _gate.Release(); }
    }

    private async Task<MoveOutcome> MoveCoreAsync(IReadOnlyList<VaultEntry> entries, VaultGroup target, IProgress<(int Done, int Total)>? progress)
    {
        var moved = new List<VaultEntry>();
        var notMoved = new List<MoveRefusal>();
        var total = entries.Count;
        void Step() => progress?.Report((moved.Count + notMoved.Count, total));
        if (IsOrganizationGroup(target) || !CanAddTo(target))
        {
            notMoved.AddRange(entries.Select(e => new MoveRefusal(e, MoveSkip.NotAllowed, null)));
            return new MoveOutcome(moved, notMoved);
        }
        var targetOrg = OrgOf(target, _groups);
        var todo = new List<(VaultEntry Entry, VaultGroup From)>();
        foreach (var e in entries)
        {
            var i = _items.GetValueOrDefault(e.Uuid);
            if (e.Group.Uuid == target.Uuid) notMoved.Add(new MoveRefusal(e, MoveSkip.AlreadyThere, null));
            else if (e.IsInRecycleBin) notMoved.Add(new MoveRefusal(e, MoveSkip.NotAllowed, null));
            else if (i?.OrgId is { } org && targetOrg != org) notMoved.Add(new MoveRefusal(e, MoveSkip.StaysInOrganization, null));
            else if (i is { OrgId: not null, Edit: false }) notMoved.Add(new MoveRefusal(e, MoveSkip.ReadOnly, null));
            else { todo.Add((e, e.Group)); continue; }
            Step();
        }

        // Personal items into a collection: together, in batches. A batch the server refuses goes one by one below.
        var single = new List<(VaultEntry Entry, VaultGroup From)>();
        if (targetOrg is { } toOrg && _groups.TryGetValue(target.Uuid, out var gi) && gi.Kind == GroupKind.Collection && !gi.Virtual)
        {
            var shares = todo.Where(t => _items.TryGetValue(t.Entry.Uuid, out var i) && i.OrgId is null && Known(i.Type)).ToList();
            single.AddRange(todo.Except(shares));
            foreach (var chunk in shares.Chunk(ShareBatch))
            {
                // An item without a key of its own gets one first, still sealed with the user key (see LeavingAsync), batch by
                // batch: one that cannot (refused, not shown, changed since shown) goes the single way, where the reason is said.
                var batch = new List<(VaultEntry Entry, VaultGroup From)>();
                foreach (var t in chunk)
                {
                    try
                    {
                        await LeavingAsync(t.Entry, _items[t.Entry.Uuid], requireShown: true);
                        batch.Add(t);
                    }
                    catch (Exception ex) when (ex is ServerRefusedException or HttpRequestException or TaskCanceledException) { single.Add(t); }
                }
                if (batch.Count == 0) continue;
                try
                {
                    var key = KeyFor(toOrg, gi.Reserved);
                    var bodies = new JsonArray();
                    var sentPlain = new Dictionary<string, JsonObject>();
                    foreach (var (e, _) in batch)
                    {
                        var old = _items[e.Uuid];
                        e.MoveTo(target);
                        var itemKey = old.ItemKey!;
                        var body = BuildContent(e, old, itemKey);
                        sentPlain[e.Uuid] = PlainOf(body, itemKey);
                        body["id"] = old.Id.ToString();
                        body["organizationId"] = toOrg.ToString();
                        body["key"] = Wrap(itemKey, key);
                        body["favorite"] = e.IsFavorite;
                        bodies.Add(body);
                    }
                    var r = await Account.Api.PutAsync("api/ciphers/share", new { ciphers = bodies, collectionIds = new[] { gi.Id } });
                    // An answer listing an item twice gives no answer for it: that item goes the single way.
                    var answers = (r?["data"]?.AsArray() ?? []).OfType<JsonObject>().Where(o => o["id"] is not null)
                        .GroupBy(o => o["id"]!.ToString(), StringComparer.OrdinalIgnoreCase).Where(g => g.Count() == 1)
                        .ToDictionary(g => g.Key, g => g.Single(), StringComparer.OrdinalIgnoreCase);
                    foreach (var (e, from) in batch)
                    {
                        if (!answers.TryGetValue(_items[e.Uuid].Id.ToString(), out var answer)) { single.Add((e, from)); continue; }
                        // One answer that does not check out moves only that item to the single way, never the whole batch again.
                        var itemKey = _items[e.Uuid].ItemKey!;
                        try { Refresh(e, answer, ContentOf(e), PersonalOf(e), _items[e.Uuid].Id, toOrg, key, itemKey, sentPlain[e.Uuid]); }
                        catch (ServerRefusedException) { single.Add((e, from)); continue; }
                        Left(_items[e.Uuid].Id);
                        _items[e.Uuid].Shown = gi.Id;
                        moved.Add(e);
                        Step();
                    }
                }
                catch (Exception ex) when (ex is ServerRefusedException or HttpRequestException or TaskCanceledException)
                {
                    single.AddRange(batch.Where(b => !moved.Contains(b.Item1) && !single.Contains(b)));
                }
            }
        }
        else single.AddRange(todo);

        // The rest one by one, as a single move: a refusal puts the item back where it was.
        foreach (var (e, from) in single)
        {
            if (e.Group.Uuid != target.Uuid) e.MoveTo(target);
            try
            {
                await PushEntryAsync(e, new Problems());
                moved.Add(e);
            }
            catch (Exception ex) when (ex is ServerRefusedException or HttpRequestException or TaskCanceledException or InvalidOperationException)
            {
                e.MoveTo(from);
                notMoved.Add(new MoveRefusal(e, ex is HttpRequestException or TaskCanceledException ? MoveSkip.Offline : MoveSkip.Refused, ex.Message));
            }
            Step();
        }
        _revision = await SafeRevisionAsync();
        return new MoveOutcome(moved, notMoved);
    }

    /// <remarks>
    /// <paramref name="decided"/>: sealed again for a decision on a collection (see RekeyCoreAsync), which recorded what each
    /// item held: an item leaving its key need not have been shown by a question just before (see LeavingAsync).
    /// </remarks>
    private async Task UpdateAsync(VaultEntry e, ItemInfo old, SymmetricKey ownerKey, string content, string personal, Guid? folder, bool decided = false)
    {
        if (old.Revision == DateTime.MinValue)
        {
            // Moved a moment ago: its date on the server is read first.
            var now = Open(await Account.Api.GetAsync($"api/pk/ciphers/{old.Id}") ?? []);
            if (now is not null) old.Revision = now.Revision;
        }
        // Every item written here has a key of its own (see NewItemKey). With the same owner key it keeps it (one without gets
        // one now). With another one:
        // - an item without a key of its own first gets one within the key it has now (see LeavingAsync), so that what crosses
        //   is one item key wrapped again, never values sealed with a key every item of that key shares;
        // - out of the reserved key (into the organization key) the item key is only wrapped again: whoever held it held the
        //   reserved key, and the organization key now;
        // - into the reserved key it gets a new item key: the old one is known to whoever held the organization key (wrapped
        //   with it on the server, in the Bitwarden apps), and what is written from now on must not open with it.
        SymmetricKey itemKey;
        JsonObject? sent = null;
        var intoReserved = old.OrgId is { } inOrg && Account.Orgs.TryGetValue(inOrg, out var oi) && SameKey(oi.ReservedKey, ownerKey);
        var leaving = !SameKey(old.OwnerKey, ownerKey) && !intoReserved;
        if (!SameKey(old.OwnerKey, ownerKey) && intoReserved) itemKey = NewItemKey();
        // A key another item holds too (see SuspectReason.SharedKey): a new one, so the two are apart from now on.
        else if (!leaving) itemKey = old.ItemKey is { } own && SuspectOf(old) != SuspectReason.SharedKey ? own : NewItemKey();
        else
        {
            old = await LeavingAsync(e, old, requireShown: !decided);
            itemKey = old.ItemKey!;
        }
        var body = BuildContent(e, old, itemKey);
        // What leaves a key is checked on the answer: the server keeps exactly what was sealed (see Refresh).
        if (leaving) sent = PlainOf(body, itemKey);
        body["organizationId"] = old.OrgId?.ToString();
        body["folderId"] = folder?.ToString();
        body["favorite"] = e.IsFavorite;
        body["key"] = Wrap(itemKey, ownerKey);
        body["lastKnownRevisionDate"] = old.Revision.ToString("O");
        JsonObject? r;
        try { r = await Account.Api.PutAsync($"api/ciphers/{old.Id}", body); }
        catch (ServerRefusedException ex) when (ex.Message.Contains("changed by someone else", StringComparison.Ordinal))
        {
            throw new ServerConflictException(e.Title);
        }
        Refresh(e, r!, content, personal, old.Id, old.OrgId, ownerKey, itemKey, sent);
        // An item without a key of its own changed here got one with the change: remembered as given here.
        KeyGiven(old, _items[e.Uuid]);
        if (sent is not null) Left(old.Id);
        // Out of the reserved key by this user's choice: from now on it is an ordinary item.
        if (old.OrgId is { } org && !SameKey(ownerKey, Account.Orgs[org].ReservedKey)) _sealedReserved.TryRemove(old.Id, out _);
    }

    /// <summary>
    /// The item as the server keeps it after a change: it must be the same item, in the same place, sealed with the key it
    /// was sent with. Otherwise it is not taken (the next change would go to another item, or with another key).
    /// </summary>
    /// <remarks>
    /// With <paramref name="itemKey"/>, the item key must be the one sent; with <paramref name="sent"/> (an item that left its
    /// key), what it holds must be exactly what was sealed (see <see cref="Canonical"/>).
    /// </remarks>
    private void Refresh(VaultEntry e, JsonObject answer, string content, string personal, Guid id, Guid? org, SymmetricKey key,
        SymmetricKey? itemKey = null, JsonObject? sent = null)
    {
        var info = Open(answer) ?? throw new ServerRefusedException("The server answered with an item that cannot be opened.", System.Net.HttpStatusCode.BadRequest);
        if (info.Id != id || info.OrgId != org || !SameKey(info.OwnerKey, key) || (itemKey is not null && !SameKey(info.ItemKey, itemKey))
            || (sent is not null && Canonical(info.Plain) != Canonical(sent)))
            throw new ServerRefusedException("The server answered with an item that is not the one sent.", System.Net.HttpStatusCode.BadRequest);
        info.Partial = false;
        info.Content = content;
        info.Personal = personal;
        if (_items.TryGetValue(e.Uuid, out var before))
        {
            info.Shown = before.Shown;
            info.FieldNames = before.FieldNames;
        }
        _items[e.Uuid] = info;
    }

    private SymmetricKey KeyFor(Guid org, bool reserved)
    {
        var o = Account.Orgs[org];
        if (!reserved) return o.Key!;
        return o.ReservedKey ?? throw new ServerRefusedException(
            "You have no post-quantum key for the reserved collections yet: an administrator must confirm you from Passwordkept.", System.Net.HttpStatusCode.Forbidden);
    }

    // ================================================================ item keys

    /// <summary>
    /// The key of one item, as Bitwarden makes it (64 random bytes, "key" of the item, sealed with the owner key: the user key,
    /// the organization key or the reserved key). Every value of the item is sealed with it, so a value of one item never opens
    /// as a value of another: a server that moves the sealed password of item B into item A gives an item that does not open.
    /// Without it every item of one owner key seals its values with that same key, and such a move cannot be seen.
    /// </summary>
    /// <remarks>
    /// What remains: an item without a key of its own (written by a Passwordkept before 0.3.53, or by an app that does not keep
    /// item keys) is taken as the server gives it, and the server can put into it values of any other item sealed with the same
    /// owner key, keeping it consistent from the first reading on (and it may get a key of its own afterwards, here or on
    /// another computer). What protects is the check before any item leaves its key (see <see cref="PrepareLeavingAsync"/> and
    /// <see cref="SameSecrets"/>): every secret it holds is compared, in clear, with the secrets of every other item under the
    /// same owner key read whole here, and one found in another item that stays is said by name and must be confirmed. What
    /// this cannot see: a value copied from an item of the reserved key not opened on this computer (reserved items come
    /// without their secrets, and opening each one is counted and logged), and a value the person never had anywhere else.
    /// </remarks>
    private static SymmetricKey NewItemKey() => SymmetricKey.New();

    private static string Wrap(SymmetricKey itemKey, SymmetricKey ownerKey) => BwCrypto.Encrypt(itemKey.Bytes, ownerKey);

    /// <summary>The values of an item about to be sent, in clear (to check the server's answer against, see Refresh).</summary>
    private static JsonObject PlainOf(JsonObject sealedBody, SymmetricKey itemKey) => (JsonObject)Unseal(Content(sealedBody), itemKey, "", [])!;

    /// <summary>
    /// What identifies the whole content of an item shown to the person as leaving its key (see <see cref="PrepareLeavingAsync"/>),
    /// whatever key it is sealed with: it leaves only while it still holds that. Kept in memory only.
    /// </summary>
    private static string LeaveHash(ItemInfo i) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{i.Type}|{i.Reprompt}|{Canonical(i.Plain)}")));

    /// <summary>What identifies an item key (to tell two items with the same one, see Build): never kept.</summary>
    private static string KeyHash(SymmetricKey k) => Convert.ToHexStringLower(SHA256.HashData(k.Bytes));

    /// <summary>The items shown to the person as leaving their key (see <see cref="PrepareLeavingAsync"/>): id → <see cref="LeaveHash"/>.</summary>
    private readonly ConcurrentDictionary<Guid, string> _shownLeaving = [];

    /// <summary>
    /// The question on items leaving their key was not confirmed (or the move did not happen): what was shown is forgotten, a
    /// later move asks again.
    /// </summary>
    public void ForgetShownLeaving(IEnumerable<Guid> ids)
    {
        foreach (var id in ids) _shownLeaving.TryRemove(id, out _);
    }

    /// <summary>
    /// Whether what <paramref name="i"/> holds could not be checked: it has no key of its own, or it got one here when it had
    /// none (see ItemKeyRecord.WasKeyless). The person sees everything it holds before it leaves its key.
    /// </summary>
    private bool Unchecked(ItemInfo i) => i.ItemKey is null || ConvertedHere(i.Id) is not null;

    /// <summary>
    /// Whether the person must be asked before <paramref name="i"/> leaves its key: what it holds could not be checked (see
    /// <see cref="Unchecked"/>), it looks odd (see <see cref="SuspectOf"/>), or one of its secrets is in another item under the same owner key (see
    /// <see cref="SameSecrets"/>), whatever its key and whatever this computer remembers.
    /// </summary>
    private bool MustBeShown(ItemInfo i, SecretIndex? index = null) =>
        Unchecked(i) || SuspectOf(i) is not null || (!i.Partial && SameSecrets(i, NoneTogether, index).Count > 0);

    /// <summary>Every secret value of the items read whole (see <see cref="Secrets"/>) → the items holding it: made once per question.</summary>
    private sealed class SecretIndex(Dictionary<string, List<ItemInfo>> byValue)
    {
        public IReadOnlyList<ItemInfo> Holding(string value) => byValue.TryGetValue(value, out var l) ? l : [];
    }

    private SecretIndex NewSecretIndex()
    {
        var byValue = new Dictionary<string, List<ItemInfo>>(StringComparer.Ordinal);
        foreach (var i in _items.Values)
        {
            if (i.Partial || i.OwnerKey is null) continue;
            foreach (var v in Secrets(i.Plain).Select(x => x.Value).Distinct(StringComparer.Ordinal))
            {
                if (!byValue.TryGetValue(v, out var l)) byValue[v] = l = [];
                l.Add(i);
            }
        }
        return new SecretIndex(byValue);
    }

    /// <summary>
    /// The secrets of <paramref name="i"/> (see <see cref="Secrets"/>) that another item under the same owner key holds too
    /// (any of its secrets, notes included), read whole here, deleted or not, other than <paramref name="together"/> (the
    /// items going to the same place with it): what would leave the key with it while the other stays.
    /// </summary>
    private static readonly HashSet<Guid> NoneTogether = [];

    private List<SameSecret> SameSecrets(ItemInfo i, IReadOnlySet<Guid> together, SecretIndex? index = null)
    {
        var mine = Secrets(i.Plain).ToList();
        if (i.Partial || i.OwnerKey is null || mine.Count == 0) return [];
        index ??= NewSecretIndex();
        var reserved = i.OrgId is not null;
        var found = new List<SameSecret>();
        foreach (var (what, value) in mine)
            foreach (var other in index.Holding(value))
            {
                if (other.Id == i.Id || together.Contains(other.Id) || !SameKey(other.OwnerKey, i.OwnerKey)) continue;
                var title = Str(other.Plain["name"]);
                if (!found.Any(f => f.What == what && f.Other == title)) found.Add(new SameSecret(what, title, reserved));
            }
        return found;
    }

    /// <summary>
    /// An item about to leave its key (out of the reserved key, or personal into the organization): one that must be shown
    /// first (see <see cref="MustBeShown"/>) leaves only when it was (see <see cref="PrepareLeavingAsync"/>, unless
    /// <paramref name="requireShown"/> is false: a decision on a collection, which checked it when taken, see
    /// BeforeOrdinaryAsync) and only while it still holds what was shown; one without an item key gets it first within the key
    /// it has now (see <see cref="AddItemKeyAsync"/>). The item as it is then.
    /// </summary>
    private async Task<ItemInfo> LeavingAsync(VaultEntry e, ItemInfo old, bool requireShown)
    {
        if (old.Partial) throw new ServerRefusedException($"\"{e.Title}\" must be opened before it is changed.", System.Net.HttpStatusCode.BadRequest);
        if (MustBeShown(old))
        {
            if (_shownLeaving.TryGetValue(old.Id, out var shown))
            {
                if (shown != LeaveHash(old))
                    throw new ServerRefusedException($"\"{e.Title}\" is not what was shown any more: look at it again.", System.Net.HttpStatusCode.Conflict);
            }
            else if (requireShown)
                throw new ServerRefusedException($"\"{e.Title}\" leaves only after what it holds was shown: move it again.", System.Net.HttpStatusCode.Conflict);
        }
        // An item with a key of its own given elsewhere and no secret in another item: what was shown of it before does not
        // matter (a snapshot of an earlier question would only stop it).
        else _shownLeaving.TryRemove(old.Id, out _);
        // A key another item holds too gets a new one first: what leaves never opens with the key of an item that stays.
        return old.ItemKey is not null && SuspectOf(old) != SuspectReason.SharedKey ? old : (await AddItemKeyAsync(e.Uuid, old, e.Title)).Info;
    }

    /// <summary>An item that left its key for one more people hold, after being shown: nothing of its past to show any more.</summary>
    private void Left(Guid id)
    {
        _shownLeaving.TryRemove(id, out _);
        NoteLeft(id);
    }

    /// <summary>
    /// Gives an item without a key of its own one, within the key it has now: exactly what the server gave (every value as read,
    /// sealed again with the new item key), its item key sealed with the same owner key. Through the update of the item, never
    /// a fetch: nothing is counted or logged as opened. The server must give back exactly that. Remembered on this computer as
    /// given here (see <see cref="KeyGiven"/>) once the server confirmed it, unless <paramref name="remember"/> is false (the
    /// first conversion, see <see cref="ConvertKeylessAsync"/>). The item as it is then, and the server's answer.
    /// </summary>
    private async Task<(ItemInfo Info, JsonObject Answer)> AddItemKeyAsync(string uuid, ItemInfo old, string title, bool remember = true)
    {
        if (old.Partial || old.OwnerKey is not { } owner) throw new ServerRefusedException($"\"{title}\" must be opened before it is changed.", System.Net.HttpStatusCode.BadRequest);
        if (old.Revision == DateTime.MinValue && Open(await Account.Api.GetAsync($"api/pk/ciphers/{old.Id}") ?? []) is { } now) old.Revision = now.Revision;
        var itemKey = NewItemKey();
        var body = (JsonObject)Seal(old.Plain, itemKey, "", old.SealedPaths)!;
        body["type"] = old.Type;
        body["reprompt"] = old.Reprompt;
        body["organizationId"] = old.OrgId?.ToString();
        body["folderId"] = old.FolderId?.ToString();
        body["favorite"] = old.Favorite;
        body["key"] = Wrap(itemKey, owner);
        body["lastKnownRevisionDate"] = old.Revision.ToString("O");
        JsonObject? r;
        try { r = await Account.Api.PutAsync($"api/ciphers/{old.Id}", body); }
        catch (ServerRefusedException ex) when (ex.Message.Contains("changed by someone else", StringComparison.Ordinal)) { throw new ServerConflictException(title); }
        var info = Open(r ?? []);
        if (info is null || info.Id != old.Id || info.OrgId != old.OrgId || !SameKey(info.OwnerKey, owner) || !SameKey(info.ItemKey, itemKey)
            || Canonical(info.Plain) != Canonical(old.Plain))
            throw new ServerRefusedException("The server answered with an item that is not the one sent.", System.Net.HttpStatusCode.BadRequest);
        info.Partial = false;
        info.Content = old.Content;
        info.Personal = old.Personal;
        info.Shown = old.Shown;
        info.FieldNames = old.FieldNames;
        _items[uuid] = info;
        if (remember) KeyGiven(old, info);
        return (info, r!);
    }

    /// <summary>
    /// The one place where an item without a key of its own that got one here is remembered (see ItemKeyRecord.WasKeyless),
    /// whatever gave it (the conversion after a reading once the first one is done, before it leaves, a change of it): only
    /// once the server confirmed the write, with what it holds now.
    /// </summary>
    private void KeyGiven(ItemInfo before, ItemInfo after)
    {
        if (before.ItemKey is not null || after.ItemKey is null) return;
        NoteConverted(after.Id, ContentHere(after));
        SaveRecord();
    }

    /// <summary>After a reading (<see cref="LoadAsync"/>), <see cref="ConvertKeylessAsync"/> in the background (the program sets it).</summary>
    public bool ConvertAfterReading { get; set; }
    private int _converting, _convertAgain;

    /// <summary>
    /// While the conversion after a reading runs: how many items got their key so far and how many it has to do (see
    /// <see cref="ConvertKeylessAsync"/>), the two equal when it ends. The program shows a short notice only when it takes long.
    /// </summary>
    public event Action<int, int>? Converting;

    /// <summary>The items given their key between two checks of the server's date (see <see cref="ConvertKeylessAsync"/>).</summary>
    public const int ConvertBatch = 25;

    /// <summary>The readings made in this session (see Build).</summary>
    private long _readings;

    /// <summary>After each reading: what was shown and no longer holds is forgotten, the record written.</summary>
    private void AfterReading()
    {
        Interlocked.Increment(ref _readings);
        var byId = ById();
        foreach (var (id, hash) in _shownLeaving.ToList())
            if (!byId.TryGetValue(id, out var x) || x.Info.Partial || LeaveHash(x.Info) != hash) _shownLeaving.TryRemove(id, out _);
        SaveRecord();
    }

    /// <summary>
    /// Whether the decisions on the kinds made here for <paramref name="org"/> are known (see KindDecision): read with the
    /// keys remembered on this computer, and the chain of lists read. Otherwise its items wait for a reading where they are.
    /// </summary>
    private bool DecisionsKnown(OrgInfo org) => !org.ManifestChainUnknown && (org.ReservedKey is null || Account.KindDecisions(org.Id) is not null);

    /// <summary>
    /// The items the conversion gives a key of their own now: without one, that this user may change, read whole (a reserved
    /// one only once opened here: never fetched for this), of a kind Passwordkept knows, with its date known, not recorded by
    /// a decision on the kinds (its fingerprint must stay the one recorded) nor shown as leaving its key. Each keeps the key
    /// it has (user, organization or reserved key): nothing changes hands. What it holds is not checked here: that is done
    /// before it ever leaves its key, whatever its key (see <see cref="SameSecrets"/>).
    /// </summary>
    private List<(string Uuid, ItemInfo Info)> ToConvert()
    {
        var decided = Account.Orgs.Keys.SelectMany(o => Account.KindDecisions(o) ?? []).SelectMany(d => d.Items).ToHashSet();
        var list = new List<(string, ItemInfo)>();
        foreach (var (uuid, info) in _items)
        {
            if (info is not { ItemKey: null, Partial: false, Edit: true } || info.OwnerKey is null || !Known(info.Type) || info.Revision == DateTime.MinValue
                || decided.Contains(info.Id) || _shownPrints.ContainsKey(info.Id) || _shownLeaving.ContainsKey(info.Id)) continue;
            if (info.OrgId is { } o && (!Account.Orgs.TryGetValue(o, out var org) || !DecisionsKnown(org))) continue;
            list.Add((uuid, info));
        }
        return list;
    }

    /// <summary>
    /// Gives every item without a key of its own that <see cref="ToConvert"/> lists one, within the key it has (user,
    /// organization or reserved key: see <see cref="AddItemKeyAsync"/>), one at a time, the server free for anything else
    /// between batches of <see cref="ConvertBatch"/>. Through the update of the items: nothing is counted or logged as opened.
    /// Only while nothing changed on the server but these writes: otherwise it stops, and the next reading goes on from
    /// there. The number of items that got one.
    /// </summary>
    /// <remarks>
    /// The first conversion of an account on this computer (until one goes through to the end, see ItemKeyRecord.FirstDone)
    /// takes the items as the installation holds them: nothing of them is remembered. After it, an item that arrives without a
    /// key (saved by an app that does not keep item keys) is converted the same way after the next reading and remembered as
    /// given here (see <see cref="KeyGiven"/>): before it leaves its key, everything it holds is shown as for an item without
    /// one. The date of the server read with the archive stays as it was: once something was written, the program reads the
    /// archive again (see <see cref="ChangedOnServerAsync"/>), and nothing changed elsewhere meanwhile is ever taken as read.
    /// </remarks>
    public async Task<int> ConvertKeylessAsync()
    {
        var n = 0;
        var reading = Interlocked.Read(ref _readings);
        var first = !FirstConversionDone;
        var stopped = false;
        var expected = _revision;
        List<(string Uuid, ItemInfo Info)>? todo = null;
        while (!stopped)
        {
            await _gate.WaitAsync();
            try
            {
                if (Account.IsOffline || Account.Disposed || Interlocked.Read(ref _readings) != reading) { stopped = true; break; }
                todo ??= ToConvert();
                if (todo.Count == 0) break;
                for (var k = 0; k < ConvertBatch && todo.Count > 0; k++)
                {
                    var (uuid, info) = todo[0];
                    todo.RemoveAt(0);
                    // Changed since it was listed (opened, changed, moved here): not this item any more.
                    if (!_items.TryGetValue(uuid, out var now) || !ReferenceEquals(now, info) || now.ItemKey is not null) continue;
                    // Something else changed on the server since the reading (or since the last key given here): read first.
                    if (await RevisionAsync() != expected) { stopped = true; break; }
                    // Changed meanwhile, or refused: the next reading goes on from there.
                    try { await AddItemKeyAsync(uuid, info, Str(info.Plain["name"]), remember: !first); }
                    catch (ServerRefusedException) { stopped = true; break; }
                    n++;
                    expected = await RevisionAsync();
                }
            }
            finally { _gate.Release(); }
            Converting?.Invoke(n, n + (todo?.Count ?? 0));
        }
        if (!stopped && first && !Account.Disposed) MarkFirstConversionDone();
        if (n > 0) Converting?.Invoke(n, n);
        return n;
    }

    /// <summary>
    /// The items of <paramref name="entries"/> that moving them into <paramref name="target"/> takes out of their key (personal
    /// into the organization, or out of the reserved key) and that must be looked at first: the ones that must be shown (see
    /// <see cref="MustBeShown"/>), and the ones not read whole yet (what they hold is known only once fetched). Read whole and
    /// described by <see cref="PrepareLeavingAsync"/>; the person is asked when one of them needs it (see LeavingItem.NeedsLook).
    /// </summary>
    public IReadOnlyList<(Guid Id, string Title)> LeavingToCheck(IReadOnlyList<VaultEntry> entries, VaultGroup target)
    {
        var targetOrg = OrgOf(target, _groups);
        if (targetOrg is not { } org) return [];
        var reservedTarget = _groups.TryGetValue(target.Uuid, out var gi) && gi.Reserved;
        var rk = Account.Orgs.TryGetValue(org, out var oi) ? oi.ReservedKey : null;
        var index = NewSecretIndex();
        return entries.Where(e => e.Group.Uuid != target.Uuid && _items.TryGetValue(e.Uuid, out var i) && !i.Deleted && (i.Partial || MustBeShown(i, index))
                                  && (i.OrgId is null || (i.OrgId == org && !reservedTarget && rk is not null && (SameKey(i.OwnerKey, rk) || _sealedReserved.ContainsKey(i.Id)))))
            .Select(e => (_items[e.Uuid].Id, e.Title)).ToList();
    }

    /// <summary>
    /// Before the person is asked about items leaving their key (a collection made ordinary, a move): the ones not read whole yet
    /// are fetched (one at a time, with <paramref name="progress"/>; by an owner or administrator as fetched to decide, see
    /// ServerSettings.MaxDecisionViewsPerMinute), then each is described (see <see cref="LeavingItem"/> and
    /// <see cref="Describe"/>) and remembered as shown: it leaves only while it still holds that. Too many fetched in little
    /// time: <see cref="TooManyOpensException"/>, what was fetched stays (asked again, only the rest is fetched).
    /// </summary>
    public async Task<IReadOnlyList<LeavingItem>> PrepareLeavingAsync(IReadOnlyList<(Guid Id, string Title)> items, IProgress<(int Done, int Total)>? progress = null)
    {
        await _gate.WaitAsync();
        try
        {
            var byId = ById();
            var todo = items.Where(x => byId.TryGetValue(x.Id, out var i) && i.Info.Partial).Select(x => x.Id).Distinct().ToList();
            var done = 0;
            progress?.Report((0, todo.Count));
            foreach (var id in todo)
            {
                var (uuid, info) = byId[id];
                if (Database.FindEntry(uuid) is { } e)
                    try { await EnsureFullCoreAsync(e, decision: info.Edit && info.Reserved && info.OrgId is { } o && Account.Orgs.TryGetValue(o, out var org) && org.IsAdmin && org.ReservedKey is not null); }
                    // Not given as listed: left as it is, said when the item does not leave (see NotUnsealedChanged).
                    catch (ServerRefusedException ex) when (ex is not TooManyOpensException) { }
                progress?.Report((++done, todo.Count));
            }
            byId = ById();
            var result = new List<LeavingItem>();
            // The items going to the same place together: a secret one of them shares with another one of them leaves with both.
            var together = items.Select(x => x.Id).ToHashSet();
            var index = NewSecretIndex();
            foreach (var (id, title) in items)
            {
                if (!byId.TryGetValue(id, out var x)) continue;
                var i = x.Info;
                if (!i.Partial) _shownLeaving[id] = LeaveHash(i);
                var same = SameSecrets(i, together, index);
                var suspect = SuspectOf(i);
                if (!Unchecked(i) && suspect is null) { result.Add(new LeavingItem(id, title, true, null, 0, 0, Same: same)); continue; }
                var ownKey = !Unchecked(i);
                var givenHere = i.ItemKey is not null && !ownKey;
                if (i.Partial) { result.Add(new LeavingItem(id, title, ownKey, null, 0, 0, givenHere, Suspect: suspect)); continue; }
                var (fields, custom, history, hidden) = Describe(i.Plain);
                result.Add(new LeavingItem(id, title, ownKey, fields, history, hidden, givenHere, custom, same, suspect));
            }
            return result;
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// Everything an item holds (its whole content as opened, see ItemInfo.Plain), for the person to see before it leaves its
    /// key: the parts of a login (user name, password, sites, one-time code, passkeys), the notes, card, identity and SSH key
    /// data, and "Other" for anything else it holds that Passwordkept does not show; apart, every extra field by its own name
    /// (empty, hidden or linked ones too: "" for one without a name), never mixed with those parts whatever it is called. Also
    /// how many old passwords and hidden fields.
    /// </summary>
    internal static (List<string> Fields, List<string> Custom, int History, int Hidden) Describe(JsonObject plain)
    {
        var fields = new List<string>();
        var custom = new List<string>();
        var other = false;
        static bool Has(JsonNode? n) => n switch
        {
            null => false,
            JsonValue v => !(v.TryGetValue<string>(out var s) && s.Length == 0),
            JsonArray a => a.Any(Has),
            JsonObject o => o.Any(kv => Has(kv.Value)),
            _ => true,
        };
        void Add(string f) { if (!fields.Contains(f)) fields.Add(f); }
        if (plain["login"] is JsonObject login)
        {
            if (Has(login["username"])) Add("UserName");
            if (Has(login["password"])) Add("Password");
            if (Has(login["uris"]) || Has(login["uri"])) Add("URL");
            if (Has(login["totp"])) Add("OTP");
            if (Has(login["fido2Credentials"])) Add("Passkey");
            string[] known = ["username", "password", "uris", "uri", "totp", "fido2Credentials", "passwordRevisionDate", "autofillOnPageLoad"];
            other |= login.Any(kv => !known.Contains(kv.Key) && Has(kv.Value));
        }
        else if (Has(plain["login"])) other = true;
        if (Has(plain["notes"])) Add("Notes");
        if (Has(plain["card"])) Add("Card");
        if (Has(plain["identity"])) Add("Identity");
        if (Has(plain["sshKey"])) Add("SshKey");
        if (plain["secureNote"] is JsonObject note) other |= note.Any(kv => kv.Key != "type" && Has(kv.Value));
        else if (Has(plain["secureNote"])) other = true;
        var hidden = 0;
        if (plain["fields"] is JsonArray list)
            foreach (var f in list)
            {
                if (f is not JsonObject field) { other |= Has(f); continue; }
                custom.Add(Str(field["name"]));
                if ((int?)(field["type"] as JsonValue) == 1) hidden++;
            }
        else if (Has(plain["fields"])) other = true;
        var history = plain["passwordHistory"] is JsonArray h ? h.Count : Has(plain["passwordHistory"]) ? 1 : 0;
        string[] top = ["name", "notes", "login", "card", "identity", "secureNote", "sshKey", "fields", "passwordHistory"];
        other |= plain.Any(kv => !top.Contains(kv.Key) && Has(kv.Value));
        if (other) fields.Add("Other");
        return (fields, custom, history, hidden);
    }

    // ---------------------------------------------------------------- the record of the item keys on this computer

    private readonly Lock _recordLock = new();
    private ItemKeyRecord _record = new();
    private bool _recordRead, _recordDirty;
    private byte[]? _recordKey;

    /// <summary>The record (see ItemKeyRecord), read from the computer the first time the program gives it (under <see cref="_recordLock"/>).</summary>
    private ItemKeyRecord RecordCore()
    {
        if (!_recordRead && Account.ReadItemRecord is { } read)
        {
            var kept = ItemKeyRecord.Parse(read(), RecordKeyCore());
            _recordDirty |= _record.FirstDone || _record.WasKeyless.Count > 0;
            kept.Add(_record);
            _record = kept;
            _recordRead = true;
        }
        return _record;
    }

    /// <summary>The key of the record, derived once; never again once the archive is locked (see <see cref="ForgetDerivedKeys"/>).</summary>
    private byte[] RecordKeyCore()
    {
        if (_recordKey is { } k) return k;
        ObjectDisposedException.ThrowIf(Account.Disposed, this);
        return _recordKey = ItemKeyRecord.KeyOf(Account.UserKey);
    }

    /// <summary>Whether the first conversion of this account went through to the end on this computer (see <see cref="ConvertKeylessAsync"/>).</summary>
    public bool FirstConversionDone { get { lock (_recordLock) return RecordCore().FirstDone; } }

    private void MarkFirstConversionDone()
    {
        lock (_recordLock)
        {
            var r = RecordCore();
            if (r.FirstDone) return;
            r.FirstDone = true;
            _recordDirty = true;
        }
        SaveRecord();
    }

    /// <summary>What the item held when it got its key here (see ItemKeyRecord.WasKeyless); null when it did not get it here.</summary>
    private string? ConvertedHere(Guid id) { lock (_recordLock) return RecordCore().WasKeyless.GetValueOrDefault(id); }

    private void NoteConverted(Guid id, string content)
    {
        lock (_recordLock)
        {
            RecordCore().WasKeyless[id] = content;
            _recordDirty = true;
        }
    }

    private void NoteLeft(Guid id)
    {
        lock (_recordLock) if (RecordCore().WasKeyless.Remove(id)) _recordDirty = true;
        SaveRecord();
    }

    /// <summary>What an item holds (whatever its key), under the key of the record: to tell it unchanged since it got its key here.</summary>
    private string ContentHere(ItemInfo i)
    {
        byte[] k;
        lock (_recordLock) k = RecordKeyCore();
        return Convert.ToHexStringLower(HMACSHA256.HashData(k, Encoding.UTF8.GetBytes($"{i.Type}|{i.Reprompt}|{Canonical(i.Plain)}")))[..32];
    }

    /// <summary>Whether the item got its key here and holds now exactly what it held then (see <see cref="ConvertedHere"/>).</summary>
    private bool UnchangedSinceKeyGivenHere(ItemInfo i) => !i.Partial && ConvertedHere(i.Id) is { } then && then == ContentHere(i);

    private void SaveRecord()
    {
        string? text = null;
        lock (_recordLock)
        {
            RecordCore();
            if (_recordDirty && Account.WriteItemRecord is not null && !Account.Disposed)
            {
                text = _record.Format(RecordKeyCore());
                _recordDirty = false;
            }
        }
        if (text is not null) Account.WriteItemRecord!(text);
    }

    /// <summary>The items read, by their id on the server (an id listed twice is left out), with their id in the archive: made once for each use.</summary>
    private Dictionary<Guid, (string Uuid, ItemInfo Info)> ById() =>
        _items.GroupBy(kv => kv.Value.Id).Where(g => g.Count() == 1).ToDictionary(g => g.Key, g => (g.Single().Key, g.Single().Value));

    // ================================================================ reserved collections

    /// <summary>
    /// Makes a collection reserved (only in Passwordkept, its items sealed with the post-quantum reserved key)
    /// or ordinary again (sealed with the organization key, seen by the Bitwarden apps). The items are sealed
    /// again here: before the change when they become reserved, after it when they stop being reserved, so that
    /// they are always complete when read. Reads the archive again at the end.
    /// </summary>
    /// <remarks>
    /// Made ordinary, only the items in <paramref name="unseal"/> leave the reserved key (by default the ones
    /// <see cref="ItemsLeavingReserved"/> lists now): which items a collection holds is told by the server alone, so the
    /// person sees that list before (see the Company page) and nothing else is unsealed.
    /// </remarks>
    public async Task SetCollectionReservedAsync(Guid orgId, Guid collectionId, bool reserved, IReadOnlyCollection<Guid>? unseal = null)
    {
        await _gate.WaitAsync();
        try { await SetCollectionReservedCoreAsync(orgId, collectionId, reserved, unseal); }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// The items that would leave the reserved key if <paramref name="collectionId"/> were made ordinary: sealed with it,
    /// listed in that collection, in no other reserved one. Shown to the person before, by title: the server alone says
    /// what a collection holds, and could list there an item that belongs elsewhere.
    /// </summary>
    public IReadOnlyList<(Guid Id, string Title)> ItemsLeavingReserved(Guid orgId, Guid collectionId) => ItemsLeavingReserved(orgId, [collectionId]);

    /// <summary>
    /// The items that would leave the reserved key if all of <paramref name="collections"/> were made ordinary together (see
    /// <see cref="ConfirmKindsAsync"/>): an item listed in two of them, in no other reserved one, leaves it too.
    /// </summary>
    public IReadOnlyList<(Guid Id, string Title)> ItemsLeavingReserved(Guid orgId, IReadOnlyCollection<Guid> collections) =>
        Shown(LeavingReserved(orgId, collections));

    /// <summary>Items shown to the person as leaving the reserved key: their fingerprints remembered (see <see cref="_shownPrints"/>).</summary>
    private IReadOnlyList<(Guid Id, string Title)> Shown(IReadOnlyList<(Guid Id, string Title)> items)
    {
        var byId = ById();
        foreach (var (id, title) in items)
            if (byId.TryGetValue(id, out var x) && PrintOf(x.Info) is { } print) _shownPrints[id] = (print, title);
        return items;
    }

    /// <summary>See <see cref="ItemsLeavingReserved(Guid, IReadOnlyCollection{Guid})"/>, without remembering anything as shown.</summary>
    private IReadOnlyList<(Guid Id, string Title)> LeavingReserved(Guid orgId, IReadOnlyCollection<Guid> collections)
    {
        if (!Account.Orgs.TryGetValue(orgId, out var org) || org.ReservedKey is not { } rk) return [];
        var together = collections.ToHashSet();
        return _items.Where(kv => kv.Value is { Deleted: false, Edit: true } i && i.OrgId == orgId && Known(i.Type) && i.Collections.Any(together.Contains)
                                  && (SameKey(i.OwnerKey, rk) || _sealedReserved.ContainsKey(i.Id))
                                  && !i.Collections.Any(c => !together.Contains(c) && IsReservedCollection(c)))
            .Select(kv => (kv.Value.Id, Title: Database.FindEntry(kv.Key)?.Title ?? "?"))
            .OrderBy(x => x.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    private async Task SetCollectionReservedCoreAsync(Guid orgId, Guid collectionId, bool reserved, IReadOnlyCollection<Guid>? unseal)
    {
        var org = OrgToDecide(orgId);
        if (!org.CanDecideKinds)
            throw new ServerRefusedException("Only an administrator holding the reserved key decides what the collections are.", System.Net.HttpStatusCode.Forbidden);
        // Made ordinary, the list holds the name, known only for a collection this user is in; made reserved, the name does
        // not matter (any name of a collection listed reserved is reserved).
        if (!reserved && !org.CollectionNames.ContainsKey(collectionId))
            throw new ServerRefusedException("Only an administrator holding the reserved key who is in this collection can make it ordinary.",
                System.Net.HttpStatusCode.Forbidden);
        await DecideKindsAsync(org, new Dictionary<Guid, bool> { [collectionId] = reserved }, unseal);
    }

    /// <summary>
    /// The decision of an administrator on the kinds of <paramref name="kinds"/> (true: reserved). In this order, so that a
    /// failure never leaves an item sealed for a kind that was not decided: what each made-ordinary collection holds is read
    /// first (only <paramref name="unseal"/>, the items the person saw listed, by default the ones
    /// <see cref="ItemsLeavingReserved"/> lists now); the list of collections is written (compare-and-set, see
    /// <see cref="ServerAccount.EditManifestAsync"/>; changed meanwhile: <see cref="KindChangedMeanwhileException"/>, nothing
    /// sealed); the server is told the kinds (what members without the reserved key and the Bitwarden apps go by); only then
    /// are the items sealed again. Reads the archive again at the end. The number of collections decided.
    /// </summary>
    private async Task<int> DecideKindsAsync(OrgInfo org, IReadOnlyDictionary<Guid, bool> kinds, IReadOnlyCollection<Guid>? unseal)
    {
        var orgId = org.Id;
        StartDecision();
        var (itemsBefore, reservedBefore, prints, contents) = await BeforeOrdinaryAsync(orgId, kinds, unseal);
        var seen = org.Manifest;
        var written = await Account.EditManifestAsync(org, entries =>
        {
            var changed = false;
            foreach (var (c, reserved) in kinds)
            {
                // Decided on what was shown: a newer list that says something else of this very collection (another
                // administrator decided meanwhile) is looked at first.
                OrgManifest.Entry? was = seen is not null && seen.Collections.TryGetValue(c, out var w) ? w : null;
                OrgManifest.Entry? listedNow = entries.TryGetValue(c, out var l) ? l : null;
                if (was.HasValue != listedNow.HasValue || (was is { } a && listedNow is { } b && !a.SameAs(b)))
                    throw new KindChangedMeanwhileException();
                var name = org.CollectionNames.TryGetValue(c, out var n) ? OrgManifest.NameHash(n)
                    : entries.TryGetValue(c, out var listed) ? listed.NameHash : OrgManifest.UnknownName;
                var e = new OrgManifest.Entry(reserved, name);
                // The same decision is no change, unless it was only held here (then it becomes a decision).
                if (entries.TryGetValue(c, out var before) && before.SameAs(e) && !before.Held) continue;
                entries[c] = e;
                changed = true;
            }
            return changed;
        });
        // Remembered on this computer before anything is sealed again (pinned at once): only such a decision is ever
        // completed from here, and made ordinary only on the items the person saw listed (see KindsToComplete).
        if (written is not null)
            Account.AddKindDecisions(orgId, kinds.Where(k => written.Collections.TryGetValue(k.Key, out var e) && e.Reserved == k.Value && !e.Held)
                .Select(k => Recorded(new KindDecision(k.Key, written.Collections[k.Key].Since, k.Value, k.Value ? [] : [.. itemsBefore.GetValueOrDefault(k.Key) ?? []]),
                    prints, contents)));
        try { await ApplyKindsAsync(orgId, kinds, itemsBefore, reservedBefore, prints, contents); }
        finally { EndDecision(); }
        SettleDecisions(orgId);
        return kinds.Count;
    }

    /// <summary>
    /// <paramref name="d"/> with what each of its items was when decided (one record per item: its fingerprint and its whole
    /// content, see PrintOf and ContentPrintOf), from <paramref name="prints"/> and <paramref name="contents"/>.
    /// </summary>
    private static KindDecision Recorded(KindDecision d, IReadOnlyDictionary<Guid, string> prints, IReadOnlyDictionary<Guid, string> contents)
    {
        if (d.Reserved) return d;
        var records = d.Items.Select(i => (Id: i, Print: prints.GetValueOrDefault(i), Content: contents.GetValueOrDefault(i))).ToList();
        return d with
        {
            Prints = records.Where(r => r.Print is not null).ToDictionary(r => r.Id, r => r.Print!),
            Contents = records.Where(r => r.Content is not null).ToDictionary(r => r.Id, r => r.Content!),
        };
    }

    /// <summary>What the decisions <paramref name="decisions"/> recorded of their items (see <see cref="Recorded"/>), the first record of each item.</summary>
    private static (Dictionary<Guid, string> Prints, Dictionary<Guid, string> Contents) Records(IEnumerable<KindDecision> decisions)
    {
        var prints = new Dictionary<Guid, string>();
        var contents = new Dictionary<Guid, string>();
        foreach (var d in decisions)
            foreach (var i in d.Items)
            {
                if (d.Prints?.GetValueOrDefault(i) is { } p) prints.TryAdd(i, p);
                if (d.Contents?.GetValueOrDefault(i) is { } c) contents.TryAdd(i, c);
            }
        return (prints, contents);
    }

    /// <summary>The organization whose kinds are decided or completed from here; refused when this user is not (or no longer) in it.</summary>
    private OrgInfo OrgToDecide(Guid orgId) => Account.Orgs.TryGetValue(orgId, out var org) ? org
        : throw new ServerRefusedException("This organization is not among the ones of this account (any more): read again and try again.",
            System.Net.HttpStatusCode.NotFound);

    /// <summary>
    /// The decisions made here (see KindDecision) after their work, as read now: made ordinary, the items that left the
    /// reserved key (or are no longer listed there) are taken away, and a decision with none left and the server's flag
    /// right is finished (forgotten); made reserved, it stays, watching the server's flag, until the list decides otherwise.
    /// Decisions the list no longer carries are forgotten. Pinned at once when something changed.
    /// </summary>
    private void SettleDecisions(Guid orgId)
    {
        if (Account.KindDecisions(orgId) is not { } decisions || !Account.Orgs.TryGetValue(orgId, out var org)) return;
        var now = new List<KindDecision>();
        var byId = ById();
        foreach (var d in decisions)
        {
            if (org.Manifest?.Collections.TryGetValue(d.Collection, out var e) != true || e.Reserved != d.Reserved || e.Since != d.Version || e.Held) continue;
            if (d.Reserved) { now.Add(d); continue; }
            var leaving = LeavingReserved(orgId, [d.Collection]).Select(i => i.Id).ToHashSet();
            // An item given now as something else than what the decision recorded (see PrintOf), or found holding something
            // else when it was to be sealed again (see RekeyCoreAsync), is no longer of the decision: it waits for a
            // confirmation of its own (see OrgInfo.HoldsUnexpectedReserved).
            var items = d.Items.Where(i => leaving.Contains(i) && StillRecorded(d, i, byId) && !_dropped.Contains(i)).ToHashSet();
            if (items.Count == 0 && !(org.CollectionsReserved.TryGetValue(d.Collection, out var flag) && flag)) continue;
            now.Add(d with { Items = [.. d.Items.Where(items.Contains)], Prints = d.Prints?.Where(p => items.Contains(p.Key)).ToDictionary(),
                Contents = d.Contents?.Where(p => items.Contains(p.Key)).ToDictionary() });
        }
        if (now.Count != decisions.Count || now.Zip(decisions).Any(x => x.First.Items.Count != x.Second.Items.Count))
            Account.SetKindDecisions(orgId, now, pin: true);
    }

    /// <summary>
    /// What the collections made ordinary among <paramref name="kinds"/> hold and which collections are reserved, as known
    /// here before the change: after it the server could list in one of them items that are only in another reserved one, to
    /// have them unsealed. Only the items the person saw listed (<paramref name="unseal"/>, by default the ones
    /// <see cref="ItemsLeavingReserved"/> lists now): nothing the server adds there from now on.
    /// </summary>
    private async Task<(Dictionary<Guid, HashSet<Guid>> Items, HashSet<Guid> Reserved, Dictionary<Guid, string> Prints, Dictionary<Guid, string> Contents)>
        BeforeOrdinaryAsync(Guid orgId, IReadOnlyDictionary<Guid, bool> kinds, IReadOnlyCollection<Guid>? unseal,
            IReadOnlyDictionary<Guid, string>? recorded = null, IReadOnlyDictionary<Guid, string>? recordedContents = null)
    {
        var ordinary = kinds.Where(k => !k.Value).Select(k => k.Key).ToList();
        var shown = (unseal ?? ItemsLeavingReserved(orgId, ordinary).Select(i => i.Id).ToList()).ToHashSet();
        var items = ordinary.ToDictionary(c => c, c => _items.Values.Where(i => i.OrgId == orgId && i.Collections.Contains(c) && shown.Contains(i.Id))
            .Select(i => i.Id).ToHashSet());
        var reserved = _groups.Values.Where(g => g is { Kind: GroupKind.Collection, Virtual: false, Reserved: true } && !ordinary.Contains(g.Id))
            .Select(g => g.Id).ToHashSet();
        // What each item was when the decision was taken: recorded by a decision, else as shown to the person, else as read
        // now. Only an item still the same when it is sealed again leaves the reserved key (see RekeyCoreAsync).
        // And what each one holds, whole (see ContentPrintOf): recorded by the decision, else fetched whole now, before
        // anything is written (the server logs each one as opened, see EnsureFullCoreAsync: counted apart, fetched only when
        // not read whole already). One that is not the item shown, or cannot be fetched as it, is left out of the decision: it
        // stays reserved, said. Too many fetched in little time: nothing is decided (TooManyOpensException), tried again later.
        var byId = ById();
        var prints = new Dictionary<Guid, string>();
        var contents = new Dictionary<Guid, string>();
        var together = items.Values.SelectMany(x => x).ToHashSet();
        // The other items, as read (the ones of the decision are fetched below, and are not compared with each other).
        SecretIndex? index = null;
        foreach (var id in items.Values.SelectMany(x => x).Distinct().ToList())
        {
            var listed = byId.TryGetValue(id, out var x) ? x : default;
            var p = recorded?.GetValueOrDefault(id) ?? (_shownPrints.TryGetValue(id, out var s) ? s.Print : null)
                    ?? (listed.Info is { } now ? PrintOf(now) : null);
            if (p is not null) prints[id] = p;
            if (recordedContents?.GetValueOrDefault(id) is { } known) { contents[id] = known; continue; }
            var uuid = listed.Uuid;
            ItemInfo? whole = null;
            if (uuid is not null && p is { } print && MatchesPrint(_items[uuid], print) && Database.FindEntry(uuid) is { } e)
                try
                {
                    await EnsureFullCoreAsync(e, decision: true);
                    whole = _items[uuid] is { Partial: false } w && MatchesPrint(w, print) ? w : null;
                }
                catch (ServerRefusedException ex) when (ex is not TooManyOpensException) { }
            // A secret found in another item that stays in the reserved key: decided only on what the person was asked about,
            // as asked (see PrepareLeavingAsync). Otherwise nothing is decided: the question comes first.
            if (whole is not null && SameSecrets(whole, together, index ??= NewSecretIndex()).Count > 0
                && (!_shownLeaving.TryGetValue(id, out var shownHash) || shownHash != LeaveHash(whole)))
                throw new ServerRefusedException("Some items hold a secret that another item holds too and were not shown: look at them again.",
                    System.Net.HttpStatusCode.Conflict);
            if (whole is not null && ContentPrintOf(whole) is { } c) contents[id] = c;
            else
            {
                NoteNotUnsealed(id, uuid ?? "");
                foreach (var set in items.Values) set.Remove(id);
                prints.Remove(id);
            }
        }
        return (items, reserved, prints, contents);
    }

    /// <summary>
    /// Whether the item <paramref name="id"/> is still what <paramref name="d"/> recorded (see <see cref="PrintOf"/>): true
    /// when the decision recorded no fingerprint for it (made by 0.3.51 or earlier: the titles are shown again by "Completa").
    /// </summary>
    /// <remarks>
    /// Only the fingerprint, from the reading: what the item holds whole is checked when it is sealed again (see RekeyCoreAsync),
    /// where an item that holds something else is taken out of the decision for good.
    /// </remarks>
    private bool StillRecorded(KindDecision d, Guid id, Dictionary<Guid, (string Uuid, ItemInfo Info)> byId) =>
        d.Prints?.GetValueOrDefault(id) is not { } p || (byId.TryGetValue(id, out var now) && MatchesPrint(now.Info, p));

    /// <summary>
    /// Whether <paramref name="i"/> is the item <paramref name="print"/> was taken of (see PrintOf): the same, or the same
    /// without its item key when it got that key on this computer, having none (see ItemKeyRecord.WasKeyless): a decision
    /// taken on it before, or the first of the two writes of an item leaving its key done and the second not.
    /// </summary>
    private bool MatchesPrint(ItemInfo i, string print) =>
        PrintOf(i) == print || (i.ItemKey is not null && ConvertedHere(i.Id) is not null && PrintOf(i, keyless: true) == print);

    /// <summary>
    /// Whether <paramref name="i"/> (read whole) holds what <paramref name="content"/> was taken of (see ContentPrintOf): the
    /// same, or, for an item that got its key of its own here and holds exactly what it held then (see
    /// UnchangedSinceKeyGivenHere), the same without its item key.
    /// </summary>
    private bool MatchesContent(ItemInfo i, string content) =>
        ContentPrintOf(i) == content || (i.ItemKey is not null && UnchangedSinceKeyGivenHere(i) && ContentPrintOf(i, keyless: true) == content);

    /// <summary>An item left in the reserved key because it is not (any more) what was shown or recorded: said to the person.</summary>
    private void NoteNotUnsealed(Guid id, string uuid) =>
        _notUnsealed.Add(_shownPrints.TryGetValue(id, out var s) ? s.Title : Database.FindEntry(uuid)?.Title ?? "?");

    /// <summary>
    /// After the list of collections says <paramref name="kinds"/>: the server is told the kinds (what members without the
    /// reserved key and the Bitwarden apps go by), then the items are sealed again for them. Each step can be done again: a
    /// failure half way is completed later (see <see cref="KindsToComplete"/>). Reads the archive again.
    /// </summary>
    private async Task ApplyKindsAsync(Guid orgId, IReadOnlyDictionary<Guid, bool> kinds, Dictionary<Guid, HashSet<Guid>> itemsBefore,
        HashSet<Guid> reservedBefore, IReadOnlyDictionary<Guid, string> prints, IReadOnlyDictionary<Guid, string> contents)
    {
        var org = Account.Orgs[orgId];
        // The server's flag after the list: refused, nothing is sealed again (asked again, the list is already right). Only
        // for a collection this user reaches: for another one (made reserved without being in it) the list alone decides,
        // for whoever holds the reserved key.
        foreach (var (c, reserved) in kinds)
            if (org.CollectionsReserved.TryGetValue(c, out var flag) && flag != reserved)
                await Account.Api.PutAsync($"api/organizations/{orgId}/collections/{c}", new { reserved });
        await LoadCoreAsync();
        org = Account.Orgs[orgId];
        var nowReserved = kinds.Where(k => k.Value).Select(k => k.Key).ToHashSet();
        if (nowReserved.Count > 0 && org.ReservedKey is { } rk)
        {
            // Made reserved: the items only in reserved collections, sealed with the reserved key (the very ones
            // KindsToComplete looks at, see ToSealReserved).
            var sealedAgain = 0;
            foreach (var (uuid, _) in nowReserved.SelectMany(c => ToSealReserved(orgId, c, rk, nowReserved)).DistinctBy(kv => kv.Key).ToList())
                if (Database.FindEntry(uuid) is { } e)
                    try
                    {
                        await EnsureFullCoreAsync(e);
                        var full = _items[uuid];
                        await UpdateAsync(e, full, rk, full.Content, full.Personal, null);
                        sealedAgain++;
                    }
                    // One item refused: said, the others go on ("Completa" does it later).
                    catch (ServerRefusedException ex) when (ex is not TooManyOpensException) { _rekeyFailed.Add(e.Title); }
            if (sealedAgain > 0) await LoadCoreAsync();
        }
        // Made ordinary: only while the list kept here says so (never by what the server says alone), also when other
        // reserved items listed there meanwhile keep it waiting here (those are not among the items of the decision).
        var ordinary = kinds.Where(k => !k.Value && (Account.Orgs[orgId].KindOrdinary.Contains(k.Key) || Account.Orgs[orgId].HoldsUnexpectedReserved.Contains(k.Key)))
            .Select(k => k.Key).ToList();
        if (ordinary.Count > 0)
        {
            foreach (var c in ordinary) await RekeyCoreAsync(new Unreserved(c, itemsBefore.GetValueOrDefault(c) ?? [], reservedBefore, prints, contents));
            await LoadCoreAsync();
        }
    }

    /// <summary>
    /// The collections whose kind, as the list kept here decides it, the server's flag or the items do not follow yet: a
    /// decision of an administrator stopped half way (the list written, then the network failed). For each, true when it
    /// is to be reserved. Not the ones waiting for a confirmation: only a decision of the list is completed. Shown on the
    /// Company page with a button that completes them (<see cref="CompleteKindsAsync"/>).
    /// </summary>
    public IReadOnlyDictionary<Guid, bool> KindsToComplete(Guid orgId)
    {
        var result = new Dictionary<Guid, bool>();
        foreach (var (d, items) in DecisionsToComplete(orgId)) result[d.Collection] = d.Reserved;
        return result;
    }

    /// <summary>
    /// The decisions made on this computer (see KindDecision) whose work is not done, as read now, each with the items it
    /// would unseal: made ordinary, only the items it recorded that are still sealed with the reserved key there (as
    /// <see cref="ItemsLeavingReserved"/> says), never anything else the server lists there; made reserved, none (what is
    /// sealed with the reserved key is never a leak). Only while the list kept here still carries the decision, and the
    /// collection is of that kind here (one made ordinary that holds reserved items nobody decided here to unseal is
    /// reserved, waiting, see OrgInfo.HoldsUnexpectedReserved).
    /// </summary>
    private List<(KindDecision Decision, List<(Guid Id, string Title)> Items)> DecisionsToComplete(Guid orgId)
    {
        var result = new List<(KindDecision Decision, List<(Guid Id, string Title)> Items)>();
        if (!Account.Orgs.TryGetValue(orgId, out var org) || !org.CanDecideKinds || org.Manifest is null || org.ReservedKey is not { } rk) return result;
        // The lists between the one kept here and the server's could not be read (see OrgInfo.ManifestChainUnknown): what is
        // kept here may be older than a decision of another administrator, in either direction. Nothing is completed until they
        // are read (CompleteKindsAsync refuses, "try again").
        if (org.ManifestChainUnknown) return result;
        var byId = ById();
        foreach (var d in Account.KindDecisions(orgId) ?? [])
        {
            var c = d.Collection;
            // Waiting only because other reserved items are listed there (see OrgInfo.HoldsUnexpectedReserved): the items of
            // the decision are still completed, the others wait for a decision of their own.
            var unexpected = !d.Reserved && org.HoldsUnexpectedReserved.Contains(c);
            if (!org.CollectionsReserved.TryGetValue(c, out var flag) || (org.KindUnconfirmed.Contains(c) && !unexpected)) continue;
            if (!org.Manifest.Collections.TryGetValue(c, out var entry) || entry.Reserved != d.Reserved || entry.Since != d.Version || entry.Held) continue;
            if (!(d.Reserved ? org.KindReserved.Contains(c) : org.KindOrdinary.Contains(c) || unexpected)) continue;
            var recorded = d.Items.ToHashSet();
            var items = d.Reserved ? [] : LeavingReserved(orgId, [c]).Where(i => recorded.Contains(i.Id) && StillRecorded(d, i.Id, byId)).ToList();
            var wrong = flag != d.Reserved || (d.Reserved && ToSealReserved(orgId, c, rk).Any()) || items.Count > 0;
            if (wrong) result.Add((d, items));
        }
        // Made reserved, whoever decided it (another administrator, or a decision of 0.3.50 left half way): the server's flag
        // and the items follow the list kept here. Only towards the reserved key, which is never a leak; never a collection
        // waiting for a confirmation (held, not listed, renamed): the list does not decide it.
        foreach (var c in org.KindReserved)
        {
            if (result.Any(r => r.Decision.Collection == c) || org.KindUnconfirmed.Contains(c) || !org.CollectionsReserved.TryGetValue(c, out var flag)
                || !org.Manifest.Collections.TryGetValue(c, out var entry) || !entry.Reserved || entry.Held) continue;
            if (!flag || ToSealReserved(orgId, c, rk).Any()) result.Add((new KindDecision(c, entry.Since, true, []), []));
        }
        return result;
    }

    /// <summary>
    /// The items "Completa" would take out of the reserved key now (shown to the person by title first): only the ones the
    /// decisions made here recorded (see <see cref="DecisionsToComplete"/>).
    /// </summary>
    public IReadOnlyList<(Guid Id, string Title)> ItemsToComplete(Guid orgId)
    {
        var todo = DecisionsToComplete(orgId);
        // Everything sealed with the reserved key there at the question: what "Completa" finds there afterwards and was not
        // there now came later (see CompleteLeftForLater).
        _askedToComplete[orgId] = AllLeaving(orgId, todo);
        return Shown(todo.SelectMany(x => x.Items).DistinctBy(i => i.Id).OrderBy(x => x.Title, StringComparer.CurrentCultureIgnoreCase).ToList());
    }

    /// <summary>The items sealed with the reserved key in the collections <paramref name="todo"/> makes ordinary, whoever decided on them.</summary>
    private HashSet<Guid> AllLeaving(Guid orgId, List<(KindDecision Decision, List<(Guid Id, string Title)> Items)> todo) =>
        todo.Where(x => !x.Decision.Reserved).SelectMany(x => LeavingReserved(orgId, [x.Decision.Collection])).Select(i => i.Id).ToHashSet();

    /// <summary>For each organization, what <see cref="AllLeaving"/> was when "Completa" was last asked about (see <see cref="ItemsToComplete"/>).</summary>
    private readonly ConcurrentDictionary<Guid, HashSet<Guid>> _askedToComplete = [];

    /// <summary>
    /// Collections where "Completa", at its last run, left items sealed with the reserved key that were there already at the
    /// question and that no decision made here recorded: they wait for a confirmation of their own (said as a hint).
    /// </summary>
    public IReadOnlyList<string> CompleteNeedsOwnConfirmation { get; private set; } = [];

    /// <summary>
    /// Collections whose items "Completa" left for a later decision at its last run: items listed there after the question
    /// (sealed with the reserved key, not among the ones shown), never unsealed by it. Said with a neutral note.
    /// </summary>
    public IReadOnlyList<string> CompleteLeftForLater { get; private set; } = [];

    /// <summary>
    /// The items of <paramref name="collection"/> to be sealed with the reserved key: changeable from here, in the archive
    /// read, only in reserved collections (as <see cref="IsReservedCollection"/> says, or in <paramref name="alsoReserved"/>),
    /// sealed with another key. The one rule of <see cref="KindsToComplete"/> and <see cref="ApplyKindsAsync"/>: what one
    /// asks for, the other does.
    /// </summary>
    private IEnumerable<KeyValuePair<string, ItemInfo>> ToSealReserved(Guid orgId, Guid collection, SymmetricKey rk, IReadOnlySet<Guid>? alsoReserved = null) =>
        _items.Where(kv => kv.Value is { Deleted: false, Edit: true } i && i.OrgId == orgId && Known(i.Type) && i.Collections.Contains(collection)
                           && i.Collections.All(c => alsoReserved?.Contains(c) == true || IsReservedCollection(c)) && !SameKey(i.OwnerKey, rk)
                           && Database.FindEntry(kv.Key) is not null);

    /// <summary>
    /// Completes the kinds <see cref="KindsToComplete"/> lists now: the server's flag set as the list says, the items sealed
    /// again. Made ordinary, only the items in <paramref name="unseal"/> (the ones shown to the person) leave the reserved
    /// key. Reads the archive again. The number of collections completed.
    /// </summary>
    public async Task<int> CompleteKindsAsync(Guid orgId, IReadOnlyCollection<Guid>? unseal = null)
    {
        await _gate.WaitAsync();
        try
        {
            CompleteLeftForLater = [];
            CompleteNeedsOwnConfirmation = [];
            StartDecision();
            if (Account.Orgs.TryGetValue(orgId, out var known) && known.ManifestChainUnknown) throw new ManifestChainUnavailableException();
            var todo = DecisionsToComplete(orgId);
            var asked = _askedToComplete.TryRemove(orgId, out var a0) ? a0 : AllLeaving(orgId, todo);
            if (todo.Count == 0) return 0;
            var kinds = todo.ToDictionary(x => x.Decision.Collection, x => x.Decision.Reserved);
            // Only items a decision made here recorded, among the ones shown to the person (by default all of them).
            var recorded = todo.SelectMany(x => x.Items).Select(i => i.Id).ToHashSet();
            var shown = (unseal ?? recorded).Where(recorded.Contains).ToHashSet();
            // What each item was when decided (see PrintOf and ContentPrintOf): recorded by the decision, else as shown by the question.
            var (prints, recordedContents) = Records(todo.Select(x => x.Decision));
            var (itemsBefore, reservedBefore, both, contents) = await BeforeOrdinaryAsync(orgId, kinds, shown, prints, recordedContents);
            try { await ApplyKindsAsync(orgId, kinds, itemsBefore, reservedBefore, both, contents); }
            finally { EndDecision(); }
            // Items found holding something else than when decided are out of their decision now (said once), not a failure.
            SettleDecisions(orgId);
            // Done, or said why not, on what was shown only: the server's flag, the items shown still sealed with the
            // reserved key (or, made reserved, items still to seal). Items listed there after the question are left for a
            // later decision (said with a neutral note), never a failure.
            var org = Account.Orgs.GetValueOrDefault(orgId);
            var after = DecisionsToComplete(orgId).ToDictionary(x => x.Decision.Collection);
            var failed = new List<Guid>();
            var later = new List<Guid>();
            var own = new List<Guid>();
            foreach (var (c, reserved) in kinds)
            {
                var flagWrong = org?.CollectionsReserved.TryGetValue(c, out var flag) == true && flag != reserved;
                var a = after.GetValueOrDefault(c);
                if (a.Decision is not null && (reserved || flagWrong || a.Items.Any(i => shown.Contains(i.Id)))) failed.Add(c);
                else if (!reserved)
                {
                    // Still sealed with the reserved key there, not unsealed by this run: listed after the question, or recorded
                    // by a decision and not chosen now (left for later); there already at the question and never recorded by
                    // a decision made here (to be confirmed on their own, said as a hint).
                    var left = LeavingReserved(orgId, [c]).Select(i => i.Id).Where(i => !shown.Contains(i)).ToList();
                    if (left.Any(i => !asked.Contains(i) || recorded.Contains(i))) later.Add(c);
                    if (left.Any(i => asked.Contains(i) && !recorded.Contains(i))) own.Add(c);
                }
            }
            string Name(Guid c) => org?.CollectionNames.GetValueOrDefault(c) ?? "?";
            CompleteLeftForLater = later.Select(Name).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
            CompleteNeedsOwnConfirmation = own.Select(Name).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
            if (failed.Count > 0) throw new KindsNotCompletedException(failed.Select(Name).Order(StringComparer.CurrentCultureIgnoreCase).ToList());
            return kinds.Count;
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// The collections waiting for a confirmation (see OrgInfo.KindUnconfirmed) that an administrator confirms, from the
    /// Company page, seeing their names, each with the kind chosen (true: reserved): written in the list of collections in
    /// one change (see <see cref="DecideKindsAsync"/>). The items sealed meanwhile with the reserved key in the ones confirmed
    /// ordinary (<paramref name="unseal"/>, by default the ones <see cref="ItemsLeavingReserved"/> lists now, shown to the
    /// person before) are sealed again with the organization key. Only collections still waiting, of which this user knows
    /// the name: any other one is changed only with <see cref="SetCollectionReservedAsync"/>. Reads the archive again at the
    /// end. The number of collections confirmed.
    /// </summary>
    public async Task<int> ConfirmKindsAsync(Guid orgId, IReadOnlyDictionary<Guid, bool> kinds, IReadOnlyCollection<Guid>? unseal = null)
    {
        await _gate.WaitAsync();
        try
        {
            var org = OrgToDecide(orgId);
            if (!org.CanDecideKinds)
                throw new ServerRefusedException("Only an administrator holding the reserved key decides what the collections are.", System.Net.HttpStatusCode.Forbidden);
            // Confirmed ordinary, the list holds the name (known only to whoever is in the collection); reserved, any name.
            var chosen = kinds.Where(k => org.KindUnconfirmed.Contains(k.Key) && (k.Value || org.CollectionNames.ContainsKey(k.Key))).ToDictionary();
            if (chosen.Count == 0) return 0;
            return await DecideKindsAsync(org, chosen, unseal);
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// The list of collections the server gives does not open with the reserved key (see OrgInfo.ManifestUnreadable): an
    /// administrator holding that key writes a new one over it, made from the list kept here, after the question on the
    /// Company page. Reads the archive again.
    /// </summary>
    public async Task ReplaceUnreadableManifestAsync(Guid orgId)
    {
        await _gate.WaitAsync();
        try
        {
            await Account.ReplaceUnreadableManifestAsync(OrgToDecide(orgId));
            await LoadCoreAsync();
        }
        finally { _gate.Release(); }
    }

    /// <summary>Seals again, with the key their place wants, the items sealed with the other one (that this user may change).</summary>
    public async Task<int> RekeyAsync()
    {
        await _gate.WaitAsync();
        try
        {
            _rekeyFailed.Clear();
            try { return await RekeyCoreAsync(null); }
            finally { RekeyFailed = _rekeyFailed.Distinct().Order(StringComparer.CurrentCultureIgnoreCase).ToList(); }
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// A collection made ordinary here: the items it held before the change (<paramref name="Items"/>) and the other
    /// collections reserved then (<paramref name="StillReserved"/>).
    /// </summary>
    private sealed record Unreserved(Guid Collection, IReadOnlySet<Guid> Items, IReadOnlySet<Guid> StillReserved, IReadOnlyDictionary<Guid, string> Prints,
        IReadOnlyDictionary<Guid, string> Contents);

    /// <summary>
    /// Items leave the reserved key only when in <paramref name="unreserved"/>, the collection made ordinary here: only
    /// the items it held before the change, and only when none of their other collections is reserved.
    /// </summary>
    private async Task<int> RekeyCoreAsync(Unreserved? unreserved)
    {
        var n = 0;
        foreach (var (uuid, info) in _items.ToList())
        {
            if (info.OrgId is not { } org || !info.Edit || info.Deleted || !Known(info.Type)) continue;
            var reserved = ReservedFor(info, info.Collections);
            if (reserved && Account.Orgs[org].ReservedKey is null) continue;
            // Only when the collection is ordinary as read now: a decision refused, or not taken as ordinary here (the server
            // still saying reserved, a reserved decision numbered higher), unseals nothing. Listed ordinary and reserved here
            // only because the server lists there other reserved items nobody decided on (OrgInfo.HoldsUnexpectedReserved):
            // the items of the decision still leave, the others wait.
            var left = unreserved is { } u && info.Collections.Contains(u.Collection) && u.Items.Contains(info.Id)
                       && (!IsReservedCollection(u.Collection) || Account.Orgs[org].HoldsUnexpectedReserved.Contains(u.Collection))
                       && !info.Collections.Any(c => c != u.Collection && (u.StillReserved.Contains(c) || IsReservedCollection(c)));
            var want = KeepReserved(org, info, KeyFor(org, reserved && !left), left);
            if (ReferenceEquals(info.OwnerKey, want) || Database.FindEntry(uuid) is not { } e) continue;
            // Out of the reserved key: only the very item shown (or recorded by the decision), as listed now and as given whole
            // (see PrintOf). Another one under its id (the content of another reserved item, for one) stays sealed, said.
            var rk = Account.Orgs[org].ReservedKey;
            var unsealing = rk is not null && !SameKey(want, rk) && (SameKey(info.OwnerKey, rk) || _sealedReserved.ContainsKey(info.Id));
            string? print = null;
            if (unsealing && (unreserved?.Prints.TryGetValue(info.Id, out print) != true || !MatchesPrint(info, print!)))
            {
                NoteNotUnsealed(info.Id, uuid);
                continue;
            }
            // Fetched once for the decision (see _fetchedWhole); too many in little time stops here (TooManyOpensException): the
            // decision is kept, "Completa" does the rest.
            try { await EnsureFullCoreAsync(e, decision: unsealing); }
            catch (ServerRefusedException ex) when (unsealing && ex is not TooManyOpensException)
            {
                NoteNotUnsealed(info.Id, uuid);
                continue;
            }
            catch (ServerRefusedException ex) when (ex is not TooManyOpensException)
            {
                _rekeyFailed.Add(e.Title);
                continue;
            }
            var full = _items[uuid];
            var content = unsealing ? unreserved?.Contents.GetValueOrDefault(info.Id) : null;
            if (unsealing && (!MatchesPrint(full, print!) || content is null))
            {
                NoteNotUnsealed(info.Id, uuid);
                continue;
            }
            // As given whole now: the very content fetched when the decision was taken (see ContentPrintOf). The same item
            // holding something else (changed since, by someone or by the server): out of the decision for good, said once; it
            // waits for a decision of its own (never tried again by "Completa" for ever).
            if (unsealing && !MatchesContent(full, content!))
            {
                _dropped.Add(info.Id);
                _changedSinceDecision.Add(Database.FindEntry(uuid)?.Title ?? "?");
                continue;
            }
            // One item refused (changed meanwhile, the server's answer not the item sent): said, the others go on. An item that
            // got its key of its own here and was not sealed again still holds what was decided (see MatchesContent):
            // "Completa" does it later.
            try
            {
                await UpdateAsync(e, full, want, full.Content, full.Personal, null, decided: true);
                n++;
            }
            catch (ServerRefusedException ex) when (ex is not TooManyOpensException) { _rekeyFailed.Add(e.Title); }
        }
        return n;
    }

    // ================================================================ one item at a time

    /// <summary>Accounts, notes, cards, identities and SSH keys: the kinds of item Passwordkept can change.</summary>
    private static bool Known(int type) => type is >= 1 and <= 5;

    public ServerItemRights? Rights(VaultEntry e)
    {
        if (!_items.TryGetValue(e.Uuid, out var i)) return null;
        var org = i.OrgId is { } o && Account.Orgs.TryGetValue(o, out var oi) ? oi.Name : null;
        // A kind of item newer than this Passwordkept (Bitwarden adds some): shown, changed only in the Bitwarden apps.
        var other = !Known(i.Type);
        return new ServerItemRights(i.Edit && !other, i.ViewPassword, i.Reserved, i.OrgId is not null, org, i.Partial, other, SuspectOf(i));
    }

    /// <summary>Where an item taken out of the recycle bin goes back: its folder or collection.</summary>
    public VaultGroup RestoreGroup(VaultEntry e)
    {
        var db = Database;
        if (!_items.TryGetValue(e.Uuid, out var i)) return db.Root;
        var bin = db.RecycleBin?.Element;
        bool Live(VaultGroup? g) => g is not null && (bin is null || (g.Element != bin && !g.Element.Ancestors("Group").Contains(bin)));
        if (i.OrgId is { } org)
            return i.Collections.Select(c => db.FindGroup(ToUuid(c))).FirstOrDefault(Live) ?? db.FindGroup(ToUuid(org)) ?? db.Root;
        return i.FolderId is { } f && db.FindGroup(ToUuid(f)) is { } fg && Live(fg) ? fg : db.Root;
    }

    /// <summary>Rights of the group an entry would be created in: false for a read-only collection.</summary>
    public bool CanAddTo(VaultGroup g)
    {
        // Without the server the reserved collections are closed: their items are never kept on the computer.
        if (Account.IsOffline && IsReservedGroup(g)) return false;
        if (!_groups.TryGetValue(g.Uuid, out var gi))
            // A group made here and not saved yet: in the organization it becomes a collection, for who may make them.
            return OrgOf(g, _groups) is not { } org || CanCreateIn(org);
        return gi.Kind == GroupKind.Folder || (gi.Kind == GroupKind.Collection && (!gi.ReadOnly || SeesAll(gi.OrgId)) && (!gi.Virtual || CanCreateIn(gi.OrgId)));
    }

    /// <summary>Whether a folder can be made inside <paramref name="g"/>: in the organization, by who may make collections.</summary>
    public bool CanCreateGroupIn(VaultGroup g) => OrgOf(g, _groups) is not { } org || CanCreateIn(org);

    private bool CanCreateIn(Guid org) => Account.Orgs.TryGetValue(org, out var o) && o.CanCreateCollections;
    private bool SeesAll(Guid org) => Account.Orgs.TryGetValue(org, out var o) && o.SeesAll;

    /// <summary>
    /// Whether <paramref name="e"/> (null for a new one) may go into <paramref name="g"/>: a group this user can write to;
    /// an item of the organization stays in the organization (in one of its collections).
    /// </summary>
    public bool CanPlace(VaultEntry? e, VaultGroup g)
    {
        if (e is not null && e.Group.Uuid == g.Uuid) return true;
        if (!CanAddTo(g) || IsOrganizationGroup(g)) return false;
        if (e is not null && _items.TryGetValue(e.Uuid, out var i) && i.OrgId is { } org) return OrgOf(g, _groups) == org;
        return true;
    }

    private bool IsAdminOf(Guid org) => Account.Orgs.TryGetValue(org, out var o) && o.IsAdmin;

    /// <summary>
    /// Who sees an item: "personal", or the collections of the organization that hold it. Two copies of an account are
    /// merged only when the same people see both.
    /// </summary>
    public string ScopeOf(VaultEntry e)
    {
        if (_items.TryGetValue(e.Uuid, out var i))
            return i.OrgId is { } org ? org + ":" + string.Join(",", i.Collections.Order()) : "personal";
        return OrgOf(e.Group, _groups) is { } o ? o + ":" + e.Group.Uuid : "personal";
    }

    /// <summary>Whether a group is a reserved collection (only in Passwordkept).</summary>
    public bool IsReservedGroup(VaultGroup g) => _groups.TryGetValue(g.Uuid, out var gi) && gi.Reserved;

    /// <summary>
    /// The collection a group stands for, when this user may change who is in it (it manages it, or administers the organization).
    /// Null for folders, organizations and the virtual parents of nested collection names.
    /// </summary>
    public (Guid Org, Guid Collection)? ManagedCollectionOf(VaultGroup g) =>
        _groups.TryGetValue(g.Uuid, out var gi) && gi is { Kind: GroupKind.Collection, Virtual: false } && (gi.Manage || IsAdminOf(gi.OrgId))
            ? (gi.OrgId, gi.Id) : null;

    /// <summary>Whether a group is the group of an organization itself.</summary>
    public bool IsOrganizationGroup(VaultGroup g) => IsOrgElement(g.Element, _groups) is not null;

    /// <summary>
    /// Whether this user may rename <paramref name="g"/>: false when it is (or holds) a collection of an organization with a
    /// list of collections and this user cannot write that list (not an administrator, or without the reserved key). The
    /// list holds the name: renamed without changing the list, an ordinary collection would turn reserved, waiting for an
    /// administrator, for every member holding the reserved key.
    /// </summary>
    public bool CanRenameGroup(VaultGroup g)
    {
        var inside = g.Element.DescendantsAndSelf("Group").Select(x => x.Element("UUID")?.Value).OfType<string>().ToHashSet();
        return !_groups.Where(kv => inside.Contains(kv.Key)).Select(kv => kv.Value)
            .Any(gi => gi is { Kind: GroupKind.Collection, Virtual: false } && Account.Orgs.TryGetValue(gi.OrgId, out var o) && !CanRename(o));
    }

    /// <summary>False for a collection of an organization with a list this user cannot write (see <see cref="CanRenameGroup"/>).</summary>
    private static bool CanRename(OrgInfo org) => !org.HasManifest || org.CanDecideKinds;

    /// <summary>Whether a group is the group of an organization, or one of its collections.</summary>
    public bool IsOrgGroup(VaultGroup g) => OrgOf(g, _groups) is not null;

    /// <summary>
    /// An item of a reserved collection arrives without its secrets: they are fetched when it is opened,
    /// one at a time, and the server logs each opening.
    /// </summary>
    public async Task EnsureFullAsync(VaultEntry e)
    {
        await _gate.WaitAsync();
        try { await EnsureFullCoreAsync(e); }
        finally { _gate.Release(); }
    }

    /// <summary>The fingerprint (see <see cref="PrintOf"/>) of an item as the synchronization lists it, opened with the reserved key; null when it does not open with it.</summary>
    private string? PrintOfListed(JsonObject c, OrgInfo org, SymmetricKey rk, bool keyless = false)
    {
        try
        {
            var itemKey = c["key"]?.ToString() is { Length: > 0 } k ? new SymmetricKey(BwCrypto.Decrypt(k, rk)) : null;
            if (TryOpen(c["name"], itemKey ?? rk) is not { } name) return null;
            return PrintOf(new ItemInfo { OrgId = org.Id, ItemKey = itemKey, Type = (int?)c["type"] ?? 1, Plain = new JsonObject { ["name"] = name } }, keyless);
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException or InvalidOperationException) { return null; }
    }

    /// <summary>
    /// Whether <paramref name="b"/> is the item <paramref name="a"/> was: what <see cref="PrintOf"/> covers (the same item key,
    /// both without one, the same name in clear and the same kind). Its secrets and the rest may differ (a change made meanwhile
    /// is read again, see the callers).
    /// </summary>
    private static bool SameItem(ItemInfo a, ItemInfo b) => Identity(a) == Identity(b);

    /// <summary>What <see cref="PrintOf"/> covers, in clear: never kept, only compared or keyed.</summary>
    private static string Identity(ItemInfo i, bool keyless = false) =>
        $"{(i.ItemKey is { } ik && !keyless ? Convert.ToHexStringLower(SHA256.HashData(ik.Bytes)) : "-")}|{i.Type}|{Str(i.Plain["name"])}";

    /// <summary>
    /// What identifies an item sealed with the reserved key as shown to the person (or recorded by a decision): its item key,
    /// kind and name, under a key derived from the reserved key (nothing of it can be read from the fingerprint, which is kept
    /// with the pins). An item leaves the reserved key only while it is still the item shown: another one given under its id
    /// (a swap of the server) has another fingerprint. Null without the reserved key.
    /// </summary>
    /// <remarks>
    /// This one covers what the list shows (its secrets are not in it); the whole content is covered by
    /// <see cref="ContentPrintOf"/>, taken from the item fetched whole when the decision is taken.
    /// </remarks>
    private string? PrintOf(ItemInfo i, bool keyless = false) => Keyed(i, Identity(i, keyless));

    /// <summary>
    /// What identifies the whole content of an item (fetched whole, see EnsureFullCoreAsync), under the same derived key as
    /// <see cref="PrintOf"/>: its item key when it has one, its kind, and every value of it in clear (name, notes, login with
    /// password, sites and one-time code, extra fields, card, identity, SSH key, passkeys, old passwords), written in one
    /// canonical form. An item sealed with the reserved key without an item key of its own shares that key with every other
    /// such item: the server could put the secrets of one under the name of another with the same name and kind; taken whole,
    /// such an item no longer matches. Any change of the content between the decision and the new seal (also one made by
    /// the person) gives another fingerprint: the item stays reserved, said.
    /// </summary>
    /// <remarks>
    /// Limit: for an item without a key of its own (see NewItemKey), what the server gives the first time it is fetched whole
    /// cannot be checked against anything. An item with one cannot hold a value of another item (it would not open). The server
    /// keeps no attachment of an item (none in the content), so none is covered.
    /// </remarks>
    private string? ContentPrintOf(ItemInfo i, bool keyless = false) =>
        Keyed(i, $"content|{(i.ItemKey is { } ik && !keyless ? Convert.ToHexStringLower(SHA256.HashData(ik.Bytes)) : "-")}|{i.Type}|{i.Reprompt}|{Canonical(i.Plain)}");

    /// <summary>A value in one form whatever the order of its members (objects by name, ordinal); arrays keep their order.</summary>
    private static string Canonical(JsonNode? node) => node switch
    {
        JsonObject o => "{" + string.Join(",", o.OrderBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => JsonSerializer.Serialize(kv.Key) + ":" + Canonical(kv.Value))) + "}",
        JsonArray a => "[" + string.Join(",", a.Select(Canonical)) + "]",
        null => "null",
        _ => node.ToJsonString(),
    };

    private string? Keyed(ItemInfo i, string text)
    {
        if (i.OrgId is not { } o || !Account.Orgs.TryGetValue(o, out var org) || org.ReservedKey is not { } rk) return null;
        return Convert.ToHexStringLower(HMACSHA256.HashData(PrintKey(o, rk), Encoding.UTF8.GetBytes(text)))[..32];
    }

    /// <summary>The key of the fingerprints of an organization, derived from its reserved key once (made again when that key changes).</summary>
    /// <remarks>Never derived again once the archive is locked (see <see cref="ForgetDerivedKeys"/>): a late task gets an error, not a key.</remarks>
    private byte[] PrintKey(Guid org, SymmetricKey rk)
    {
        lock (_printKeys)
        {
            if (_printKeys.TryGetValue(org, out var k) && SameKey(k.Reserved, rk)) return k.Key;
            ObjectDisposedException.ThrowIf(Account.Disposed, this);
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, rk.Bytes, 32, info: "pk-item-print|v1"u8.ToArray());
            _printKeys[org] = (rk, key);
            return key;
        }
    }

    private readonly Dictionary<Guid, (SymmetricKey Reserved, byte[] Key)> _printKeys = [];

    /// <summary>
    /// The fingerprints (see <see cref="PrintOf"/>) of the items last shown to the person as leaving the reserved key (see
    /// <see cref="ItemsLeavingReserved"/> and <see cref="ItemsToComplete"/>): a decision taken on that question unseals only
    /// the very items shown.
    /// </summary>
    private readonly ConcurrentDictionary<Guid, (string Print, string Title)> _shownPrints = [];

    /// <summary>
    /// Items that the last decision or "Completa" left in the reserved key because the server gave, under their id,
    /// something else than what was shown or recorded (their titles as shown): said to the person; they wait for a
    /// confirmation of their own.
    /// </summary>
    public IReadOnlyList<string> NotUnsealedChanged { get; private set; } = [];
    private readonly List<string> _notUnsealed = [];

    /// <summary>
    /// Items of a decision that the last decision or "Completa" found holding something else than when the decision was taken
    /// (changed since, see RekeyCoreAsync): taken out of the decision, said once by title; they stay reserved and wait for a
    /// decision of their own.
    /// </summary>
    public IReadOnlyList<string> ChangedSinceDecision { get; private set; } = [];
    private readonly List<string> _changedSinceDecision = [];
    /// <summary>
    /// Items the last decision or "Completa" could not seal again (refused by the server, changed meanwhile): the others were
    /// done; said by title, "Completa" tries them again.
    /// </summary>
    public IReadOnlyList<string> RekeyFailed { get; private set; } = [];
    private readonly List<string> _rekeyFailed = [];

    /// <summary>The ids of those items, taken out of their decision by <see cref="SettleDecisions"/>.</summary>
    private readonly HashSet<Guid> _dropped = [];

    /// <summary>Before a decision or "Completa": nothing said yet.</summary>
    private void StartDecision()
    {
        _notUnsealed.Clear();
        NotUnsealedChanged = [];
        _changedSinceDecision.Clear();
        ChangedSinceDecision = [];
        _rekeyFailed.Clear();
        RekeyFailed = [];
        _dropped.Clear();
    }

    /// <summary>After a decision or "Completa": what is said to the person, and the items fetched for it forgotten.</summary>
    private void EndDecision()
    {
        NotUnsealedChanged = _notUnsealed.Distinct().Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        ChangedSinceDecision = _changedSinceDecision.Distinct().Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        RekeyFailed = _rekeyFailed.Distinct().Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        _fetchedWhole.Clear();
    }

    /// <summary>
    /// The items fetched whole to decide the kind of a collection (see <paramref name="decision"/> of EnsureFullCoreAsync), as the
    /// server gave them: fetched again only when the reading lists them with another date. A decision fetches each item once,
    /// before it is taken, not a second time when it is sealed again after the reading inside it. Emptied when a decision ends.
    /// </summary>
    private readonly Dictionary<Guid, JsonObject> _fetchedWhole = [];

    /// <remarks>
    /// <paramref name="decision"/>: fetched by an owner or administrator to decide the kind of a collection or to take it out of
    /// its key (counted apart by the server, see ServerSettings.MaxDecisionViewsPerMinute), kept in <see cref="_fetchedWhole"/>.
    /// Too many in little time: <see cref="TooManyOpensException"/>, never taken as an item that changed.
    /// </remarks>
    private async Task EnsureFullCoreAsync(VaultEntry e, bool decision = false)
    {
        // An entry of an archive read before the last download: nothing to fill (its copy in the new one is filled when opened).
        if (e.Element.Document != Database.File.Xml) return;
        if (!_items.TryGetValue(e.Uuid, out var old) || !old.Partial) return;
        JsonObject r;
        if (decision && _fetchedWhole.TryGetValue(old.Id, out var kept) && Open(kept) is { } keptInfo && keptInfo.Revision == old.Revision)
            r = (JsonObject)kept.DeepClone();
        else
        {
            try
            {
                r = await Account.Api.GetAsync(decision ? $"api/pk/ciphers/{old.Id}?decision=1" : $"api/pk/ciphers/{old.Id}")
                    ?? throw new ServerRefusedException("Empty answer", System.Net.HttpStatusCode.NotFound);
            }
            catch (ServerRefusedException ex) when (ex.Status == System.Net.HttpStatusCode.TooManyRequests) { throw new TooManyOpensException(); }
            if (decision) _fetchedWhole[old.Id] = (JsonObject)r.DeepClone();
        }
        // Given whole, it does not open or does not make sense as one item (its title one of its secrets, for one, see
        // Consistent): it stays as listed, without its secrets, never sealed again nor moved out of its key.
        var info = Open(r) ?? throw new ServerRefusedException("The item cannot be opened.", System.Net.HttpStatusCode.BadRequest);
        // The same item, in the same organization, sealed with the same key as in the list: a reserved item stays reserved
        // (another copy, opening with the organization key, would be sealed again with it at the next change).
        if (info.Id != old.Id || info.OrgId != old.OrgId)
            throw new ServerRefusedException("The server answered with another item: it was not opened.", System.Net.HttpStatusCode.BadRequest);
        // Sealed with another key than when listed: changed meanwhile (made ordinary or reserved elsewhere), or a server
        // that swaps it. Not opened now; the whole archive is read again, where the keys are checked as a whole.
        if (!SameKey(info.OwnerKey, old.OwnerKey))
            throw new ServerRefusedException("The item changed on the server meanwhile: it will be read again.", System.Net.HttpStatusCode.Conflict);
        // What was listed (and shown) under this id: the same item key (none: none in either), the same name and kind. The
        // content of another item sealed with the same key, given under this id, is never taken: sealed again later (moved
        // out of a reserved collection, made ordinary) it would reach whoever holds the organization key.
        if (!SameItem(old, info))
            throw new ServerRefusedException("The server answered with another item: it was not opened, the archive will be read again.",
                System.Net.HttpStatusCode.Conflict);
        info.Partial = false;
        info.Shown = old.Shown;
        // The secrets go into the entry already shown, without a new version.
        var group = e.Group;
        var fresh = AddEntry(group, info, r);
        fresh.Element.Remove();
        // In place: whoever holds this entry (the list, the detail) sees the secrets.
        e.Element.ReplaceNodes(fresh.Element.Nodes());
        info.Content = ContentOf(fresh);
        info.Personal = PersonalOf(fresh);
        _items[e.Uuid] = info;
    }

    // ================================================================ exit list

    /// <summary>
    /// The exit list of a member: the items they could reach that this user can open, in order of urgency, each with
    /// whether its password changed after <see cref="ExitListData.Reference"/> (when the member's access ended, or when
    /// the list was first opened). Reserved items count only if the member opened them; a hidden password still reached
    /// the member's devices, so it counts as received.
    /// </summary>
    public ExitList BuildExitList(ExitListData d, IReadOnlyDictionary<Guid, string> collectionNames)
    {
        var cols = d.Collections.ToDictionary(c => c.Id);
        var byId = _items.Values.Where(i => !i.Deleted).ToDictionary(i => i.Id);
        var entries = Database.Entries().ToDictionary(e => e.Uuid);
        var items = new List<ExitItem>();
        var notVisible = 0;
        foreach (var (id, itemCols) in d.Items)
        {
            if (!byId.TryGetValue(id, out var info) || !entries.TryGetValue(ToUuid(id), out var entry)) { notVisible++; continue; }
            var reached = itemCols.Where(cols.ContainsKey).Select(c => cols[c]).ToList();
            // Through "every item" (an administrator who sees all): every right.
            var viaAll = reached.Count == 0 && d.AllItems;
            var reserved = info.Reserved || (reached.Count > 0 && reached.All(c => c.Reserved));
            var opened = d.Opened.TryGetValue(id, out var o) ? o : (DateTime?)null;
            ExitPriority priority;
            ExitReason reason;
            // Reserved items reach a device only when opened, one at a time, and the server logs each opening.
            if (reserved) { priority = opened is null ? ExitPriority.NoNeed : ExitPriority.Opened; reason = opened is null ? ExitReason.ReservedNotOpened : ExitReason.OpenedReserved; }
            else
            {
                priority = ExitPriority.Received;
                var see = viaAll || reached.Any(c => c.SawPasswords);
                var edit = viaAll || reached.Any(c => c.CanEdit);
                reason = !see ? ExitReason.PasswordHidden : edit ? ExitReason.CouldEdit : ExitReason.ReadOnly;
            }
            var changed = PasswordChanged(info);
            var since = d.Reference is { } r && changed is { } ch && ch > r;
            var colName = itemCols.Select(c => collectionNames.GetValueOrDefault(c)).FirstOrDefault(n => n is not null) ?? "";
            items.Add(new ExitItem(id, entry, colName, priority, reason, opened, changed, since, d.Marks.ContainsKey(id)));
        }
        var ordered = items.OrderBy(i => i.Priority).ThenBy(i => i.Reason).ThenBy(i => i.Collection, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(i => i.Entry.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
        return new ExitList(d, ordered, notVisible);
    }

    /// <summary>When the password of an item was last changed: the date the apps keep, else the newest old password, else the item's change.</summary>
    private static DateTime? PasswordChanged(ItemInfo info)
    {
        static DateTime? Date(JsonNode? n) =>
            DateTime.TryParse(n?.ToString(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
        if (info.Type != 1) return info.Revision;
        var login = info.Plain["login"] as JsonObject;
        if (Date(login?["passwordRevisionDate"]) is { } rev) return rev;
        var old = (info.Plain["passwordHistory"] as JsonArray ?? []).OfType<JsonObject>().Select(h => Date(h["lastUsedDate"])).Where(x => x is not null).Max();
        return old;
    }

    // ================================================================ helpers

    private static string ToUuid(Guid id) => Convert.ToBase64String(id.ToByteArray());

    /// <summary>The id of the top group of an account's archive: the same for the same account on the same server.</summary>
    public static Guid RootId(string server, Guid user) =>
        new(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("passwordkept-root|" + server.TrimEnd('/').ToLowerInvariant() + "|" + user)).AsSpan(0, 16));
    private static void SetUuid(XElement e, Guid id) => VaultDatabase.SetChild(e, "UUID", ToUuid(id));

    /// <summary>
    /// The group of the folder or collection "A/B/C" under <paramref name="root"/>, with the id of the server.
    /// The groups above it that have no folder of their own ("A", "A/B") are made and recorded as virtual.
    /// </summary>
    private static VaultGroup RealGroup(VaultGroup root, string path, Guid id, IDictionary<string, GroupInfo> groups, Func<string, GroupInfo> virtualInfo)
    {
        var g = root;
        var parts = NormalPath(path).Split('/');
        for (var i = 0; i < parts.Length - 1; i++)
        {
            var next = g.Groups.FirstOrDefault(x => x.Name == parts[i]);
            if (next is null)
            {
                next = g.AddGroup(parts[i]);
                groups[next.Uuid] = virtualInfo(string.Join("/", parts[..(i + 1)]));
            }
            g = next;
        }
        // A virtual group of the same name becomes this one; a real one stays, and this is made next to it.
        var last = g.Groups.FirstOrDefault(x => x.Name == parts[^1] && groups.TryGetValue(x.Uuid, out var gi) && gi.Virtual);
        if (last is not null) groups.Remove(last.Uuid);
        else last = g.AddGroup(parts[^1]);
        SetUuid(last.Element, id);
        return last;
    }

    /// <summary>
    /// A path as the groups show it: each part trimmed and empty parts left out (" A / B " and "/A//B/" are "A/B"), as the
    /// Bitwarden apps show such names and as versions before 0.3.46 did: names written so by them never grow groups without
    /// a name. Only a name that is empty as a whole (or only slashes and spaces) stays one group without a name at its level,
    /// so a group named "" reads back as it was written. A folder or collection whose name only differs so is never renamed
    /// by itself.
    /// </summary>
    /// <remarks>
    /// What does not read back: a group inside a group without a name ("/B") is read one level up ("B"), and the group
    /// without a name stays where it is, empty of it. Telling those names apart from the ones of the Bitwarden apps would
    /// take a way of writing names those apps do not know.
    /// </remarks>
    internal static string NormalPath(string path) => string.Join("/", path.Split('/', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));

    private static string PathOf(VaultGroup g, VaultGroup root)
    {
        var names = new List<string>();
        for (var x = g; x is not null && x.Element != root.Element && !x.IsRoot; x = x.Parent) names.Add(x.Name.Replace('/', '-'));
        names.Reverse();
        return string.Join("/", names);
    }

    /// <summary>
    /// The organization <paramref name="g"/> belongs to: only the group made for an organization when the archive was built
    /// (or a group inside it) counts, never another group that carries its id.
    /// </summary>
    private static Guid? OrgOf(VaultGroup g, IDictionary<string, GroupInfo> groups) => OrgGroupOf(g, groups)?.Org;

    private static (Guid Org, VaultGroup Group)? OrgGroupOf(VaultGroup g, IDictionary<string, GroupInfo> groups)
    {
        for (var x = g; x is not null; x = x.Parent)
            if (IsOrgElement(x.Element, groups) is { } org) return (org, x);
        return null;
    }

    /// <summary>The organization whose very group <paramref name="e"/> is, or null.</summary>
    private static Guid? IsOrgElement(XElement e, IDictionary<string, GroupInfo> groups) =>
        e.Element("UUID")?.Value is { } uuid && groups.TryGetValue(uuid, out var gi) && gi.Kind == GroupKind.Org && ReferenceEquals(gi.Element, e)
            ? gi.OrgId : null;
}
