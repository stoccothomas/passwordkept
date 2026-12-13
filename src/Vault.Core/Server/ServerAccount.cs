// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>An organization the user belongs to, with its keys when the user has been confirmed.</summary>
public sealed class OrgInfo
{
    public Guid Id { get; init; }
    public Guid MemberId { get; init; }
    public string Name { get; init; } = "";
    /// <summary>0 owner, 1 admin, 2 user, 3 manager.</summary>
    public int Type { get; init; }
    /// <summary>0 invited, 1 accepted (waits for an administrator), 2 confirmed.</summary>
    public int Status { get; init; }
    /// <summary>The key of the items the Bitwarden apps see too.</summary>
    public SymmetricKey? Key { get; set; }
    /// <summary>The key of the reserved collections: only ever handed over with ML-KEM.</summary>
    public SymmetricKey? ReservedKey { get; set; }
    /// <summary>Whether this user received the keys post-quantum (ML-KEM) or only through RSA.</summary>
    public bool HasPqKeys { get; set; }
    /// <summary>Some member of the organization holds the reserved key already (as the server tells).</summary>
    public bool ReservedKeyExists { get; init; }
    /// <summary>Only owners and administrators make collections.</summary>
    public bool LimitCollectionCreation { get; init; } = true;
    /// <summary>Owners and administrators reach every collection.</summary>
    public bool AdminSeesAll { get; init; } = true;
    public bool IsOwner => Type == 0;
    /// <summary>This user reaches every collection of the organization.</summary>
    public bool SeesAll => IsAdmin && AdminSeesAll;
    /// <summary>This user may make collections.</summary>
    public bool CanCreateCollections => IsAdmin || !LimitCollectionCreation;
    public bool IsAdmin => Type is 0 or 1;
    public bool IsConfirmed => Status == 2;
    /// <summary>Account recovery: 0 off, 1 each member chooses, 2 everybody.</summary>
    public int RecoveryPolicy { get; init; }
    /// <summary>
    /// The recovery public key, only when its check opened with the organization key. Any member or former member holds that
    /// key and could make such a check: the key is trusted only once OrgKeyPins compared it with the one remembered here.
    /// </summary>
    public byte[]? RecoveryPublicKey { get; set; }
    /// <summary>This member's user key is sealed for recovery.</summary>
    public bool RecoveryEnrolled { get; set; }
    /// <summary>Owners and administrators who hold it: the private key of recovery, opened here.</summary>
    public byte[]? RecoverySeed { get; set; }
    /// <summary>The collections of the last synchronization, and whether the server marks each one reserved.</summary>
    public IReadOnlyDictionary<Guid, bool> CollectionsReserved { get; set; } = new Dictionary<Guid, bool>();
    /// <summary>
    /// Collections this user made ordinary from this computer since the keys were last checked: not a change made by the
    /// server (see ServerVault.KeyCheck).
    /// </summary>
    public IReadOnlySet<Guid> UnreservedHere { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// Collections this user made reserved from this computer since the keys were last checked: remembered as reserved at
    /// once, whatever the server says of them afterwards (see ServerVault.KeyCheck).
    /// </summary>
    public IReadOnlySet<Guid> ReservedHere { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// Collections this user deleted from this computer since the keys were last checked: no longer remembered as reserved
    /// (see OrgKeyPins), so that their absence is not taken for a collection the server hides.
    /// </summary>
    public IReadOnlySet<Guid> DeletedHere { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// The collections remembered as reserved on this computer at the last check of the keys (see OrgKeyPins.Check): they
    /// stay reserved whatever the server says of them.
    /// </summary>
    public IReadOnlySet<Guid> PinnedReserved { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// The collections of the last synchronization that list an item sealed with the reserved key (found only with that
    /// key): a sign that they are reserved, for a collection without a valid ordinary tag (see OrgKeyPins.Classify).
    /// </summary>
    public IReadOnlySet<Guid> CollectionsHoldingReserved { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// The tags of the kind of the collections of the last synchronization, opened with the reserved key (see
    /// <see cref="CollectionKind"/>): null for a tag that does not open (altered, not made with that key, made for another
    /// name, or of version 1). A collection without a tag is not listed. Empty without the reserved key.
    /// </summary>
    public IReadOnlyDictionary<Guid, CollectionKind.Tag?> CollectionTags { get; set; } = new Dictionary<Guid, CollectionKind.Tag?>();
    /// <summary>The tags as the server gave them (sent back as the one a new decision replaces, see <see cref="MakeKindTag"/>).</summary>
    public IReadOnlyDictionary<Guid, string> CollectionRawTags { get; set; } = new Dictionary<Guid, string>();
    /// <summary>The names of the collections of the last synchronization, in clear (what their tags hold).</summary>
    public IReadOnlyDictionary<Guid, string> CollectionNames { get; set; } = new Dictionary<Guid, string>();
    /// <summary>Collections ordinary by their tag (see OrgKeyPins): ordinary whatever else is seen of them.</summary>
    public IReadOnlySet<Guid> KindOrdinary { get; set; } = new HashSet<Guid>();
    /// <summary>Collections reserved by their tag, or for lack of one (see OrgKeyPins): reserved whatever the server says.</summary>
    public IReadOnlySet<Guid> KindReserved { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// Collections reserved here only because no valid tag says what they are, and nothing this computer knows says reserved
    /// (no reserved item, never remembered or made reserved here; the server saying reserved alone is not enough): made before the tags, by a Bitwarden app, by a member
    /// without the reserved key, or renamed without it. What they already hold stays sealed as it is; only new items get the
    /// reserved key (and then the collection is reserved, tagged so: it lists an item sealed with it). An administrator
    /// confirms them as ordinary from the Company page, seeing their names: never by itself.
    /// </summary>
    public IReadOnlySet<Guid> KindUnconfirmed { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// Collections reserved here (made or remembered reserved here, a reserved decision seen, or holding reserved items) without a valid reserved tag: an
    /// administrator's Passwordkept tags them reserved by itself (only ever reserved, see ServerVault).
    /// </summary>
    public IReadOnlySet<Guid> KindToRetag { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// The highest decision on the kind of each collection seen on this computer, of either kind (see OrgKeyPins and
    /// <see cref="CollectionKind.Raise"/>): an ordinary tag counts only when it is this one.
    /// </summary>
    public IReadOnlyDictionary<Guid, CollectionKind.Tag> KindTop { get; set; } = new Dictionary<Guid, CollectionKind.Tag>();

    /// <summary>
    /// The tag of a decision on the kind of a collection taken now, numbered one above the highest decision known here: the
    /// highest remembered on this computer (<see cref="KindTop"/>, of either kind), the number of its tag now when that opens
    /// with the reserved key, and the number written in a tag that does not open (another computer may remember a decision
    /// this one never saw), counted at most <see cref="RawAhead"/> above the highest remembered: a number only written by
    /// the server never uses up the room for later decisions. Null without the reserved key or the name of the collection.
    /// </summary>
    internal string? MakeKindTag(Guid collection, bool reserved, string? name = null)
    {
        if (ReservedKey is not { } r || (name ?? CollectionNames.GetValueOrDefault(collection)) is not { } n) return null;
        var top = KindTop.TryGetValue(collection, out var t) ? t.Seq : 0;
        var verified = CollectionTags.GetValueOrDefault(collection);
        return CollectionKind.Make(r, Id, collection, n, reserved, CollectionKind.Next(Math.Max(Math.Max(top, verified?.Seq ?? 0), RawNumber(collection, top))));
    }

    /// <summary>
    /// The number written in the tag of a collection that does not open with the reserved key, counted at most
    /// <see cref="RawAhead"/> above <paramref name="top"/>; 0 when its tag opens, or has no number.
    /// </summary>
    private long RawNumber(Guid collection, long top) =>
        CollectionTags.GetValueOrDefault(collection) is null && CollectionKind.Seq(CollectionRawTags.GetValueOrDefault(collection)) is { } s
            ? Math.Min(s, top + RawAhead) : 0;

    /// <summary>How far above the highest decision remembered here the number of a tag that does not open is counted (see <see cref="MakeKindTag"/>).</summary>
    public const long RawAhead = 1000;

    /// <summary>
    /// The tag of a collection renamed by an administrator, for its new name <paramref name="name"/>: an ordinary one keeps
    /// its decision, at the same number (a rename is no newer decision, so it never puts the collection above a reserved
    /// decision other computers remember), and only when its valid ordinary tag is the highest decision known here (also
    /// when the server says reserved now: the server alone never changes a decision), unless made reserved here; a reserved one (by a valid reserved tag, or by a sign of it) is tagged reserved anew. Anything else gets no
    /// tag: it waits for an administrator to confirm it. Null too without the reserved key or the role.
    /// </summary>
    internal string? RenameKindTag(Guid collection, string name)
    {
        if (!IsAdmin || ReservedKey is not { } r) return null;
        var tag = CollectionTags.GetValueOrDefault(collection);
        // Ordinary by a valid ordinary tag that is the highest decision known here: the same decision for the new name,
        // whatever the server says of it now (a rename never turns it reserved), unless made reserved here or listing a
        // reserved item (then it is tagged reserved by itself, see OrgKeyPins.Classify).
        var madeReserved = ReservedHere.Contains(collection) && !UnreservedHere.Contains(collection);
        if (tag is { Reserved: false } t && !madeReserved && KindTop.TryGetValue(collection, out var top) && top == t && !KindToRetag.Contains(collection))
            return CollectionKind.Make(r, Id, collection, name, false, t.Seq);
        return tag is { Reserved: true } || KindToRetag.Contains(collection) ? MakeKindTag(collection, true, name) : null;
    }

    /// <summary>
    /// The reserved tag an administrator's Passwordkept puts by itself on a collection of <see cref="KindToRetag"/>: when
    /// the highest decision known here is reserved, that same decision at its number (it is no newer decision, so an
    /// administrator's ordinary decision taken meanwhile, numbered above it, still wins on the server); otherwise a new one
    /// (see <see cref="MakeKindTag"/>).
    /// </summary>
    /// <remarks>
    /// The same numbers as <see cref="MakeKindTag"/>: a tag that does not open, numbered above that reserved decision (another
    /// computer may remember a decision this one never saw), is counted the same way, and the tag is then a new decision
    /// above it.
    /// </remarks>
    internal string? RetagKindTag(Guid collection) =>
        KindTop.TryGetValue(collection, out var top) && top.Reserved && ReservedKey is { } r && CollectionNames.TryGetValue(collection, out var name)
        && RawNumber(collection, top.Seq) <= top.Seq
            ? CollectionKind.Make(r, Id, collection, name, true, top.Seq)
            : MakeKindTag(collection, true);

    /// <summary>
    /// Whether a decision on the kind of this collection can be tagged here: the reserved key and its name (only of a
    /// collection this user is in), and with <paramref name="requireAdmin"/> an owner or administrator.
    /// </summary>
    public bool CanTagKind(Guid collection, bool requireAdmin) =>
        ReservedKey is not null && CollectionNames.ContainsKey(collection) && (!requireAdmin || IsAdmin);

    /// <summary>
    /// Whether this collection is reserved as decided by the tags, for a collection of the last synchronization; null when
    /// the tags do not decide (no reserved key, or no check of the kinds made).
    /// </summary>
    public bool? KindOf(Guid collection) => KindOrdinary.Contains(collection) ? false : KindReserved.Contains(collection) ? true : null;

    /// <summary>
    /// Whether a collection is reserved as this computer sees it, the one rule for the archive and the Company page: as the
    /// tags decided at the last reading; for one not read then, with the reserved key, ordinary only by a valid ordinary tag
    /// (<paramref name="tag"/> for <paramref name="name"/>) that is the highest decision known here, with the server saying
    /// ordinary too; without the reserved key, as the server says (<paramref name="flag"/>), or remembered as reserved.
    /// </summary>
    public bool ReservedAsSeen(Guid collection, bool flag, string? tag = null, string? name = null)
    {
        if (KindOf(collection) is { } kind) return kind;
        if (ReservedKey is { } rk)
            return flag || CollectionKind.Read(rk, Id, collection, name, tag) is not { Reserved: false } t
                   || CollectionKind.Raise(KindTop.TryGetValue(collection, out var top) ? top : null, t) != t;
        return flag || PinnedReserved.Contains(collection);
    }

    /// <summary>The recovery key remembered on this computer (a pin, see OrgKeyPins), when one was seen or made here.</summary>
    public string? PinnedRecovery { get; set; }
    /// <summary>The fingerprint of the organization key, read to each other by members and administrators (see <see cref="ServerAccount.OrgFingerprint"/>).</summary>
    public string? KeyFingerprint => Key is { } k ? ServerAccount.OrgFingerprint(k) : null;
    /// <summary>The fingerprint of the reserved key, read to each other like the one of the organization key (see <see cref="ServerAccount.ReservedFingerprint"/>).</summary>
    public string? ReservedKeyFingerprint => ReservedKey is { } r ? ServerAccount.ReservedFingerprint(r) : null;
    /// <summary>
    /// The recovery key was made on this computer, or its fingerprint was compared with whoever turned recovery on (see
    /// OrgKeyPins.ConfirmRecoveryCompared). A recovery key first seen here is "received, not compared": until then, nobody
    /// should take this computer's fingerprint as the one to check against.
    /// </summary>
    public bool RecoveryCompared { get; set; }
}

/// <summary>
/// A signed-in account on a Passwordkept Server: the keys opened on this computer, never sent anywhere.
/// The master key is derived here; the server receives only a hash of it.
/// </summary>
public sealed class ServerAccount : IDisposable
{
    public ServerApi Api { get; }
    public string Email { get; }
    public SymmetricKey UserKey { get; }
    internal byte[]? RsaPrivateKey { get; private set; }
    internal byte[]? PqSeed { get; private set; }
    /// <summary>Our own post-quantum public key, derived here from the private seed: never the one the server tells.</summary>
    public byte[]? PqPublicKey { get; private set; }
    /// <summary>Our own RSA public key (SPKI), derived here from the private key: never the one the server tells.</summary>
    public byte[]? RsaPublicKey => RsaPrivateKey is { } k ? BwCrypto.RsaPublicKey(k) : null;
    /// <summary>The fingerprint of this account's keys (<see cref="MemberFingerprint"/>), from the keys derived here.</summary>
    public string? MyFingerprint => MemberFingerprint(PqPublicKey, RsaPublicKey);

    /// <summary>
    /// The text of the refusal when the server tells a public key of this account other than the one its private key
    /// makes: the program sets it in the person's language.
    /// </summary>
    public static Func<string> OwnKeysChangedText { get; set; } = () =>
        "The server gives this account a public key that is not its own. Passwordkept does not go on: it could be a fake or tampered server.";
    /// <summary>Whether the server lets the Bitwarden apps in (then RSA copies of the organization key exist).</summary>
    public bool BitwardenApps { get; private set; }
    /// <summary>Whether the client may say a newer version is out; off when the administrator updates the clients.</summary>
    public bool ClientUpdateNotices { get; private set; } = true;
    public Guid UserId { get; private set; }
    public Dictionary<Guid, OrgInfo> Orgs { get; } = [];

    /// <summary>
    /// The organizations pinned on this computer for this server and e-mail (see OrgKeyPins.PinnedOrganizations). A
    /// Passwordkept server has one organization: when it lists more than one for this account, only the one pinned here is
    /// read; the others are left out whole (no keys taken, no collections, no items). With none pinned (or not set) none is
    /// read, and the archive opens with the personal items only (<see cref="OrganizationNotChosen"/>).
    /// </summary>
    public Func<IReadOnlySet<Guid>>? PinnedOrganizations { get; set; }

    /// <summary>
    /// The server listed more than one organization for this account at the last reading, and none of them is the one
    /// pinned here: none is used, only the personal items are open. The program says so.
    /// </summary>
    public bool OrganizationNotChosen { get; private set; }

    /// <summary>The organizations the server listed at the last reading that are left out whole (see <see cref="PinnedOrganizations"/>).</summary>
    public IReadOnlySet<Guid> IgnoredOrgs { get; private set; } = new HashSet<Guid>();
    /// <summary>The server has its organization already (one per server), whether or not this user is in it.</summary>
    public bool OrganizationExists { get; private set; }
    /// <summary>The name shown to colleagues next to the e-mail; null when none was given.</summary>
    public string? Name { get; private set; }
    /// <summary>An administrator recovered this account: a new master password must be chosen before anything else.</summary>
    public bool MustChangePassword { get; private set; }
    private KdfSettings _kdf = KdfSettings.Default;
    private string _deviceId = "", _deviceName = "";

    /// <summary>The longest name the server keeps, as in the Bitwarden apps.</summary>
    public const int MaxNameLength = 50;

    /// <summary>A name as the server keeps it: trimmed, empty means none.</summary>
    public static string? CleanName(string? name)
    {
        var n = name?.Trim() ?? "";
        return n.Length == 0 ? null : n.Length > MaxNameLength ? n[..MaxNameLength] : n;
    }

    /// <summary>Changes the name shown to colleagues; an empty one removes it.</summary>
    public async Task SetNameAsync(string? name)
    {
        var clean = CleanName(name);
        var profile = await Api.PutAsync("api/accounts/profile", new { name = clean ?? "" });
        Name = profile?["name"]?.ToString() is { Length: > 0 } n ? n : null;
    }

    private ServerAccount(ServerApi api, string email, SymmetricKey userKey)
    {
        Api = api;
        Email = email;
        UserKey = userKey;
    }

    /// <summary>The server settings for the client; an older server without them leaves the defaults.</summary>
    public async Task ReadSettingsAsync()
    {
        try
        {
            var settings = await Api.GetAsync("api/pk/settings");
            ClientUpdateNotices = (bool?)settings?["clientUpdateNotices"] ?? true;
            LeakDatabase = settings?["leakDatabase"]?.ToString() ?? "off";
            LeakDatabaseDate = DateTime.TryParse(settings?["leakDatabaseDate"]?.ToString(), null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d : null;
            TenantDomains = settings?["tenantDomains"] is System.Text.Json.Nodes.JsonArray a
                ? a.Select(x => x?.ToString() ?? "").Where(x => x.Length > 0).ToList() : [];
            CanAddTenantDomains = (bool?)settings?["canAddTenantDomains"] ?? false;
            OfflineAllowed = (bool?)settings?["offlineAllowed"] ?? false;
            OfflineKnown = true;
        }
        // Only a server that does not have these settings at all (an older version) leaves the defaults. Any other refusal
        // (in trouble, too many requests, a session to renew) says nothing new: what was read before stays.
        catch (ServerRefusedException e) when (e.Status == System.Net.HttpStatusCode.NotFound)
        {
            ClientUpdateNotices = true; LeakDatabase = "off"; TenantDomains = []; CanAddTenantDomains = false; OfflineAllowed = false;
            OfflineKnown = true;
        }
        catch (ServerRefusedException) { }
    }

    /// <summary>This user is owner or administrator: may add a domain to <see cref="TenantDomains"/> for everybody.</summary>
    public bool CanAddTenantDomains { get; private set; }

    /// <summary>Takes a domain off the company list again.</summary>
    public async Task RemoveTenantDomainAsync(string domain)
    {
        var answer = await Api.DeleteAsync("api/pk/tenant-domains/" + Uri.EscapeDataString(domain));
        if (answer?["tenantDomains"] is System.Text.Json.Nodes.JsonArray a)
            TenantDomains = a.Select(x => x?.ToString() ?? "").Where(x => x.Length > 0).ToList();
    }

    /// <summary>Adds a domain with one address per customer for the whole company; the list as the server keeps it.</summary>
    public async Task AddTenantDomainAsync(string domain)
    {
        var answer = await Api.PostAsync("api/pk/tenant-domains", new { domain });
        if (answer?["tenantDomains"] is System.Text.Json.Nodes.JsonArray a)
            TenantDomains = a.Select(x => x?.ToString() ?? "").Where(x => x.Length > 0).ToList();
    }

    /// <summary>Domains where each customer has a name of their own ("gestionale.example"), added in the console: see <see cref="Browser.PublicSuffix"/>.</summary>
    public IReadOnlyList<string> TenantDomains { get; private set; } = [];

    /// <summary>The leaked-password database of the server: "ready", "building" or "off" (also for an older server).</summary>
    public string LeakDatabase { get; private set; } = "off";
    /// <summary>The date of the lists in the server's database, when it is ready.</summary>
    public DateTime? LeakDatabaseDate { get; private set; }

    /// <summary>
    /// Why these key settings are refused, or null: too weak (PBKDF2 under 600,000 iterations, Argon2 under 2 passes,
    /// 16 MiB or 1 lane) or so heavy that the program would hang.
    /// </summary>
    public static string? KdfProblem(KdfSettings k) => k.Type switch
    {
        KdfType.Pbkdf2 when k.Iterations < 600_000 => "The server asks for key settings that are too weak.",
        KdfType.Pbkdf2 when k.Iterations > 20_000_000 => "The server asks for key settings that are too heavy.",
        KdfType.Argon2id when k.Iterations < 2 || k.MemoryMiB is not >= 16 || k.Parallelism is not >= 1 => "The server asks for key settings that are too weak.",
        KdfType.Argon2id when k.Iterations > 20 || k.MemoryMiB > 1024 || k.Parallelism > 16 => "The server asks for key settings that are too heavy.",
        KdfType.Pbkdf2 or KdfType.Argon2id => null,
        _ => "The server asks for key settings this program does not know.",
    };

    /// <summary>The key derivation of new accounts: Argon2id, 64 MiB, 3 passes, 4 lanes.</summary>
    public static KdfSettings NewAccountKdf => KdfSettings.DefaultArgon2;

    public static async Task<ServerAccount> SignInAsync(string url, string email, string password, string deviceId, string deviceName,
        HttpMessageHandler? handler = null)
    {
        email = email.Trim().ToLowerInvariant();
        var api = new ServerApi(url, handler);
        try
        {
            var pre = await api.PreloginAsync(email);
            if (pre["kdf"] is null) throw new ServerRefusedException("This address is not a Passwordkept server.", System.Net.HttpStatusCode.NotFound);
            var kdf = new KdfSettings((KdfType)((int?)pre["kdf"] ?? 0), (int?)pre["kdfIterations"] ?? 600_000,
                (int?)pre["kdfMemory"], (int?)pre["kdfParallelism"]);
            // The settings come from the server before signing in: a server (or someone posing as it) asking for weak
            // ones would get a hash of the master password easy to break.
            if (KdfProblem(kdf) is { } problem) throw new ServerRefusedException(problem, System.Net.HttpStatusCode.BadRequest);
            var mk = await Task.Run(() => BwCrypto.MasterKey(password, email, kdf));
            var token = await api.LoginAsync(email, BwCrypto.MasterPasswordHash(mk, password), deviceId, deviceName);
            SymmetricKey userKey;
            try { userKey = new SymmetricKey(BwCrypto.Decrypt(token["Key"]!.ToString(), BwCrypto.StretchMasterKey(mk))); }
            finally { CryptographicOperations.ZeroMemory(mk); }
            var acc = new ServerAccount(api, email, userKey)
            {
                _kdf = kdf, _deviceId = deviceId, _deviceName = deviceName,
                MustChangePassword = (bool?)token["ForcePasswordReset"] ?? false,
            };
            acc.EncryptedUserKey = token["Key"]!.ToString();
            acc.EncryptedPrivateKey = token["PrivateKey"]?.ToString() is { Length: > 0 } epk ? epk : null;
            if (token["PrivateKey"]?.ToString() is { Length: > 0 } pk) acc.RsaPrivateKey = BwCrypto.Decrypt(pk, userKey);
            acc.BitwardenApps = (bool?)(await api.ConfigAsync())["passwordkept"]?["bitwardenApps"] ?? true;
            await acc.ReadProfileAsync(await api.GetAsync("api/accounts/profile") ?? []);
            await acc.ReadSettingsAsync();
            return acc;
        }
        catch
        {
            api.Dispose();
            throw;
        }
    }

    // ------------------------------------------------------------ without the server

    /// <summary>The user key sealed with the master password, as the server keeps it: what opens the copy on the computer.</summary>
    public string EncryptedUserKey { get; private set; } = "";
    public string? EncryptedPrivateKey { get; private set; }
    public KdfSettings Kdf => _kdf;

    /// <summary>Opened from the copy on the computer, the server not reachable: <see cref="ReconnectAsync"/> signs in when it is back.</summary>
    public bool IsOffline { get; private set; }
    /// <summary>
    /// Whether <see cref="OfflineAllowed"/> was read from the server (or from a copy made with it). Until then the copy on
    /// the computer is neither written nor deleted.
    /// </summary>
    public bool OfflineKnown { get; private set; }

    /// <summary>The administrator lets this user keep the archive on the computer (from the server settings).</summary>
    public bool OfflineAllowed { get; private set; }
    private string? _offlineHash;

    /// <summary>
    /// The account opened with the master password and the copy on the computer, without asking the server.
    /// A wrong password does not open the user key: <see cref="System.Security.Cryptography.CryptographicException"/>.
    /// </summary>
    public static async Task<ServerAccount> OpenOfflineAsync(string url, string email, KdfSettings kdf, string encryptedUserKey, string? encryptedPrivateKey,
        string password, string deviceId, string deviceName, HttpMessageHandler? handler = null)
    {
        email = email.Trim().ToLowerInvariant();
        if (KdfProblem(kdf) is { } problem) throw new InvalidDataException(problem);
        var mk = await Task.Run(() => BwCrypto.MasterKey(password, email, kdf));
        SymmetricKey userKey;
        string hash;
        try
        {
            userKey = new SymmetricKey(BwCrypto.Decrypt(encryptedUserKey, BwCrypto.StretchMasterKey(mk)));
            hash = BwCrypto.MasterPasswordHash(mk, password);
        }
        finally { CryptographicOperations.ZeroMemory(mk); }
        var acc = new ServerAccount(new ServerApi(url, handler), email, userKey)
        {
            _kdf = kdf, _deviceId = deviceId, _deviceName = deviceName, _offlineHash = hash,
            IsOffline = true, OfflineAllowed = true, OfflineKnown = true,
            EncryptedUserKey = encryptedUserKey, EncryptedPrivateKey = encryptedPrivateKey,
        };
        if (encryptedPrivateKey is not null) acc.RsaPrivateKey = BwCrypto.Decrypt(encryptedPrivateKey, userKey);
        return acc;
    }

    /// <summary>Signed in again but the reading after it failed: back to working on the copy (signs in again next time).</summary>
    internal void BackOffline() { if (_offlineHash is not null) IsOffline = true; }

    /// <summary>Everything after the sign-in went through: the master password hash is not kept any more.</summary>
    internal void Reconnected() => _offlineHash = null;

    /// <summary>Whether the copy on the computer was made with the administrator's permission (an older copy: yes).</summary>
    internal void UseOfflinePermission(bool allowed) { OfflineAllowed = allowed; OfflineKnown = true; }

    /// <summary>The settings read at the last synchronization, kept with the copy on the computer.</summary>
    internal void UseOfflineSettings(IReadOnlyList<string> tenants) => TenantDomains = tenants;

    /// <summary>
    /// Signs in to the server again after working without it. Throws as a sign-in does (network, refused);
    /// a refusal means the password changed elsewhere or the account was disabled.
    /// </summary>
    public async Task ReconnectAsync()
    {
        if (!IsOffline || _offlineHash is null) return;
        var token = await Api.LoginAsync(Email, _offlineHash, _deviceId, _deviceName);
        MustChangePassword = (bool?)token["ForcePasswordReset"] ?? false;
        // The keys sealed with the master password are kept as they were: the sign-in used the same password, so they
        // cannot have changed, and taking the server's would let it make every later copy on the computer unopenable.
        BitwardenApps = (bool?)(await Api.ConfigAsync())["passwordkept"]?["bitwardenApps"] ?? true;
        await ReadSettingsAsync();
        // Online only when everything above went through: otherwise the next try signs in again.
        IsOffline = false;
    }

    /// <summary>
    /// Creates the account of an invited address, with keys made here (RSA for the Bitwarden apps, ML-KEM for Passwordkept). <paramref name="inviteCode"/> is the code the administrator gave
    /// with the invitation (XXXX-XXXX-XXXX): without it the server refuses, so knowing the address is not enough.
    /// </summary>
    public static async Task RegisterAsync(string url, string email, string password, string? name, string? inviteCode, HttpMessageHandler? handler = null)
    {
        email = email.Trim().ToLowerInvariant();
        using var api = new ServerApi(url, handler);
        var kdf = NewAccountKdf;
        var mk = await Task.Run(() => BwCrypto.MasterKey(password, email, kdf));
        var userKey = SymmetricKey.New();
        var (pub, priv) = BwCrypto.NewKeyPair();
        var (pqPub, pqSeed) = PqCrypto.NewKeyPair();
        await api.RegisterAsync(new
        {
            email, name = CleanName(name), pkInviteCode = inviteCode?.Trim(),
            masterPasswordHash = BwCrypto.MasterPasswordHash(mk, password),
            key = BwCrypto.Encrypt(userKey.Bytes, BwCrypto.StretchMasterKey(mk)),
            kdf = (int)kdf.Type, kdfIterations = kdf.Iterations, kdfMemory = kdf.MemoryMiB, kdfParallelism = kdf.Parallelism,
            keys = new { publicKey = Convert.ToBase64String(pub), encryptedPrivateKey = BwCrypto.Encrypt(priv, userKey) },
            pqKeys = new { publicKey = Convert.ToBase64String(pqPub), encryptedPrivateKey = BwCrypto.Encrypt(pqSeed, userKey) },
        });
        CryptographicOperations.ZeroMemory(mk);
        CryptographicOperations.ZeroMemory(pqSeed);
        CryptographicOperations.ZeroMemory(priv);
    }

    /// <summary>
    /// Reads the profile of a synchronization: the post-quantum keys (created now if this account was made
    /// by a Bitwarden app) and the keys of the organizations.
    /// </summary>
    internal async Task ReadProfileAsync(JsonObject profile)
    {
        UserId = Guid.Parse(profile["id"]!.ToString());
        Name = profile["name"]?.ToString() is { Length: > 0 } name ? name : null;
        if (profile["pqPrivateKey"]?.ToString() is { Length: > 0 } pq)
        {
            // The public key is derived from our own seed: a server telling another one (its own, to read what the
            // others seal for us, or what we seal for ourselves) is caught here and nothing goes on.
            var seed = BwCrypto.Decrypt(pq, UserKey);
            var pub = PqCrypto.PublicKeyOf(seed);
            if (profile["pqPublicKey"]?.ToString() is { Length: > 0 } told && !SameKey(told, pub))
            {
                CryptographicOperations.ZeroMemory(seed);
                throw new ServerVault.KeysChangedException(OwnKeysChangedText());
            }
            PqSeed = seed;
            PqPublicKey = pub;
        }
        else if (PqSeed is null && !IsOffline)
        {
            // An account made by a Bitwarden app has none yet. A server could also drop the key pair to have a new one
            // made: the person is told (MadeNewKeys), and the administrators see a new fingerprint to check.
            var (pub, seed) = PqCrypto.NewKeyPair();
            await Api.PostAsync("api/pk/keys", new { publicKey = Convert.ToBase64String(pub), encryptedPrivateKey = BwCrypto.Encrypt(seed, UserKey) });
            PqSeed = seed;
            PqPublicKey = pub;
            MadeNewKeys = true;
        }

        OrganizationExists = (bool?)profile["pkOrganizationExists"] ?? false;
        // Replaced whole while nothing else reads them: what is made here is written to the pins from other threads too
        // (see NoteMadeHere), never while the organizations are half read.
        lock (_stateLock)
        {
            Orgs.Clear();
            // An organization listed twice (with other keys or other rules in one copy) is left out: which copy is the real
            // one cannot be told, and one of them could be made to look like the other. One without a valid id too.
            var listed = (profile["organizations"]?.AsArray() ?? []).OfType<JsonObject>()
                .Select(o => (Json: o, Id: Guid.TryParse(o["id"]?.ToString(), out var g) ? g : Guid.Empty)).Where(o => o.Id != Guid.Empty).ToList();
            var twice = listed.GroupBy(o => o.Id).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet();
            var use = listed.Where(o => !twice.Contains(o.Id)).ToList();
            // One organization per server: more than one listed, only the one pinned here is read, the others are never
            // opened. None pinned (the first reading, or a server listing several from the start): none.
            var ids = listed.Select(o => o.Id).ToHashSet();
            OrganizationNotChosen = false;
            IgnoredOrgs = new HashSet<Guid>();
            if (ids.Count > 1)
            {
                var pinned = PinnedOrganizations?.Invoke() ?? new HashSet<Guid>();
                use = use.Where(o => pinned.Contains(o.Id)).ToList();
                if (use.Count != 1) use = [];
                OrganizationNotChosen = use.Count == 0;
                IgnoredOrgs = ids.Where(id => !use.Any(o => o.Id == id)).ToHashSet();
            }
            foreach (var (o, orgId) in use)
            {
                var org = new OrgInfo
                {
                    Id = orgId,
                    MemberId = Guid.TryParse(o["organizationUserId"]?.ToString(), out var mid) ? mid : Guid.Empty,
                    Name = o["name"]?.ToString() ?? "",
                    Type = (int?)o["type"] ?? 2,
                    Status = (int?)o["status"] ?? 0,
                    ReservedKeyExists = (bool?)o["reservedKeyExists"] ?? false,
                    LimitCollectionCreation = (bool?)o["limitCollectionCreation"] ?? true,
                    AdminSeesAll = (bool?)o["allowAdminAccessToAllCollectionItems"] ?? true,
                    RecoveryPolicy = (int?)o["pkRecoveryPolicy"] ?? 0,
                    RecoveryEnrolled = (bool?)o["pkRecoveryEnrolled"] ?? false,
                };
                // Post-quantum first: the organization key and the reserved key together (128 bytes).
                if (o["pqKey"]?.ToString() is { Length: > 0 } sealedPq && PqSeed is not null && TryOpenPq(sealedPq) is { Length: 128 } both)
                {
                    org.Key = new SymmetricKey(both[..64]);
                    org.ReservedKey = new SymmetricKey(both[64..128]);
                    org.HasPqKeys = true;
                    CryptographicOperations.ZeroMemory(both);
                }
                // Without a post-quantum copy, or with one that does not open (altered): the RSA copy, if any.
                else if (o["key"]?.ToString() is { Length: > 0 } rsa && RsaPrivateKey is not null)
                    org.Key = new SymmetricKey(BwCrypto.DecryptRsa(rsa, RsaPrivateKey));
                if (o["pkRecoveryPublicKey"]?.ToString() is { Length: > 0 } recPub && org.Key is not null
                    && o["pkRecoveryPublicKeyCheck"]?.ToString() is { Length: > 0 } check && RecoveryKeyChecks(recPub, check, org.Key))
                    org.RecoveryPublicKey = Convert.FromBase64String(recPub);
                // The private key of recovery only when it makes the checked public key: a seed of the server's own would have
                // this administrator recover members with a key pair the server knows.
                if (o["pkRecoveryKey"]?.ToString() is { Length: > 0 } recSeed && PqSeed is not null && org.RecoveryPublicKey is not null
                    && TryOpenPq(recSeed) is { } openedSeed)
                {
                    if (MakesPublicKey(openedSeed, org.RecoveryPublicKey)) org.RecoverySeed = openedSeed;
                    else CryptographicOperations.ZeroMemory(openedSeed);
                }
                Orgs[org.Id] = org;
            }
            // An organization whose rule enrolls everybody is NOT joined here: the user key would go to whoever holds the
            // recovery key, and a server could make up such an organization. The program asks (RecoveryRequired), showing
            // the fingerprint of the recovery key to check with the administrator.
        }
    }

    private static bool MakesPublicKey(byte[] seed, byte[] publicKey)
    {
        try { return CryptographicOperations.FixedTimeEquals(PqCrypto.PublicKeyOf(seed), publicKey); }
        catch (Exception) { return false; } // a seed of the wrong size, for one: not the key
    }

    /// <summary>
    /// Passwordkept made a new post-quantum key pair for this account at the sign-in (the server had none): shown once to
    /// the person, see <see cref="TakeNewKeysNotice"/>.
    /// </summary>
    public bool MadeNewKeys { get; private set; }

    /// <summary>Whether to tell the person about <see cref="MadeNewKeys"/>: true once, then false.</summary>
    public bool TakeNewKeysNotice()
    {
        var made = MadeNewKeys;
        MadeNewKeys = false;
        return made;
    }

    /// <summary>
    /// What this user decided or made from this computer since the keys were last checked, kept for each organization by
    /// itself (each organization remembers only what was made on its own collections, see OrgKeyPins): the collections made
    /// reserved (<see cref="OrgInfo.ReservedHere"/>), the decisions on their kinds tagged here, the collections deleted
    /// (<see cref="OrgInfo.DeletedHere"/>). Written only through the Note… methods, which name the organization; read as
    /// copies. Guarded by a lock: the tagging in the background writes here too.
    /// </summary>
    private sealed class MadeHereOfOrg
    {
        public readonly HashSet<Guid> Reserved = [];
        public readonly Dictionary<Guid, CollectionKind.Tag> Tags = [];
        public readonly HashSet<Guid> Deleted = [];
    }

    private readonly Dictionary<Guid, MadeHereOfOrg> _madeHere = [];
    private readonly Lock _madeHereLock = new();

    private MadeHereOfOrg MadeOf(Guid org) => _madeHere.TryGetValue(org, out var m) ? m : _madeHere[org] = new MadeHereOfOrg();

    /// <summary>Made reserved here, with the number of the tag sent when one was (see <see cref="OrgInfo.ReservedHere"/>).</summary>
    internal void NoteReservedHere(Guid org, Guid collection, CollectionKind.Tag? tag)
    {
        lock (_madeHereLock)
        {
            var m = MadeOf(org);
            m.Reserved.Add(collection);
            if (tag is { } t) m.Tags[collection] = t;
        }
    }

    /// <summary>Made ordinary here, with the tag sent: no longer made reserved here.</summary>
    internal void NoteOrdinaryHere(Guid org, Guid collection, CollectionKind.Tag tag)
    {
        lock (_madeHereLock)
        {
            var m = MadeOf(org);
            m.Reserved.Remove(collection);
            m.Tags[collection] = tag;
        }
    }

    /// <summary>A decision tagged here that changes nothing else (a rename, a collection tagged reserved by itself).</summary>
    internal void NoteDecisionHere(Guid org, Guid collection, CollectionKind.Tag tag)
    {
        lock (_madeHereLock) MadeOf(org).Tags[collection] = tag;
    }

    /// <summary>Deleted here: no longer made reserved here (see <see cref="OrgInfo.DeletedHere"/>).</summary>
    internal void NoteDeletedHere(Guid org, Guid collection)
    {
        lock (_madeHereLock)
        {
            var m = MadeOf(org);
            m.Deleted.Add(collection);
            m.Reserved.Remove(collection);
        }
    }

    internal HashSet<Guid> ReservedHereOf(Guid org)
    {
        lock (_madeHereLock) return _madeHere.TryGetValue(org, out var m) ? [.. m.Reserved] : [];
    }

    internal Dictionary<Guid, CollectionKind.Tag> KindTagsHereOf(Guid org)
    {
        lock (_madeHereLock) return _madeHere.TryGetValue(org, out var m) ? new(m.Tags) : [];
    }

    internal HashSet<Guid> DeletedHereOf(Guid org)
    {
        lock (_madeHereLock) return _madeHere.TryGetValue(org, out var m) ? [.. m.Deleted] : [];
    }

    /// <summary>Forgets what was made here (once the keys were checked with it, see ServerVault).</summary>
    internal void ClearMadeHere()
    {
        lock (_madeHereLock) _madeHere.Clear();
    }

    /// <summary>The reserved keys this user made from this computer (organization → pin of the key): pinned at once, see OrgKeyPins.</summary>
    internal Dictionary<Guid, string> ReservedMadeHere { get; } = [];

    /// <summary>The recovery public keys this user made from this computer (organization → key): pinned at once, see OrgKeyPins.</summary>
    internal Dictionary<Guid, byte[]> RecoveryMadeHere { get; } = [];

    /// <summary>
    /// Called when this user made something from this computer that must be remembered here at once (a reserved collection,
    /// the recovery key): the program writes it with the keys of the organizations (OrgKeyPins.PinMadeHere).
    /// </summary>
    public Action<ServerAccount>? MadeHere { get; set; }

    /// <summary>
    /// Written to the pins under the lock that <see cref="ReadProfileAsync"/> takes to replace the organizations: from the
    /// thread of the interface, or from the tagging in the background while a reading runs, never on organizations half read.
    /// </summary>
    internal void NoteMadeHere()
    {
        lock (_stateLock) MadeHere?.Invoke(this);
    }

    /// <summary>Taken while the organizations are replaced (<see cref="ReadProfileAsync"/>) and while what is made here is pinned (<see cref="NoteMadeHere"/>).</summary>
    private readonly Lock _stateLock = new();

    private readonly List<string> _madeReservedKeys = [];

    /// <summary>
    /// Passwordkept made the reserved key of an organization at this sign-in (the server said nobody had one): the names
    /// of those organizations, given once. If someone did have one, the reserved collections are now split in two.
    /// </summary>
    public IReadOnlyList<string> TakeReservedKeyNotice()
    {
        var names = _madeReservedKeys.ToList();
        _madeReservedKeys.Clear();
        return names;
    }

    internal void MadeReservedKey(OrgInfo org) => _madeReservedKeys.Add(org.Name);

    /// <summary>
    /// The fingerprint of an organization key as people read it to each other (six groups of four characters): a member
    /// refused because the key changed compares it with the one an administrator sees in the Company page.
    /// </summary>
    public static string OrgFingerprint(SymmetricKey key)
    {
        var h = Convert.ToHexString(SHA256.HashData([.. "passwordkept organization key v1"u8, .. key.Bytes]))[..24];
        return string.Join("-", Enumerable.Range(0, 6).Select(i => h.Substring(i * 4, 4)));
    }

    /// <summary>
    /// The fingerprint of the reserved key of an organization, as people read it (six groups of four characters): a member
    /// asked to take a reserved key for the first time compares it with the one an administrator sees in the Company page.
    /// </summary>
    public static string ReservedFingerprint(SymmetricKey key)
    {
        var h = Convert.ToHexString(SHA256.HashData([.. "passwordkept reserved key v1"u8, .. key.Bytes]))[..24];
        return string.Join("-", Enumerable.Range(0, 6).Select(i => h.Substring(i * 4, 4)));
    }

    private static bool SameKey(string base64, byte[] key)
    {
        try { return CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(base64), key); }
        catch (FormatException) { return false; }
    }

    /// <summary>
    /// Organizations whose rule asks every member to join account recovery, not joined yet: the program asks the person,
    /// with the fingerprint of the recovery key (<see cref="Fingerprint"/>), before calling <see cref="SetRecoveryAsync"/>.
    /// </summary>
    public IReadOnlyList<OrgInfo> RecoveryRequired =>
        Orgs.Values.Where(o => o.IsConfirmed && o.RecoveryPolicy == 2 && !o.RecoveryEnrolled && o.RecoveryPublicKey is not null).ToList();

    /// <summary>
    /// What identifies the keys of each organization on this account: the organization key and the reserved key.
    /// The program remembers them the first time and refuses an archive whose keys changed (a server handing out keys
    /// of its own to read what is written next).
    /// </summary>
    public IReadOnlyDictionary<Guid, (string Key, string? Reserved)> OrgKeyFingerprints() =>
        Orgs.Values.Where(o => o.Key is not null).ToDictionary(o => o.Id,
            o => (KeyFingerprint(o.Key!.Bytes), o.ReservedKey is { } r ? KeyFingerprint(r.Bytes) : null));

    internal static string KeyFingerprint(byte[] key) =>
        Convert.ToHexStringLower(SHA256.HashData([.. "passwordkept org key pin v1"u8, .. key]))[..32];

    private static bool RecoveryKeyChecks(string publicKey, string check, SymmetricKey orgKey)
    {
        try { return CryptographicOperations.FixedTimeEquals(BwCrypto.Decrypt(check, orgKey), SHA256.HashData(Convert.FromBase64String(publicKey))); }
        catch (Exception e) when (e is CryptographicException or FormatException) { return false; }
    }

    /// <summary>
    /// Enrolls this member in account recovery (the user key sealed with the organization's recovery public key, ML-KEM)
    /// or, when the rule lets each member choose, takes them out.
    /// </summary>
    public async Task SetRecoveryAsync(OrgInfo org, bool enrolled)
    {
        if (enrolled)
        {
            if (org.RecoveryPublicKey is null) throw new ServerRefusedException("Account recovery is not on.", System.Net.HttpStatusCode.BadRequest);
            await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/enrollment", new { resetPasswordKey = PqCrypto.Seal(UserKey.Bytes, org.RecoveryPublicKey) });
        }
        else await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/enrollment", new { resetPasswordKey = (string?)null });
        org.RecoveryEnrolled = enrolled;
    }

    /// <summary>
    /// Changes the master password: the user key stays and is sealed again; every other session ends, and this one
    /// signs in again with the new password.
    /// </summary>
    public async Task ChangePasswordAsync(string currentPassword, string newPassword)
    {
        var current = await Task.Run(() => BwCrypto.MasterKey(currentPassword, Email, _kdf));
        var next = await Task.Run(() => BwCrypto.MasterKey(newPassword, Email, _kdf));
        try
        {
            var newHash = BwCrypto.MasterPasswordHash(next, newPassword);
            var key = BwCrypto.Encrypt(UserKey.Bytes, BwCrypto.StretchMasterKey(next));
            await Api.PostAsync("api/accounts/password", new
            {
                masterPasswordHash = BwCrypto.MasterPasswordHash(current, currentPassword),
                newMasterPasswordHash = newHash,
                key,
            });
            await Api.LoginAsync(Email, newHash, _deviceId, _deviceName);
            MustChangePassword = false;
            EncryptedUserKey = key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(current);
            CryptographicOperations.ZeroMemory(next);
        }
    }

    private byte[]? TryOpenPq(string sealedValue)
    {
        try { return PqCrypto.Open(sealedValue, PqSeed!); }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException) { return null; }
    }

    /// <summary>
    /// A short fingerprint of a post-quantum public key ("4F2A-9C1B-…", five groups): the recovery key of an organization,
    /// read to each other by the member and the administrator before joining, so that a server that swapped it is found out.
    /// </summary>
    public static string Fingerprint(byte[] pqPublicKey)
    {
        var h = Convert.ToHexString(SHA256.HashData(pqPublicKey))[..20];
        return string.Join("-", Enumerable.Range(0, 5).Select(i => h.Substring(i * 4, 4)));
    }

    /// <summary>
    /// The fingerprint of a member's keys, the post-quantum one and the RSA one together ("4F2A-9C1B-…", six groups):
    /// the administrator and the member read it to each other before a confirmation. Both keys are in it, so a server
    /// that swaps either one is found out; null when there is no key at all.
    /// </summary>
    public static string? MemberFingerprint(byte[]? pqPublicKey, byte[]? rsaPublicKey)
    {
        if (pqPublicKey is null && rsaPublicKey is null) return null;
        pqPublicKey ??= [];
        rsaPublicKey ??= [];
        var len = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(len, pqPublicKey.Length);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(len.AsSpan(4), rsaPublicKey.Length);
        var h = Convert.ToHexString(SHA256.HashData([.. "passwordkept member keys v2"u8, .. len, .. pqPublicKey, .. rsaPublicKey]))[..24];
        return string.Join("-", Enumerable.Range(0, 6).Select(i => h.Substring(i * 4, 4)));
    }

    /// <summary>The organization keys of <paramref name="org"/> sealed with ML-KEM for the owner of <paramref name="pqPublicKey"/>.</summary>
    public static string SealOrgKeys(OrgInfo org, byte[] pqPublicKey) =>
        PqCrypto.Seal([.. org.Key!.Bytes, .. org.ReservedKey!.Bytes], pqPublicKey);

    /// <summary>A key for data kept on this computer only (the browser links of a server account).</summary>
    internal SymmetricKey LocalKey() =>
        new(HKDF.DeriveKey(HashAlgorithmName.SHA256, UserKey.Bytes, 64, info: "passwordkept local data v1"u8.ToArray()));

    /// <summary>The key of the copy of the archive on the computer: not the one of the browser links.</summary>
    internal SymmetricKey OfflineKey() =>
        new(HKDF.DeriveKey(HashAlgorithmName.SHA256, UserKey.Bytes, 64, info: "passwordkept offline copy v2"u8.ToArray()));

    /// <summary>Locked or signed out: nothing more is written for this account (a copy scheduled a moment before, for one).</summary>
    public bool Disposed { get; private set; }

    public void Dispose()
    {
        Disposed = true;
        Api.Dispose();
    }
}
