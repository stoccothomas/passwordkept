// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// A decision on the kind of a collection made from this computer (an administrator holding the reserved key, on the Company
/// page): the collection, the number of the list it was written in (the <see cref="OrgManifest.Entry.Since"/> it carries
/// there), the kind (true: reserved), and, made ordinary, the items the person saw listed to leave the reserved key. Only
/// such a decision is ever completed from here ("Completa", see ServerVault.KindsToComplete), and only on those items: a
/// collection the server lists ordinary is never a reason to unseal anything by itself. <paramref name="Prints"/>: for those
/// items, what each was when shown (a fingerprint under a key derived from the reserved key, see ServerVault.PrintOf): one
/// given later under its id as something else (the content of another reserved item) is never unsealed.
/// </summary>
/// <paramref name="Contents"/>: what each held whole when the decision was taken (ServerVault.ContentPrintOf): sealed again
/// only while it still holds that.
public sealed record KindDecision(Guid Collection, long Version, bool Reserved, IReadOnlyList<Guid> Items,
    IReadOnlyDictionary<Guid, string>? Prints = null, IReadOnlyDictionary<Guid, string>? Contents = null);

/// <summary>
/// The lists of collections between the one kept on this computer and the one the server gives could not be read now
/// (the connection failed, or the server did): nothing is written to the list until they are. Try again.
/// </summary>
/// <remarks>
/// A refusal like the others (<see cref="ServerRefusedException"/>, "service unavailable"): every caller that handles one handles
/// this too (a save goes on with the rest, a collection deleted stays queued to leave the list, see ServerVault).
/// </remarks>
public sealed class ManifestChainUnavailableException()
    : ServerRefusedException("The list of collections could not be read from the server now: nothing was changed. Try again.",
        System.Net.HttpStatusCode.ServiceUnavailable);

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
    /// The collections of the last synchronization that list an item sealed with the reserved key (found only with that
    /// key): a sign that they are reserved, shown to an administrator as the kind suggested for a collection to confirm.
    /// </summary>
    public IReadOnlySet<Guid> CollectionsHoldingReserved { get; set; } = new HashSet<Guid>();
    /// <summary>The names of the collections of the last synchronization, in clear (what the list of collections holds a hash of).</summary>
    public IReadOnlyDictionary<Guid, string> CollectionNames { get; set; } = new Dictionary<Guid, string>();

    /// <summary>The list of collections as the server gives it now (sealed), and the number the server keeps with it (0: none).</summary>
    public string? ServerManifestSealed { get; set; }
    public long ServerManifestVersion { get; set; }
    /// <summary>The list the server gives now, opened with the reserved key; null without that key, or when it does not open.</summary>
    public OrgManifest? ServerManifest { get; set; }
    /// <summary>
    /// The list of collections gone by on this computer (see OrgKeyPins): the highest one seen, kept here, never a lower one
    /// the server hands out again. Null without the reserved key, or before any list was seen.
    /// </summary>
    public OrgManifest? Manifest { get; set; }
    /// <summary>
    /// What the server's list that <see cref="Manifest"/> stands on is called (<see cref="OrgManifest.Link"/>): the list a
    /// change written from here is made from, and where the chain to a newer list starts.
    /// </summary>
    public string? ManifestLink { get; set; }
    /// <summary>
    /// The lists the server kept from the one kept on this computer up to the one it gives now (sealed, oldest first), read
    /// only when a newer one is given (see <see cref="OrgManifest.ChainHolds"/>); null when not read or not available.
    /// </summary>
    public IReadOnlyList<string>? ManifestChain { get; set; }
    /// <summary>
    /// A collection of the last synchronization is held reserved here because the server gave a list that does not follow
    /// from the one kept here (another list with the same number, or a newer one without an unbroken chain, or a decision
    /// carried over from another branch, see OrgManifest.Advance): said to administrators on the Company page, with those
    /// collections among the ones to confirm. Held collections this user does not reach are not said: nothing to do there.
    /// </summary>
    public bool ManifestForked { get; set; }

    /// <summary>
    /// The server gives a list of collections that does not open with the reserved key (junk, or made with another key):
    /// an administrator holding the reserved key may write a new one over it from the Company page, after a question (see
    /// ServerVault.ReplaceUnreadableManifestAsync).
    /// </summary>
    public bool ManifestUnreadable => ReservedKey is not null && ServerManifestSealed is not null && ServerManifest is null;

    /// <summary>
    /// The lists from the one kept here to the one the server gives could not be asked for (the connection failed, the
    /// server did not answer, or the copy kept for working without the server is opened): the list kept here is gone by and
    /// pinned unchanged at this reading, nothing held because of it, and no change of the list is written from here until
    /// they are read (see <see cref="ManifestChainUnavailableException"/>). What the newer list names reserved is taken all
    /// the same, in memory only (see OrgManifest.TightenedBy).
    /// </summary>
    public bool ManifestChainUnknown { get; set; }

    /// <summary>
    /// The collections this computer ever knew reserved (see OrgKeyPins): one of them that the list kept here no longer names
    /// is never taken as ordinary from a newer list (see OrgManifest.Advance).
    /// </summary>
    public IReadOnlySet<Guid> EverReserved { get; set; } = new HashSet<Guid>();

    /// <summary>
    /// Collections the list names ordinary that hold items sealed with the reserved key this computer did not decide to
    /// unseal (see ServerVault): the server lists them there, or this computer has not seen the list that made the
    /// collection reserved. Reserved for administrators, waiting for a decision (with the items listed): never unsealed by
    /// "Completa".
    /// </summary>
    public IReadOnlySet<Guid> HoldsUnexpectedReserved { get; set; } = new HashSet<Guid>();

    /// <summary>Collections ordinary by the list (see <see cref="Classify"/>): with the reserved key, the only ordinary ones.</summary>
    public IReadOnlySet<Guid> KindOrdinary { get; set; } = new HashSet<Guid>();
    /// <summary>Collections reserved by the list or for lack of it (see <see cref="Classify"/>).</summary>
    public IReadOnlySet<Guid> KindReserved { get; set; } = new HashSet<Guid>();
    /// <summary>
    /// Collections reserved here only because the list does not say what they are: not listed (made by a Bitwarden app, by a
    /// member who cannot write the list, before any list), or listed ordinary under another name (renamed by someone who
    /// cannot write the list, or by the server). What they already hold stays sealed as it is; only new items get the
    /// reserved key. An administrator holding the reserved key decides on them from the Company page: never by itself.
    /// </summary>
    public IReadOnlySet<Guid> KindUnconfirmed { get; set; } = new HashSet<Guid>();

    /// <summary>
    /// The kinds of the collections of the last synchronization, with the reserved key, from <see cref="Manifest"/> alone:
    /// ordinary only when the list names a collection ordinary with the name it has now; reserved when the list names it
    /// reserved; anything else reserved and waiting for an administrator (<see cref="KindUnconfirmed"/>). Without the
    /// reserved key the kinds are the server's (see <see cref="ReservedAsSeen"/>).
    /// </summary>
    public void Classify()
    {
        HashSet<Guid> ordinary = [], reserved = [], unconfirmed = [];
        if (ReservedKey is not null)
            foreach (var c in CollectionsReserved.Keys)
            {
                var unexpected = HoldsUnexpectedReserved.Contains(c);
                if (!unexpected && Manifest?.IsOrdinary(c, CollectionNames.GetValueOrDefault(c)) == true) { ordinary.Add(c); continue; }
                reserved.Add(c);
                // Held here because of a list that could not be trusted (see OrgManifest.Advance), or holding reserved items
                // nobody decided here to unseal: to confirm too.
                if (unexpected || Manifest?.IsListedReserved(c) != true || Manifest.IsHeld(c)) unconfirmed.Add(c);
            }
        KindOrdinary = ordinary;
        KindReserved = reserved;
        KindUnconfirmed = unconfirmed;
        ManifestForked = Manifest?.Collections.Any(e => e.Value.Held && CollectionsReserved.ContainsKey(e.Key)) == true;
    }

    /// <summary>Said to administrators on the Company page: a collection listed ordinary holds reserved items nobody decided here to unseal (see <see cref="HoldsUnexpectedReserved"/>).</summary>
    public bool ReservedItemsUnexpected => CanDecideKinds && HoldsUnexpectedReserved.Any(CollectionsReserved.ContainsKey);

    /// <summary>
    /// Whether this user decides the kinds of the collections (writes the list): an owner or administrator holding the
    /// reserved key, confirmed.
    /// </summary>
    public bool CanDecideKinds => IsAdmin && IsConfirmed && ReservedKey is not null && Key is not null;

    /// <summary>
    /// Whether the organization has a list of collections (as the server says: anyone can see that one exists). Then only
    /// someone who can write it renames a collection from Passwordkept: renamed by anyone else, an ordinary collection
    /// would turn reserved, waiting for an administrator, for every member holding the reserved key.
    /// </summary>
    public bool HasManifest => ServerManifestVersion > 0 || Manifest is not null;

    /// <summary>
    /// Whether a collection is reserved as this computer sees it, the one rule for the archive and the Company page: with
    /// the reserved key, ordinary only when the list names it ordinary with the name <paramref name="name"/> it has now;
    /// without that key, as the server says (<paramref name="flag"/>).
    /// </summary>
    public bool ReservedAsSeen(Guid collection, bool flag, string? name = null)
    {
        if (ReservedKey is null) return flag;
        if (KindOrdinary.Contains(collection)) return false;
        if (KindReserved.Contains(collection)) return true;
        return Manifest?.IsOrdinary(collection, name) != true;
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
                // The list of collections (see OrgManifest): read only with the reserved key, as the server gives it.
                org.ServerManifestSealed = o["pkManifest"] is JsonValue mv && mv.TryGetValue<string>(out var ms) && ms.Length > 0 ? ms : null;
                org.ServerManifestVersion = o["pkManifestVersion"] is JsonValue vv && vv.TryGetValue<long>(out var mn) && mn > 0 ? mn : 0;
                org.ServerManifest = org.ReservedKey is { } rk ? OrgManifest.Open(rk, org.Id, org.ServerManifestSealed) : null;
                org.Manifest = org.ServerManifest;
                org.ManifestLink = org.ServerManifest is not null ? OrgManifest.Link(org.ServerManifestSealed!) : null;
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
    /// The lists of collections this user wrote from this computer since the keys were last checked (organization → number
    /// and sealed list): pinned at once (see OrgKeyPins.PinMadeHere), so that a decision made here is never lost because the
    /// reading after it failed, or the archive was locked before the next one. Guarded by a lock.
    /// </summary>
    private readonly Dictionary<Guid, (long Version, string Sealed)> _manifestsMadeHere = [];
    private readonly Lock _madeHereLock = new();

    /// <summary>The list of collections of <paramref name="org"/> written here since the last check of the keys, if any.</summary>
    internal (long Version, string Sealed)? ManifestMadeHere(Guid org)
    {
        lock (_madeHereLock) return _manifestsMadeHere.TryGetValue(org, out var m) ? m : null;
    }

    private void NoteManifestMadeHere(Guid org, long version, string sealedValue)
    {
        lock (_madeHereLock)
            if (!_manifestsMadeHere.TryGetValue(org, out var m) || m.Version < version) _manifestsMadeHere[org] = (version, sealedValue);
    }

    /// <summary>Forgets what was made here (once the keys were checked with it, see ServerVault).</summary>
    internal void ClearMadeHere()
    {
        lock (_madeHereLock) _manifestsMadeHere.Clear();
    }

    /// <summary>
    /// The number of the list of collections kept on this computer for an organization (0: none), see OrgKeyPins: a newer
    /// list the server gives is read with the chain of lists from that one (<see cref="ReadManifestChainsAsync"/>).
    /// </summary>
    public Func<Guid, long>? KeptManifestVersion { get; set; }

    /// <summary>
    /// For each organization whose list the server gives with a number above the one kept here, the lists the server kept
    /// from that one on (<see cref="OrgInfo.ManifestChain"/>). Not given (an older server, too many, refused): none, and a
    /// collection known reserved here stays so (see OrgManifest.Advance).
    /// </summary>
    internal async Task ReadManifestChainsAsync()
    {
        foreach (var org in Orgs.Values)
        {
            org.ManifestChain = null;
            org.ManifestChainUnknown = false;
            if (org.ServerManifest is not { } now || KeptManifestVersion?.Invoke(org.Id) is not (> 0 and var kept)) continue;
            if (ManifestMadeHere(org.Id) is { } made && made.Version > kept) kept = made.Version;
            if (now.Version > kept) (org.ManifestChain, org.ManifestChainUnknown) = await ReadManifestChainAsync(org.Id, kept, now.Version);
        }
    }

    /// <summary>
    /// The sealed lists the server kept from number <paramref name="since"/> on; null when it gives none, or too many to be a
    /// chain (a broken chain, see Advance). <c>Unknown</c>: not read at all (the connection failed, the server did not
    /// answer or failed): neither a chain nor a broken one, the reading goes by the list kept (see OrgInfo.ManifestChainUnknown).
    /// </summary>
    private async Task<(IReadOnlyList<string>? Chain, bool Unknown)> ReadManifestChainAsync(Guid org, long since, long upTo)
    {
        if (upTo - since > OrgManifest.HistoryKept) return (null, false);
        try
        {
            if ((await Api.GetAsync($"api/pk/organizations/{org}/manifest?since={since}"))?["chain"] is not JsonArray chain) return (null, false);
            var list = new List<string>();
            foreach (var n in chain)
                if (n is JsonObject o && o["manifest"] is JsonValue m && m.TryGetValue<string>(out var t)) list.Add(t);
                else return (null, false);
            return (list, false);
        }
        // Not answered (the connection lost, a failure of the server, the session ended): unknown, never a broken chain.
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException
                                      || (e is ServerRefusedException r && ((int)r.Status >= 500 || r.Status is System.Net.HttpStatusCode.RequestTimeout
                                          or System.Net.HttpStatusCode.TooManyRequests or System.Net.HttpStatusCode.Unauthorized))) { return (null, true); }
        // Refused, or an answer that does not read: no chain (see Advance).
        catch (Exception e) when (e is ServerRefusedException or System.Text.Json.JsonException or InvalidOperationException) { return (null, false); }
    }

    /// <summary>The collections held in the sealed list <paramref name="sealedValue"/> (the first of a chain): holds its writer had under their eyes.</summary>
    internal static IReadOnlySet<Guid> HeldIn(SymmetricKey rk, Guid org, string? sealedValue) =>
        OrgManifest.Open(rk, org, sealedValue) is { } m ? m.Collections.Where(e => e.Value.Held).Select(e => e.Key).ToHashSet() : new HashSet<Guid>();

    /// <summary>
    /// Changes the list of collections of <paramref name="org"/> (see <see cref="OrgManifest"/>), made from the list this
    /// computer goes by (<see cref="OrgInfo.Manifest"/>, with what it holds reserved) and from the list the server gives,
    /// read and opened here. Its number is the one of that list plus one, and it names it as the one it replaces
    /// (<see cref="OrgManifest.Prev"/>). Applies <paramref name="edit"/> (false, or nothing
    /// different in kind or name: nothing written) and writes it only while the server still keeps the list read
    /// (compare-and-set; changed meanwhile: <see cref="KindChangedMeanwhileException"/>). A newer list on the server, or
    /// another one with the number kept (a fork), is taken first as a reading takes it (see OrgManifest.Advance), held
    /// collections staying held unless <paramref name="edit"/> decides on them; an older one, one that does not open, or one whose
    /// number is not the one the server says: refused. Nothing changed either way. Written, it is the list gone by here at once, and pinned. Only an
    /// owner or administrator holding the reserved key (<see cref="OrgInfo.CanDecideKinds"/>).
    /// </summary>
    internal async Task<OrgManifest?> EditManifestAsync(OrgInfo org, Func<Dictionary<Guid, OrgManifest.Entry>, bool> edit)
    {
        if (!org.CanDecideKinds || org.ReservedKey is not { } rk)
            throw new ServerRefusedException("Only an administrator holding the reserved key decides what the collections are.", System.Net.HttpStatusCode.Forbidden);
        var now = await Api.GetAsync($"api/pk/organizations/{org.Id}/manifest") ?? [];
        var serverVersion = now["version"] is JsonValue v && v.TryGetValue<long>(out var n) && n >= 0 ? n : -1;
        var sealedNow = now["manifest"] is JsonValue m && m.TryGetValue<string>(out var t) && t.Length > 0 ? t : null;
        var read = OrgManifest.Open(rk, org.Id, sealedNow);
        // What the server says must be what it gives: a list that opens, with the number it says (none: number 0).
        if (serverVersion < 0 || (sealedNow is not null && read is null) || (read?.Version ?? 0) != serverVersion)
            throw new ServerRefusedException(Inconsistent, System.Net.HttpStatusCode.Conflict);
        var kept = org.Manifest;
        if (kept is not null && serverVersion < kept.Version) throw new ServerRefusedException(Inconsistent, System.Net.HttpStatusCode.Conflict);
        // Taken first as a reading takes it (see OrgManifest.Advance): a newer one, a collection kept reserved here turning
        // ordinary only through an unbroken chain of lists and a newer decision; another list with the same number (a fork),
        // one by one, reserved winning and disagreements held, so that the new list, which names the server's one as the one
        // it replaces, never carries the other branch's decisions over as if made knowing this one. Nothing kept yet: the
        // list read.
        var start = kept ?? read;
        if (kept is not null && read is not null && read.Version >= kept.Version)
        {
            var link = org.ManifestLink ?? "";
            IReadOnlyList<string>? chain = null;
            if (read.Version > kept.Version && link.Length > 0)
            {
                bool unknown;
                (chain, unknown) = await ReadManifestChainAsync(org.Id, kept.Version, read.Version);
                // The lists in between not read: nothing written on a guess (held state would be written for everyone).
                if (unknown) throw new ManifestChainUnavailableException();
            }
            var holds = chain is not null && OrgManifest.ChainHolds(rk, org.Id, link, kept.Version, chain, sealedNow!);
            start = OrgManifest.Advance(kept, link, read, sealedNow!, holds, out _, out _, holds ? HeldIn(rk, org.Id, chain![0]) : null,
                org.EverReserved, org.CollectionsReserved.Keys.ToHashSet());
        }
        return await WriteManifestAsync(org, rk, start, serverVersion, sealedNow, false, edit);
    }

    /// <summary>
    /// Writes over a list the server gives that does not open with the reserved key (junk written by someone who could not
    /// make a list, or a list made with another key), after the question on the Company page: made from the list kept here
    /// (with what it holds reserved), its number the one of the server's plus one. Only then: a list that opens is changed
    /// with <see cref="EditManifestAsync"/>. Nothing is decided by it: what the list kept here does not name stays reserved,
    /// waiting for an administrator.
    /// </summary>
    internal async Task<OrgManifest?> ReplaceUnreadableManifestAsync(OrgInfo org)
    {
        if (!org.CanDecideKinds || org.ReservedKey is not { } rk)
            throw new ServerRefusedException("Only an administrator holding the reserved key decides what the collections are.", System.Net.HttpStatusCode.Forbidden);
        var now = await Api.GetAsync($"api/pk/organizations/{org.Id}/manifest") ?? [];
        var serverVersion = now["version"] is JsonValue v && v.TryGetValue<long>(out var n) && n >= 0 ? n : -1;
        var sealedNow = now["manifest"] is JsonValue m && m.TryGetValue<string>(out var t) && t.Length > 0 ? t : null;
        // Only a list that is there and does not open: anything else is not this case.
        if (serverVersion < 1 || sealedNow is null || OrgManifest.Open(rk, org.Id, sealedNow) is not null)
            throw new ServerRefusedException(Inconsistent, System.Net.HttpStatusCode.Conflict);
        var kept = org.Manifest;
        if (kept is not null && serverVersion < kept.Version) throw new ServerRefusedException(Inconsistent, System.Net.HttpStatusCode.Conflict);
        // The unreadable list replaced one this computer never saw (kept here: an older one): what was decided in between is
        // not known here, so every collection the list kept names ordinary is written held (reserved, to be confirmed).
        var start = kept;
        if (kept is not null && kept.Version < serverVersion - 1)
            start = new OrgManifest(kept.Org, kept.Version,
                kept.Collections.ToDictionary(e => e.Key, e => e.Value.Reserved ? e.Value : e.Value with { Reserved = true, Held = true }), kept.Prev);
        return await WriteManifestAsync(org, rk, start, serverVersion, sealedNow, true, _ => true);
    }

    /// <summary>
    /// The list after <paramref name="start"/> with <paramref name="edit"/> applied, numbered after the server's
    /// (<paramref name="serverVersion"/>, sealed as <paramref name="sealedNow"/>), written compare-and-set. Held collections
    /// stay held (still waiting for an administrator) unless the edit decides on them; nothing changed: nothing written.
    /// </summary>
    private async Task<OrgManifest?> WriteManifestAsync(OrgInfo org, SymmetricKey rk, OrgManifest? start, long serverVersion, string? sealedNow,
        bool always, Func<Dictionary<Guid, OrgManifest.Entry>, bool> edit)
    {
        var entries = start?.Collections.ToDictionary() ?? [];
        if (!edit(entries)) return start;
        // Held here for a collection the server no longer has (deleted by another administrator, then held again by a
        // computer far behind, through a broken chain): never written back for everyone, it cannot be used anyway. Only when
        // this user reaches every collection (otherwise one not reached is not one that is gone); should it come back, it is
        // not listed, so reserved, waiting for an administrator.
        if (org.SeesAll)
            foreach (var (c, e) in entries.ToList())
                if (e.Held && !org.CollectionsReserved.ContainsKey(c)) entries.Remove(c);
        var same = entries.Count == (start?.Collections.Count ?? 0) && start is not null
                   && entries.All(e => start.Collections.TryGetValue(e.Key, out var b) && b.SameAs(e.Value) && b.Held == e.Value.Held);
        // Nothing different: nothing written (a list that does not open is replaced all the same).
        if (same && !always) return start;
        if (entries.Count > OrgManifest.MaxCollections)
            throw new ServerRefusedException("Too many collections.", System.Net.HttpStatusCode.BadRequest);
        var version = serverVersion + 1;
        if (version > OrgManifest.MaxVersion) throw new ServerRefusedException("The list of collections cannot be changed any more.", System.Net.HttpStatusCode.BadRequest);
        // A kind decided now carries this number; one unchanged (a rename, another collection changed) keeps its own; one
        // held and not decided on stays held, with its own.
        foreach (var (c, e) in entries.ToList())
        {
            OrgManifest.Entry? before = start?.Collections.TryGetValue(c, out var b) == true ? b : null;
            entries[c] = e.Held && e.Reserved ? e with { Since = before?.Since ?? version }
                : before is { } was && was.Reserved == e.Reserved && !was.Held ? e with { Since = was.Since, Held = false }
                : e with { Since = version, Held = false };
        }
        var next = new OrgManifest(org.Id, version, entries, sealedNow is null ? null : OrgManifest.Link(sealedNow));
        var sealedValue = next.Seal(rk);
        try
        {
            await Api.PutAsync($"api/pk/organizations/{org.Id}/manifest", new { expectedVersion = serverVersion, version, manifest = sealedValue });
        }
        catch (ServerRefusedException e) when (e.Status == System.Net.HttpStatusCode.Conflict) { throw new KindChangedMeanwhileException(); }
        // Written: the list gone by here from now on, and pinned at once. A fork taken in is said here too, by the held
        // collections it leaves (see OrgInfo.ManifestForked).
        org.Manifest = next;
        org.ManifestLink = OrgManifest.Link(sealedValue);
        org.ServerManifest = next;
        org.ServerManifestSealed = sealedValue;
        org.ServerManifestVersion = version;
        org.Classify();
        NoteManifestMadeHere(org.Id, version, sealedValue);
        NoteMadeHere();
        return next;
    }

    /// <summary>
    /// The decisions on the kinds of collections made from this computer whose work may not be finished yet (see
    /// <see cref="KindDecision"/>), by organization: remembered with the keys (OrgKeyPins), loaded at the first check of the
    /// keys of this session. Guarded by a lock.
    /// </summary>
    private readonly Dictionary<Guid, List<KindDecision>> _decisions = [];
    private readonly Lock _decisionsLock = new();

    /// <summary>The decisions made here for <paramref name="org"/> (see <see cref="KindDecision"/>); null when not loaded in this session.</summary>
    public IReadOnlyList<KindDecision>? KindDecisions(Guid org)
    {
        lock (_decisionsLock) return _decisions.TryGetValue(org, out var l) ? l.ToList() : null;
    }

    /// <summary>Replaces the decisions made here for <paramref name="org"/>; pinned at once when <paramref name="pin"/>.</summary>
    internal void SetKindDecisions(Guid org, IEnumerable<KindDecision> decisions, bool pin)
    {
        lock (_decisionsLock) _decisions[org] = decisions.ToList();
        if (pin) NoteMadeHere();
    }

    /// <summary>Adds decisions made here now (one per collection: a newer one replaces the older), pinned at once.</summary>
    internal void AddKindDecisions(Guid org, IEnumerable<KindDecision> decisions)
    {
        lock (_decisionsLock)
        {
            var list = _decisions.TryGetValue(org, out var l) ? l : _decisions[org] = [];
            foreach (var d in decisions)
            {
                list.RemoveAll(x => x.Collection == d.Collection);
                list.Add(d);
            }
        }
        NoteMadeHere();
    }

    private const string Inconsistent =
        "The server gives a list of collections that does not match the one kept on this computer: nothing was changed. Tell whoever runs the server.";

    /// <summary>The reserved keys this user made from this computer (organization → pin of the key): pinned at once, see OrgKeyPins.</summary>
    internal Dictionary<Guid, string> ReservedMadeHere { get; } = [];

    /// <summary>The recovery public keys this user made from this computer (organization → key): pinned at once, see OrgKeyPins.</summary>
    internal Dictionary<Guid, byte[]> RecoveryMadeHere { get; } = [];

    /// <summary>
    /// Called when this user made something from this computer that must be remembered here at once (a list of collections,
    /// the recovery key): the program writes it with the keys of the organizations (OrgKeyPins.PinMadeHere).
    /// </summary>
    public Action<ServerAccount>? MadeHere { get; set; }

    /// <summary>
    /// The record of the item keys of this account kept on this computer (see ItemKeyRecord): read and written by the program
    /// next to the pins (OrgKeyPins.ItemRecord). Without them the record lives in memory only, for this session.
    /// </summary>
    public Func<string?>? ReadItemRecord { get; set; }
    public Action<string>? WriteItemRecord { get; set; }

    /// <summary>
    /// Written to the pins under the lock that <see cref="ReadProfileAsync"/> takes to replace the organizations: never on
    /// organizations half read.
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

    /// <summary>Called when the account is closed (the archive locked): what was derived from its keys is forgotten.</summary>
    public event Action? Disposing;

    public void Dispose()
    {
        Disposed = true;
        try { Disposing?.Invoke(); }
        finally { Api.Dispose(); }
    }
}
