// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>
/// A member of the organization as an administrator sees it. <see cref="Fingerprint"/> covers exactly
/// <see cref="PqPublicKey"/> and <see cref="RsaPublicKey"/>: keys are sealed only for those two, never for keys read again.
/// </summary>
public sealed record OrgMember(Guid Id, Guid? UserId, string Email, string? Name, int Status, int Type, bool HasPqKey, bool HasPqPublicKey,
    IReadOnlyList<CollectionAccess> Collections, string? Fingerprint = null, bool RecoveryEnrolled = false, bool HasRecoveryKey = false,
    string? PqPublicKey = null, string? RsaPublicKey = null);

/// <summary>The keys the server gives for a member now are not the ones whose fingerprint was shown: nothing is sealed.</summary>
public sealed class MemberKeysChangedException(string message) : InvalidOperationException(message);

/// <summary>
/// The member keys an administrator checked with the person (the fingerprint read to each other), kept on this computer
/// ("server|administrator e-mail|organization|member user" → "fingerprint|role|e-mail|pq"). The post-quantum keys are handed
/// over by themselves only to member keys pinned here, and only once: a key the server lists and nobody checked never gets
/// anything, and a member who had them already ("pq") gets them again only with an explicit hand-over (one removed on
/// another computer and listed again by the server would otherwise get them from this one). The
/// recovery key never goes by itself. The role is the one this administrator was shown and confirmed or set (empty when it
/// was not shown). The e-mail is the one the keys were checked for: the same keys listed under another address are not
/// trusted (a recovery would seal one member's user key under a password made for another). A member removed from here
/// is forgotten.
/// </summary>
public sealed class MemberKeyPins(IDictionary<string, string> store, Action? changed = null)
{
    // The address as the program uses it, as for the keys of the organizations (OrgKeyPins.Prefix).
    private static string? Id(ServerAccount admin, OrgInfo org, OrgMember m) => m.UserId is { } user
        ? $"{OrgKeyPins.Prefix(admin.Api.BaseAddress.ToString(), admin.Email)}{org.Id}|{user}" : null;

    // The post-quantum keys went to these member keys already ("-": not yet; missing in a pin of an earlier version: taken as given).
    private const string PqGiven = "pq", PqNotGiven = "-";

    private static string Mail(string email) => email.Trim().ToLowerInvariant();

    // Earlier versions kept the fingerprint alone, then "fingerprint|role" with the role the server told even when the
    // question did not name it: that role is not taken (no role), and no e-mail is taken from the server either (see Trusts).
    private (string Fingerprint, int? Role, string? Email, bool PqGiven)? Read(ServerAccount admin, OrgInfo org, OrgMember m)
    {
        if (Id(admin, org, m) is not { } id || !store.TryGetValue(id, out var pin)) return null;
        var parts = pin.Split('|');
        var pq = parts.Length < 4 || parts[3] != PqNotGiven;
        if (parts.Length < 3 || parts[2].Length == 0) return (parts[0], null, null, pq);
        return (parts[0], int.TryParse(parts[1], out var role) ? role : null, parts[2], pq);
    }

    /// <summary>
    /// The post-quantum keys may go by themselves to this member: keys checked here, never handed over from here since
    /// (a pin of an earlier version does not tell: taken as handed over).
    /// </summary>
    public bool MayCompletePq(ServerAccount admin, OrgInfo org, OrgMember m) => Trusts(admin, org, m) && Read(admin, org, m)?.PqGiven == false;

    /// <summary>The post-quantum keys were handed to the pinned keys of this member.</summary>
    public void MarkPqGiven(ServerAccount admin, OrgInfo org, OrgMember m)
    {
        if (Trusts(admin, org, m) && Read(admin, org, m) is { Email: { } email } pin) Write(Id(admin, org, m)!, m.Fingerprint!, pin.Role, email, true);
    }

    /// <summary>
    /// The keys are the checked ones, listed under the e-mail they were checked for. A pin of an earlier version, without
    /// the e-mail, still vouches for the keys (the post-quantum keys can follow), never for an e-mail: the server would
    /// choose it at the first reading.
    /// </summary>
    public bool Trusts(ServerAccount admin, OrgInfo org, OrgMember m)
    {
        if (m.Fingerprint is not { } f || Read(admin, org, m) is not { } pin || pin.Fingerprint != f) return false;
        return pin.Email is not { } email || email == Mail(m.Email);
    }

    /// <summary>
    /// The e-mail the keys of this member were checked for, when they were checked on this computer with a version that
    /// remembers it. Null for a pin of an earlier version: the recovery waits for a new check (<see cref="NeedsEmailCheck"/>).
    /// </summary>
    public string? PinnedEmail(ServerAccount admin, OrgInfo org, OrgMember m) => Trusts(admin, org, m) ? Read(admin, org, m)?.Email : null;

    /// <summary>The keys are pinned by an earlier version, without the e-mail: checked again with the person before a recovery.</summary>
    public bool NeedsEmailCheck(ServerAccount admin, OrgInfo org, OrgMember m) => Trusts(admin, org, m) && Read(admin, org, m)?.Email is null;

    /// <summary>The member was removed from this computer: nothing is handed over by itself to their keys any more.</summary>
    public void Forget(ServerAccount admin, OrgInfo org, OrgMember m)
    {
        if (Id(admin, org, m) is { } id && store.Remove(id)) changed?.Invoke();
    }

    private void Write(string id, string fingerprint, int? role, string email, bool pqGiven)
    {
        var value = $"{fingerprint}|{role?.ToString(System.Globalization.CultureInfo.InvariantCulture)}|{email}|{(pqGiven ? PqGiven : PqNotGiven)}";
        if (store.TryGetValue(id, out var pin) && pin == value) return;
        store[id] = value;
        changed?.Invoke();
    }

    /// <summary>
    /// Pins the keys of the member, checked with the person, with their e-mail and the role this administrator was shown
    /// (null when the question did not name it: no role is remembered then).
    /// </summary>
    public void Pin(ServerAccount admin, OrgInfo org, OrgMember m, int? role, bool pqGiven)
    {
        if (m.Fingerprint is not { } f || Id(admin, org, m) is not { } id) return;
        // Given once to these keys, it stays given.
        pqGiven |= Read(admin, org, m) is { PqGiven: true } before && before.Fingerprint == f && store[id].Split('|').Length >= 4;
        Write(id, f, role, Mail(m.Email), pqGiven);
    }

    /// <summary>The role changed by this administrator: kept with keys already pinned, nothing pinned otherwise.</summary>
    public void PinRole(ServerAccount admin, OrgInfo org, OrgMember m, int role)
    {
        if (Trusts(admin, org, m) && Read(admin, org, m) is { Email: { } email } pin) Write(Id(admin, org, m)!, m.Fingerprint!, role, email, pin.PqGiven);
    }
}

/// <summary>
/// A recovery not done: the member's keys were never checked on this computer (or were checked for another e-mail), or
/// the key the server gives does not open the keys that were checked (it could be a key of the server's own, or another member's).
/// </summary>
public sealed class RecoveryCheckException(string message, bool neverChecked) : InvalidOperationException(message)
{
    public bool NeverChecked { get; } = neverChecked;
}

/// <summary>What a member may do in one collection.</summary>
public sealed record CollectionAccess(Guid CollectionId, bool ReadOnly, bool HidePasswords, bool Manage = false);

/// <summary>A collection of the organization, its name opened; Manage when this user may change its people.</summary>
/// <summary>
/// A collection as the Company page shows it. <paramref name="ToConfirm"/>: reserved only because the list of collections
/// does not say what it is, waiting for an administrator (see OrgInfo.KindUnconfirmed).
/// </summary>
/// <param name="SuggestedReserved">
/// For one to confirm: the kind it has now as far as this computer can tell (the server says it is reserved, or it holds
/// an item sealed with the reserved key), offered to the administrator, who decides.
/// </param>
public sealed record OrgCollection(Guid Id, string Name, bool Reserved, bool Manage = false, int PeopleCount = 0, bool ToConfirm = false,
    bool SuggestedReserved = false);

/// <summary>A member as anyone who manages a collection sees it: no keys, no rights.</summary>
public sealed record OrgPerson(Guid Id, string Email, int Status, int Type, string? Name = null);

/// <summary>The invitation code of an address without an account, as the server gave it once.</summary>
public sealed record InviteCode(string Email, string Code);

/// <summary>
/// What an administrator does from Passwordkept, because it needs the keys the web console never has:
/// creating the organization, confirming members (handing them the keys), naming collections.
/// </summary>
/// <remarks>
/// Keys are sealed only for keys whose fingerprint the administrator saw and checked with the person: at the confirmation,
/// with <see cref="HandOverKeysAsync"/>, or by themselves (the post-quantum organization keys only) for the keys pinned then
/// in <paramref name="pins"/>. The private key of recovery goes only with <see cref="HandOverKeysAsync"/>, after a question
/// that names the person and the role.
/// </remarks>
public sealed class ServerAdmin(ServerAccount account, MemberKeyPins? pins = null)
{
    private ServerApi Api => account.Api;

    /// <summary>The organization of the server, made by its first user: the keys are made here.</summary>
    public async Task CreateOrganizationAsync(string name, string firstCollection)
    {
        var org = new OrgInfo { Key = SymmetricKey.New(), ReservedKey = SymmetricKey.New() };
        string? rsa = null;
        // Our own public key, derived from the private one: the server is never asked for it.
        if (account.BitwardenApps && account.RsaPublicKey is { } pub) rsa = BwCrypto.EncryptRsa(org.Key.Bytes, pub);
        var r = await Api.PostAsync("api/organizations", new
        {
            name = name.Trim(), key = rsa,
            pqKey = ServerAccount.SealOrgKeys(org, account.PqPublicKey ?? throw new InvalidOperationException("No post-quantum key")),
            collectionName = BwCrypto.Encrypt(firstCollection.Trim(), org.Key),
        });
        // The list of collections from the start (see OrgManifest): its first collection ordinary. A server that answers
        // with ids that do not read gets no list: every collection then waits for a confirmation on the Company page.
        if (!Guid.TryParse(r?["id"]?.ToString(), out var orgId) || !Guid.TryParse(r?["collectionId"]?.ToString(), out var first) || orgId == first) return;
        var list = new OrgManifest(orgId, 1, new Dictionary<Guid, OrgManifest.Entry> { [first] = new(false, OrgManifest.NameHash(firstCollection), 1) });
        try { await Api.PutAsync($"api/pk/organizations/{orgId}/manifest", new { expectedVersion = 0, version = 1, manifest = list.Seal(org.ReservedKey) }); }
        // Not written: the collection is not listed, and waits for a confirmation like any other.
        catch (ServerRefusedException) { }
    }

    public async Task<IReadOnlyList<OrgMember>> MembersAsync(OrgInfo org)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/users");
        var list = new List<OrgMember>();
        foreach (var m in (r?["data"]?.AsArray() ?? []).OfType<JsonObject>())
        {
            var id = Guid.Parse(m["id"]!.ToString());
            var status = (int?)m["status"] ?? 0;
            var pq = Key(m["pqPublicKey"]);
            var rsa = Key(m["publicKey"]);
            // An older server lists no RSA key: both keys are read where it gives them, for who has keys to receive.
            if (!m.ContainsKey("publicKey") && status >= 1 && m["userId"] is not null
                && await Api.GetAsync($"api/organizations/{org.Id}/users/{id}/public-key") is { } keys)
            {
                pq = Key(keys["pqPublicKey"]);
                rsa = Key(keys["publicKey"]);
            }
            list.Add(new OrgMember(id,
                Guid.TryParse(m["userId"]?.ToString(), out var u) ? u : null,
                m["email"]?.ToString() ?? "", m["name"]?.ToString(), status, (int?)m["type"] ?? 2,
                (bool?)m["hasPqKey"] ?? false, pq is not null,
                (m["collections"]?.AsArray() ?? []).OfType<JsonObject>().Select(c => new CollectionAccess(
                    Guid.Parse(c["id"]!.ToString()), (bool?)c["readOnly"] ?? false, (bool?)c["hidePasswords"] ?? false, (bool?)c["manage"] ?? false)).ToList(),
                ServerAccount.MemberFingerprint(pq is null ? null : Convert.FromBase64String(pq), rsa is null ? null : Convert.FromBase64String(rsa)),
                (bool?)m["resetPasswordEnrolled"] ?? false, (bool?)m["hasRecoveryKey"] ?? false, pq, rsa));
        }
        return list.OrderBy(m => m.Email).ToList();
    }

    // A public key as the server gives it: base64, or nothing when it is not.
    private static string? Key(JsonNode? node) =>
        node?.ToString() is { Length: > 0 } k && Convert.TryFromBase64String(k, new byte[k.Length], out _) ? k : null;

    /// <summary>This administrator checked the member's keys (pinned at the confirmation), or the member is this user with the keys made here.</summary>
    public bool Trusts(OrgInfo org, OrgMember m) =>
        m.Fingerprint is not null && ((m.UserId == account.UserId && m.Fingerprint == account.MyFingerprint) || pins?.Trusts(account, org, m) == true);

    // Keys this member still has to receive from this administrator: the post-quantum organization keys, the recovery key.
    private bool LacksPqKeys(OrgInfo org, OrgMember m) => org.ReservedKey is not null && m.Status == 2 && !m.HasPqKey && m.PqPublicKey is not null;
    private bool LacksRecoveryKey(OrgInfo org, OrgMember m) => GetsRecoveryKey(org, m) && m.Status == 2 && m.PqPublicKey is not null;

    /// <summary>
    /// The member would receive the recovery key from this administrator: the server tells they are an owner or an
    /// administrator. The question before the confirmation or the hand-over names it.
    /// </summary>
    public bool GetsRecoveryKey(OrgInfo org, OrgMember m) =>
        org.RecoverySeed is not null && org.IsAdmin && m.Type is 0 or 1 && !m.HasRecoveryKey;

    /// <summary>
    /// The member has keys to receive whose hand-over waits for a check with the person and <see cref="HandOverKeysAsync"/>:
    /// the post-quantum keys when their keys were never checked with this administrator (or changed since), the recovery
    /// key always (it never goes by itself: a removed or demoted administrator the server lists again would get it). A
    /// member enrolled in recovery whose keys were pinned by an earlier version, without the e-mail, is checked again too.
    /// </summary>
    public bool AwaitsCheck(OrgInfo org, OrgMember m) =>
        (LacksPqKeys(org, m) && !CompletesPq(org, m)) || LacksRecoveryKey(org, m)
        || (org.RecoverySeed is not null && m.Status == 2 && m.RecoveryEnrolled && m.PqPublicKey is not null && m.UserId != account.UserId
            && pins?.NeedsEmailCheck(account, org, m) == true);

    /// <summary>
    /// The post-quantum keys go by themselves to this member: this user with the keys made here, or keys checked on this
    /// computer that never received them from here (see <see cref="MemberKeyPins.MayCompletePq"/>).
    /// </summary>
    private bool CompletesPq(OrgInfo org, OrgMember m) =>
        m.Fingerprint is not null && ((m.UserId == account.UserId && m.Fingerprint == account.MyFingerprint) || pins?.MayCompletePq(account, org, m) == true);

    /// <summary>The keys the server gives now for a member must be the ones whose fingerprint was shown.</summary>
    private async Task CheckStillTheSameAsync(OrgInfo org, OrgMember member)
    {
        var keys = await Api.GetAsync($"api/organizations/{org.Id}/users/{member.Id}/public-key")
                   ?? throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        if (Key(keys["pqPublicKey"]) != member.PqPublicKey || Key(keys["publicKey"]) != member.RsaPublicKey)
            throw new MemberKeysChangedException("The keys of this member changed after the fingerprint was shown: nothing was handed over. Read the members again and check the fingerprint with the person.");
    }

    public async Task<IReadOnlyList<OrgCollection>> CollectionsAsync(OrgInfo org)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/collections");
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>().Select(c =>
        {
            string name;
            try { name = BwCrypto.DecryptString(c["name"]!.ToString(), org.Key!); }
            catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or FormatException) { name = "?"; }
            var id = Guid.Parse(c["id"]!.ToString());
            var flag = (bool?)c["reserved"] ?? false;
            var toConfirm = org.CanDecideKinds && org.KindUnconfirmed.Contains(id);
            return new OrgCollection(id, name, org.ReservedAsSeen(id, flag, name), (bool?)c["manage"] ?? false,
                (int?)c["peopleCount"] ?? 0, toConfirm, toConfirm && (flag || org.CollectionsHoldingReserved.Contains(id)));
        }).OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>
    /// Invites addresses: they can then create their account on this server, and an administrator confirms them.
    /// Returns the invitation codes of the addresses without an account yet: shown once, each to be handed to its person.
    /// </summary>
    public async Task<IReadOnlyList<InviteCode>> InviteAsync(OrgInfo org, IEnumerable<string> emails, int type, IEnumerable<CollectionAccess> collections)
    {
        var r = await Api.PostAsync($"api/organizations/{org.Id}/users/invite", new
        {
            emails = emails.Select(e => e.Trim().ToLowerInvariant()).Where(e => e.Contains('@')).ToArray(), type,
            collections = collections.Select(c => new { id = c.CollectionId, readOnly = c.ReadOnly, hidePasswords = c.HidePasswords, manage = c.Manage }).ToArray(),
        });
        return (r?["invitations"] as System.Text.Json.Nodes.JsonArray ?? [])
            .Select(i => new InviteCode(i?["email"]?.ToString() ?? "", i?["code"]?.ToString() ?? ""))
            .Where(i => i.Email.Length > 0).ToList(); // an empty code: invited already by someone else, who has the code
    }

    /// <summary>
    /// Confirms a member who accepted, after the administrator checked <see cref="OrgMember.Fingerprint"/> with them:
    /// the organization keys are sealed for exactly the keys of that fingerprint, with ML-KEM for Passwordkept and,
    /// when the Bitwarden apps are allowed, with RSA for those apps (only the key they can see). The keys are pinned, with
    /// the role only when the question named it (<paramref name="roleShown"/>). The recovery key is not part of it: it
    /// follows with <see cref="HandOverKeysAsync"/>.
    /// </summary>
    public async Task ConfirmAsync(OrgInfo org, OrgMember member, bool roleShown = false)
    {
        if (member.Fingerprint is null) throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        await CheckStillTheSameAsync(org, member);
        string? rsa = null, pq = null;
        if (account.BitwardenApps && member.RsaPublicKey is { } pub)
            rsa = BwCrypto.EncryptRsa(org.Key!.Bytes, Convert.FromBase64String(pub));
        if (member.PqPublicKey is { } pqPub && org.ReservedKey is not null)
            pq = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(pqPub));
        await Api.PostAsync($"api/organizations/{org.Id}/users/{member.Id}/confirm", new { key = rsa, pqKey = pq });
        pins?.Pin(account, org, member, roleShown ? member.Type : null, pqGiven: pq is not null);
    }

    /// <summary>
    /// Hands a confirmed member the keys they lack (the post-quantum organization keys, the recovery key for owners and
    /// administrators) after the administrator checked <see cref="OrgMember.Fingerprint"/> with them; the keys are pinned.
    /// The recovery key goes, and the role is pinned, only when the question named the role (<paramref name="roleShown"/>).
    /// </summary>
    public async Task HandOverKeysAsync(OrgInfo org, OrgMember member, bool roleShown = false)
    {
        if (member.Fingerprint is null || member.PqPublicKey is null) throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        await CheckStillTheSameAsync(org, member);
        var pub = Convert.FromBase64String(member.PqPublicKey);
        if (LacksPqKeys(org, member))
            await Api.PutAsync($"api/pk/organizations/{org.Id}/users/{member.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(org, pub) });
        if (roleShown && LacksRecoveryKey(org, member))
            await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/keys", new { keys = new[] { new { id = member.Id, recoveryKey = PqCrypto.Seal(org.RecoverySeed!, pub) } } });
        // The question before the hand-over named the person, and the role when roleShown: only that role is pinned.
        pins?.Pin(account, org, member, roleShown ? member.Type : null, pqGiven: member.HasPqKey || LacksPqKeys(org, member));
    }

    /// <summary>
    /// Hands the post-quantum keys to confirmed members who have a key pair now but did not when confirmed, only when
    /// that key pair is the one checked with them (pinned): the others wait for <see cref="HandOverKeysAsync"/>.
    /// </summary>
    public async Task<int> CompletePqKeysAsync(OrgInfo org)
    {
        if (org.ReservedKey is null) return 0;
        var done = 0;
        foreach (var m in (await MembersAsync(org)).Where(m => LacksPqKeys(org, m) && CompletesPq(org, m)))
        {
            await Api.PutAsync($"api/pk/organizations/{org.Id}/users/{m.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(m.PqPublicKey!)) });
            pins?.MarkPqGiven(account, org, m);
            done++;
        }
        return done;
    }

    /// <summary>Changes role and collections of a member; the role set here is pinned with keys already checked.</summary>
    public async Task UpdateMemberAsync(OrgInfo org, OrgMember member, int type, IEnumerable<CollectionAccess> collections)
    {
        await Api.PutAsync($"api/organizations/{org.Id}/users/{member.Id}", new
        {
            type, accessAll = false,
            collections = collections.Select(c => new { id = c.CollectionId, readOnly = c.ReadOnly, hidePasswords = c.HidePasswords, manage = c.Manage }).ToArray(),
        });
        pins?.PinRole(account, org, member, type);
    }

    /// <summary>The members of the organization, for adding them to a collection.</summary>
    public async Task<IReadOnlyList<OrgPerson>> PeopleAsync(OrgInfo org)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/users/mini");
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>()
            .Select(m => new OrgPerson(Guid.Parse(m["id"]!.ToString()), m["email"]?.ToString() ?? "", (int?)m["status"] ?? 0, (int?)m["type"] ?? 2,
                m["name"]?.ToString() is { Length: > 0 } n ? n : null))
            .OrderBy(p => p.Email).ToList();
    }

    /// <summary>Who is in a collection, with what rights (the member id is the one of <see cref="OrgPerson"/>).</summary>
    public async Task<IReadOnlyList<(Guid Member, CollectionAccess Access)>> CollectionPeopleAsync(OrgInfo org, Guid collectionId)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/collections/{collectionId}/users");
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>()
            .Select(u => (Guid.Parse(u["id"]!.ToString()), new CollectionAccess(collectionId, (bool?)u["readOnly"] ?? false, (bool?)u["hidePasswords"] ?? false, (bool?)u["manage"] ?? false)))
            .ToList();
    }

    public Task SetCollectionPeopleAsync(OrgInfo org, Guid collectionId, IEnumerable<(Guid Member, CollectionAccess Access)> people) =>
        Api.PutAsync($"api/organizations/{org.Id}/collections/{collectionId}", new
        {
            users = people.Select(p => new { id = p.Member, readOnly = p.Access.ReadOnly, hidePasswords = p.Access.HidePasswords, manage = p.Access.Manage }).ToArray(),
        });

    /// <summary>The two rules of the organization (owners only): who makes collections, whether administrators reach all of them.</summary>
    public Task SetCollectionRulesAsync(OrgInfo org, bool onlyAdminsCreate, bool adminsSeeAll) =>
        Api.PutAsync($"api/organizations/{org.Id}/collection-management",
            new { limitCollectionCreation = onlyAdminsCreate, allowAdminAccessToAllCollectionItems = adminsSeeAll });

    /// <summary>Removes a member; their pinned keys are forgotten, so that nothing goes to them by itself if the server lists them again.</summary>
    public async Task RemoveMemberAsync(OrgInfo org, OrgMember member)
    {
        await Api.DeleteAsync($"api/organizations/{org.Id}/users/{member.Id}");
        pins?.Forget(account, org, member);
    }

    /// <summary>
    /// Sets the rule of account recovery. Turned on the first time, the recovery key pair is made here (ML-KEM-1024):
    /// the public key goes to the server with a check sealed with the organization key, the private key only sealed
    /// for this administrator, and the public key is pinned on this computer at once (<see cref="ServerAccount.MadeHere"/>).
    /// The other owners and administrators get it only with <see cref="HandOverKeysAsync"/>, one by one.
    /// </summary>
    public async Task SetRecoveryPolicyAsync(OrgInfo org, int policy)
    {
        if (policy != 0 && org.RecoveryPublicKey is null && org.RecoverySeed is null)
        {
            // A recovery key was seen on this computer and the server no longer gives it: a new one is not made (the
            // server would keep the old one, or take a key pair it chose for the members who join from now on).
            if (org.PinnedRecovery is not null)
                throw new ServerRefusedException("The server no longer gives the recovery key seen before on this computer: nothing was changed.", System.Net.HttpStatusCode.Conflict);
            var (pub, seed) = PqCrypto.NewKeyPair();
            try
            {
                await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/policy", new
                {
                    policy, publicKey = Convert.ToBase64String(pub),
                    publicKeyCheck = BwCrypto.Encrypt(System.Security.Cryptography.SHA256.HashData(pub), org.Key!),
                    recoveryKey = PqCrypto.Seal(seed, account.PqPublicKey ?? throw new InvalidOperationException("No post-quantum key")),
                });
            }
            catch
            {
                // Not accepted by the server: the key made here is of no use.
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                throw;
            }
            // Accepted: kept (and never wiped by what follows, which only writes it down on this computer).
            org.RecoveryPublicKey = pub;
            org.RecoverySeed = seed;
            org.RecoveryCompared = true;
            account.RecoveryMadeHere[org.Id] = pub;
            account.NoteMadeHere();
        }
        else await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/policy", new { policy });
    }

    /// <summary>
    /// Recovers a member's account: opens their user key with the recovery key, checks it is the real one, and seals it
    /// again under <paramref name="temporaryPassword"/>. The member must choose a new master password at the next sign-in.
    /// </summary>
    /// <remarks>
    /// The user key is the member's only if it opens the private keys whose public keys are the ones checked with the
    /// person (the fingerprint pinned on this computer). Otherwise the server could give a user key of its own, or
    /// another member's, and get it back sealed under the temporary password: <see cref="RecoveryCheckException"/>.
    /// </remarks>
    public async Task RecoverAsync(OrgInfo org, OrgMember member, string temporaryPassword)
    {
        if (org.RecoverySeed is null) throw new ServerRefusedException("You do not hold the recovery key.", System.Net.HttpStatusCode.Forbidden);
        var info = await Api.GetAsync($"api/pk/organizations/{org.Id}/recovery/users/{member.Id}")
                   ?? throw new ServerRefusedException("This member cannot be recovered.", System.Net.HttpStatusCode.NotFound);
        // The e-mail is the salt of the new master key: the one of the member chosen here, never what the server answers.
        var email = member.Email.Trim().ToLowerInvariant();
        if (info["email"]?.ToString() is { } told && !string.Equals(told.Trim(), email, StringComparison.OrdinalIgnoreCase))
            throw new ServerRefusedException("The server answers for another member.", System.Net.HttpStatusCode.BadRequest);
        var kdf = new KdfSettings((KdfType)((int?)info["kdf"] ?? 0), (int?)info["kdfIterations"] ?? 600_000, (int?)info["kdfMemory"], (int?)info["kdfParallelism"]);
        if (ServerAccount.KdfProblem(kdf) is { } problem) throw new ServerRefusedException(problem, System.Net.HttpStatusCode.BadRequest);
        // The keys must be the ones checked with the person, for this very e-mail (the salt of the new master key).
        if (member.UserId == account.UserId || member.Fingerprint is not { } pinned || pins?.PinnedEmail(account, org, member) != email)
            throw new RecoveryCheckException("The keys of this member were never checked on this computer: the recovery is not done.", neverChecked: true);
        // Without the member's private keys nothing is done: they are what proves the user key is the member's.
        if (info["pqPrivateKey"]?.ToString() is not { Length: > 0 } sealedPq)
            throw new ServerRefusedException("The server gives no check of the member's key.", System.Net.HttpStatusCode.BadRequest);
        var userKey = PqCrypto.Open(info["resetPasswordKey"]!.ToString(), org.RecoverySeed);
        byte[]? mk = null;
        try
        {
            if (userKey.Length != 64) throw new System.Security.Cryptography.CryptographicException("Not a user key.");
            if (OpenedFingerprint(userKey, sealedPq, info["privateKey"]?.ToString()) != pinned)
                throw new RecoveryCheckException("The key the server gives for this member does not open the keys checked with the person: the recovery is not done.", neverChecked: false);
            mk = await Task.Run(() => BwCrypto.MasterKey(temporaryPassword, email, kdf));
            await Api.PostAsync($"api/pk/organizations/{org.Id}/recovery/users/{member.Id}", new
            {
                newMasterPasswordHash = BwCrypto.MasterPasswordHash(mk, temporaryPassword),
                key = BwCrypto.Encrypt(userKey, BwCrypto.StretchMasterKey(mk)),
            });
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(userKey);
            if (mk is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(mk);
        }
    }

    /// <summary>
    /// The fingerprint of the public keys made from the member's private keys, opened with <paramref name="userKey"/>;
    /// null when they do not open with it.
    /// </summary>
    private static string? OpenedFingerprint(byte[] userKey, string sealedPq, string? sealedRsa)
    {
        byte[]? seed = null, rsa = null;
        try
        {
            var key = new SymmetricKey(userKey);
            seed = BwCrypto.Decrypt(sealedPq, key);
            rsa = sealedRsa is { Length: > 0 } ? BwCrypto.Decrypt(sealedRsa, key) : null;
            return ServerAccount.MemberFingerprint(PqCrypto.PublicKeyOf(seed), rsa is null ? null : BwCrypto.RsaPublicKey(rsa));
        }
        catch (Exception) { return null; } // altered, or not the keys of this user key: refused all the same
        finally
        {
            if (seed is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
            if (rsa is not null) System.Security.Cryptography.CryptographicOperations.ZeroMemory(rsa);
        }
    }

    /// <summary>Makes a collection, listed with its kind (see <see cref="PostCollectionAsync"/>).</summary>
    public Task<Guid> CreateCollectionAsync(OrgInfo org, string name, bool reserved) => PostCollectionAsync(account, org, name.Trim(), reserved);

    /// <summary>
    /// Makes a collection and, when this user writes the list of collections (<see cref="OrgInfo.CanDecideKinds"/>), lists it
    /// with its kind right after (another administrator writing the list meanwhile: read again and tried again, a few times).
    /// Until it is listed (not written, or made by someone who cannot write the list) it is reserved for every member holding
    /// the reserved key, waiting for an administrator. The id is chosen here: the collection is listed only when the server
    /// made it with that id (an id the server answers with could be the one of a reserved collection).
    /// </summary>
    internal static async Task<Guid> PostCollectionAsync(ServerAccount account, OrgInfo org, string name, bool reserved)
    {
        // The id is chosen here, new: a collection is listed only under the id chosen for it, never one the server answers
        // with (it could be the id of a reserved collection hidden from this computer).
        var chosen = Guid.NewGuid();
        var r = await account.Api.PostAsync($"api/organizations/{org.Id}/collections", new { id = chosen, name = BwCrypto.Encrypt(name, org.Key!), reserved });
        var id = Guid.TryParse(r?["id"]?.ToString(), out var answered) ? answered
            : throw new ServerRefusedException("The server did not say which collection it made.", System.Net.HttpStatusCode.BadGateway);
        var known = org.CollectionsReserved.ContainsKey(id) || org.Manifest?.Collections.ContainsKey(id) == true
                    || org.ServerManifest?.Collections.ContainsKey(id) == true;
        if (known && (id != chosen || org.CanDecideKinds))
            throw new ServerRefusedException("The server answered with the id of a collection that exists already: it was not listed.", System.Net.HttpStatusCode.Conflict);
        // Made under another id (a server that does not take the id chosen, as before 0.3.49): kept as made, never asked for
        // again (that would make it twice), and never listed from here: reserved, waiting for an administrator to confirm it.
        if (!org.CanDecideKinds || id != chosen) return id;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await account.EditManifestAsync(org, entries =>
                {
                    // Named in the list read now (another computer listed that id already): left as it is.
                    if (!entries.TryAdd(id, new OrgManifest.Entry(reserved, OrgManifest.NameHash(name))))
                        throw new ServerRefusedException("The server answered with the id of a collection that exists already: it was not listed.",
                            System.Net.HttpStatusCode.Conflict);
                    return true;
                });
                return id;
            }
            catch (KindChangedMeanwhileException) when (attempt < 3) { }
        }
    }

    /// <summary>The e-mail this member's keys were checked for on this computer: said in the recovery question.</summary>
    public string? PinnedEmail(OrgInfo org, OrgMember m) => pins?.PinnedEmail(account, org, m);

    /// <summary>The members who left: their exit list stays available.</summary>
    public async Task<IReadOnlyList<FormerMember>> FormerMembersAsync(OrgInfo org)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/former-members");
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>().Select(m => new FormerMember(Guid.Parse(m["id"]!.ToString()), m["email"]?.ToString() ?? "",
            m["name"]?.ToString() is { Length: > 0 } n ? n : null,
            DateTime.TryParse(m["ended"]?.ToString(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal, out var d) ? d : null)).ToList();
    }

    /// <summary>What the server knows for the exit list of a member (present or former). The first time it sets the date changes count from.</summary>
    public async Task<ExitListData> ExitListAsync(OrgInfo org, Guid memberId) =>
        ExitListData.Parse(await Api.PostAsync($"api/organizations/{org.Id}/users/{memberId}/exit-list", new { })
                           ?? throw new ServerRefusedException("Empty answer", System.Net.HttpStatusCode.NotFound));

    /// <summary>Ticks an item of an exit list as changed by hand, or takes the tick back.</summary>
    public Task SetExitMarkAsync(OrgInfo org, Guid memberId, Guid cipherId, bool changed) =>
        Api.PutAsync($"api/organizations/{org.Id}/users/{memberId}/exit-list/marks/{cipherId}", new { changed });
}
