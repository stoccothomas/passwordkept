// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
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
/// ("server|administrator e-mail|organization|member user" → fingerprint). Keys are handed over by themselves only to
/// member keys pinned here: a key the server lists and nobody checked never gets anything.
/// </summary>
public sealed class MemberKeyPins(IDictionary<string, string> store, Action? changed = null)
{
    private static string? Id(ServerAccount admin, OrgInfo org, OrgMember m) => m.UserId is { } user
        ? $"{admin.Api.BaseAddress.ToString().TrimEnd('/').ToLowerInvariant()}|{admin.Email}|{org.Id}|{user}" : null;

    public bool Trusts(ServerAccount admin, OrgInfo org, OrgMember m) =>
        m.Fingerprint is { } f && Id(admin, org, m) is { } id && store.TryGetValue(id, out var pin) && pin == f;

    public void Pin(ServerAccount admin, OrgInfo org, OrgMember m)
    {
        if (m.Fingerprint is not { } f || Id(admin, org, m) is not { } id || (store.TryGetValue(id, out var pin) && pin == f)) return;
        store[id] = f;
        changed?.Invoke();
    }
}

/// <summary>What a member may do in one collection.</summary>
public sealed record CollectionAccess(Guid CollectionId, bool ReadOnly, bool HidePasswords, bool Manage = false);

/// <summary>A collection of the organization, its name opened; Manage when this user may change its people.</summary>
public sealed record OrgCollection(Guid Id, string Name, bool Reserved, bool Manage = false, int PeopleCount = 0);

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
/// with <see cref="HandOverKeysAsync"/>, or by themselves for the keys pinned then in <paramref name="pins"/>.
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
        await Api.PostAsync("api/organizations", new
        {
            name = name.Trim(), key = rsa,
            pqKey = ServerAccount.SealOrgKeys(org, account.PqPublicKey ?? throw new InvalidOperationException("No post-quantum key")),
            collectionName = BwCrypto.Encrypt(firstCollection.Trim(), org.Key),
        });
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
    private bool LacksRecoveryKey(OrgInfo org, OrgMember m) =>
        org.RecoverySeed is not null && org.IsAdmin && m.Status == 2 && m.Type is 0 or 1 && !m.HasRecoveryKey && m.PqPublicKey is not null;

    /// <summary>
    /// The member has keys to receive, but their keys were never checked with this administrator (or changed since):
    /// nothing is handed over until the fingerprint is checked with the person and <see cref="HandOverKeysAsync"/> is called.
    /// </summary>
    public bool AwaitsCheck(OrgInfo org, OrgMember m) => (LacksPqKeys(org, m) || LacksRecoveryKey(org, m)) && !Trusts(org, m);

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
            return new OrgCollection(Guid.Parse(c["id"]!.ToString()), name, (bool?)c["reserved"] ?? false, (bool?)c["manage"] ?? false, (int?)c["peopleCount"] ?? 0);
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
    /// when the Bitwarden apps are allowed, with RSA for those apps (only the key they can see). The keys are pinned.
    /// </summary>
    public async Task ConfirmAsync(OrgInfo org, OrgMember member)
    {
        if (member.Fingerprint is null) throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        await CheckStillTheSameAsync(org, member);
        string? rsa = null, pq = null;
        if (account.BitwardenApps && member.RsaPublicKey is { } pub)
            rsa = BwCrypto.EncryptRsa(org.Key!.Bytes, Convert.FromBase64String(pub));
        if (member.PqPublicKey is { } pqPub && org.ReservedKey is not null)
            pq = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(pqPub));
        await Api.PostAsync($"api/organizations/{org.Id}/users/{member.Id}/confirm", new { key = rsa, pqKey = pq });
        pins?.Pin(account, org, member);
    }

    /// <summary>
    /// Hands a confirmed member the keys they lack (the post-quantum organization keys, the recovery key for owners and
    /// administrators) after the administrator checked <see cref="OrgMember.Fingerprint"/> with them; the keys are pinned.
    /// </summary>
    public async Task HandOverKeysAsync(OrgInfo org, OrgMember member)
    {
        if (member.Fingerprint is null || member.PqPublicKey is null) throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        await CheckStillTheSameAsync(org, member);
        var pub = Convert.FromBase64String(member.PqPublicKey);
        if (LacksPqKeys(org, member))
            await Api.PutAsync($"api/pk/organizations/{org.Id}/users/{member.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(org, pub) });
        if (LacksRecoveryKey(org, member))
            await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/keys", new { keys = new[] { new { id = member.Id, recoveryKey = PqCrypto.Seal(org.RecoverySeed!, pub) } } });
        pins?.Pin(account, org, member);
    }

    /// <summary>
    /// Hands the post-quantum keys to confirmed members who have a key pair now but did not when confirmed, only when
    /// that key pair is the one checked with them (pinned): the others wait for <see cref="HandOverKeysAsync"/>.
    /// </summary>
    public async Task<int> CompletePqKeysAsync(OrgInfo org)
    {
        if (org.ReservedKey is null) return 0;
        var done = 0;
        foreach (var m in (await MembersAsync(org)).Where(m => LacksPqKeys(org, m) && Trusts(org, m)))
        {
            await Api.PutAsync($"api/pk/organizations/{org.Id}/users/{m.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(m.PqPublicKey!)) });
            done++;
        }
        return done;
    }

    public Task UpdateMemberAsync(OrgInfo org, OrgMember member, int type, IEnumerable<CollectionAccess> collections) =>
        Api.PutAsync($"api/organizations/{org.Id}/users/{member.Id}", new
        {
            type, accessAll = false,
            collections = collections.Select(c => new { id = c.CollectionId, readOnly = c.ReadOnly, hidePasswords = c.HidePasswords, manage = c.Manage }).ToArray(),
        });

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

    public Task RemoveMemberAsync(OrgInfo org, OrgMember member) => Api.DeleteAsync($"api/organizations/{org.Id}/users/{member.Id}");

    /// <summary>
    /// Sets the rule of account recovery. Turned on the first time, the recovery key pair is made here (ML-KEM-1024):
    /// the public key goes to the server with a check sealed with the organization key, the private key only sealed
    /// for this administrator; the other owners and administrators get it with <see cref="CompleteRecoveryKeysAsync"/>.
    /// </summary>
    public async Task SetRecoveryPolicyAsync(OrgInfo org, int policy)
    {
        if (policy != 0 && org.RecoveryPublicKey is null && org.RecoverySeed is null)
        {
            var (pub, seed) = PqCrypto.NewKeyPair();
            try
            {
                await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/policy", new
                {
                    policy, publicKey = Convert.ToBase64String(pub),
                    publicKeyCheck = BwCrypto.Encrypt(System.Security.Cryptography.SHA256.HashData(pub), org.Key!),
                    recoveryKey = PqCrypto.Seal(seed, account.PqPublicKey ?? throw new InvalidOperationException("No post-quantum key")),
                });
                org.RecoveryPublicKey = pub;
                org.RecoverySeed = seed;
            }
            catch
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(seed);
                throw;
            }
        }
        else await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/policy", new { policy });
        await CompleteRecoveryKeysAsync(org);
    }

    /// <summary>
    /// Hands the private key of recovery to the confirmed owners and administrators who lack it, only for the keys
    /// checked with them (pinned): the others wait for <see cref="HandOverKeysAsync"/>.
    /// </summary>
    public async Task<int> CompleteRecoveryKeysAsync(OrgInfo org)
    {
        if (org.RecoverySeed is null || !org.IsAdmin) return 0;
        var keys = (await MembersAsync(org))
            .Where(m => LacksRecoveryKey(org, m) && Trusts(org, m))
            .Select(m => new { id = m.Id, recoveryKey = PqCrypto.Seal(org.RecoverySeed, Convert.FromBase64String(m.PqPublicKey!)) })
            .ToArray();
        if (keys.Length == 0) return 0;
        var r = await Api.PutAsync($"api/pk/organizations/{org.Id}/recovery/keys", new { keys });
        return (int?)r?["given"] ?? 0;
    }

    /// <summary>
    /// Recovers a member's account: opens their user key with the recovery key, checks it is the real one, and seals it
    /// again under <paramref name="temporaryPassword"/>. The member must choose a new master password at the next sign-in.
    /// </summary>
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
        var userKey = PqCrypto.Open(info["resetPasswordKey"]!.ToString(), org.RecoverySeed);
        byte[]? mk = null;
        try
        {
            if (userKey.Length != 64) throw new System.Security.Cryptography.CryptographicException("Not a user key.");
            // The key the member enrolled must open their own private key: otherwise recovering would lock them out.
            // Without the check nothing is done: a server could have sealed a key of its own for the recovery key.
            if (info["keyCheck"]?.ToString() is not { Length: > 0 } check)
                throw new ServerRefusedException("The server gives no check of the member's key.", System.Net.HttpStatusCode.BadRequest);
            BwCrypto.Decrypt(check, new SymmetricKey(userKey));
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

    public async Task<Guid> CreateCollectionAsync(OrgInfo org, string name, bool reserved)
    {
        var r = await Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt(name.Trim(), org.Key!), reserved });
        return Guid.Parse(r!["id"]!.ToString());
    }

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
