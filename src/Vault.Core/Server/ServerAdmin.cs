// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Core.Server;

/// <summary>A member of the organization as an administrator sees it.</summary>
public sealed record OrgMember(Guid Id, Guid? UserId, string Email, string? Name, int Status, int Type, bool HasPqKey, bool HasPqPublicKey,
    IReadOnlyList<CollectionAccess> Collections, string? Fingerprint = null);

/// <summary>What a member may do in one collection.</summary>
public sealed record CollectionAccess(Guid CollectionId, bool ReadOnly, bool HidePasswords, bool Manage = false);

/// <summary>A collection of the organization, its name opened; Manage when this user may change its people.</summary>
public sealed record OrgCollection(Guid Id, string Name, bool Reserved, bool Manage = false);

/// <summary>A member as anyone who manages a collection sees it: no keys, no rights.</summary>
public sealed record OrgPerson(Guid Id, string Email, int Status, int Type, string? Name = null);

/// <summary>
/// What an administrator does from Passwordkept, because it needs the keys the web console never has:
/// creating the organization, confirming members (handing them the keys), naming collections.
/// </summary>
public sealed class ServerAdmin(ServerAccount account)
{
    private ServerApi Api => account.Api;

    /// <summary>The organization of the server, made by its first user: the keys are made here.</summary>
    public async Task CreateOrganizationAsync(string name, string firstCollection)
    {
        var org = new OrgInfo { Key = SymmetricKey.New(), ReservedKey = SymmetricKey.New() };
        string? rsa = null;
        if (account.BitwardenApps)
        {
            var me = await Api.GetAsync("api/accounts/profile");
            if (me?["accountKeys"]?["publicKeyEncryptionKeyPair"]?["publicKey"]?.ToString() is { Length: > 0 } pub)
                rsa = BwCrypto.EncryptRsa(org.Key.Bytes, Convert.FromBase64String(pub));
        }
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
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>().Select(m => new OrgMember(
            Guid.Parse(m["id"]!.ToString()),
            Guid.TryParse(m["userId"]?.ToString(), out var u) ? u : null,
            m["email"]?.ToString() ?? "", m["name"]?.ToString(), (int?)m["status"] ?? 0, (int?)m["type"] ?? 2,
            (bool?)m["hasPqKey"] ?? false, m["pqPublicKey"]?.ToString() is { Length: > 0 },
            (m["collections"]?.AsArray() ?? []).OfType<JsonObject>().Select(c => new CollectionAccess(
                Guid.Parse(c["id"]!.ToString()), (bool?)c["readOnly"] ?? false, (bool?)c["hidePasswords"] ?? false, (bool?)c["manage"] ?? false)).ToList(),
            m["pqPublicKey"]?.ToString() is { Length: > 0 } pq ? ServerAccount.Fingerprint(Convert.FromBase64String(pq)) : null
        )).OrderBy(m => m.Email).ToList();
    }

    public async Task<IReadOnlyList<OrgCollection>> CollectionsAsync(OrgInfo org)
    {
        var r = await Api.GetAsync($"api/organizations/{org.Id}/collections");
        return (r?["data"]?.AsArray() ?? []).OfType<JsonObject>().Select(c =>
        {
            string name;
            try { name = BwCrypto.DecryptString(c["name"]!.ToString(), org.Key!); }
            catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or FormatException) { name = "?"; }
            return new OrgCollection(Guid.Parse(c["id"]!.ToString()), name, (bool?)c["reserved"] ?? false, (bool?)c["manage"] ?? false);
        }).OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>Invites addresses: they can then create their account on this server, and an administrator confirms them.</summary>
    public Task InviteAsync(OrgInfo org, IEnumerable<string> emails, int type, IEnumerable<CollectionAccess> collections) =>
        Api.PostAsync($"api/organizations/{org.Id}/users/invite", new
        {
            emails = emails.Select(e => e.Trim().ToLowerInvariant()).Where(e => e.Contains('@')).ToArray(), type,
            collections = collections.Select(c => new { id = c.CollectionId, readOnly = c.ReadOnly, hidePasswords = c.HidePasswords, manage = c.Manage }).ToArray(),
        });

    /// <summary>
    /// Confirms a member who accepted: the organization keys are sealed for them, with ML-KEM for Passwordkept
    /// and, when the Bitwarden apps are allowed, with RSA for those apps (only the key they can see).
    /// </summary>
    public async Task ConfirmAsync(OrgInfo org, OrgMember member)
    {
        var keys = await Api.GetAsync($"api/organizations/{org.Id}/users/{member.Id}/public-key")
                   ?? throw new ServerRefusedException("The member has no keys yet.", System.Net.HttpStatusCode.NotFound);
        string? rsa = null, pq = null;
        if (account.BitwardenApps && keys["publicKey"]?.ToString() is { Length: > 0 } pub)
            rsa = BwCrypto.EncryptRsa(org.Key!.Bytes, Convert.FromBase64String(pub));
        if (keys["pqPublicKey"]?.ToString() is { Length: > 0 } pqPub && org.ReservedKey is not null)
            pq = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(pqPub));
        await Api.PostAsync($"api/organizations/{org.Id}/users/{member.Id}/confirm", new { key = rsa, pqKey = pq });
    }

    /// <summary>Hands the post-quantum keys to confirmed members who have a key pair now but did not when confirmed.</summary>
    public async Task<int> CompletePqKeysAsync(OrgInfo org)
    {
        if (org.ReservedKey is null) return 0;
        var done = 0;
        foreach (var m in (await MembersAsync(org)).Where(m => m.Status == 2 && !m.HasPqKey && m.HasPqPublicKey))
        {
            var keys = await Api.GetAsync($"api/organizations/{org.Id}/users/{m.Id}/public-key");
            if (keys?["pqPublicKey"]?.ToString() is not { Length: > 0 } pqPub) continue;
            await Api.PutAsync($"api/pk/organizations/{org.Id}/users/{m.Id}/pq-key", new { pqKey = ServerAccount.SealOrgKeys(org, Convert.FromBase64String(pqPub)) });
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

    public async Task<Guid> CreateCollectionAsync(OrgInfo org, string name, bool reserved)
    {
        var r = await Api.PostAsync($"api/organizations/{org.Id}/collections", new { name = BwCrypto.Encrypt(name.Trim(), org.Key!), reserved });
        return Guid.Parse(r!["id"]!.ToString());
    }
}
