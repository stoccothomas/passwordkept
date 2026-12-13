// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Server.Data;

// Everything marked "sealed" is encrypted on the device of a user: the server stores it as it comes
// and cannot read it. In clear only what the server needs to decide who gets what.

public sealed class User
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Email { get; set; } = "";
    public string? Name { get; set; }
    /// <summary>The client's login hash, derived again by the server (PBKDF2 with a salt of its own).</summary>
    public string MasterPasswordHash { get; set; } = "";
    public string? MasterPasswordHint { get; set; }
    public int Kdf { get; set; }
    public int KdfIterations { get; set; }
    public int? KdfMemory { get; set; }
    public int? KdfParallelism { get; set; }
    /// <summary>Sealed: the user key, sealed with the stretched master key.</summary>
    public string Key { get; set; } = "";
    public string? PublicKey { get; set; }
    /// <summary>Identifier of the user key, set by the current apps (not secret).</summary>
    public string? UserKeyId { get; set; }
    /// <summary>Sealed: the private key, sealed with the user key.</summary>
    public string? PrivateKey { get; set; }
    /// <summary>Post-quantum public key (ML-KEM-1024), set by Passwordkept: keys are handed to this user with it.</summary>
    public string? PqPublicKey { get; set; }
    /// <summary>Sealed: the post-quantum private key, sealed with the user key.</summary>
    public string? PqPrivateKey { get; set; }
    /// <summary>Changes when the master password changes: every token issued before stops working.</summary>
    public string SecurityStamp { get; set; } = Guid.NewGuid().ToString();
    public bool Disabled { get; set; }
    /// <summary>When the account was disabled last: from then on nothing reaches it (the exit list counts from here).</summary>
    public DateTime? DisabledDate { get; set; }
    /// <summary>Set when an administrator recovered the account: at the next sign-in the user must choose a new master password.</summary>
    public bool ForcePasswordReset { get; set; }
    public int FailedLogins { get; set; }
    public DateTime? LockedUntil { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
    public DateTime AccountRevisionDate { get; set; } = DateTime.UtcNow;
}

/// <summary>Only invited addresses can create an account: no free sign-up.</summary>
public sealed class Invitation
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Email { get; set; } = "";
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime ExpirationDate { get; set; } = DateTime.UtcNow.AddDays(14);
    public string InvitedBy { get; set; } = "";
    /// <summary>SHA-256 of the invitation code (<see cref="Services.InviteCodes"/>). Empty for invitations of older versions: they must be made again.</summary>
    public string? CodeHash { get; set; }
    /// <summary>Wrong codes given for this invitation: at the tenth it is cancelled (a new invitation is needed).</summary>
    public int FailedCodes { get; set; }
}

public sealed class Device
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    public string Identifier { get; set; } = "";
    public string Name { get; set; } = "";
    public int Type { get; set; }
    /// <summary>Who logged in: "web", "browser", "desktop", "mobile", "cli" (Bitwarden apps) or "passwordkept".</summary>
    public string ClientId { get; set; } = "";
    /// <summary>SHA-256 of the refresh token: the token itself is never stored.</summary>
    public string? RefreshTokenHash { get; set; }
    /// <summary>The user's security stamp when the refresh token was issued: a renewal after a change of it is refused.</summary>
    public string? SecurityStamp { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime LastSeen { get; set; } = DateTime.UtcNow;
}

public sealed class Folder
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid UserId { get; set; }
    /// <summary>Sealed.</summary>
    public string Name { get; set; } = "";
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
}

public sealed class Cipher
{
    public Guid Id { get; set; } = Guid.NewGuid();
    /// <summary>Owner: a user (personal vault) or the organization (shared), never both.</summary>
    public Guid? UserId { get; set; }
    public Guid? OrganizationId { get; set; }
    public int Type { get; set; }
    /// <summary>Sealed fields as the client sent them (name, notes, login, fields, history...), JSON.</summary>
    public string Data { get; set; } = "{}";
    public string? Key { get; set; }
    public int Reprompt { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
    public DateTime? DeletedDate { get; set; }
}

/// <summary>Personal data of a user on a cipher: folder and favourite.</summary>
public sealed class CipherUserData
{
    public Guid CipherId { get; set; }
    public Guid UserId { get; set; }
    public Guid? FolderId { get; set; }
    public bool Favorite { get; set; }
}

public sealed class Organization
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string BillingEmail { get; set; } = "";
    public string? PublicKey { get; set; }
    /// <summary>Sealed with the organization key.</summary>
    public string? PrivateKey { get; set; }
    /// <summary>Only owners and administrators make collections (as in Bitwarden). Off: anyone does, and manages what they make.</summary>
    public bool LimitCollectionCreation { get; set; } = true;
    /// <summary>Owners and administrators reach every collection. Off: only the ones they were added to, as everybody else.</summary>
    public bool AllowAdminAccessAll { get; set; } = true;
    /// <summary>Account recovery: 0 off, 1 each member chooses, 2 every member is enrolled.</summary>
    public int RecoveryPolicy { get; set; }
    /// <summary>
    /// Post-quantum public key (ML-KEM-1024) of account recovery: members seal their user key with it. Its private key
    /// exists only sealed for owners and administrators (<see cref="OrgUser.RecoveryKey"/>).
    /// </summary>
    public string? RecoveryPublicKey { get; set; }
    /// <summary>
    /// SHA-256 of <see cref="RecoveryPublicKey"/> sealed with the organization key: members check it before enrolling,
    /// so that a server cannot put a key of its own in place of the organization's.
    /// </summary>
    public string? RecoveryPublicKeyCheck { get; set; }
    /// <summary>
    /// Passwordkept only: the list of the collections and of their kinds, sealed by an owner or administrator holding the
    /// reserved key (see Vault.Core.Server.OrgManifest). Kept and handed back as it came: the server can neither read it nor
    /// make one. Null before the first one.
    /// </summary>
    public string? Manifest { get; set; }
    /// <summary>The number of <see cref="Manifest"/> as its writer gave it (0: none): a new list is kept only over the one read (compare-and-set).</summary>
    public long ManifestVersion { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
}

public enum OrgUserStatus { Revoked = -1, Invited = 0, Accepted = 1, Confirmed = 2 }
public enum OrgUserType { Owner = 0, Admin = 1, User = 2, Manager = 3, Custom = 4 }

public sealed class OrgUser
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    public Guid? UserId { get; set; }
    public string Email { get; set; } = "";
    /// <summary>The organization key sealed for this member with their public key: set at confirmation.</summary>
    public string? Key { get; set; }
    /// <summary>
    /// Post-quantum: the organization key and the key of the reserved collections, sealed for this member with
    /// ML-KEM-1024 by the Passwordkept of an administrator. The reserved key exists only here, never under RSA.
    /// </summary>
    public string? PqKey { get; set; }
    /// <summary>Owners and administrators: the private key of account recovery, sealed for them with ML-KEM-1024.</summary>
    public string? RecoveryKey { get; set; }
    /// <summary>Enrolled in account recovery: this member's user key, sealed with the organization's recovery public key.</summary>
    public string? ResetPasswordKey { get; set; }
    public OrgUserStatus Status { get; set; }
    public OrgUserType Type { get; set; } = OrgUserType.User;
    public bool AccessAll { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
}

public sealed class Collection
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid OrganizationId { get; set; }
    /// <summary>Sealed with the organization key.</summary>
    public string Name { get; set; } = "";
    public string? ExternalId { get; set; }
    /// <summary>Passwordkept only: never sent to the Bitwarden apps, which keep a synced copy on the device.</summary>
    public bool Reserved { get; set; }
    public DateTime CreationDate { get; set; } = DateTime.UtcNow;
    public DateTime RevisionDate { get; set; } = DateTime.UtcNow;
}

public sealed class CollectionCipher
{
    public Guid CollectionId { get; set; }
    public Guid CipherId { get; set; }
}

public sealed class CollectionUser
{
    public Guid CollectionId { get; set; }
    public Guid OrgUserId { get; set; }
    public bool ReadOnly { get; set; }
    public bool HidePasswords { get; set; }
    public bool Manage { get; set; }
}

/// <summary>The log: who did what, on which item, from which device and address, when. Append-only through the API.</summary>
public sealed class Event
{
    public long Id { get; set; }
    public DateTime Date { get; set; } = DateTime.UtcNow;
    public int Type { get; set; }
    public Guid? UserId { get; set; }
    public Guid? OrganizationId { get; set; }
    public Guid? CipherId { get; set; }
    public Guid? CollectionId { get; set; }
    public Guid? ActingUserId { get; set; }
    public string? DeviceName { get; set; }
    public string? ClientId { get; set; }
    public string? IpAddress { get; set; }
    public string? Detail { get; set; }
}

/// <summary>A setting of the whole server chosen in the console, by name; a missing row means the default.</summary>
public sealed class ServerOption
{
    [System.ComponentModel.DataAnnotations.Key]
    [System.ComponentModel.DataAnnotations.MaxLength(64)]
    public string Name { get; set; } = "";
    public string Value { get; set; } = "";
}

/// <summary>
/// What a member could reach, as it was handed to their devices: one row per collection, written when they synced
/// (and when they leave). It outlives the membership, so the exit list still works after the member is removed.
/// <see cref="CollectionId"/> empty means every item of the organization (an administrator who sees all).
/// </summary>
public sealed class AccessHistory
{
    public long Id { get; set; }
    public Guid OrganizationId { get; set; }
    public Guid OrgUserId { get; set; }
    public Guid? UserId { get; set; }
    public string Email { get; set; } = "";
    public Guid CollectionId { get; set; }
    /// <summary>Could change the items at least once.</summary>
    public bool CanEdit { get; set; }
    /// <summary>Received the passwords shown at least once (not hidden by the collection's permission).</summary>
    public bool SawPasswords { get; set; }
    public DateTime FirstDate { get; set; } = DateTime.UtcNow;
    public DateTime LastDate { get; set; } = DateTime.UtcNow;
}

/// <summary>A member who left or is leaving: when the exit list was first opened, when the membership ended.</summary>
public sealed class MemberExit
{
    public Guid OrganizationId { get; set; }
    public Guid OrgUserId { get; set; }
    public Guid? UserId { get; set; }
    public string Email { get; set; } = "";
    public string? Name { get; set; }
    public DateTime? Opened { get; set; }
    public DateTime? Ended { get; set; }
}

/// <summary>An item of an exit list ticked by an administrator as changed: only ids and a date, nothing of the item.</summary>
public sealed class ExitMark
{
    public Guid OrganizationId { get; set; }
    public Guid OrgUserId { get; set; }
    public Guid CipherId { get; set; }
    public DateTime Date { get; set; } = DateTime.UtcNow;
    public Guid? MarkedBy { get; set; }
}

/// <summary>
/// The sealed lists of collections an organization had (see Vault.Core.Server.OrgManifest), the last ones only (see
/// OrgManifest.HistoryKept): a computer checks with them that a newer list follows, link by link, from the one it kept.
/// The server can read none of them.
/// </summary>
public sealed class ManifestHistory
{
    public Guid OrganizationId { get; set; }
    public long Version { get; set; }
    public string Manifest { get; set; } = "";
}
