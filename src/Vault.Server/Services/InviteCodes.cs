// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>
/// The code that goes with an invitation: whoever knows only the address cannot take the account before the
/// invited person. Twelve characters of an alphabet without look-alikes (no 0/O, 1/I/L), shown as XXXX-XXXX-XXXX.
/// Only its SHA-256 is stored; it works once, for the days the invitation lasts.
/// </summary>
public static class InviteCodes
{
    public const string Alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    public const int Length = 12;

    public static string New()
    {
        var chars = RandomNumberGenerator.GetItems<char>(Alphabet, Length);
        return $"{new string(chars, 0, 4)}-{new string(chars, 4, 4)}-{new string(chars, 8, 4)}";
    }

    /// <summary>As typed, in upper case, without the dashes and spaces.</summary>
    public static string Normalize(string? code) =>
        new((code ?? "").ToUpperInvariant().Where(char.IsLetterOrDigit).ToArray());

    public static string Hash(string code) => Secrets.Sha256("invite|" + Normalize(code));

    /// <summary>A new invitation, or the one there was with a new code and a new expiry; returns the code, to be shown once.</summary>
    public static async Task<string> InviteAsync(VaultDb db, string email, string invitedBy)
    {
        var code = New();
        // One invitation per address: older copies (made before the codes) go.
        var all = await db.Invitations.Where(i => i.Email == email).ToListAsync();
        all.AddRange(db.Invitations.Local.Where(i => i.Email == email && !all.Contains(i)));
        var invitation = all.FirstOrDefault();
        db.Invitations.RemoveRange(all.Skip(1));
        if (invitation is null) db.Invitations.Add(invitation = new Invitation { Email = email });
        invitation.InvitedBy = invitedBy;
        invitation.CreationDate = DateTime.UtcNow;
        invitation.ExpirationDate = DateTime.UtcNow.AddDays(14);
        invitation.CodeHash = Hash(code);
        invitation.FailedCodes = 0;
        return code;
    }

    /// <summary>Whether <paramref name="code"/> is the one of <paramref name="hash"/>, compared in constant time.</summary>
    public static bool Matches(string? code, string? hash)
    {
        if (hash is null) return false;
        var given = Encoding.ASCII.GetBytes(Hash(code ?? ""));
        var stored = Encoding.ASCII.GetBytes(hash);
        return CryptographicOperations.FixedTimeEquals(given, stored);
    }
}
