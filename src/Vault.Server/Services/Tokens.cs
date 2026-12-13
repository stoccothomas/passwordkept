// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Claims;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>Access tokens (JWT, read by the Bitwarden apps too) and refresh tokens (random, stored as a hash).</summary>
public sealed class Tokens(ServerSettings settings)
{
    public SymmetricSecurityKey Key { get; } = new(settings.SigningKey);

    public string AccessToken(User user, Device device, IEnumerable<OrgUser> memberships)
    {
        var now = DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["sub"] = user.Id.ToString(),
            ["email"] = user.Email,
            ["email_verified"] = true,
            ["name"] = user.Name ?? user.Email,
            ["premium"] = true,
            ["sstamp"] = user.SecurityStamp,
            ["device"] = device.Identifier,
            ["client_id"] = device.ClientId,
            ["scope"] = new[] { "api", "offline_access" },
            ["amr"] = new[] { "Application" },
        };
        foreach (var g in memberships.Where(m => m.Status == OrgUserStatus.Confirmed).GroupBy(m => m.Type))
        {
            var name = g.Key switch { OrgUserType.Owner => "orgowner", OrgUserType.Admin => "orgadmin", OrgUserType.Manager => "orgmanager", _ => "orguser" };
            claims[name] = g.Select(m => m.OrganizationId.ToString()).ToArray();
        }
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = settings.PublicUrl + "|login",
            NotBefore = now,
            IssuedAt = now,
            Expires = now.AddMinutes(settings.AccessTokenMinutes),
            Claims = claims,
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256),
        });
    }

    public TokenValidationParameters Validation => new()
    {
        ValidIssuer = settings.PublicUrl + "|login",
        ValidateAudience = false,
        IssuerSigningKey = Key,
        ClockSkew = TimeSpan.FromSeconds(30),
        NameClaimType = "sub",
    };
}

/// <summary>Who is calling, checked on every request: a token issued before a password change or a lock is refused.</summary>
public sealed record Caller(User User, string ClientId, string DeviceIdentifier, string? Ip)
{
    /// <summary>The Passwordkept desktop client: the only one that receives the reserved collections.</summary>
    public bool IsPasswordkept => ClientId == "passwordkept";

    public static async Task<Caller?> FromAsync(HttpContext ctx, VaultDb db)
    {
        var p = ctx.User;
        if (p.Identity?.IsAuthenticated != true || !Guid.TryParse(p.FindFirstValue("sub"), out var id)) return null;
        var user = await db.Users.FindAsync(id);
        if (user is null || user.Disabled || user.SecurityStamp != p.FindFirstValue("sstamp")) return null;
        return new Caller(user, p.FindFirstValue("client_id") ?? "", p.FindFirstValue("device") ?? "", ctx.Connection.RemoteIpAddress?.ToString());
    }
}
