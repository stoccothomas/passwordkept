// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server.Api;

/// <summary>Server information read by the apps, the events they report, the item opened one at a time by Passwordkept.</summary>
public static class Misc
{
    public const string Version = "2025.12.0";

    public static void Map(WebApplication app)
    {
        app.MapGet("/api/config", (ServerSettings s) => Results.Json(new
        {
            version = Version,
            gitHash = "passwordkept",
            server = new { name = "Passwordkept Server", url = "https://github.com/stoccothomas/passwordkept" },
            environment = new { vault = s.PublicUrl, api = s.PublicUrl + "/api", identity = s.PublicUrl + "/identity", notifications = s.PublicUrl + "/notifications", sso = "" },
            featureStates = new Dictionary<string, object>(),
            passwordkept = new { bitwardenApps = s.BitwardenApps },
            @object = "config",
        }, Json.Options));
        // Development aid: unknown API calls are logged with their body, to follow changes of the apps.
        if (Environment.GetEnvironmentVariable("PK_LOG_UNKNOWN") == "1")
            app.MapFallback(async (HttpContext ctx, ILogger<Program> log) =>
            {
                using var r = new StreamReader(ctx.Request.Body);
                var body = await r.ReadToEndAsync();
                log.LogWarning("UNKNOWN {Method} {Path} {Body}", ctx.Request.Method, ctx.Request.Path, body.Length > 2000 ? body[..2000] : body);
                return Results.NotFound();
            });
        app.MapGet("/alive", () => Results.Json(DateTime.UtcNow));
        app.MapGet("/api/alive", () => Results.Json(DateTime.UtcNow));

        // Events reported by the apps: item viewed, password shown or copied, login filled.
        app.MapPost("/events/collect", async (HttpContext ctx, VaultDb db, Audit audit) => await VaultApi.With(ctx, db, async c =>
        {
            var list = await ctx.Request.ReadFromJsonAsync<JsonArray>(Json.Options) ?? [];
            var visible = (await Access.Visible(db, c)).ToDictionary(a => a.Cipher.Id);
            foreach (var e in list.OfType<JsonObject>().Take(200))
            {
                if (!int.TryParse(e.Str("type"), out var type) || type is < 1100 or > 1199) continue;
                Guid? cipherId = Guid.TryParse(e.Str("cipherId"), out var cid) ? cid : null;
                var org = cipherId is { } x && visible.TryGetValue(x, out var a) ? a.Cipher.OrganizationId : null;
                if (org is null) continue; // personal items are nobody else's business
                Audit.Log(db, type, c, org, cipherId);
                if (type is EventTypes.CipherClientViewed or EventTypes.CipherClientCopiedPassword or EventTypes.CipherClientToggledPasswordVisible)
                    audit.AllowView(db, c, org);
            }
            await db.SaveChangesAsync();
            return Results.Ok();
        })).RequireAuthorization();

        // Passwordkept: the server settings that change how the client behaves, for a signed-in user.
        app.MapGet("/api/pk/settings", async (HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async _ =>
            Results.Json(new
            {
                clientUpdateNotices = await ServerOptions.GetFlagAsync(db, ServerOptions.ClientUpdateNotices, true),
                @object = "pkSettings",
            }, Json.Options))).RequireAuthorization();

        // Passwordkept: an item of a reserved collection, opened alone, counted and logged.
        app.MapGet("/api/pk/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db, Audit audit) => await VaultApi.With(ctx, db, async c =>
        {
            if (!c.IsPasswordkept) return Results.NotFound();
            var a = await Access.One(db, c, id);
            if (a is null) return Results.NotFound();
            if (!audit.AllowView(db, c, a.Cipher.OrganizationId))
            {
                await db.SaveChangesAsync();
                return Json.Error("Too many items opened in little time: wait a minute. The administrator has been told.", 429);
            }
            Audit.Log(db, EventTypes.ItemFetched, c, a.Cipher.OrganizationId, id);
            await db.SaveChangesAsync();
            return Results.Json(VaultApi.CipherJson(a, db, c, full: true), Json.Options);
        })).RequireAuthorization();
    }
}
