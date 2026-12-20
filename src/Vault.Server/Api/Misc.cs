// Passwordkept - password manager
// Original project by Thomas Stocco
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

    private static readonly string[] AnyMethod = ["GET", "POST", "PUT", "DELETE"];

    /// <summary>
    /// Features of the Bitwarden apps this server does not offer. A bare 404 shows as a generic error in the apps; this
    /// answer (400 with a message, as Bitwarden's own errors) is shown to the user as it is.
    /// </summary>
    private static readonly (string Feature, string[] Methods, string Path)[] NotAvailable =
    [
        ("Send", AnyMethod, "/api/sends"),
        ("Send", AnyMethod, "/api/sends/{**rest}"),
        ("attachments", AnyMethod, "/api/ciphers/{id}/attachment"),
        ("attachments", AnyMethod, "/api/ciphers/{id}/attachment/{**rest}"),
        ("attachments", AnyMethod, "/api/ciphers/{id}/attachment-admin"),
        ("import", ["POST"], "/api/ciphers/import"),
        ("import", ["POST"], "/api/ciphers/import-organization"),
        ("archive", ["PUT"], "/api/ciphers/{id}/archive"),
        ("archive", ["PUT"], "/api/ciphers/{id}/unarchive"),
        ("archive", ["PUT"], "/api/ciphers/archive"),
        ("archive", ["PUT"], "/api/ciphers/unarchive"),
        ("deleting the account", ["DELETE"], "/api/accounts"),
        ("deleting the account", ["POST"], "/api/accounts/delete"),
    ];

    public static void Map(WebApplication app)
    {
        app.MapGet("/api/config", (ServerSettings s) => Results.Json(new
        {
            version = Version,
            gitHash = "passwordkept",
            server = new { name = "Passwordkept Server", url = "https://github.com/stoccothomas/passwordkept" },
            environment = new { vault = s.PublicUrl, api = s.PublicUrl + "/api", identity = s.PublicUrl + "/identity", notifications = s.PublicUrl + "/notifications", sso = "" },
            // Item keys on (a key of its own for each item, see ServerVault.NewItemKey in Passwordkept): the Bitwarden apps then
            // give one to every item they save, also one that had none, and keep it. Both names, older and newer apps.
            featureStates = new Dictionary<string, object> { ["cipher-key-encryption"] = true, ["enableCipherKeyEncryption"] = true },
            passwordkept = new { bitwardenApps = s.BitwardenApps },
            @object = "config",
        }, Json.Options));
        // Development aid: unknown API calls are logged with their body, to follow changes of the apps.
        if (Environment.GetEnvironmentVariable("PK_LOG_UNKNOWN") == "1")
            app.MapFallback(async (HttpContext ctx, ILogger<Program> log) =>
            {
                using var r = new StreamReader(ctx.Request.Body);
                var body = await r.ReadToEndAsync();
                // Secrets out first: the log is read by people who must not get a login hash or a key from it.
                var shown = body.Length == 0 ? "" : Json.Redact(body);
                log.LogWarning("UNKNOWN {Method} {Path} {Body}", ctx.Request.Method, ctx.Request.Path, shown.Length > 2000 ? shown[..2000] : shown);
                return Results.NotFound();
            });
        foreach (var (feature, methods, path) in NotAvailable)
            app.MapMethods(path, methods, () => Json.Error($"Not available on this Passwordkept server: {feature}."));
        app.MapGet("/alive", () => Results.Json(DateTime.UtcNow));
        app.MapGet("/api/alive", () => Results.Json(DateTime.UtcNow));

        // Events reported by the apps: item viewed, password shown or copied, login filled.
        app.MapPost("/events/collect", async (HttpContext ctx, VaultDb db, Audit audit) => await VaultApi.With(ctx, db, async c =>
        {
            var list = await ctx.Request.ReadFromJsonAsync<JsonArray>(Json.Options) ?? [];
            var visible = (await Access.Visible(db, c)).ToDictionary(a => a.Cipher.Id);
            foreach (var e in list.OfType<JsonObject>().Take(200))
            {
                // Only what a client sees happen (viewed, shown, copied, filled): the rest the server logs by itself.
                if (!int.TryParse(e.Str("type"), out var type) || type is < EventTypes.CipherClientViewed or > EventTypes.CipherClientAutofilled) continue;
                Guid? cipherId = Guid.TryParse(e.Str("cipherId"), out var cid) ? cid : null;
                var org = cipherId is { } x && visible.TryGetValue(x, out var a) ? a.Cipher.OrganizationId : null;
                if (org is null) continue; // personal items are nobody else's business
                if (!ClientEvents.Take(c.User.Id, type, cipherId!.Value)) continue;
                Audit.Log(db, type, c, org, cipherId);
                if (type is EventTypes.CipherClientViewed or EventTypes.CipherClientCopiedPassword or EventTypes.CipherClientToggledPasswordVisible)
                    audit.AllowView(db, c, org);
            }
            await db.SaveChangesAsync();
            return Results.Ok();
        })).RequireAuthorization();

        // Passwordkept: the server settings that change how the client behaves, for a signed-in user.
        app.MapGet("/api/pk/settings", async (HttpContext ctx, VaultDb db, LeakStore leaks) => await VaultApi.With(ctx, db, async _ =>
            Results.Json(new
            {
                clientUpdateNotices = await ServerOptions.GetFlagAsync(db, ServerOptions.ClientUpdateNotices, true),
                // The leaked-password database of the server: "ready", "building" or "off" (the client uses its own).
                leakDatabase = leaks.ClientState(await leaks.EnabledAsync(db)),
                leakDatabaseDate = leaks.DataDate,
                // Domains where each customer has a name of their own: two accounts there are two sites.
                tenantDomains = await ServerOptions.GetTenantDomainsAsync(db),
                // Owners and administrators may add one from the client ("Tieni separati i siti di ...").
                canAddTenantDomains = await CanAddTenantDomainsAsync(db, _),
                // Whether this user may keep the archive on the computer and use it without the server (chosen in the console).
                offlineAllowed = (await ServerOptions.GetOfflineUsersAsync(db)).Contains(_.User.Id),
                @object = "pkSettings",
            }, Json.Options))).RequireAuthorization();

        // Passwordkept: an owner or administrator adds a domain with one address per customer, from a duplicate in the client.
        app.MapPost("/api/pk/tenant-domains", async (HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async c =>
        {
            if (!await CanAddTenantDomainsAsync(db, c)) return Results.Forbid();
            var body = await System.Text.Json.JsonSerializer.DeserializeAsync<System.Text.Json.Nodes.JsonObject>(ctx.Request.Body, Json.Options);
            if (Vault.Core.Browser.PublicSuffix.Clean(body?["domain"]?.ToString()) is not { } domain) return Results.BadRequest();
            // "co.uk" or "github.io" would make every site under them a customer of its own.
            if (Vault.Core.Browser.PublicSuffix.IsPublicSuffix(domain)) return Json.Error("This is a public suffix, not a domain of one service.");
            var list = await ServerOptions.GetTenantDomainsAsync(db);
            if (!list.Contains(domain) && list.Count < 200)
            {
                list.Add(domain);
                await ServerOptions.SetTextAsync(db, ServerOptions.TenantDomains, string.Join('\n', list));
                Audit.Log(db, EventTypes.ServerSettingChanged, c, detail: "domini con più clienti: aggiunto " + domain);
                await db.SaveChangesAsync();
            }
            return Results.Json(new { tenantDomains = list, @object = "pkTenantDomains" }, Json.Options);
        })).RequireAuthorization();

        // Passwordkept: an owner or administrator takes a domain off the list again (a mistake, or "Annulla").
        app.MapDelete("/api/pk/tenant-domains/{domain}", async (string domain, HttpContext ctx, VaultDb db) => await VaultApi.With(ctx, db, async c =>
        {
            if (!await CanAddTenantDomainsAsync(db, c)) return Results.Forbid();
            var list = await ServerOptions.GetTenantDomainsAsync(db);
            if (Vault.Core.Browser.PublicSuffix.Clean(domain) is { } d && list.Remove(d))
            {
                await ServerOptions.SetTextAsync(db, ServerOptions.TenantDomains, string.Join('\n', list));
                Audit.Log(db, EventTypes.ServerSettingChanged, c, detail: "domini con più clienti: tolto " + d);
                await db.SaveChangesAsync();
            }
            return Results.Json(new { tenantDomains = list, @object = "pkTenantDomains" }, Json.Options);
        })).RequireAuthorization();

        // Passwordkept: ranges of the leaked-password database. Only the first 5 hex characters of a hash arrive
        // (k-anonymity, as with Have I Been Pwned); the answer is every fingerprint of the range, Rice-coded.
        app.MapGet("/api/pk/leaks/range/{prefix}", async (string prefix, HttpContext ctx, VaultDb db, LeakStore leaks) => await VaultApi.With(ctx, db, async c =>
            await LeakRanges(db, leaks, c, [prefix]) is { } error ? error : Results.Json(new
            {
                prefix = prefix.ToUpperInvariant(),
                fingerprints = Convert.ToBase64String(leaks.Range(Convert.ToInt32(prefix, 16))!),
                @object = "leakRange",
            }, Json.Options))).RequireAuthorization();
        app.MapPost("/api/pk/leaks/ranges", async (HttpContext ctx, VaultDb db, LeakStore leaks) => await VaultApi.With(ctx, db, async c =>
        {
            var body = await ctx.Request.ReadFromJsonAsync<JsonObject>(Json.Options) ?? [];
            var prefixes = (body["prefixes"] as JsonArray ?? []).Select(p => p?.ToString() ?? "").ToList();
            if (prefixes.Count is 0 or > MaxRangesPerRequest) return Json.Error($"Between 1 and {MaxRangesPerRequest} prefixes per request.");
            if (await LeakRanges(db, leaks, c, prefixes) is { } error) return error;
            var ranges = new JsonObject();
            foreach (var p in prefixes.Select(p => p.ToUpperInvariant()).Distinct())
                if (leaks.Range(Convert.ToInt32(p, 16)) is { } blob) ranges[p] = Convert.ToBase64String(blob);
                else return LeaksNotReady("building");
            return Results.Json(new JsonObject { ["ranges"] = ranges, ["object"] = "leakRanges" }, Json.Options);
        })).RequireAuthorization();

        // Passwordkept: an item of a reserved collection, opened alone, counted and logged.
        app.MapGet("/api/pk/ciphers/{id:guid}", async (Guid id, HttpContext ctx, VaultDb db, Audit audit) => await VaultApi.With(ctx, db, async c =>
        {
            if (!c.IsPasswordkept) return Results.NotFound();
            var a = await Access.One(db, c, id);
            if (a is null) return Results.NotFound();
            // "decision=1": fetched whole by an owner or administrator holding the reserved key to decide the kind of a
            // collection, only for an item of a reserved collection of the organization this caller may change. Counted with
            // every item opened, then over that limit against an allowance of decisions (see Audit.AllowDecisionView), and
            // logged as opened with the reason and the limit: the exit list still sees it.
            if (ctx.Request.Query["decision"] == "1")
            {
                if (a.Cipher.OrganizationId is not { } org || !a.Edit || !a.Reserved) return Json.Error("Not allowed.", 403);
                var m = await db.OrgUsers.AsNoTracking().FirstOrDefaultAsync(x => x.UserId == c.User.Id && x.OrganizationId == org && x.Status == OrgUserStatus.Confirmed);
                if (m is null || !Access.IsAdmin(m) || m.PqKey is null) return Json.Error("Not allowed.", 403);
                return await VaultApi.OpenOneAsync(db, audit, c, a, logEveryItem: true, decision: true);
            }
            return await VaultApi.OpenOneAsync(db, audit, c, a, logEveryItem: true);
        })).RequireAuthorization();
    }

    /// <summary>
    /// The events a client reports, kept in bounds: at most <see cref="MaxClientEventsPerMinute"/> a user a minute, and
    /// the same event on the same item again within ten seconds counted once (the apps repeat them).
    /// </summary>
    internal static class ClientEvents
    {
        public const int MaxClientEventsPerMinute = 300;
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, (int Count, DateTime Since)> PerUser = new();
        private static readonly System.Collections.Concurrent.ConcurrentDictionary<(Guid User, int Type, Guid Cipher), DateTime> Recent = new();

        public static bool Take(Guid user, int type, Guid cipher)
        {
            var now = DateTime.UtcNow;
            if (Recent.Count > 50_000)
                foreach (var old in Recent.Where(r => now - r.Value > TimeSpan.FromSeconds(10)).Select(r => r.Key).ToList()) Recent.TryRemove(old, out _);
            if (PerUser.Count > 10_000)
                foreach (var old in PerUser.Where(p => now - p.Value.Since > TimeSpan.FromMinutes(1)).Select(p => p.Key).ToList()) PerUser.TryRemove(old, out _);
            var key = (user, type, cipher);
            var isNew = false;
            Recent.AddOrUpdate(key, _ => { isNew = true; return now; }, (_, last) =>
            {
                isNew = now - last > TimeSpan.FromSeconds(10);
                return isNew ? now : last;
            });
            if (!isNew) return false;
            var use = PerUser.AddOrUpdate(user, _ => (1, now), (_, u) => now - u.Since > TimeSpan.FromMinutes(1) ? (1, now) : (u.Count + 1, u.Since));
            return use.Count <= MaxClientEventsPerMinute;
        }
    }

    /// <summary>Ranges one request may ask; a vault of thousands of passwords needs a few dozen requests.</summary>
    public const int MaxRangesPerRequest = 200;
    /// <summary>Ranges one user may ask in ten minutes: a full check of a large vault, several times over.</summary>
    public const int MaxRangesPerWindow = 20_000;
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, (int Count, DateTime Since)> RangeUse = new();

    /// <summary>Null when the ranges can be answered; otherwise the answer that says why not.</summary>
    private static async Task<IResult?> LeakRanges(VaultDb db, LeakStore leaks, Caller c, IReadOnlyList<string> prefixes)
    {
        if (prefixes.Any(p => p.Length != 5 || !p.All(Uri.IsHexDigit)))
            return Results.Json(new { message = "A prefix is 5 hexadecimal characters.", error = "bad_prefix" }, Json.Options, statusCode: 400);
        if (!await leaks.EnabledAsync(db)) return LeaksNotReady("off");
        if (!leaks.Ready) return LeaksNotReady("building");
        var now = DateTime.UtcNow;
        var use = RangeUse.AddOrUpdate(c.User.Id, _ => (prefixes.Count, now),
            (_, u) => now - u.Since > TimeSpan.FromMinutes(10) ? (prefixes.Count, now) : (u.Count + prefixes.Count, u.Since));
        return use.Count > MaxRangesPerWindow
            ? Results.Json(new { message = "Too many ranges asked: try again in a few minutes.", error = "too_many_ranges" }, Json.Options, statusCode: 429)
            : null;
    }

    private static IResult LeaksNotReady(string state) => state == "off"
        ? Results.Json(new { message = "This server keeps no leaked-password database.", error = "leak_database_off" }, Json.Options, statusCode: 404)
        : Results.Json(new { message = "The leaked-password database of this server is still being prepared.", error = "leak_database_building" }, Json.Options, statusCode: 503);

    /// <summary>Owners and administrators of the organization may add domains with one address per customer.</summary>
    private static Task<bool> CanAddTenantDomainsAsync(VaultDb db, Caller c) =>
        db.OrgUsers.AnyAsync(o => o.UserId == c.User.Id && o.Status == OrgUserStatus.Confirmed
                                  && (o.Type == OrgUserType.Owner || o.Type == OrgUserType.Admin));
}
