// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Vault.Server.Api;
using Vault.Server.Data;
using Vault.Server.Services;

namespace Vault.Server;

/// <summary>
/// The web console of the server: state, users and invitations, log. It holds no key: it cannot open
/// any item. Entered with the admin token of the installation (PK_ADMIN_TOKEN).
/// </summary>
public static class AdminConsole
{
    private static readonly ConcurrentDictionary<string, DateTime> Sessions = new();
    private static readonly ConcurrentDictionary<string, (int Count, DateTime Since)> Attempts = new();
    /// <summary>The outcome of the last form, shown once on the page it leads to: only a random key goes in the address.</summary>
    private static readonly ConcurrentDictionary<string, (string Html, DateTime Until)> Flashes = new();
    private const string Cookie = "pk_admin";

    public static void Map(WebApplication app)
    {
        app.MapGet("/admin", async (HttpContext ctx, VaultDb db, ServerSettings s, UpdateCheck updates, LeakStore leaks, HostUpdate host) =>
            !Signed(ctx) ? Page("Accesso", LoginForm(s.AdminToken is null))
                : Page("Stato", TakeFlash(ctx) + await UpdateTop(updates, host) + await Status(db, leaks, UpdateCard(host)), "stato"));
        // The Update button: only a request for the computer of the server, which installs the version it found itself.
        app.MapPost("/admin/server-update", async (HttpContext ctx, VaultDb db, HostUpdate host) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            var version = (await ctx.Request.ReadFormAsync())["version"].ToString();
            if (host.ReadCheck()?.Latest is not { } latest || latest != version || !HostUpdate.Newer(latest, UpdateCheck.Current))
                return Flash("/admin", false, "La versione chiesta non è quella nuova trovata dal computer del server. Ricarica la pagina e riprova.");
            if (!host.Request("update", version))
                return Flash("/admin", false, "Non riesco a lasciare la richiesta al computer del server. Lancia lì <code>sudo pk-server setup</code> e riprova.");
            Audit.Log(db, EventTypes.ServerSettingChanged, null, detail: $"aggiornamento del server a {version} chiesto dalla console");
            await db.SaveChangesAsync();
            return Flash("/admin", true, $"Aggiornamento a {H(version)} chiesto. Il computer del server fa la copia dei dati e poi riavvia il server: ricarica la pagina tra qualche minuto.");
        }).DisableAntiforgery();
        app.MapPost("/admin/server-update/check", (HttpContext ctx, HostUpdate host) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            return host.Request("check")
                ? Flash("/admin", true, "Controllo chiesto al computer del server: ricarica la pagina tra qualche secondo.")
                : Flash("/admin", false, "Non riesco a lasciare la richiesta al computer del server. Lancia lì <code>sudo pk-server setup</code> e riprova.");
        }).DisableAntiforgery();
        // Notices of new versions in the clients: off when the administrator updates them (for example from a shared folder).
        app.MapPost("/admin/client-updates", async (HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            var form = await ctx.Request.ReadFormAsync();
            var on = form["on"].ToString() == "true";
            await ServerOptions.SetFlagAsync(db, ServerOptions.ClientUpdateNotices, on);
            Audit.Log(db, EventTypes.ServerSettingChanged, null, detail: "avvisi di nuove versioni nei client: " + (on ? "accesi" : "spenti"));
            await db.SaveChangesAsync();
            return Flash("/admin", true, on
                ? "Avvisi accesi: Passwordkept dice ai colleghi quando esce una versione nuova (vale dal loro prossimo accesso)."
                : "Avvisi spenti: i colleghi non vedono più il tasto Aggiorna (vale dal loro prossimo accesso).");
        }).DisableAntiforgery();
        // The leaked-password database of the server: on, it is downloaded and kept up to date by the server itself.
        app.MapPost("/admin/leak-database", async (HttpContext ctx, VaultDb db, LeakStore leaks) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            var form = await ctx.Request.ReadFormAsync();
            var on = form["on"].ToString() == "true";
            var delete = !on && form["delete"].ToString() == "true";
            await ServerOptions.SetFlagAsync(db, ServerOptions.LeakDatabase, on);
            Audit.Log(db, EventTypes.ServerSettingChanged, null, detail: "database delle password trapelate sul server: " + (on ? "acceso" : delete ? "spento, file eliminato" : "spento"));
            await db.SaveChangesAsync();
            leaks.Wake();
            if (delete) { await Task.Delay(200); leaks.DeleteFiles(); }
            return Flash("/admin", true, on
                ? "Database acceso: il server lo scarica da solo (circa 6 GB, qualche ora) e lo aggiorna ogni settimana. Intanto Passwordkept controlla solo le password deboli e riusate."
                : delete ? "Database spento ed eliminato: ogni Passwordkept torna a usare il database del proprio computer, se c'è."
                : "Database spento: il file resta sul server, se lo riaccendi riparte da lì. Ogni Passwordkept torna a usare il database del proprio computer, se c'è.");
        }).DisableAntiforgery();
        // Domains with one name per customer: "uno.gestionale.example" and "due.gestionale.example" are two sites, not duplicates.
        app.MapPost("/admin/tenant-domains", async (HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            var form = await ctx.Request.ReadFormAsync();
            var lines = form["domains"].ToString().Split(['\n', ',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            // A public suffix ("co.uk", "github.io") is not the domain of one service: it would split every site under it.
            static bool Good(string l) => Vault.Core.Browser.PublicSuffix.Clean(l) is { } d && !Vault.Core.Browser.PublicSuffix.IsPublicSuffix(d);
            var clean = lines.Where(Good).Select(Vault.Core.Browser.PublicSuffix.Clean).OfType<string>().Distinct().Take(200).ToList();
            var wrong = lines.Where(l => !Good(l)).ToList();
            await ServerOptions.SetTextAsync(db, ServerOptions.TenantDomains, string.Join('\n', clean));
            Audit.Log(db, EventTypes.ServerSettingChanged, null, detail: "domini con più clienti: " + (clean.Count == 0 ? "nessuno" : string.Join(", ", clean)));
            await db.SaveChangesAsync();
            return Flash("/admin", wrong.Count == 0, wrong.Count > 0
                ? "Salvato, tranne questi, che non sono domini validi o sono suffissi pubblici: " + H(string.Join(", ", wrong))
                : "Salvato: i Passwordkept collegati lo usano entro pochi minuti.");
        }).DisableAntiforgery();
        app.MapPost("/admin/leak-database/check", (HttpContext ctx, LeakStore leaks) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            leaks.Wake(checkNow: true);
            return Flash("/admin", true, "Controllo avviato: se le liste sono cambiate, il server prepara il database nuovo e lo sostituisce quando è pronto.");
        }).DisableAntiforgery();
        app.MapPost("/admin/login", async (HttpContext ctx, ServerSettings s, VaultDb db) =>
        {
            // Counted by network (an IPv6 /64), not by single address: changing address within one's own network does not
            // give more tries.
            var ip = Api.Identity.AddressGroup(ctx.Connection.RemoteIpAddress) ?? "";
            var now = DateTime.UtcNow;
            Purge(now);
            // The try is counted before the token is looked at, in one step: tries sent together cannot all pass as the first.
            var tryKey = s.DataDirectory + "|" + ip;
            var a = Attempts.AddOrUpdate(tryKey, _ => (1, now), (_, v) => now - v.Since > AttemptWindow ? (1, now) : (v.Count + 1, v.Since));
            if (a.Count > MaxAttempts) return Page("Accesso", "<p class='err'>Troppi tentativi: riprova fra 15 minuti.</p>");
            var form = await ctx.Request.ReadFormAsync();
            if (s.AdminToken is null || !Secrets.SameText(form["token"].ToString(), s.AdminToken))
            {
                // In the log once a minute per network: a flood must not push the real events out of view.
                var logKey = s.DataDirectory + "|" + ip;
                // ... and at most a few rows a minute for all networks together.
                var minute = s.DataDirectory + "|minute|" + now.ToString("yyyyMMddHHmm");
                if ((!WrongLogged.TryGetValue(logKey, out var logged) || now - logged > TimeSpan.FromMinutes(1))
                    && LoggedRows.AddOrUpdate(minute, 1, (_, n) => n + 1) <= MaxLoggedRowsPerMinute)
                {
                    WrongLogged[logKey] = now;
                    Audit.Log(db, EventTypes.ConsoleFailedLogIn, null, ip: ip);
                    await db.SaveChangesAsync();
                }
                return Page("Accesso", "<p class='err'>Token sbagliato.</p>" + LoginForm(false));
            }
            // The right token does not count as a wrong try.
            Attempts.AddOrUpdate(tryKey, _ => (0, now), (_, v) => (Math.Max(0, v.Count - 1), v.Since));
            Audit.Log(db, EventTypes.ConsoleLoggedIn, null, ip: ip);
            await db.SaveChangesAsync();
            var id = Secrets.NewToken();
            Sessions[id] = DateTime.UtcNow.AddHours(8);
            ctx.Response.Cookies.Append(Cookie, id, new CookieOptions { HttpOnly = true, Secure = ctx.Request.IsHttps, SameSite = SameSiteMode.Strict, Path = "/admin" });
            return Results.Redirect("/admin");
        }).DisableAntiforgery();
        app.MapPost("/admin/logout", (HttpContext ctx) =>
        {
            if (ctx.Request.Cookies[Cookie] is { } c) Sessions.TryRemove(c, out _);
            ctx.Response.Cookies.Delete(Cookie, new CookieOptions { Path = "/admin" });
            return Results.Redirect("/admin");
        }).DisableAntiforgery();
        app.MapGet("/admin/users", async (HttpContext ctx, VaultDb db) => !Signed(ctx) ? Results.Redirect("/admin") : Page("Utenti", TakeFlash(ctx) + await Users(db), "utenti"));
        app.MapPost("/admin/invite", async (HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            var form = await ctx.Request.ReadFormAsync();
            var email = form["email"].ToString().Trim().ToLowerInvariant();
            if (!LooksLikeEmail(email)) return Flash("/admin/users", false, "Indirizzo non valido.");
            if (await db.Users.AnyAsync(u => u.Email == email)) return Flash("/admin/users", false, $"{H(email)} ha già un account.");
            var again = await db.Invitations.AnyAsync(i => i.Email == email);
            // Invited again: a new code, the one given before stops working.
            var code = await InviteCodes.InviteAsync(db, email, "admin");
            Audit.Log(db, EventTypes.InvitationCreated, null, detail: email + (again ? " (nuovo codice)" : ""));
            await db.SaveChangesAsync();
            return Flash("/admin/users", true, (again ? $"Nuovo invito per {H(email)}: il codice di prima non vale più." : $"Invito registrato per {H(email)}.") +
                $"<p>Codice di invito: <b class='mono code'>{H(code)}</b></p>" +
                "<p>Dallo alla persona invitata: le serve per creare l'account da Passwordkept. Vale 14 giorni e viene mostrato solo ora.</p>" +
                (await db.Organizations.AnyAsync() ? "<p>Quando la persona avrà creato l'account, entrerà nell'azienda: confermala da Passwordkept, nella pagina Azienda. Finché non la confermi, non vede nessuna password.</p>" : ""));
        }).DisableAntiforgery();
        // Who may use Passwordkept without the server: a copy of the archive on the computer (reserved collections excluded).
        app.MapPost("/admin/users/{id:guid}/offline", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            if (await db.Users.FindAsync(id) is not { } u) return Flash("/admin/users", false, "Questo utente non c'è più.");
            // The state wanted comes with the form: a form sent twice (or from an old page) does not switch it back.
            var wanted = (await ctx.Request.ReadFormAsync())["on"].ToString();
            if (wanted is not ("true" or "false")) return Flash("/admin/users", false, "Richiesta incompleta: ricarica la pagina e riprova.");
            var on = wanted == "true";
            await ServerOptions.SetOfflineUserAsync(db, id, on);
            Audit.Log(db, EventTypes.ServerSettingChanged, null, userId: id, detail: "archivio offline " + (on ? "permesso" : "tolto") + " a " + u.Email);
            await db.SaveChangesAsync();
            return Flash("/admin/users", true, on
                ? $"{H(u.Email)} può usare Passwordkept anche senza server, dal prossimo accesso. Le raccolte riservate restano solo sul server."
                : $"{H(u.Email)} non può più usare Passwordkept senza server: la copia sul suo computer viene cancellata al prossimo accesso.");
        }).DisableAntiforgery();
        // An invitation to a wrong address: the code stops working, and the place waiting in the organization goes too.
        app.MapPost("/admin/invitations/{id:guid}/delete", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            if (await db.Invitations.FindAsync(id) is not { } inv) return Flash("/admin/users", false, "Questo invito non c'è più.");
            db.Invitations.Remove(inv);
            db.OrgUsers.RemoveRange(db.OrgUsers.Where(o => o.Email == inv.Email && o.UserId == null && o.Status == OrgUserStatus.Invited));
            Audit.Log(db, EventTypes.InvitationDeleted, null, detail: inv.Email, ip: ctx.Connection.RemoteIpAddress?.ToString());
            await db.SaveChangesAsync();
            return Flash("/admin/users", true, $"Invito per {H(inv.Email)} eliminato: il suo codice non vale più.");
        }).DisableAntiforgery();
        // An account made before the console invitation put people in the organization: it enters now, to be confirmed from Passwordkept.
        app.MapPost("/admin/users/{id:guid}/join", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            if (await db.Users.FindAsync(id) is not { } u) return Flash("/admin/users", false, "Questo utente non c'è più.");
            if (!await db.Organizations.AnyAsync()) return Flash("/admin/users", false, "Sul server non c'è ancora un'azienda: si crea da Passwordkept, nella pagina Azienda.");
            if (!await Membership.JoinAsync(db, u, ctx.Connection.RemoteIpAddress?.ToString())) return Flash("/admin/users", false, $"{H(u.Email)} fa già parte dell'azienda.");
            // Two clicks together: the second finds the place taken.
            try { await db.SaveChangesAsync(); }
            catch (DbUpdateException) { return Flash("/admin/users", false, $"{H(u.Email)} fa già parte dell'azienda."); }
            return Flash("/admin/users", true, $"{H(u.Email)} è nell'azienda. Ora conferma il suo account da Passwordkept, nella pagina Azienda: finché non è confermato non vede nessuna password.");
        }).DisableAntiforgery();
        app.MapPost("/admin/users/{id:guid}/disable", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            if (await db.Users.FindAsync(id) is not { } u) return Flash("/admin/users", false, "Questo utente non c'è più.");
            u.Disabled = !u.Disabled;
            u.DisabledDate = u.Disabled ? DateTime.UtcNow : null;
            // Every open session ends, the renewal tokens of all the devices too.
            Recovery.EndSessions(db, u);
            Audit.Log(db, u.Disabled ? EventTypes.UserDisabled : EventTypes.UserEnabled, null, userId: u.Id, detail: u.Email,
                ip: ctx.Connection.RemoteIpAddress?.ToString());
            await db.SaveChangesAsync();
            return Flash("/admin/users", true, u.Disabled
                ? $"{H(u.Email)} è disattivato: non può più entrare e le sue sessioni aperte sono chiuse."
                : $"{H(u.Email)} è di nuovo attivo.");
        }).DisableAntiforgery();
        // Deleting an account asks first, on a page of its own (no script in the console).
        app.MapGet("/admin/users/{id:guid}/delete", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (await db.Users.FindAsync(id) is not { } u) return Flash("/admin/users", false, "Questo utente non c'è più.");
            return Page("Utenti", DeleteForm(u, await LastOwner(db, u.Id)), "utenti");
        });
        app.MapPost("/admin/users/{id:guid}/delete", async (Guid id, HttpContext ctx, VaultDb db) =>
        {
            if (!Signed(ctx)) return Results.Redirect("/admin");
            if (!SameOrigin(ctx)) return Flash("/admin/users", false, "Richiesta rifiutata: apri la console dal suo indirizzo e riprova.");
            if (await db.Users.FindAsync(id) is not { } u) return Flash("/admin/users", false, "Questo utente non c'è più.");
            var form = await ctx.Request.ReadFormAsync();
            if (!string.Equals(form["confirm"].ToString().Trim(), u.Email, StringComparison.OrdinalIgnoreCase))
                return Flash("/admin/users", false, $"{H(u.Email)} non è stato eliminato: l'indirizzo di conferma non corrisponde.");
            if (await LastOwner(db, u.Id)) return Flash("/admin/users", false,
                $"{H(u.Email)} è l'unico titolare dell'organizzazione: prima nomina un altro titolare da Passwordkept, poi eliminalo.");
            await DeleteUser(db, u);
            return Flash("/admin/users", true, $"{H(u.Email)} è stato eliminato con i suoi elementi personali. Le raccolte dell'azienda restano. " +
                                               "Ora l'indirizzo si può invitare di nuovo.");
        }).DisableAntiforgery();
        app.MapGet("/admin/log", async (HttpContext ctx, VaultDb db) => !Signed(ctx) ? Results.Redirect("/admin") : Page("Registro", await Log(db, 300), "registro"));
    }

    /// <summary>The only confirmed owner of an organization: deleting them would leave it without anyone who holds its rules.</summary>
    private static async Task<bool> LastOwner(VaultDb db, Guid userId)
    {
        foreach (var m in await db.OrgUsers.Where(o => o.UserId == userId && o.Type == OrgUserType.Owner && o.Status == OrgUserStatus.Confirmed).ToListAsync())
            if (await db.OrgUsers.CountAsync(o => o.OrganizationId == m.OrganizationId && o.Type == OrgUserType.Owner && o.Status == OrgUserStatus.Confirmed) <= 1)
                return true;
        return false;
    }

    /// <summary>
    /// Removes an account: its devices, its personal items and folders, its memberships. The items of the organization
    /// and its collections stay; the log keeps what happened, with the address in the deletion entry.
    /// </summary>
    internal static async Task DeleteUser(VaultDb db, User u)
    {
        var personal = await db.Ciphers.Where(c => c.UserId == u.Id).Select(c => c.Id).ToListAsync();
        db.CollectionCiphers.RemoveRange(db.CollectionCiphers.Where(cc => personal.Contains(cc.CipherId)));
        db.CipherUserData.RemoveRange(db.CipherUserData.Where(d => d.UserId == u.Id || personal.Contains(d.CipherId)));
        db.Ciphers.RemoveRange(db.Ciphers.Where(c => c.UserId == u.Id));
        db.Folders.RemoveRange(db.Folders.Where(f => f.UserId == u.Id));
        db.Devices.RemoveRange(db.Devices.Where(d => d.UserId == u.Id));
        var memberships = await db.OrgUsers.Where(o => o.UserId == u.Id || o.Email == u.Email).ToListAsync();
        var ids = memberships.Select(m => m.Id).ToList();
        foreach (var m in memberships) await ExitLists.LeaveAsync(db, m, u);
        db.CollectionUsers.RemoveRange(db.CollectionUsers.Where(cu => ids.Contains(cu.OrgUserId)));
        db.OrgUsers.RemoveRange(memberships);
        db.Invitations.RemoveRange(db.Invitations.Where(i => i.Email == u.Email));
        // Allowed to work without the server: no longer, also if the address comes back with a new account.
        await ServerOptions.SetOfflineUserAsync(db, u.Id, false);
        db.Users.Remove(u);
        Audit.Log(db, EventTypes.UserDeleted, null, memberships.FirstOrDefault()?.OrganizationId, detail: u.Email);
        await db.SaveChangesAsync();
    }

    private static string DeleteForm(User u, bool lastOwner) => lastOwner
        ? $"<div class='alert' role='status'>{H(u.Email)} è l'unico titolare dell'organizzazione: prima nomina un altro titolare da Passwordkept, poi eliminalo.</div>" +
          "<p><a href='/admin/users'>Torna agli utenti</a></p>"
        : $"<div class='alert'><b>Eliminare {H(u.Name ?? u.Email)}?</b><p>Si cancellano l'account di <b>{H(u.Email)}</b>, i suoi elementi personali e le sue cartelle: " +
          "<b>non si potranno più recuperare</b>. Esce dall'organizzazione; le raccolte e i loro elementi restano agli altri. " +
          "Le sessioni aperte si chiudono. Dopo, l'indirizzo si può invitare di nuovo.</p></div>" +
          $"<form method='post' action='/admin/users/{u.Id}/delete' class='inline'><label>Per confermare scrivi l'indirizzo: " +
          $"<input type='email' name='confirm' required autocomplete='off' placeholder='{H(u.Email)}'></label><button class='danger'>Elimina</button></form>" +
          "<p><a href='/admin/users'>Annulla</a></p>";

    private const int MaxAttempts = 5;
    // No ceiling for all networks together: it would let anyone lock the real administrator out. Guessing from many
    // networks is held back by the length of the token (a warning at start when it is short).
    private static readonly ConcurrentDictionary<string, DateTime> WrongLogged = new();
    private static readonly ConcurrentDictionary<string, int> LoggedRows = new();
    private const int MaxLoggedRowsPerMinute = 20;
    private static readonly TimeSpan AttemptWindow = TimeSpan.FromMinutes(15);

    /// <summary>Sessions ended, tries too old to count, messages never read: out of memory.</summary>
    internal static void Purge(DateTime now)
    {
        foreach (var k in LoggedRows.Keys.Where(k => !k.EndsWith(now.ToString("yyyyMMddHHmm"), StringComparison.Ordinal)).ToList()) LoggedRows.TryRemove(k, out _);
        foreach (var k in WrongLogged.Where(p => now - p.Value > TimeSpan.FromMinutes(5)).Select(p => p.Key).ToList()) WrongLogged.TryRemove(k, out _);
        foreach (var k in Sessions.Where(x => x.Value <= now).Select(x => x.Key).ToList()) Sessions.TryRemove(k, out _);
        foreach (var k in Attempts.Where(x => now - x.Value.Since > AttemptWindow).Select(x => x.Key).ToList()) Attempts.TryRemove(k, out _);
        foreach (var k in Flashes.Where(x => x.Value.Until < now).Select(x => x.Key).ToList()) Flashes.TryRemove(k, out _);
    }

    /// <summary>For the tests: an entry of each kind, already old; their common key.</summary>
    internal static string AddStale(DateTime now)
    {
        var key = "stale-" + Secrets.NewToken();
        Sessions[key] = now.AddMinutes(-1);
        Attempts[key] = (1, now - AttemptWindow - TimeSpan.FromMinutes(1));
        Flashes[key] = ("", now.AddMinutes(-1));
        return key;
    }

    /// <summary>For the tests: whether any entry with this key is still kept.</summary>
    internal static bool Holds(string key) => Sessions.ContainsKey(key) || Attempts.ContainsKey(key) || Flashes.ContainsKey(key);

    private static bool Signed(HttpContext ctx) =>
        ctx.Request.Cookies[Cookie] is { } c && Sessions.TryGetValue(c, out var until) && until > DateTime.UtcNow;

    /// <summary>
    /// Forms are accepted only from the console itself (with the SameSite cookie, against forged requests).
    /// A browser says so with Sec-Fetch-Site, or with an Origin equal to the address of the server; "Origin: null"
    /// alone or another site is refused. A request with neither header does not come from a web page.
    /// </summary>
    private static bool SameOrigin(HttpContext ctx)
    {
        var site = ctx.Request.Headers["Sec-Fetch-Site"].ToString();
        if (site == "same-origin") return true;
        if (site == "cross-site") return false;
        if (ctx.Request.Headers.Origin.Count == 0) return site.Length == 0;
        var origin = ctx.Request.Headers.Origin.ToString();
        if (origin == "null") return false;
        var publicUrl = ctx.RequestServices.GetService<ServerSettings>()?.PublicUrl;
        return string.Equals(origin, $"{ctx.Request.Scheme}://{ctx.Request.Host}", StringComparison.OrdinalIgnoreCase)
            || string.Equals(origin, publicUrl, StringComparison.OrdinalIgnoreCase);
    }

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    internal static bool LooksLikeEmail(string email)
    {
        var at = email.IndexOf('@');
        return at > 0 && at == email.LastIndexOf('@') && at < email.Length - 1 && email.Length <= 256 && !email.Any(char.IsWhiteSpace);
    }

    /// <summary>Back to <paramref name="path"/> with a message shown there once (html already escaped by the caller).</summary>
    private static IResult Flash(string path, bool ok, string html)
    {
        var now = DateTime.UtcNow;
        Purge(now);
        var key = Secrets.NewToken();
        Flashes[key] = ($"<div class='{(ok ? "notice" : "alert")}' role='status'>{html}</div>", now.AddMinutes(2));
        return Results.Redirect($"{path}?msg={Uri.EscapeDataString(key)}");
    }

    private static string TakeFlash(HttpContext ctx) =>
        ctx.Request.Query["msg"].ToString() is { Length: > 0 } key && Flashes.TryRemove(key, out var f) && f.Until > DateTime.UtcNow ? f.Html : "";

    private static string LoginForm(bool disabled) => disabled
        ? "<p>La console è disattivata: imposta <code>PK_ADMIN_TOKEN</code> nel file di Docker e riavvia.</p>"
        : "<form method='post' action='/admin/login' class='login'><input type='password' name='token' placeholder='Token di amministrazione' autofocus required><button>Entra</button></form>";

    /// <summary>A newer server is out: what to do, written out. The update itself is done by whoever runs the server.</summary>
    private static async Task<string> UpdateNotice(UpdateCheck updates)
    {
        if (await updates.NewerAsync() is not { } tag) return "";
        return $"<div class='notice'><b>È disponibile Passwordkept Server {H(tag.TrimStart('v'))}</b> (questo è {H(UpdateCheck.Current)}). " +
               $"<a href='{UpdateCheck.ReleasesPage}/tag/{H(tag)}' target='_blank' rel='noopener'>Cosa cambia</a>." +
               "<ol><li>Fai una copia del database (comando di esportazione, oppure copia del volume dei dati).</li>" +
               "<li><b>Installato con install.sh</b>: <code>sudo pk-server update</code> (fa da solo la copia dei dati prima di aggiornare). " +
               "<b>Docker dal codice</b>: nella cartella di Passwordkept <code>git pull</code>, poi <code>docker compose build</code> e <code>docker compose up -d</code>. " +
               "<b>Windows</b>: ferma il servizio, sostituisci <code>Passwordkept-Server.exe</code> con quello del nuovo pacchetto, riavvialo.</li>" +
               "<li>Controlla qui che la versione indicata sia la nuova.</li></ol>" +
               "Dopo il riavvio Passwordkept e le app si ricollegano da sole. Per non controllare più: <code>PK_UPDATE_CHECK=false</code>.</div>";
    }

    /// <summary>
    /// The notice at the top of the page: how to update by hand (not installed with install.sh), or the last step on the
    /// computer when the folders of the Update button are there but the computer has not checked yet.
    /// </summary>
    private static async Task<string> UpdateTop(UpdateCheck updates, HostUpdate host)
    {
        if (host.Installed && host.ReadCheck() is not null) return "";
        var notice = await UpdateNotice(updates);
        if (host.Installed)
            notice += "<div class='notice'><b>Manca un passo per aggiornare il server da qui.</b> Sul computer del server lancia una volta " +
                      "<code>sudo pk-server setup</code>: attiva il controllo delle versioni nuove ogni 30 minuti e il tasto Aggiorna di questa pagina.</div>";
        return notice;
    }

    /// <summary>The card of the Update button, once the computer of the server has checked at least once.</summary>
    private static string UpdateCard(HostUpdate host)
    {
        if (!host.Installed || host.ReadCheck() is not { } check) return "";
        static string When(DateTime? d) => d is { } v ? v.ToLocalTime().ToString("dd/MM/yyyy HH:mm") : "mai";
        var now = DateTime.UtcNow;
        var current = UpdateCheck.Current;
        var latest = check.Latest;
        var newer = HostUpdate.Newer(latest, current);
        var update = host.ReadUpdate();
        var running = update is { State: "running", At: { } since } && now - since < TimeSpan.FromHours(1);
        var pending = host.Pending;
        var sb = new StringBuilder("<div class='card'><div class='label'>Aggiornamento del server</div>");
        if (running) sb.Append($"<div class='warn'><b>Aggiornamento a {H(update!.Version)} in corso</b></div>" +
                               "<p class='dim'>Il computer del server fa la copia dei dati, scarica la versione nuova e riavvia il server. Ricarica la pagina tra qualche minuto.</p>");
        else if (pending) sb.Append("<div class='warn'><b>Richiesta inviata</b></div><p class='dim'>Il computer del server la prende entro pochi secondi. Ricarica la pagina tra poco.</p>");
        else if (newer) sb.Append($"<div class='warn'><b>È disponibile la versione {H(latest)}</b></div>");
        else sb.Append("<div class='ok'><b>Aggiornato</b></div>");
        sb.Append("<table>");
        sb.Append($"<tr><td class='dim'>Versione installata</td><td class='mono'>{H(current)}</td></tr>");
        sb.Append($"<tr><td class='dim'>Ultima versione pubblicata</td><td class='mono'>{(latest is null ? "non ancora nota" : H(latest))}</td></tr>");
        sb.Append($"<tr><td class='dim'>Ultimo controllo</td><td class='mono'>{When(check.CheckedAt)}</td></tr>");
        sb.Append("</table>");
        if (update is { State: "failed", At: { } failedAt } && now - failedAt < TimeSpan.FromDays(7) && update.Version != current)
        {
            sb.Append($"<p class='err'>L'aggiornamento a {H(update.Version)} del {When(failedAt)} non è riuscito: il server è rimasto alla versione di prima.</p>");
            if (host.LogTail() is { Length: > 0 } tail) sb.Append($"<pre class='mono' style='white-space:pre-wrap;font-size:12px'>{H(tail)}</pre>");
        }
        else if (update is { State: "done", At: { } doneAt } && now - doneAt < TimeSpan.FromDays(1) && update.Version == current)
            sb.Append($"<p class='ok'>Aggiornato alla versione {H(current)} il {When(doneAt)}.</p>");
        else if (update is { State: "ignored", At: { } ignoredAt } && now - ignoredAt < TimeSpan.FromDays(1))
            sb.Append("<p class='dim'>L'ultima richiesta è stata ignorata: non chiedeva la versione nuova trovata dal computer del server. Ricarica la pagina e riprova.</p>");
        // The computer checks every 30 minutes: silent for longer, its timer is not running.
        if (check.LastAttempt is not { } last || now - last > TimeSpan.FromMinutes(90))
            sb.Append("<p class='err'>Il controllo delle versioni sul computer del server non gira da più di un'ora e mezza. " +
                      "Sul computer lancia <code>sudo pk-server setup</code>, oppure <code>sudo systemctl enable --now pk-server-update-check.timer pk-server-update.path</code>.</p>");
        else if (check.Error == "github")
            sb.Append("<p class='dim'>L'ultimo controllo non è riuscito a leggere le versioni da GitHub. Il computer riprova da solo tra 30 minuti: se continua, controlla che esca su internet.</p>");
        else if (check.Error == "pull" && newer)
            sb.Append($"<p class='dim'>La versione {H(latest)} è stata trovata ma non ancora scaricata. Il computer riprova al prossimo controllo.</p>");
        sb.Append("<div style='display:flex;flex-wrap:wrap;gap:8px 24px;align-items:center;margin-top:12px'>");
        if (newer && !running && !pending)
            sb.Append($"<form method='post' action='/admin/server-update'><input type='hidden' name='version' value='{H(latest)}'><button>Aggiorna a {H(latest)}</button></form>" +
                      $"<a class='link' style='margin-left:0' href='{UpdateCheck.ReleasesPage}/tag/v{H(latest)}' target='_blank' rel='noopener'>Cosa cambia</a>");
        if (!running && !pending) sb.Append("<form method='post' action='/admin/server-update/check'><button class='link'>Controlla ora</button></form>");
        sb.Append("</div>");
        if (newer && !running && !pending)
            sb.Append("<p class='dim'>Prima di aggiornare, il computer del server fa da solo la copia dei dati. Il server resta fermo circa un minuto: " +
                      "Passwordkept e le app si ricollegano da soli.</p>");
        return sb.Append("</div>").ToString();
    }

    private static async Task<string> Status(VaultDb db, LeakStore leaks, string updateCard = "")
    {
        var users = await db.Users.CountAsync();
        var pending = await db.OrgUsers.CountAsync(o => o.Status == OrgUserStatus.Accepted);
        var items = await db.Ciphers.CountAsync(c => c.DeletedDate == null);
        var cols = await db.Collections.CountAsync();
        var alerts = await db.Events.Where(e => e.Type == EventTypes.BulkAccessAlert && e.Date > DateTime.UtcNow.AddDays(-7)).OrderByDescending(e => e.Date).Take(5).ToListAsync();
        var sb = new StringBuilder("<div class='cards'>");
        sb.Append($"<div class='card'><div class='label'>Servizio</div><div class='big ok'>Attivo</div><div class='dim mono'>Passwordkept Server {H(UpdateCheck.Current)} · API {Api.Misc.Version}</div></div>");
        sb.Append($"<div class='card'><div class='label'>Utenti</div><div class='big'>{users}</div><div class='dim'>{pending} da confermare</div></div>");
        sb.Append($"<div class='card'><div class='label'>Elementi</div><div class='big'>{items:N0}</div><div class='dim'>in {cols} raccolte</div></div></div>");
        sb.Append(updateCard);
        foreach (var a in alerts)
        {
            var who = (await db.Users.FindAsync(a.UserId))?.Email;
            sb.Append($"<div class='alert'><b>[!]</b> {H(who)} ha aperto molti elementi in poco tempo ({H(a.Detail)}) · {a.Date.ToLocalTime():g}</div>");
        }
        var notices = await ServerOptions.GetFlagAsync(db, ServerOptions.ClientUpdateNotices, true);
        sb.Append("<div class='card'><div class='label'>Avvisi di nuove versioni nei client</div>" +
                  $"<div class='{(notices ? "ok" : "dim")}'><b>{(notices ? "Accesi" : "Spenti")}</b></div>" +
                  "<p class='dim'>Spegnilo se aggiorni tu i client, per esempio da una cartella condivisa: i colleghi non vedranno il tasto Aggiorna.</p>" +
                  $"<form method='post' action='/admin/client-updates'><input type='hidden' name='on' value='{(notices ? "false" : "true")}'>" +
                  $"<button>{(notices ? "Spegni gli avvisi" : "Accendi gli avvisi")}</button></form></div>");
        sb.Append(await LeakCard(db, leaks));
        var tenants = await ServerOptions.GetTenantDomainsAsync(db);
        sb.Append("<div class='card'><div class='label'>Domini con più clienti</div>" +
                  "<p class='dim'>Domini dove ogni cliente ha il suo indirizzo, come <code>cliente1.gestionale.example</code> e <code>cliente2.gestionale.example</code>. " +
                  "Passwordkept li considera siti diversi: non propone di unire le voci e segnala la stessa password usata su due clienti. " +
                  "SharePoint, Atlassian, Salesforce e i servizi più diffusi sono già compresi. Uno per riga.</p>" +
                  "<form method='post' action='/admin/tenant-domains'>" +
                  $"<textarea name='domains' rows='4' style='width:100%;font-family:inherit' placeholder='gestionale.example'>{H(string.Join("\n", tenants))}</textarea>" +
                  "<button>Salva</button></form></div>");
        sb.Append(await Log(db, 12));
        return sb.ToString();
    }

    private static async Task<string> LeakCard(VaultDb db, LeakStore leaks)
    {
        static string Gb(long? b) => b is { } v ? $"{v / 1e9:0.0} GB" : "non noto";
        static string When(DateTime? d) => d is { } v ? v.ToLocalTime().ToString("dd/MM/yyyy HH:mm") : "mai";
        var on = await leaks.EnabledAsync(db);
        var (state, css) = !on ? ("Spento", "dim") : leaks.Phase switch
        {
            LeakPhase.Ready => ("Pronto", "ok"),
            LeakPhase.Downloading => ($"Download in corso: {leaks.Progress:P0}", "warn"),
            LeakPhase.Checking => ("Controllo delle novità in corso", "ok"),
            LeakPhase.Updating => ($"Aggiornamento in corso: {leaks.Progress:P0} (intanto resta in uso quello di prima)", "ok"),
            LeakPhase.Failed => ("Non riuscito: riprovo da solo", "err"),
            _ => ("In partenza", "warn"),
        };
        var sb = new StringBuilder("<div class='card'><div class='label'>Database delle password trapelate sul server</div>");
        sb.Append($"<div class='{css}'><b>{H(state)}</b></div>");
        sb.Append("<p class='dim'>Acceso, il server scarica da solo l'elenco di Have I Been Pwned (circa 6 GB) e lo tiene aggiornato da solo. " +
                  "I Passwordkept collegati lo usano al posto di scaricarlo ognuno sul proprio computer: mandano solo i primi 5 caratteri " +
                  "di un'impronta della password, mai la password.</p>");
        if (on)
        {
            if (leaks.Error is { } e) sb.Append($"<p class='err'>{H(e)}</p>");
            sb.Append("<table>");
            sb.Append($"<tr><td class='dim'>Dati del</td><td class='mono'>{When(leaks.DataDate)}</td></tr>");
            sb.Append($"<tr><td class='dim'>Ultimo controllo</td><td class='mono'>{When(leaks.LastChecked)}</td></tr>");
            sb.Append($"<tr><td class='dim'>Prossimo controllo</td><td class='mono'>{(leaks.Phase is LeakPhase.Downloading or LeakPhase.Updating or LeakPhase.Checking ? "dopo quello in corso" : leaks.NextRun is null ? "solo con Aggiorna ora" : When(leaks.NextRun))}</td></tr>");
            sb.Append($"<tr><td class='dim'>Dimensione</td><td class='mono'>{Gb(leaks.FileSize)}</td></tr>");
            sb.Append($"<tr><td class='dim'>Spazio libero sul disco</td><td class='mono'>{Gb(leaks.FreeBytes)}</td></tr>");
            sb.Append("</table>");
            sb.Append("<div style='display:flex;flex-wrap:wrap;gap:8px 24px;align-items:center;margin-top:12px'>" +
                      "<form method='post' action='/admin/leak-database/check'><button>Aggiorna ora</button></form>" +
                      "<form method='post' action='/admin/leak-database' style='display:flex;flex-wrap:wrap;gap:8px 24px'><input type='hidden' name='on' value='false'>" +
                      "<button class='link'>Spegni e tieni il file</button><button class='link danger' name='delete' value='true'>Spegni ed elimina il file</button></form></div>");
        }
        else
        {
            sb.Append($"<p class='dim'>Spazio libero sul disco: {Gb(leaks.FreeBytes)}. Ne servono circa 7 GB.</p>");
            sb.Append("<form method='post' action='/admin/leak-database'><input type='hidden' name='on' value='true'><button>Accendi</button></form>");
        }
        return sb.Append("</div>").ToString();
    }

    private static async Task<string> Users(VaultDb db)
    {
        var sb = new StringBuilder("<form method='post' action='/admin/invite' class='inline'><input type='email' name='email' placeholder='e-mail da invitare' required><button>Invita</button></form>");
        sb.Append("<p class='dim'><b>Archivio offline</b>: chi ce l'ha tiene sul computer una copia cifrata delle sue password e può usare Passwordkept " +
                  "anche quando il server non risponde, modifiche comprese; al ritorno della rete si sincronizza. Le raccolte riservate restano solo sul server.</p>");
        sb.Append("<table><tr><th class='label'>Persona</th><th class='label'>Stato</th><th class='label'>Azienda</th><th class='label'>Archivio offline</th><th class='label'>Creato</th><th></th></tr>");
        var offline = await ServerOptions.GetOfflineUsersAsync(db);
        var orgId = await Membership.OrgIdAsync(db);
        var hasOrg = orgId is not null;
        var places = await db.OrgUsers.Where(o => o.OrganizationId == orgId).ToListAsync();
        var byUser = places.Where(o => o.UserId != null).GroupBy(o => o.UserId!.Value).ToDictionary(g => g.Key, g => g.First().Status);
        var byEmail = places.GroupBy(o => o.Email).ToDictionary(g => g.Key, g => g.First().Status);
        // Who an administrator took out of the organization: said next to the button, so nobody is put back without knowing.
        var removed = (await db.Events.Where(e => e.Type == EventTypes.OrgUserRemoved && e.UserId != null).Select(e => e.UserId!.Value).ToListAsync()).ToHashSet();
        string Company(User u) => !hasOrg ? "<span class='dim'>Nessuna azienda</span>"
            : !byUser.TryGetValue(u.Id, out var st) && !byEmail.TryGetValue(u.Email, out st)
                ? $"<form method='post' action='/admin/users/{u.Id}/join'><button class='link'>Aggiungi all'azienda</button></form>" +
                  (removed.Contains(u.Id) ? "<div class='dim'>Tolto dall'azienda da chi la amministra</div>" : "")
            : st == OrgUserStatus.Confirmed ? "<span class='ok'>Account confermato</span>"
            : st == OrgUserStatus.Revoked ? "<span class='dim'>Accesso sospeso</span>"
            : "<span class='warn'>Da confermare in Passwordkept</span>";
        foreach (var u in await db.Users.OrderBy(u => u.Email).ToListAsync())
        {
            var state = u.Disabled ? "<span class='err'>Disattivato</span>" : u.LockedUntil > DateTime.UtcNow ? "<span class='warn'>Bloccato</span>" : "<span class='ok'>Attivo</span>";
            var off = offline.Contains(u.Id);
            sb.Append($"<tr><td class='t1'>{H(u.Name)}<div class='dim'>{H(u.Email)}</div></td><td>{state}</td><td>{Company(u)}</td>" +
                      $"<td><form method='post' action='/admin/users/{u.Id}/offline' class='sw'><input type='hidden' name='on' value='{(off ? "false" : "true")}'><button class='switch{(off ? " on" : "")}' role='switch' aria-checked='{(off ? "true" : "false")}' " +
                      $"aria-label='Archivio offline per {H(u.Email)}' title='{(off ? "Clic per togliere il permesso" : "Clic per permettere")}'><span></span></button>" +
                      $"<span class='{(off ? "t1" : "dim")}'>{(off ? "Permesso" : "Non permesso")}</span></form></td>" +
                      $"<td class='mono'>{u.CreationDate.ToLocalTime():dd/MM/yyyy}</td>" +
                      $"<td><form method='post' action='/admin/users/{u.Id}/disable'><button class='link'>{(u.Disabled ? "Riattiva" : "Disattiva")}</button></form> " +
                      $"<a class='link danger' href='/admin/users/{u.Id}/delete'>Elimina</a></td></tr>");
        }
        foreach (var i in await db.Invitations.OrderBy(i => i.Email).ToListAsync())
            sb.Append($"<tr><td class='t1'>{H(i.Email)}</td><td class='dim'>{(i.CodeHash is null ? "Invito senza codice: invitalo di nuovo" : i.ExpirationDate < DateTime.UtcNow ? "Invito scaduto" : "Invitato")}</td><td></td><td></td><td class='mono'>{i.CreationDate.ToLocalTime():dd/MM/yyyy}</td>" +
                      $"<td><form method='post' action='/admin/invitations/{i.Id}/delete'><button class='link danger' aria-label='Elimina l&#39;invito per {H(i.Email)}'>Elimina</button></form></td></tr>");
        return sb.Append("</table>").ToString();
    }

    private static async Task<string> Log(VaultDb db, int count)
    {
        var events = await db.Events.OrderByDescending(e => e.Date).Take(count).ToListAsync();
        var emails = await db.Users.ToDictionaryAsync(u => u.Id, u => u.Email);
        var sb = new StringBuilder("<table><tr><th class='label'>Quando</th><th class='label'>Chi</th><th class='label'>Cosa</th><th class='label'>Da</th></tr>");
        foreach (var e in events)
        {
            var who = e.ActingUserId is { } a && emails.TryGetValue(a, out var em) ? em : e.UserId is { } u && emails.TryGetValue(u, out var em2) ? em2 : "";
            sb.Append($"<tr><td class='mono'>{e.Date.ToLocalTime():dd/MM HH:mm}</td><td class='t1'>{H(who)}</td><td>{H(EventTypes.Describe(e.Type))}{(e.Detail is null ? "" : " · " + H(e.Detail))}</td><td class='dim'>{H(ClientName(e.ClientId))} {H(e.IpAddress)}</td></tr>");
        }
        return sb.Append("</table>").ToString();
    }

    private static string ClientName(string? clientId) => clientId switch
    {
        "passwordkept" => "Passwordkept",
        "browser" => "Estensione Bitwarden",
        "mobile" => "App Bitwarden",
        "desktop" => "Bitwarden per computer",
        "web" => "Bitwarden web",
        "cli" => "Bitwarden CLI",
        _ => clientId ?? "",
    };

    private static IResult Page(string title, string body, string? current = null)
    {
        string Nav(string id, string label, string href) => $"<a href='{href}' class='{(current == id ? "on" : "")}'>{label}</a>";
        var nav = current is null ? "" :
            $"<nav>{Nav("stato", "Stato", "/admin")}{Nav("utenti", "Utenti", "/admin/users")}{Nav("registro", "Registro", "/admin/log")}" +
            "<form method='post' action='/admin/logout'><button class='link'>Esci</button></form></nav>";
        var html = $$"""
            <!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>{{H(title)}} · Passwordkept Server</title><style>{{Css}}</style></head>
            <body><aside><div class="brand"><span class="logo">▣</span>Passwordkept Server</div>{{nav}}</aside>
            <main><h1>{{H(title)}}</h1>{{body}}</main></body></html>
            """;
        return Results.Content(html, "text/html; charset=utf-8");
    }

    private const string Css = """
        :root{--line:#1E293B;--t1:#F1F5F9;--t2:#CBD5E1;--muted2:#7C8BA1;--accent:#00E5FF}
        *{box-sizing:border-box}body{margin:0;background:#07090E;color:var(--t2);font:14px/1.45 Inter,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:100vh;
        background-image:radial-gradient(#1E293B 1px,transparent 1.4px);background-size:24px 24px}
        aside{width:232px;background:#0A0D13;border-right:1px solid var(--line);padding:16px 12px;flex-shrink:0}
        .brand{display:flex;gap:10px;align-items:center;margin:2px 0 22px 8px;color:var(--t1);font-weight:600}
        .logo{width:30px;height:30px;border:1px solid rgba(0,229,255,.25);background:rgba(0,229,255,.08);border-radius:6px;display:grid;place-items:center;color:var(--accent)}
        nav a{display:block;padding:8px 10px;border-radius:4px;color:var(--t2);text-decoration:none;margin-bottom:2px}
        nav a.on{background:rgba(0,229,255,.08);color:var(--t1)}
        main{flex:1;padding:32px 40px;max-width:1100px}h1{color:var(--t1);font-size:24px;margin:0 0 20px;font-weight:600}
        .cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:22px}
        .card{background:#0D121A;border:1px solid var(--line);border-radius:4px;padding:16px 18px}
        .label{font:600 11px/1 Menlo,Consolas,monospace;letter-spacing:.8px;color:var(--muted2);text-transform:uppercase;text-align:left}
        .big{font-size:28px;color:var(--t1);font-weight:600;margin-top:8px}.ok{color:#00FF66}.warn{color:#FFB800}.err{color:#FF6B8E}.dim{color:var(--muted2)}
        .mono{font-family:Menlo,Consolas,monospace;font-size:13px}.t1{color:var(--t1)}
        .alert{background:#0D121A;border:1px solid var(--line);border-left:3px solid #FF2A5F;border-radius:4px;padding:12px 16px;margin-bottom:12px;color:var(--t1);font-family:Menlo,Consolas,monospace}
        .alert b{color:#FF2A5F}
        .notice{background:#0D121A;border:1px solid var(--line);border-left:3px solid #00E5FF;border-radius:4px;padding:12px 16px;margin-bottom:12px;color:var(--t1);line-height:1.6}
        .notice b{color:#00E5FF}
        .notice a{color:#00E5FF}
        .notice code{white-space:nowrap;background:#05080C;padding:1px 5px;border-radius:3px}
        table{width:100%;border-collapse:collapse;background:#0D121A;border:1px solid var(--line);margin-top:16px}
        th,td{padding:11px 18px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
        input{background:#0A0E14;border:1px solid #273449;color:var(--t1);border-radius:4px;padding:10px 12px;font:inherit;min-width:280px}
        button{background:rgba(0,229,255,.08);border:1px solid var(--accent);color:var(--accent);border-radius:4px;padding:10px 16px;font:inherit;cursor:pointer;margin-left:8px}
        button.link{background:none;border:none;padding:0;margin:0;color:var(--accent)}
        form.sw{display:inline-flex;align-items:center;gap:10px;margin:0}
        button.switch{position:relative;width:40px;height:22px;padding:0;margin:0;border-radius:11px;border:1px solid var(--line);background:#111827;flex:none}
        button.switch span{position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:var(--muted2);transition:left .15s}
        button.switch.on{background:rgba(0,229,255,.22);border-color:var(--accent)}
        button.switch.on span{left:20px;background:var(--accent)}
        button.switch:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
        a.link{color:var(--accent);text-decoration:none;margin-left:14px}a.link.danger{color:#FF6B8E}button.link.danger{background:none;border:none;color:#FF6B8E}
        button.danger{background:rgba(255,42,95,.08);border-color:#FF2A5F;color:#FF6B8E}
        form.inline label{display:flex;align-items:center;gap:10px;flex-wrap:wrap}td form{display:inline}
        nav form{margin-top:18px;padding:0 10px}form.inline,form.login{display:flex;align-items:center}
        code{font-family:Menlo,Consolas,monospace;color:var(--t1)}
        b.code{font-size:18px;letter-spacing:1px;user-select:all}.notice p{margin:6px 0 0}
        """;
}
