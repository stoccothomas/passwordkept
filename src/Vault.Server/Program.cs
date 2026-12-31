// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Vault.Server;
using Vault.Server.Api;
using Vault.Server.Data;
using Vault.Server.Services;

// Health check of the container: is the server answering?
if (args.Contains("--health"))
{
    try
    {
        // The first address the server listens on (ASPNETCORE_URLS), asked on this machine: http://+:8080
        // by default, https://+:8443 when the server speaks HTTPS itself.
        var url = (Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ?? "http://+:8080").Split(';', StringSplitOptions.RemoveEmptyEntries)[0];
        var local = new UriBuilder(url.Replace("://+", "://localhost").Replace("://*", "://localhost")
            .Replace("://0.0.0.0", "://localhost").Replace("://[::]", "://localhost")) { Path = "/alive" }.Uri;
        // Its certificate is for the public name, not "localhost": only this check on this machine skips the name.
        using var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => local.IsLoopback };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };
        return (await http.GetAsync(local)).IsSuccessStatusCode ? 0 : 1;
    }
    catch (Exception) { return 1; }
}

var builder = WebApplication.CreateBuilder(args);
// No "Server: Kestrel" in the answers: nothing tells a scanner what runs here.
builder.WebHost.ConfigureKestrel(o =>
{
    o.AddServerHeader = false;
    // Requests are small: 8 MB holds a share of a hundred items; everything else is limited further below.
    o.Limits.MaxRequestBodySize = 8 * 1024 * 1024;
});
var settings = builder.Configuration.GetValue<bool>("PK_TEST")
    ? ServerSettings.ForTests(builder.Configuration["PK_DATA"]!, builder.Configuration["PK_BITWARDEN_APPS"] != "false", builder.Configuration["PK_TRUSTED_PROXIES"], builder.Configuration["PK_PUBLIC_URL"],
        int.TryParse(builder.Configuration["PK_MAX_LOGINS_PER_MINUTE"], out var perMinute) ? perMinute : null)
    : ServerSettings.FromEnvironment();
builder.Services.AddSingleton(settings);
builder.Services.AddSingleton<Tokens>();
builder.Services.AddSingleton<Audit>();
builder.Services.AddSingleton<UpdateCheck>();
builder.Services.AddSingleton<HostUpdate>();
builder.Services.AddSingleton<LeakStore>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<LeakStore>());
builder.Services.AddHostedService<EventCleanup>();
builder.Services.AddDbContext<VaultDb>(o =>
{
    if (settings.Database == "postgres") o.UseNpgsql(settings.ConnectionString);
    else o.UseSqlite($"Data Source={Path.Combine(settings.DataDirectory, "passwordkept.db")}");
});
var tokens = new Tokens(settings);
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.MapInboundClaims = false;
    o.TokenValidationParameters = tokens.Validation;
});
builder.Services.AddAuthorization();
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    // Only from the reverse proxies named in PK_TRUSTED_PROXIES: the real address of the client, for the log
    // and the limits. From anyone else the headers are ignored, or a client could make up its address.
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownIPNetworks.Clear();
    o.KnownProxies.Clear();
    foreach (var proxy in settings.TrustedProxies)
    {
        if (proxy.Contains('/') && System.Net.IPNetwork.TryParse(proxy, out var network)) o.KnownIPNetworks.Add(network);
        else if (System.Net.IPAddress.TryParse(proxy, out var address)) o.KnownProxies.Add(address);
        else throw new InvalidOperationException($"PK_TRUSTED_PROXIES: \"{proxy}\" is neither an address nor a network such as 172.18.0.0/16.");
    }
});
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.SetIsOriginAllowed(origin =>
    origin.StartsWith("chrome-extension://") || origin.StartsWith("moz-extension://") || origin.StartsWith("safari-web-extension://")
    || origin == settings.PublicUrl).AllowAnyHeader().AllowAnyMethod()));

var app = builder.Build();
if (settings.AdminToken is { Length: < 20 })
    app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Vault.Server").LogWarning(
        "PK_ADMIN_TOKEN is shorter than 20 characters: the console is protected only by it. Choose a long random one (for example: openssl rand -base64 32).");
if (settings.TrustedProxies.Count > 0) app.UseForwardedHeaders();
else
{
    // Behind a reverse proxy not declared, every client has the proxy's address: the limits per address would then hold
    // for everybody together. Said once in the log, with the variable to set.
    var proxyWarned = 0;
    var proxyLog = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Vault.Server.Proxy");
    app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Headers.ContainsKey("X-Forwarded-For") && Interlocked.Exchange(ref proxyWarned, 1) == 0)
            proxyLog.LogWarning("Requests come through a reverse proxy ({Proxy}) but PK_TRUSTED_PROXIES is not set: the limits per address apply to all clients together. Set PK_TRUSTED_PROXIES to the proxy's address or network.",
                ctx.Connection.RemoteIpAddress);
        await next();
    });
}
app.Use(async (ctx, next) =>
{
    // Nothing of this server is meant to be cached or framed.
    ctx.Response.Headers["Cache-Control"] = "no-store";
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    // same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on the console's own forms.
    ctx.Response.Headers["Referrer-Policy"] = "same-origin";
    // The console: no script, no frame, nothing from elsewhere; its forms only to itself.
    if (ctx.Request.Path.StartsWithSegments("/admin"))
        ctx.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
    await next();
});
app.Use(async (ctx, next) =>
{
    // A request that cannot be read (broken JSON, a value of the wrong kind, the same key twice) is the caller's
    // mistake: 400, not 500.
    try { await next(); }
    catch (Exception e) when ((e is System.Text.Json.JsonException or BadHttpRequestException or FormatException
                               // The same key twice, met when the object is first read (wherever that happens); any
                               // other ArgumentException or InvalidOperationException is a bug of the server and stays a 500.
                               || e is ArgumentException && e.StackTrace?.Contains("JsonObject.InitializeDictionary", StringComparison.Ordinal) == true
                               || e is InvalidOperationException && (e.StackTrace?.Contains("HttpRequestJsonExtensions", StringComparison.Ordinal) == true
                                   // half a surrogate pair anywhere in the request, met when a value is read
                                   || e.Message.Contains("UTF-16", StringComparison.Ordinal)))
                              && !ctx.Response.HasStarted)
    {
        // The headers set above (security, CORS) stay: only the answer changes. A body too large keeps its 413.
        await (e is BadHttpRequestException { StatusCode: StatusCodes.Status413PayloadTooLarge }
            ? Json.Error("Request too large.", StatusCodes.Status413PayloadTooLarge)
            : Json.Error("The request is not valid.", e is BadHttpRequestException b ? b.StatusCode : 400)).ExecuteAsync(ctx);
    }
});
app.UseCors();
app.Use(async (ctx, next) =>
{
    // A body of the wrong kind: 415 before anything reads it (after CORS, so a browser extension reads the answer).
    // The console takes forms, the sign-in takes a form, everything else JSON. Whether a body comes is asked to the
    // server itself: an HTTP/2 body has no length written.
    var canHaveBody = ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? false;
    // Only items (with their attachments' data and bulk moves), collections and the lists of the leak check can be
    // large (8 MB at most, the server's limit); events take 1 MB (only the first 200 are read), everything else 64 KB
    // (a body of many megabytes would only cost memory).
    var p = ctx.Request.Path;
    long? limit = p.StartsWithSegments("/api/ciphers") || p.StartsWithSegments("/api/pk/leaks")
                  || p.StartsWithSegments("/api/organizations") && (p.Value?.Contains("/collections", StringComparison.Ordinal) ?? false) ? null
        : p.StartsWithSegments("/events") ? 1024 * 1024
        // The sealed list of the collections of an organization: thousands of collections fit (see Vault.Core.Server.OrgManifest.MaxSealedLength).
        : p.StartsWithSegments("/api/pk/organizations") && (p.Value?.EndsWith("/manifest", StringComparison.Ordinal) ?? false)
            ? Vault.Core.Server.OrgManifest.MaxSealedLength + 64 * 1024
        : 64 * 1024;
    if (limit is { } max)
    {
        // A length said in advance is refused at once; a body sent in pieces is stopped by the server at the limit.
        if (ctx.Request.ContentLength > max) { await Json.Error("Request too large.", StatusCodes.Status413PayloadTooLarge).ExecuteAsync(ctx); return; }
        if (ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } size)
            size.MaxRequestBodySize = max;
    }
    if (canHaveBody && (HttpMethods.IsPost(ctx.Request.Method) || HttpMethods.IsPut(ctx.Request.Method)))
    {
        var path = ctx.Request.Path;
        var formOnly = path.StartsWithSegments("/admin") || path.StartsWithSegments("/identity/connect/token");
        if (formOnly ? !ctx.Request.HasFormContentType : !ctx.Request.HasJsonContentType())
        {
            ctx.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
            return;
        }
    }
    await next();
});
// A Passwordkept older than the one this server works with: refused on every request of the vault (426), with a message
// the program shows; the sign-in says it on its own (see Identity.Token).
app.Use(async (ctx, next) =>
{
    var p = ctx.Request.Path;
    // "/api/config" says only what the server is: an older program reaches the sign-in, where the message is shown.
    if ((p.StartsWithSegments("/api") || p.StartsWithSegments("/events")) && !p.StartsWithSegments("/api/config") && ClientVersions.TooOld(ctx.Request))
    {
        await Json.Error(ClientVersions.TooOldMessage, StatusCodes.Status426UpgradeRequired).ExecuteAsync(ctx);
        return;
    }
    await next();
});
app.UseAuthentication();
app.UseAuthorization();
// PK_LOG_REQUESTS=true: one line per request (method, path, answer, time, app), to see what an app asks when it
// misbehaves. No query string, no body, no header but the app name: nothing secret ends up in the log.
if (string.Equals(Environment.GetEnvironmentVariable("PK_LOG_REQUESTS"), "true", StringComparison.OrdinalIgnoreCase))
{
    var requestLog = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("Vault.Server.Requests");
    app.Use(async (ctx, next) =>
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        try { await next(); }
        finally
        {
            var agent = ctx.Request.Headers.UserAgent.ToString();
            var client = ctx.Request.Headers["Bitwarden-Client-Name"].ToString();
            var version = ctx.Request.Headers["Bitwarden-Client-Version"].ToString();
            var who = client.Length > 0 ? $"{client} {version}" : agent.Length > 60 ? agent[..60] : agent;
            requestLog.LogInformation("{Method} {Path} -> {Status} ({Ms} ms) [{Client}]", ctx.Request.Method, ctx.Request.Path.Value,
                ctx.Response.StatusCode, watch.ElapsedMilliseconds, who);
        }
    });
}

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<VaultDb>();
    Schema.Ensure(db, scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("Vault.Server.Schema"));
    // Old log entries go, as the privacy rules want.
    db.Events.Where(e => e.Date < DateTime.UtcNow.AddDays(-settings.EventRetentionDays)).ExecuteDelete();
}

Identity.Map(app);
VaultApi.Map(app);
Organizations.Map(app);
Misc.Map(app);
PqKeys.Map(app);
Recovery.Map(app);
ExitLists.Map(app);
AdminConsole.Map(app);
await app.RunAsync();
return 0;

public partial class Program;
