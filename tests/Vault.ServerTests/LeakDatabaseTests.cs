using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Passwordlisted.Core;
using Vault.Core.Security;
using Vault.Core.Server;
using Vault.Server.Services;
using Xunit;

namespace Vault.ServerTests;

/// <summary>The leaked passwords of the fixture: every bucket, only these in it.</summary>
internal sealed class FixtureLeaks(bool newerEverywhere, params string[] leaked) : IRangeSource
{
    public FixtureLeaks(params string[] leaked) : this(false, leaked) { }
    public int Calls;
    private readonly Dictionary<int, uint[]> _buckets = leaked.Select(PasswordHash.FromPassword)
        .GroupBy(h => h.Prefix).ToDictionary(g => g.Key, g => g.Select(h => h.Fingerprint).Distinct().Order().ToArray());

    public Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct)
    {
        Interlocked.Increment(ref Calls);
        var f = _buckets.TryGetValue(prefix, out var b) ? b : [];
        // Newer lists change every range a little, as the real ones do (the weekly check only samples a few).
        if (newerEverywhere && !f.Contains(1u)) f = f.Append(1u).Order().ToArray();
        return Task.FromResult((f, 0L));
    }
}

public sealed class LeakDatabaseTests : IDisposable
{
    private const string Pw = "una-password-principale-lunga-2026";
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();

    private LeakStore Store => _server.Services.GetRequiredService<LeakStore>();

    private async Task<HttpClient> Console()
    {
        var http = _server.CreateClient(new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var ok = await http.PostAsync("/admin/login", new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "test-admin-token" }));
        http.DefaultRequestHeaders.Add("Cookie", ok.Headers.GetValues("Set-Cookie").First().Split(';')[0]);
        return http;
    }

    private static async Task<string> Post(HttpClient http, string path, Dictionary<string, string> form)
    {
        var answer = await http.PostAsync(path, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Redirect, answer.StatusCode);
        return await http.GetStringAsync(answer.Headers.Location!.ToString());
    }

    private async Task<ServerAccount> Account(string email)
    {
        _server.Invite(email);
        await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Server.CreateHandler());
        return await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", _server.Server.CreateHandler());
    }

    /// <summary>The answer of the server to a call, as a status (the client throws on a refusal).</summary>
    private static async Task<HttpStatusCode> Status(Func<Task> call)
    {
        try { await call(); return HttpStatusCode.OK; }
        catch (ServerRefusedException e) { return e.Status; }
    }

    private static async Task WaitFor(Func<bool> condition, int seconds = 120)
    {
        for (var i = 0; i < seconds * 10 && !condition(); i++) await Task.Delay(100);
        Assert.True(condition());
    }

    [Fact]
    public async Task Switched_on_in_the_console_the_server_builds_it_and_answers_ranges()
    {
        var source = new FixtureLeaks("password", "juventus", "123456");
        Store.Source = () => source;
        Store.BatchSize = 1 << 20;
        var anna = await Account("anna@esempio.it");

        // Off (the default): nothing downloaded, the clients are told to use their own.
        await anna.ReadSettingsAsync();
        Assert.Equal("off", anna.LeakDatabase);
        Assert.Equal(HttpStatusCode.NotFound, await Status(() => anna.Api.PostAsync("api/pk/leaks/ranges", new { prefixes = new[] { "ABCDE" } })));
        Assert.Equal(0, source.Calls);
        var console = await Console();
        Assert.Contains("Database delle password trapelate sul server", await console.GetStringAsync("/admin"));

        // On: the server downloads it by itself, then it answers ranges.
        Assert.Contains("Database acceso", await Post(console, "/admin/leak-database", new() { ["on"] = "true" }));
        await WaitFor(() => Store.Ready);
        Assert.True(File.Exists(Store.FilePath));
        await anna.ReadSettingsAsync();
        Assert.Equal("ready", anna.LeakDatabase);
        Assert.NotNull(anna.LeakDatabaseDate);
        Assert.Contains("Pronto", await console.GetStringAsync("/admin"));

        // A Passwordkept client finds what the file on a computer would find, sending only 5 characters per hash.
        var checker = new ServerLeakChecker(anna.Api);
        Assert.True(await checker.PrefetchAsync(["password", "Juventus2024!!", "tigre-lampada-fiume-nuvola-ago"]));
        Assert.True(SecurityCheck.CheckOne("password", checker, out _).HasFlag(PasswordIssue.Leaked));
        Assert.Equal(PasswordIssue.SimpleFormLeaked, SecurityCheck.CheckOne("Juventus2024!!", checker, out var form));
        Assert.Equal("juventus", form);
        Assert.Equal(PasswordIssue.None, SecurityCheck.CheckOne("tigre-lampada-fiume-nuvola-ago", checker, out _));

        // One range alone, and what is refused.
        var hash = PasswordHash.FromPassword("password");
        var one = await anna.Api.GetAsync($"api/pk/leaks/range/{hash.PrefixHex.ToLowerInvariant()}");
        Assert.True(RiceCoding.Contains(Convert.FromBase64String(one!["fingerprints"]!.ToString()), hash.Fingerprint));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(() => anna.Api.GetAsync("api/pk/leaks/range/12345678")));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(() => anna.Api.GetAsync("api/pk/leaks/range/XYZ12")));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(() => anna.Api.PostAsync("api/pk/leaks/ranges", new { prefixes = Array.Empty<string>() })));
        Assert.Equal(HttpStatusCode.BadRequest, await Status(() => anna.Api.PostAsync("api/pk/leaks/ranges",
            new { prefixes = Enumerable.Range(0, 201).Select(i => i.ToString("X5")).ToArray() })));
        var many = await anna.Api.PostAsync("api/pk/leaks/ranges", new { prefixes = Enumerable.Range(0, 200).Select(i => i.ToString("X5")).ToArray() });
        Assert.Equal(200, many!["ranges"]!.AsObject().Count);
        // Signed out: nothing.
        var anonymous = _server.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync($"/api/pk/leaks/range/{hash.PrefixHex}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.PostAsJsonAsync("/api/pk/leaks/ranges", new { prefixes = new[] { hash.PrefixHex } })).StatusCode);

        // "Aggiorna ora": same lists, nothing rebuilt; the check is recorded.
        var calls = source.Calls;
        Assert.Contains("Controllo avviato", await Post(console, "/admin/leak-database/check", []));
        await WaitFor(() => source.Calls > calls && Store.Phase == LeakPhase.Ready);
        Assert.True(source.Calls - calls <= 64);

        // Newer lists: built aside and swapped in, the old one answering meanwhile.
        source = new FixtureLeaks(true, "password", "juventus", "123456", "nuova-trapelata-2026");
        Assert.Contains("Controllo avviato", await Post(console, "/admin/leak-database/check", []));
        var fresh = new ServerLeakChecker(anna.Api);
        var added = PasswordHash.FromPassword("nuova-trapelata-2026");
        await WaitFor(() => Store.Phase == LeakPhase.Ready && Store.Range(added.Prefix) is { } b && RiceCoding.Contains(b, added.Fingerprint));
        Assert.True(await fresh.PrefetchAsync(["nuova-trapelata-2026"]));
        Assert.True(SecurityCheck.CheckOne("nuova-trapelata-2026", fresh, out _).HasFlag(PasswordIssue.Leaked));

        // Off and deleted: the file goes, the clients are told.
        Assert.Contains("Database spento ed eliminato", await Post(console, "/admin/leak-database", new() { ["on"] = "false", ["delete"] = "true" }));
        await WaitFor(() => !Store.Ready && !File.Exists(Store.FilePath), 10);
        await anna.ReadSettingsAsync();
        Assert.Equal("off", anna.LeakDatabase);
        Assert.True(_server.Db(db => db.Events.Any(e => e.Detail != null && e.Detail.Contains("password trapelate"))));
    }
}
