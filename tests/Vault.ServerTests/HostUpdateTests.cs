using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Vault.Server.Services;
using Xunit;

namespace Vault.ServerTests;

/// <summary>The Update button of the console: the server reads what the computer found and only leaves a request.</summary>
public sealed class HostUpdateTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();

    private string Dir => _server.Services.GetRequiredService<ServerSettings>().HostUpdateDirectory;
    private string RequestFile => Path.Combine(Dir, "request", "request.json");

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

    private void Folders()
    {
        Directory.CreateDirectory(Path.Combine(Dir, "state"));
        Directory.CreateDirectory(Path.Combine(Dir, "request"));
    }

    private void Check(string latest, DateTime? lastAttempt = null, string error = "") =>
        File.WriteAllText(Path.Combine(Dir, "state", "check.json"),
            $"{{\"current\":\"{UpdateCheck.Current}\",\"latest\":\"{latest}\",\"checkedAt\":\"{DateTime.UtcNow:O}\",\"lastAttempt\":\"{(lastAttempt ?? DateTime.UtcNow):O}\",\"error\":\"{error}\"}}");

    private static string Later()
    {
        var v = UpdateCheck.Parse(UpdateCheck.Current)!;
        return $"{v.Major}.{v.Minor}.{v.Build + 1}";
    }

    [Fact]
    public async Task Without_the_folders_the_console_says_how_to_update_by_hand()
    {
        var console = await Console();
        var page = await console.GetStringAsync("/admin");
        Assert.DoesNotContain("Aggiornamento del server", page);
        Assert.DoesNotContain("pk-server setup", page);
        Assert.Contains("Non riesco a lasciare la richiesta", await Post(console, "/admin/server-update/check", []));
    }

    [Fact]
    public async Task Folders_without_a_check_yet_ask_for_the_last_step_on_the_computer()
    {
        Folders();
        var page = await (await Console()).GetStringAsync("/admin");
        Assert.Contains("sudo pk-server setup", page);
        Assert.DoesNotContain("Aggiornamento del server", page);
    }

    [Fact]
    public async Task A_newer_version_found_by_the_computer_gets_the_button_and_the_request_names_it()
    {
        Folders();
        var later = Later();
        Check(later);
        var console = await Console();
        var page = await console.GetStringAsync("/admin");
        Assert.Contains("Aggiornamento del server", page);
        Assert.Contains($"Aggiorna a {later}", page);

        // Another version than the one found: refused, nothing left for the computer.
        Assert.Contains("non è quella nuova", await Post(console, "/admin/server-update", new() { ["version"] = "99.0.0" }));
        Assert.False(File.Exists(RequestFile));

        var after = await Post(console, "/admin/server-update", new() { ["version"] = later });
        Assert.Contains($"Aggiornamento a {later} chiesto", after);
        var request = JsonNode.Parse(File.ReadAllText(RequestFile))!;
        Assert.Equal("update", request["action"]!.ToString());
        Assert.Equal(later, request["version"]!.ToString());
        // Waiting for the computer: no second button meanwhile.
        Assert.Contains("Richiesta inviata", after);
        Assert.DoesNotContain($"Aggiorna a {later}</button>", after);

        // The computer took it and is updating.
        File.Delete(RequestFile);
        File.WriteAllText(Path.Combine(Dir, "state", "update.json"), $"{{\"state\":\"running\",\"version\":\"{later}\",\"at\":\"{DateTime.UtcNow:O}\"}}");
        Assert.Contains($"Aggiornamento a {later} in corso", await console.GetStringAsync("/admin"));

        // It failed: said, with the last lines of its output.
        File.WriteAllText(Path.Combine(Dir, "state", "update.json"), $"{{\"state\":\"failed\",\"version\":\"{later}\",\"at\":\"{DateTime.UtcNow:O}\"}}");
        File.WriteAllText(Path.Combine(Dir, "state", "update.log"), "Scarico...\npk-server: non riesco a scaricare <immagine>.\n");
        page = await console.GetStringAsync("/admin");
        Assert.Contains("non è riuscito", page);
        Assert.Contains("non riesco a scaricare &lt;immagine&gt;", page);
    }

    [Fact]
    public async Task Up_to_date_with_check_now_and_a_warning_when_the_computer_is_silent()
    {
        Folders();
        Check(UpdateCheck.Current);
        var console = await Console();
        var page = await console.GetStringAsync("/admin");
        Assert.Contains("<b>Aggiornato</b>", page);
        Assert.DoesNotContain("/admin/server-update'", page);
        Assert.DoesNotContain("non gira da più", page);

        Assert.Contains("Controllo chiesto", await Post(console, "/admin/server-update/check", []));
        Assert.Equal("check", JsonNode.Parse(File.ReadAllText(RequestFile))!["action"]!.ToString());
        // Nothing to update to: the button's address refuses.
        File.Delete(RequestFile);
        Assert.Contains("non è quella nuova", await Post(console, "/admin/server-update", new() { ["version"] = UpdateCheck.Current }));
        Assert.False(File.Exists(RequestFile));

        Check(UpdateCheck.Current, lastAttempt: DateTime.UtcNow.AddHours(-3));
        Assert.Contains("non gira da più di un'ora e mezza", await console.GetStringAsync("/admin"));
    }

    [Fact]
    public async Task What_the_computer_writes_is_shown_only_when_it_looks_right()
    {
        Folders();
        File.WriteAllText(Path.Combine(Dir, "state", "check.json"),
            $"{{\"current\":\"x\",\"latest\":\"<script>1.2.3\",\"checkedAt\":\"{DateTime.UtcNow:O}\",\"lastAttempt\":\"{DateTime.UtcNow:O}\",\"error\":\"<b>\"}}");
        var page = await (await Console()).GetStringAsync("/admin");
        Assert.Contains("non ancora nota", page);
        Assert.DoesNotContain("<script>1.2.3", page);
    }

    [Fact]
    public void Versions_compare_as_numbers()
    {
        Assert.True(HostUpdate.Newer("1.2.10", "1.2.9"));
        Assert.False(HostUpdate.Newer("1.2.9", "1.2.10"));
        Assert.False(HostUpdate.Newer("1.2.3", "1.2.3"));
        Assert.True(HostUpdate.Newer("1.0.0", null));
        Assert.False(HostUpdate.Newer(null, "1.0.0"));
    }
}
