// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;
using System.Reflection;
using System.Text.Json.Nodes;
using Vault.Core.Server;
using Vault.Server.Services;

namespace Vault.ServerTests;

/// <summary>
/// The server works with Passwordkept from ClientVersions.MinPasswordkeptClient on: an older one (it sends no version) is
/// refused at sign-in and on every request, so that it never writes; the Bitwarden apps are not concerned.
/// </summary>
public sealed class ClientVersionTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    public void Dispose() => _server.Dispose();

    /// <summary>Sends what an older Passwordkept sends: its name, with the version taken away or replaced.</summary>
    private sealed class OldClient(HttpMessageHandler inner, string? version) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            request.Headers.Remove("Bitwarden-Client-Version");
            if (version is not null) request.Headers.Add("Bitwarden-Client-Version", version);
            return base.SendAsync(request, token);
        }
    }

    private async Task<ServerAccount> Account(string email, string? version = "keep", bool register = true)
    {
        if (register) await ServerAccount.RegisterAsync("http://localhost", email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        HttpMessageHandler h = version == "keep" ? _server.Server.CreateHandler() : new OldClient(_server.Server.CreateHandler(), version);
        return await ServerAccount.SignInAsync("http://localhost", email, Pw, "device-" + email, "Test", h);
    }

    private string Access(ServerAccount a) => (string)typeof(ServerApi).GetField("_access", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(a.Api)!;

    private HttpRequestMessage Request(HttpMethod m, string path, string token, string? name, string? version, string? body = null)
    {
        var r = new HttpRequestMessage(m, path);
        r.Headers.Authorization = new("Bearer", token);
        if (name is not null) r.Headers.Add("Bitwarden-Client-Name", name);
        if (version is not null) r.Headers.Add("Bitwarden-Client-Version", version);
        if (body is not null) r.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");
        return r;
    }

    [Theory]
    [InlineData(null)]
    [InlineData("0.3.55")]
    [InlineData("0.3.11-test")]
    [InlineData("rubbish")]
    public async Task An_older_Passwordkept_is_refused_at_sign_in_with_a_message_it_shows(string? version)
    {
        await ServerAccount.RegisterAsync("http://localhost", "vecchio@esempio.it", Pw, null, _server.Invite("vecchio@esempio.it"), _server.Server.CreateHandler());
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => Account("vecchio@esempio.it", version, register: false));
        Assert.Equal(ClientVersions.TooOldMessage, e.Message);
        // As 0.3.x read the answer of the sign-in: the message in ErrorModel, shown as the server's.
        var http = _server.CreateClient();
        var req = new HttpRequestMessage(HttpMethod.Post, "/identity/connect/token")
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "password", ["username"] = "vecchio@esempio.it", ["password"] = "x", ["scope"] = "api offline_access",
                ["client_id"] = "passwordkept", ["deviceType"] = "8", ["deviceIdentifier"] = "d", ["deviceName"] = "d",
            }),
        };
        req.Headers.Add("Bitwarden-Client-Name", "passwordkept");
        var answer = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.BadRequest, answer.StatusCode);
        var json = JsonNode.Parse(await answer.Content.ReadAsStringAsync())!;
        Assert.Equal(ClientVersions.TooOldMessage, (json["ErrorModel"]?["Message"] ?? json["errorModel"]!["message"])!.ToString());
        Assert.Equal(ClientVersions.TooOldMessage, json["error_description"]!.ToString());
    }

    [Fact]
    public async Task An_older_Passwordkept_still_signed_in_can_neither_read_nor_write()
    {
        var acc = await Account("anna@esempio.it");
        var token = Access(acc);
        var http = _server.CreateClient();
        var before = _server.Db(db => db.Ciphers.Count());
        foreach (var r in new[]
                 {
                     Request(HttpMethod.Get, "/api/sync", token, "passwordkept", null),
                     Request(HttpMethod.Post, "/api/ciphers", token, "passwordkept", null, System.Text.Json.JsonSerializer.Serialize(Client.LoginItem(acc.UserKey, "Scritto dal vecchio", "u", "p"))),
                     Request(HttpMethod.Post, "/api/ciphers", token, "Passwordkept", "0.3.55", System.Text.Json.JsonSerializer.Serialize(Client.LoginItem(acc.UserKey, "Scritto dal vecchio", "u", "p"))),
                     Request(HttpMethod.Post, "/events/collect", token, "passwordkept", null, "[]"),
                 })
        {
            var answer = await http.SendAsync(r);
            Assert.Equal(HttpStatusCode.UpgradeRequired, answer.StatusCode);
            Assert.Equal(ClientVersions.TooOldMessage, JsonNode.Parse(await answer.Content.ReadAsStringAsync())!["message"]!.ToString());
        }
        Assert.Equal(before, _server.Db(db => db.Ciphers.Count()));
        // What the server is stays readable: an older program reaches the sign-in, where it shows the message.
        Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(Request(HttpMethod.Get, "/api/config", token, "passwordkept", null))).StatusCode);
        // This client, told so, says it as a refusal (never as a network problem).
        var old = new ServerApi("http://localhost", new OldClient(_server.Server.CreateHandler(), null));
        var e = await Assert.ThrowsAsync<ServerRefusedException>(() => old.PostAsync("api/ciphers", new { }, auth: false));
        Assert.Equal(HttpStatusCode.UpgradeRequired, e.Status);
        Assert.Equal(ClientVersions.TooOldMessage, e.Message);
    }

    [Theory]
    [InlineData("passwordkept", "0.4.0")]
    [InlineData("passwordkept", "0.4.0-test")]
    [InlineData("passwordkept", "0.5.2")]
    [InlineData("desktop", null)]
    [InlineData("cli", "2026.11.1")]
    [InlineData(null, null)]
    public async Task Passwordkept_0_4_and_the_Bitwarden_apps_are_served(string? name, string? version)
    {
        var acc = await Account("anna@esempio.it");
        var answer = await _server.CreateClient().SendAsync(Request(HttpMethod.Get, "/api/sync", Access(acc), name, version));
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        // The client sends its own version, never below the server's minimum.
        Assert.True(Version.Parse(ServerApi.ClientVersion) >= Version.Parse("0.4.0"), ServerApi.ClientVersion);
        var v = new ServerVault(acc);
        await v.LoadAsync();
        v.Database.Root.AddEntry("Nuovo", "u", "p", "", "");
        v.Database.Save();
        Assert.Equal(1, _server.Db(db => db.Ciphers.Count()));
    }
}
