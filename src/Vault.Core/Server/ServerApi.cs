// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vault.Core.Server;

/// <summary>The server said no (a refusal, not a network problem): the message is the server's.</summary>
public class ServerRefusedException(string message, HttpStatusCode status, string? code = null) : Exception(message)
{
    public HttpStatusCode Status { get; } = status;
    /// <summary>The kind of refusal the server names ("invalid_username_or_password" for a refused sign-in), when it does.</summary>
    public string? Code { get; } = code;
}

/// <summary>
/// The calls to a Passwordkept Server, as "passwordkept" client: the only one that receives the reserved
/// collections. Tokens are renewed by themselves; only sealed values travel.
/// </summary>
public sealed class ServerApi : IDisposable
{
    public const string ClientId = "passwordkept";

    /// <summary>
    /// The version of Passwordkept sent with every request ("Bitwarden-Client-Version"): the server refuses one older than
    /// the oldest it works with. The program sets its own; by default the version of this library, built with it.
    /// </summary>
    public static string ClientVersion { get; set; } =
        (typeof(ServerApi).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion ?? "").Split('+')[0];
    private readonly HttpClient _http;
    private string? _access;
    private string? _refresh;
    private DateTime _accessUntil;
    private readonly SemaphoreSlim _renew = new(1, 1);

    public Uri BaseAddress { get; }

    public ServerApi(string url, HttpMessageHandler? handler = null)
    {
        BaseAddress = Normalize(url);
        _http = new HttpClient(handler ?? new HttpClientHandler(), disposeHandler: handler is null)
        {
            BaseAddress = BaseAddress,
            Timeout = TimeSpan.FromSeconds(30),
        };
        _http.DefaultRequestHeaders.Add("Bitwarden-Client-Name", ClientId);
        _http.DefaultRequestHeaders.Add("Bitwarden-Client-Version", ClientVersion);
    }

    /// <summary>"vault.azienda.it" becomes "https://vault.azienda.it/". Plain http only for this computer.</summary>
    public static Uri Normalize(string url)
    {
        url = url.Trim();
        if (!url.Contains("://", StringComparison.Ordinal)) url = "https://" + url;
        var u = new Uri(url.TrimEnd('/') + "/");
        if (u.Scheme == Uri.UriSchemeHttp && !u.IsLoopback)
            throw new ArgumentException("Only https addresses are accepted (plain http only for this computer).");
        if (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp) throw new ArgumentException("Not a web address.");
        return u;
    }

    // ------------------------------------------------------------ sign-in

    public async Task<JsonObject> PreloginAsync(string email)
    {
        // A web site at this address answers 404, 405 or a page: not a Passwordkept server.
        try { return await PostAsync("identity/accounts/prelogin", new { email }, auth: false) ?? []; }
        catch (ServerRefusedException e) when (e.Status != HttpStatusCode.BadRequest) { throw NotAServer(); }
    }

    public async Task<JsonObject> ConfigAsync()
    {
        try { return await _http.GetFromJsonAsync<JsonObject>("api/config") ?? []; }
        catch (JsonException) { throw NotAServer(); }
    }

    /// <summary>The address answers, but not as a Passwordkept server (a web site, a captive portal).</summary>
    private ServerRefusedException NotAServer() => new("This address is not a Passwordkept server.", HttpStatusCode.NotFound);

    public async Task RegisterAsync(object body)
    {
        // The server refuses a sign-up with 400 and a message, and accepts it with a JSON answer.
        // A status page or an HTML page is a web site at this address.
        JsonObject? answer;
        try { answer = await PostAsync("identity/accounts/register", body, auth: false); }
        catch (ServerRefusedException e) when (e.Status != HttpStatusCode.BadRequest) { throw NotAServer(); }
        if (answer is null) throw NotAServer();
    }

    /// <summary>Signs in with the login hash; returns the token answer (keys included).</summary>
    public async Task<JsonObject> LoginAsync(string email, string masterPasswordHash, string deviceId, string deviceName)
    {
        var deviceType = OperatingSystem.IsWindows() ? "6" : OperatingSystem.IsMacOS() ? "7" : "8";
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password", ["username"] = email, ["password"] = masterPasswordHash,
            ["scope"] = "api offline_access", ["client_id"] = ClientId, ["deviceType"] = deviceType,
            ["deviceIdentifier"] = deviceId, ["deviceName"] = deviceName,
        });
        var t = await TokenAsync(form);
        return t;
    }

    private async Task<JsonObject> TokenAsync(FormUrlEncodedContent form)
    {
        using var res = await _http.PostAsync("identity/connect/token", form);
        var body = await ReadAsync(res);
        if (!res.IsSuccessStatusCode)
            throw new ServerRefusedException(ErrorText(body) ?? res.ReasonPhrase ?? "Refused", res.StatusCode,
                body?["error_description"]?.ToString() ?? body?["error"]?.ToString());
        if (body?["access_token"] is null || body["Key"] is null) throw NotAServer();
        _access = body["access_token"]!.ToString();
        _refresh = body["refresh_token"]?.ToString() ?? _refresh;
        _accessUntil = DateTime.UtcNow.AddSeconds((int?)body["expires_in"] ?? 3600).AddMinutes(-2);
        return body;
    }

    private async Task EnsureTokenAsync()
    {
        // Opened without the server (the copy on the computer): every request fails as without network until it signs in.
        if (_access is null) throw new HttpRequestException("Not connected to the server");
        if (DateTime.UtcNow < _accessUntil || _refresh is null) return;
        await _renew.WaitAsync();
        try
        {
            if (DateTime.UtcNow < _accessUntil) return;
            try
            {
                await TokenAsync(new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["grant_type"] = "refresh_token", ["refresh_token"] = _refresh, ["client_id"] = ClientId,
                }));
            }
            catch (ServerRefusedException e) when (e.Status is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized && e.Code is "invalid_username_or_password" or "invalid_grant")
            {
                // The renewal refused by the server itself (password changed elsewhere, account disabled, device removed):
                // the session ended, said as a 401 asking for the token is said, so that the program locks either way.
                throw new ServerRefusedException(e.Message, HttpStatusCode.Unauthorized, SessionEndedCode);
            }
        }
        finally { _renew.Release(); }
    }

    // ------------------------------------------------------------ calls

    /// <summary>An answer that is not an object (the revision date is a bare number).</summary>
    public async Task<string> GetTextAsync(string path)
    {
        await EnsureTokenAsync();
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _access);
        using var res = await _http.SendAsync(req);
        var text = await res.Content.ReadAsStringAsync();
        if (!res.IsSuccessStatusCode)
            throw new ServerRefusedException($"{(int)res.StatusCode} {res.ReasonPhrase}", res.StatusCode, SessionEnded(res) ? SessionEndedCode : null);
        return text;
    }

    public Task<JsonObject?> GetAsync(string path) => SendAsync(HttpMethod.Get, path, null);
    public Task<JsonObject?> PostAsync(string path, object? body, bool auth = true) => SendAsync(HttpMethod.Post, path, body, auth);
    public Task<JsonObject?> PutAsync(string path, object? body) => SendAsync(HttpMethod.Put, path, body);
    public Task<JsonObject?> DeleteAsync(string path) => SendAsync(HttpMethod.Delete, path, null);

    private async Task<JsonObject?> SendAsync(HttpMethod method, string path, object? body, bool auth = true)
    {
        if (auth) await EnsureTokenAsync();
        using var req = new HttpRequestMessage(method, path);
        if (auth) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _access);
        if (body is not null) req.Content = JsonContent.Create(body, body.GetType(), options: Options);
        using var res = await _http.SendAsync(req);
        var json = await ReadAsync(res);
        if (!res.IsSuccessStatusCode)
            throw new ServerRefusedException(ErrorText(json) ?? $"{(int)res.StatusCode} {res.ReasonPhrase}", res.StatusCode, SessionEnded(res) ? SessionEndedCode : null);
        return json;
    }

    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    private static async Task<JsonObject?> ReadAsync(HttpResponseMessage res)
    {
        var text = await res.Content.ReadAsStringAsync();
        if (text.Length == 0) return null;
        try { return JsonNode.Parse(text) as JsonObject; }
        catch (JsonException) { return null; }
    }

    /// <summary>The server ended the session (a 401 that asks for our bearer token again, not a proxy's own password).</summary>
    public const string SessionEndedCode = "session_ended";

    private static bool SessionEnded(HttpResponseMessage res) =>
        res.StatusCode == HttpStatusCode.Unauthorized && res.Headers.WwwAuthenticate.Any(h => string.Equals(h.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase));

    private static string? ErrorText(JsonObject? o) =>
        o?["message"]?.ToString() ?? o?["ErrorModel"]?["Message"]?.ToString() ?? o?["errorModel"]?["message"]?.ToString()
        ?? o?["error_description"]?.ToString();

    public void Dispose()
    {
        _http.Dispose();
        _renew.Dispose();
    }
}
