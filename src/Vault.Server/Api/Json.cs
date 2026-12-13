// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;

namespace Vault.Server.Api;

public static class Json
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web);

    /// <summary>An error as the Bitwarden apps read it.</summary>
    public static IResult Error(string message, int status = 400) => Results.Json(new
    {
        message,
        validationErrors = new Dictionary<string, string[]> { [""] = [message] },
        errorModel = new { message, @object = "error" },
        @object = "error",
    }, Options, statusCode: status);

    /// <summary>A value as text; null when missing, or when it is an object or a list.</summary>
    public static string? Str(this JsonObject o, string name)
    {
        if (Get(o, name) is not JsonValue v) return null;
        // Text that is not valid UTF-16 (half a surrogate pair) is a broken request: 400, never a 500.
        try { return v.GetValue<object>()?.ToString(); }
        catch (InvalidOperationException e) { throw new JsonException("Invalid text", e); }
    }

    public static JsonNode? Get(this JsonObject o, string name)
    {
        // The same key twice in a request shows only when the object is first read: a broken request, 400.
        try { return o.FirstOrDefault(p => string.Equals(p.Key, name, StringComparison.OrdinalIgnoreCase)).Value; }
        catch (ArgumentException e) { throw new JsonException("The same key twice", e); }
    }

    // Values that are not secret and stay in clear inside an item.
    private static readonly HashSet<string> PlainKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "type", "match", "linkedId", "passwordRevisionDate", "lastUsedDate", "creationDate", "revisionDate",
        "autofillOnPageLoad", "reprompt", "discoverable", "id", "size", "sizeName", "url",
        "encryptedFor", "encryptedByKeyId", "archivedDate",
    };

    /// <summary>Where the first text longer than <paramref name="max"/> is, or null.</summary>
    public static string? FirstLongerThan(JsonNode? node, int max, string path = "")
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (k, v) in o)
                    if (FirstLongerThan(v, max, path + "." + k) is { } bad) return bad;
                return null;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++)
                    if (FirstLongerThan(a[i], max, $"{path}[{i}]") is { } bad) return bad;
                return null;
            case JsonValue v when v.TryGetValue<string>(out var s):
                return s.Length > max ? path : null;
            default:
                return null;
        }
    }

    /// <summary>
    /// A request body as it may go in the log: the values of properties named like a secret (hash, key, password,
    /// token) replaced. What is not JSON is not written at all, only its size.
    /// </summary>
    public static string Redact(string body)
    {
        JsonNode? node;
        try { node = JsonNode.Parse(body); }
        catch (JsonException) { return $"({body.Length} characters, not JSON)"; }
        Hide(node);
        return node?.ToJsonString() ?? "";

        static void Hide(JsonNode? n)
        {
            switch (n)
            {
                case JsonObject o:
                    foreach (var k in o.Select(p => p.Key).ToList())
                        if (SecretName(k)) o[k] = "[hidden]";
                        else Hide(o[k]);
                    break;
                case JsonArray a:
                    // Plain values in a list have no name to judge them by: hidden too.
                    for (var i = 0; i < a.Count; i++)
                        if (a[i] is JsonValue) a[i] = "[hidden]";
                        else Hide(a[i]);
                    break;
            }
        }
    }

    private static bool SecretName(string name) =>
        new[] { "hash", "key", "password", "passphrase", "token", "code", "secret", "otp", "totp", "pin", "seed", "credential", "userhandle", "signature", "authenticatordata" }
            .Any(w => name.Contains(w, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The first text value of an item that is not sealed, or null when all are. The server refuses an
    /// item with clear text where a sealed value is due: a broken client must not leak a password to it.
    /// </summary>
    public static string? FirstClearText(JsonNode? node, string path = "")
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (k, v) in o)
                {
                    if (PlainKeys.Contains(k)) continue;
                    if (FirstClearText(v, path + "." + k) is { } bad) return bad;
                }
                return null;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++)
                    if (FirstClearText(a[i], $"{path}[{i}]") is { } bad) return bad;
                return null;
            case JsonValue v when v.TryGetValue<string>(out var s):
                return s.Length == 0 || BwCrypto.IsEncString(s) ? null : path;
            default:
                return null;
        }
    }
}
