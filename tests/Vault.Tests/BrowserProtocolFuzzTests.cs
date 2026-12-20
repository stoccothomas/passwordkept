// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Browser;
using Xunit;

namespace Vault.Tests;

/// <summary>
/// The browser protocol under attack: broken envelopes, wrong and replayed nonces, oversized and unknown messages, many
/// requests at once. Every answer is an error or nothing, nothing secret travels in clear, and the link keeps working.
/// </summary>
public sealed partial class BrowserTests
{
    /// <summary>A plain (unencrypted) answer: at most an error, never a password, a code or a generated password.</summary>
    private static void AssertNothingSecret(string? answer)
    {
        if (answer is null) return;
        var o = (JsonObject)JsonNode.Parse(answer)!;
        if (o["message"] is not null) return;
        Assert.DoesNotContain("Segreta-1", answer);
        Assert.DoesNotContain("generata", answer);
        Assert.DoesNotContain("thomas", answer);
        Assert.Null(o["entries"]);
    }

    /// <summary>The extension proves its link again, as it does after any error, and gets the logins.</summary>
    private static async Task AssertStillWorksAsync(Extension ext, string id)
    {
        var test = await ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        Assert.Equal("true", (string?)test["success"]);
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var logins = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys });
        Assert.Equal(1, (int)logins["count"]!);
    }

    [Fact]
    public async Task Broken_envelopes_get_an_error_and_the_link_stays()
    {
        var (_, ext, id) = await LinkedAsync();
        var deep = new string('[', 10_000) + new string(']', 10_000);
        var deepObject = string.Concat(Enumerable.Repeat("{\"a\":", 5_000)) + "1" + new string('}', 5_000);
        string[] broken =
        [
            "", " ", "null", "[]", "42", "\"get-logins\"", "{", "{}", "{\"action\":5,\"clientID\":\"x\"}", deep, deepObject,
            "{\"action\":\"get-logins\",\"clientID\":\"" + "Y2xpZW50aWQtMTIzNDU2Nzg5MDEy" + "\",\"nonce\":123,\"message\":{}}",
            "{\"action\":\"get-logins\",\"clientID\":\"Y2xpZW50aWQtMTIzNDU2Nzg5MDEy\",\"nonce\":\"AAAA\",\"message\":\"%%%\"}",
            "{\"action\":\"get-logins\",\"clientID\":\"Y2xpZW50aWQtMTIzNDU2Nzg5MDEy\",\"nonce\":null,\"message\":null}",
            "{\"action\":\"get-logins\",\"action\":\"generate-password\",\"clientID\":\"Y2xpZW50aWQtMTIzNDU2Nzg5MDEy\"}",
            "{\"action\":\"change-public-keys\",\"clientID\":\"Y2xpZW50aWQtMTIzNDU2Nzg5MDEy\",\"publicKey\":\"AAAA\",\"nonce\":\"AAAA\"}",
            "{\"action\":\"generate-password\",\"clientID\":[1,2],\"nonce\":{}}",
            "{\"action\":\"\\u0000\",\"clientID\":\"\\ud800\"}",
            "{\"action\":\"get-logins\",\"clientID\":\"Y2xpZW50aWQtMTIzNDU2Nzg5MDEy\",\"message\":\"" + new string('A', 4_000_000) + "\",\"nonce\":\"" + Convert.ToBase64String(new byte[24]) + "\"}",
            "\uFEFF{\"action\":\"generate-password\"}", "{'action':'generate-password'}",
        ];
        foreach (var json in broken)
        {
            var answer = await ext.Host.HandleAsync(json);
            AssertNothingSecret(answer);
        }
        // Wrong types inside an encrypted message: errors, never a crash.
        foreach (var bad in new JsonNode?[] { null, 5, "x", new JsonArray(), new JsonObject(), new JsonArray(5, "x", null, new JsonArray()) })
            foreach (var action in new[] { "get-logins", "set-login", "test-associate", "associate", "get-totp", "passkeys-get", "passkeys-register", "lock-database", "get-database-groups" })
            {
                var message = new JsonObject { ["action"] = action, ["keys"] = bad?.DeepClone(), ["url"] = bad?.DeepClone(), ["id"] = bad?.DeepClone(),
                    ["key"] = bad?.DeepClone(), ["uuid"] = bad?.DeepClone(), ["publicKey"] = bad?.DeepClone(), ["origin"] = bad?.DeepClone() };
                var answer = await ext.SendAsync(message);
                Assert.NotNull(answer["errorCode"]);
            }
        await AssertStillWorksAsync(ext, id);
    }

    [Fact]
    public async Task Duplicate_names_in_a_message_are_refused_cleanly()
    {
        var (vault, ext, id) = await LinkedAsync();
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) }).ToJsonString();
        // Encrypted JSON with a name twice: the extension never sends it; it must not break the link.
        var nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(24);
        var request = ext.Sealed(new JsonObject { ["action"] = "get-logins" }, nonce);
        var plain = "{\"action\":\"get-logins\",\"url\":\"https://banca.it/\",\"url\":\"https://altro.it/\",\"keys\":" + keys + "}";
        var changed = JsonNode.Parse(request)!;
        changed["message"] = Convert.ToBase64String(ext.SealRaw(plain, nonce));
        var answer = await ext.Host.HandleAsync(changed.ToJsonString());
        AssertNothingSecret(answer);
        Assert.Null(ext.Open(answer)?["entries"]);
        await AssertStillWorksAsync(ext, id);
        Assert.Empty(vault.Saved);
    }

    [Fact]
    public async Task Wrong_and_replayed_nonces()
    {
        var (_, ext, id) = await LinkedAsync();
        var keys = new JsonArray(new JsonObject { ["id"] = id, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
        var message = new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys };
        var nonce = System.Security.Cryptography.RandomNumberGenerator.GetBytes(24);
        var request = ext.Sealed(message, nonce);

        // Another nonce than the one the message was sealed with, or one of the wrong length: cannot decrypt.
        foreach (var other in new[] { new byte[24], new byte[23], new byte[25], Array.Empty<byte>() })
        {
            var changed = JsonNode.Parse(request)!;
            changed["nonce"] = Convert.ToBase64String(other);
            var answer = await ext.Host.HandleAsync(changed.ToJsonString());
            AssertNothingSecret(answer);
            Assert.Equal("4", (string?)JsonNode.Parse(answer!)!["errorCode"]);
        }
        // The same request twice: each answer is sealed for this extension only, with the nonce it expects.
        for (var i = 0; i < 2; i++)
        {
            var answer = await ext.Host.HandleAsync(request);
            AssertNothingSecret(answer);
            Assert.Equal(Convert.ToBase64String(NaclBox.Increment(nonce)), (string?)JsonNode.Parse(answer!)!["nonce"]);
            Assert.Equal(1, (int)ext.Open(answer)!["count"]!);
        }
        // Sealed by someone without the extension's key, and sent under its id: refused.
        var stranger = new Extension(ext.Host, "stranger");
        await stranger.ChangeKeysAsync();
        var foreign = JsonNode.Parse(stranger.Sealed(message, nonce))!;
        foreign["clientID"] = "Y2xpZW50aWQtMTIzNDU2Nzg5MDEy";
        var refused = await ext.Host.HandleAsync(foreign.ToJsonString());
        Assert.Equal("4", (string?)JsonNode.Parse(refused!)!["errorCode"]);
        await AssertStillWorksAsync(ext, id);
    }

    [Fact]
    public async Task Unknown_and_oversized_messages_get_an_error()
    {
        var (_, ext, id) = await LinkedAsync();
        foreach (var action in new[] { "x", "GET-LOGINS", "get-logins ", "change-public-keys\u0000", new string('a', 100_000) })
        {
            var answer = await ext.SendAsync(new JsonObject { ["action"] = action });
            Assert.Equal("12", (string?)answer["errorCode"]);
        }
        // A message of several megabytes, encrypted as the extension would: an answer, the link unchanged.
        var huge = await ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/" + new string('a', 5_000_000) });
        Assert.NotNull(huge["errorCode"]);
        await AssertStillWorksAsync(ext, id);
    }

    [Fact]
    public async Task Many_requests_at_once_each_get_their_own_answer()
    {
        var vault = new FakeVault();
        var protocol = new KeePassXcProtocol(vault);
        var browsers = new List<(Extension Ext, string Id)>();
        for (var i = 0; i < 20; i++)
        {
            var ext = new Extension(protocol, "browser-" + i);
            await ext.ChangeKeysAsync();
            var linked = await ext.SendAsync(new JsonObject
            {
                ["action"] = "associate", ["key"] = Convert.ToBase64String(ext.Keys.Pub), ["idKey"] = Convert.ToBase64String(ext.IdKeys.Pub),
            });
            vault.Links["Edge-" + i] = vault.Links["Edge"];
            vault.Links.Remove("Edge");
            var test = await ext.SendAsync(new JsonObject { ["action"] = "test-associate", ["id"] = "Edge-" + i, ["key"] = Convert.ToBase64String(ext.IdKeys.Pub) });
            Assert.Equal("true", (string?)test["success"]);
            browsers.Add((ext, "Edge-" + i));
        }
        // Every browser at once, each from its own thread (the program answers one browser's messages in order, on its
        // window's thread; between browsers nothing is shared but the archive).
        await Task.WhenAll(browsers.Select(b => Task.Run(async () =>
        {
            var keys = new JsonArray(new JsonObject { ["id"] = b.Id, ["key"] = Convert.ToBase64String(b.Ext.IdKeys.Pub) });
            for (var i = 0; i < 25; i++)
            {
                var logins = await b.Ext.SendAsync(new JsonObject { ["action"] = "get-logins", ["url"] = "https://banca.it/", ["keys"] = keys.DeepClone() });
                Assert.Equal(1, (int?)logins["count"]);
            }
        })));
        Assert.Equal(20, protocol.SessionCount);
    }
}

/// <summary>The pipe between the browser's helper and the program, with messages and answers too long for it.</summary>
public sealed class BridgeOversizeTests
{
    private sealed class SlowStream(Stream inner, int holdOpenMs) : Stream
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = inner.Read(buffer, offset, count);
            if (n == 0) Thread.Sleep(holdOpenMs);
            return n;
        }
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => false;
        public override long Length => inner.Length; public override long Position { get => inner.Position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// One answer too long for the browser (over 1 MB) is dropped; the ones after it still arrive. Before, the helper
    /// stopped reading the pipe at the long one and every later answer was lost until the browser restarted.
    /// One message too long for the pipe gets no answer; the ones after it still do.
    /// </summary>
    [Fact]
    public async Task A_message_or_answer_too_long_is_dropped_and_the_link_stays()
    {
        var pipeName = "pk-test-" + Guid.NewGuid().ToString("N")[..12];
        using var server = new BridgeServer(line => Task.FromResult<string?>(
            line.Contains("big-answer") ? "{\"pad\":\"" + new string('x', 1100 * 1024) + "\"}" : "{\"echo\":" + (line.Length > 100 ? "\"long\"" : line) + "}"), pipeName);
        server.Start();

        var toHost = new MemoryStream();
        foreach (var m in new[] { "{\"action\":\"uno\"}", "{\"action\":\"big-answer\"}", "{\"action\":\"due\"}",
                     "{\"action\":\"" + new string('y', 1100 * 1024) + "\"}", "{\"action\":\"tre\"}", "{\"action\":\"quattro\"}" })
        {
            // Framed as the browser frames it (it may send up to 64 MB; NativeMessaging.Write keeps the program's 1 MB).
            var bytes = Encoding.UTF8.GetBytes(m);
            toHost.Write(BitConverter.GetBytes(bytes.Length));
            toHost.Write(bytes);
        }
        toHost.Position = 0;
        var fromHost = new MemoryStream();
        await Task.Run(() => NativeHost.Run(new SlowStream(toHost, holdOpenMs: 2000), fromHost, pipeName));

        fromHost.Position = 0;
        var answers = new List<string>();
        while (NativeMessaging.Read(fromHost) is { } a) answers.Add(Encoding.UTF8.GetString(a));
        Assert.Contains("{\"echo\":{\"action\":\"uno\"}}", answers);
        Assert.Contains("{\"echo\":{\"action\":\"due\"}}", answers);
        Assert.Contains("{\"echo\":{\"action\":\"tre\"}}", answers);
        Assert.Contains("{\"echo\":{\"action\":\"quattro\"}}", answers);
        Assert.DoesNotContain(answers, a => a.Contains("pad"));
    }
}
