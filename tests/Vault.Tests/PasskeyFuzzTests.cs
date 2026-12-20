// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Browser;
using Xunit;

namespace Vault.Tests;

/// <summary>
/// Whatever a page sends and whatever another app left in a passkey's fields: an error code or a clean "no", never an
/// unexpected exception.
/// </summary>
public sealed class PasskeyFuzzTests
{
    private static readonly string[] Origins =
    [
        "https://banca.it", "https://login.banca.it", "http://localhost:8080", "http://banca.it", "https://", "https://xn--bcher-kva.de",
        "https://bücher.de", "https://127.0.0.1", "https://[::1]", "chrome-extension://abc", "", "https://a..b", "https://banca.it.", "not a url",
        "https://" + new string('a', 300) + ".it", "https://banca.it/\"\\path",
    ];

    private static readonly string[] Keys =
    [
        "challenge", "user", "rp", "id", "name", "displayName", "pubKeyCredParams", "type", "alg", "authenticatorSelection",
        "residentKey", "requireResidentKey", "excludeCredentials", "allowCredentials", "extensions", "credProps", "rpId",
    ];

    private static string Challenge(Random rng) => WebAuthn.B64Url(Enumerable.Range(0, rng.Next(8, 40)).Select(_ => (byte)rng.Next(256)).ToArray());

    private static JsonNode? Value(Random rng, int depth)
    {
        switch (rng.Next(depth > 6 ? 8 : 11))
        {
            case 0: return null;
            case 1: return rng.Next(2) == 0;
            case 2: return rng.Next(-60, 60);
            case 3: return rng.NextDouble() * 1e300;
            case 4: return Challenge(rng);
            case 5: return new[] { "banca.it", "it", "co.uk", "BANCA.IT.", "bücher.de", "", " ", "public-key", "required", "preferred", "\u0000", "xn--", "a..b" }[rng.Next(13)];
            case 6 when rng.Next(4) == 0: return JsonNode.Parse("\"\\ud800x\""); // a lone surrogate, as a page may send it
            case 6: return new string('x', rng.Next(2) == 0 ? 10 : 200_000);
            case 7: return long.MaxValue;
            case 8:
            {
                var a = new JsonArray();
                for (var i = rng.Next(5); i > 0; i--) a.Add(Value(rng, depth + 1));
                return a;
            }
            default:
            {
                var o = new JsonObject();
                for (var i = rng.Next(6); i > 0; i--) o[Keys[rng.Next(Keys.Length)]] = Value(rng, depth + 1);
                return o;
            }
        }
    }

    /// <summary>A request close to a real one, with random parts replaced, removed or of the wrong type.</summary>
    private static JsonObject Request(Random rng)
    {
        var o = new JsonObject
        {
            ["challenge"] = Challenge(rng),
            ["rp"] = new JsonObject { ["id"] = "banca.it", ["name"] = "Banca" },
            ["rpId"] = "banca.it",
            ["user"] = new JsonObject { ["id"] = WebAuthn.B64Url([1, 2, 3]), ["name"] = "thomas" },
            ["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = new[] { -7, -8, -48, -49, -50, -257 }[rng.Next(6)] }),
            ["allowCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = "aWQ" }),
        };
        for (var i = rng.Next(5); i > 0; i--)
        {
            var key = Keys[rng.Next(Keys.Length)];
            if (rng.Next(4) == 0) o.Remove(key); else o[key] = Value(rng, 0);
        }
        return o;
    }

    private static JsonObject Deep(int depth)
    {
        var root = new JsonObject();
        var at = root;
        for (var i = 0; i < depth; i++) { var next = new JsonObject(); at["user"] = next; at = next; }
        return root;
    }

    [Fact]
    public void Random_requests_get_an_error_code_or_a_working_passkey()
    {
        var rng = new Random(9964);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new Passkey("aWQ", ec.ExportPkcs8PrivateKeyPem(), "banca.it", "u", "dQ");
        int made = 0, signed = 0;
        for (var i = 0; i < 4_000; i++)
        {
            var request = i == 0 ? Deep(5_000) : Request(rng);
            var origin = Origins[rng.Next(Origins.Length)];
            var code = WebAuthn.ReadRegistration(request, origin, out var reg);
            Assert.Equal(code == 0, reg is not null);
            if (reg is not null && made < 30 && (reg.Algorithm == -7 || made < 3))
            {
                var (passkey, credential) = WebAuthn.Create(reg);
                Assert.True(WebAuthn.CanSign(passkey));
                Assert.NotNull(credential["response"]);
                made++;
            }
            code = WebAuthn.ReadAssertion(request, origin, out var a);
            Assert.Equal(code == 0, a is not null);
            if (a is not null)
            {
                Assert.NotNull(WebAuthn.Sign(a, key with { RpId = a.RpId }));
                signed++;
            }
        }
        Assert.True(made > 10 && signed > 100, $"made {made}, signed {signed}");
    }

    private static string Pem(byte[] der) =>
        "-----BEGIN PRIVATE KEY-----\n" + string.Join("\n", Convert.ToBase64String(der).Chunk(64).Select(c => new string(c))) + "\n-----END PRIVATE KEY-----\n";

    private static byte[] Der(string pem) =>
        Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => l.Length > 0 && !l.StartsWith("-----"))));

    /// <summary>The kinds of key a passkey field may hold, valid, as the apps write them.</summary>
    private static List<byte[]> ValidKeys()
    {
        var keys = new List<byte[]>();
        using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256)) keys.Add(ec.ExportPkcs8PrivateKey());
        using (var ec = ECDsa.Create(ECCurve.NamedCurves.nistP384)) keys.Add(ec.ExportPkcs8PrivateKey());
        using (var rsa = RSA.Create(1024)) keys.Add(rsa.ExportPkcs8PrivateKey());
        var gen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom()));
        keys.Add(Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(gen.GenerateKeyPair().Private).GetDerEncoded());
        foreach (var alg in new[] { -48, -49, -50 })
        {
            var reg = new WebAuthn.Registration("banca.it", "Banca", "u", "dQ", [], true, "{}", []) { Algorithm = alg };
            var seedOnly = Der(WebAuthn.Create(reg).Key.PrivateKeyPem);
            keys.Add(seedOnly);
            // The same key kept expanded, with and without its seed, as some apps keep it.
            var priv = (Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters)Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(seedOnly);
            foreach (var format in new[] { Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format.EncodingOnly, Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters.Format.SeedAndEncoding })
                keys.Add(Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(priv.WithPreferredFormat(format)).GetDerEncoded());
        }
        return keys;
    }

    private static string Damaged(Random rng, List<byte[]> keys)
    {
        var der = (byte[])keys[rng.Next(keys.Count)].Clone();
        switch (rng.Next(7))
        {
            case 0: der[rng.Next(der.Length)] ^= (byte)(1 << rng.Next(8)); break;
            case 1: Array.Resize(ref der, rng.Next(der.Length)); break;
            case 2: for (var k = rng.Next(1, 8); k > 0; k--) der[rng.Next(der.Length)] = (byte)rng.Next(256); break;
            case 3: der = der.Concat(Enumerable.Range(0, rng.Next(1, 64)).Select(_ => (byte)rng.Next(256))).ToArray(); break;
            case 4: der = Enumerable.Range(0, rng.Next(200)).Select(_ => (byte)rng.Next(256)).ToArray(); break;
            case 5: return new[] { "", "-----BEGIN PRIVATE KEY-----", "not a key", "====", "-----BEGIN PRIVATE KEY-----\n%%%\n-----END PRIVATE KEY-----", "\n\n\n" }[rng.Next(6)];
            default: return Pem(der).Replace("BEGIN PRIVATE KEY", rng.Next(2) == 0 ? "BEGIN EC PRIVATE KEY" : "BEGIN RSA PRIVATE KEY")
                .Replace("END PRIVATE KEY", "END EC PRIVATE KEY");
        }
        return Pem(der);
    }

    [Fact]
    public void Damaged_keys_never_throw_except_a_refused_signature()
    {
        var rng = new Random(9881);
        var keys = ValidKeys();
        var a = new WebAuthn.Assertion("banca.it", [], "{}", []);
        // Every valid key signs, except the P-384 one, which no passkey uses.
        Assert.Equal(keys.Count - 1, keys.Select(der => new Passkey("aWQ", Pem(der), "banca.it", "u", "dQ")).Count(k => WebAuthn.CanSign(k) && WebAuthn.Sign(a, k) is not null));
        for (var i = 0; i < 3_000; i++)
        {
            var key = new Passkey("aWQ", Damaged(rng, keys), "banca.it", "u", "dQ");
            var canSign = WebAuthn.CanSign(key);
            WebAuthn.IsEs256(key);
            var pq = WebAuthn.IsPostQuantum(key);
            var bitwarden = WebAuthn.MlDsaForBitwarden(key);
            if (bitwarden is { } b) Assert.NotNull(WebAuthn.MlDsaPem(b.SeedOnlyPkcs8, b.Name));
            Assert.True(!pq || canSign);
            try { WebAuthn.Sign(a, key); }
            catch (CryptographicException) { }
        }
    }

    /// <summary>
    /// A passkey whose curve name is damaged (another app, a bad copy): not a key, and showing or syncing the item does
    /// not fail. Some damaged names made .NET throw PlatformNotSupportedException, which nothing caught.
    /// </summary>
    [Fact]
    public void A_damaged_curve_name_is_no_key()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var der = ec.ExportPkcs8PrivateKey();
        byte[] p256 = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        var at = der.AsSpan().IndexOf(p256);
        Assert.True(at > 0);
        for (var i = 2; i < p256.Length; i++)
            for (var b = 0; b < 256; b++)
            {
                if (b == p256[i]) continue;
                var bad = (byte[])der.Clone();
                bad[at + i] = (byte)b;
                var key = new Passkey("aWQ", Pem(bad), "banca.it", "u", "dQ");
                Assert.False(WebAuthn.CanSign(key));
                Assert.False(WebAuthn.IsEs256(key));
                Assert.False(WebAuthn.IsPostQuantum(key));
                Assert.Null(WebAuthn.MlDsaForBitwarden(key));
            }
    }

    /// <summary>An RSA or Ed25519 key that does not read is no key: CanSign says no rather than Sign failing later.</summary>
    [Fact]
    public void A_damaged_rsa_or_ed25519_key_cannot_sign()
    {
        using var rsa = RSA.Create(1024);
        var rsaDer = rsa.ExportPkcs8PrivateKey();
        var ed = Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new byte[32])).GetDerEncoded();
        foreach (var der in new[] { rsaDer[..(rsaDer.Length / 2)], ed[..(ed.Length - 5)] })
        {
            // Cut short, then the outer length mended, so the algorithm still reads.
            var mended = (byte[])der.Clone();
            if (mended[1] == 0x82) { mended[2] = (byte)((mended.Length - 4) >> 8); mended[3] = (byte)(mended.Length - 4); }
            else mended[1] = (byte)(mended.Length - 2);
            Assert.False(WebAuthn.CanSign(new Passkey("aWQ", Pem(mended), "banca.it", "u", "dQ")));
        }
        Assert.False(WebAuthn.CanSign(new Passkey("aWQ", Pem(rsaDer).Replace("PRIVATE KEY", "RSA PRIVATE KEY"), "banca.it", "u", "dQ")));
    }

    [Fact]
    public void Random_bytes_are_never_taken_for_a_post_quantum_key()
    {
        var rng = new Random(204);
        foreach (var name in new[] { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "", "x" })
            for (var i = 0; i < 300; i++)
                Assert.Null(WebAuthn.MlDsaPem(Enumerable.Range(0, rng.Next(120)).Select(_ => (byte)rng.Next(256)).ToArray(), name));
    }

    [Fact]
    public void Odd_base64_never_throws()
    {
        var rng = new Random(4648);
        const string chars = "AZaz09-_+/= \n\t%é";
        for (var i = 0; i < 5_000; i++)
            WebAuthn.TryDecode(new string(Enumerable.Range(0, rng.Next(20)).Select(_ => chars[rng.Next(chars.Length)]).ToArray()));
        Assert.Equal(Encoding.UTF8.GetBytes("ok"), WebAuthn.TryDecode("b2s"));
    }
}
