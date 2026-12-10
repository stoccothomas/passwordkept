// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Vault.Core.Browser;

/// <summary>
/// A passkey kept in an account, in the fields KeePassXC uses ("KPEX_PASSKEY_..."): an archive with
/// passkeys made by KeePassXC opens here, and the other way round.
/// </summary>
public sealed record Passkey(string CredentialId, string PrivateKeyPem, string RpId, string UserName, string UserHandle)
{
    public const string CredentialIdField = "KPEX_PASSKEY_CREDENTIAL_ID";
    public const string PrivateKeyField = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
    public const string RelyingPartyField = "KPEX_PASSKEY_RELYING_PARTY";
    public const string UserNameField = "KPEX_PASSKEY_USERNAME";
    public const string UserHandleField = "KPEX_PASSKEY_USER_HANDLE";
    public const string GeneratedUserIdField = "KPEX_PASSKEY_GENERATED_USER_ID";
    public const string FlagBeField = "KPEX_PASSKEY_FLAG_BE";
    public const string FlagBsField = "KPEX_PASSKEY_FLAG_BS";
    /// <summary>Every field of a passkey starts so; they are shown together as one passkey, never one by one.</summary>
    public const string Prefix = "KPEX_PASSKEY_";

    /// <summary>The fields to write into an account, protected as KeePassXC protects them.</summary>
    public IEnumerable<(string Name, string Value, bool Protect)> Fields() =>
    [
        (UserNameField, UserName, false), (CredentialIdField, CredentialId, true), (PrivateKeyField, PrivateKeyPem, true),
        (RelyingPartyField, RpId, false), (UserHandleField, UserHandle, true), (FlagBeField, "1", false), (FlagBsField, "1", false),
    ];

    /// <summary>The passkey of an account, from its fields; null when it has none.</summary>
    public static Passkey? From(Func<string, string?> field)
    {
        var key = field(PrivateKeyField);
        var rp = field(RelyingPartyField);
        var id = field(GeneratedUserIdField) is { Length: > 0 } g ? g : field(CredentialIdField);
        if (string.IsNullOrEmpty(key) || string.IsNullOrEmpty(rp) || string.IsNullOrEmpty(id)) return null;
        return new Passkey(id, key, rp, field(UserNameField) ?? "", field(UserHandleField) ?? "");
    }
}

/// <summary>
/// The authenticator: makes a passkey for a site and signs in with it, as WebAuthn asks
/// (https://www.w3.org/TR/webauthn-3/). Keys are ECDSA P-256 (ES256), the algorithm every site accepts and the
/// only one Bitwarden keeps on a server. It is the site's choice, not ours: the passkey itself is not
/// post-quantum; where it is kept (the archive, the server) it is under Passwordkept's own encryption.
/// </summary>
public static class WebAuthn
{
    // KeePassXC's error codes, which the extension shows.
    public const int NoLogins = 15, Excluded = 21, Canceled = 22, EmptyPublicKey = 24, InvalidUrl = 25, OriginNotAllowed = 26,
        DomainNotValid = 27, RpIdMismatch = 28, NoSupportedAlgorithms = 29, Unknown = 31, InvalidChallenge = 32, InvalidUserId = 33;

    private const int Es256 = -7;

    /// <summary>Passwordkept's authenticator id (AAGUID): sites may show which program keeps the passkey.</summary>
    public static readonly byte[] Aaguid = Convert.FromHexString("8a3c4d1e5b6f47a0b2c19d7e3f5a6b18");

    public sealed record Registration(string RpId, string RpName, string UserName, string UserHandle, IReadOnlyList<string> Excluded,
        bool ResidentKey, string ClientDataJson, JsonObject ClientExtensionResults);

    public sealed record Assertion(string RpId, IReadOnlyList<string> Allowed, string ClientDataJson, JsonObject ClientExtensionResults);

    // ---------------------------------------------------------------- checks

    /// <summary>Only https pages ask for passkeys (http only on this computer, as browsers allow).</summary>
    public static bool OriginAllowed(string origin)
    {
        if (origin.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return true;
        return Uri.TryCreate(origin, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttp
               && (u.Host == "localhost" || u.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase));
    }

    private static int EffectiveDomain(string origin, out string domain)
    {
        domain = "";
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var u) || u.Host.Length == 0) return OriginNotAllowed;
        if (u.HostNameType != UriHostNameType.Dns || u.Host.EndsWith('.')) return DomainNotValid;
        domain = u.IdnHost.ToLowerInvariant();
        return 0;
    }

    /// <summary>
    /// The site name the passkey is for (the "RP ID"): the page's own domain or one it belongs to,
    /// never a bare public suffix ("it", "co.uk") nor another site.
    /// </summary>
    private static int RpId(JsonNode? asked, string domain, out string rpId)
    {
        rpId = domain;
        if (asked is null) return 0;
        var want = (asked is JsonValue v && v.TryGetValue<string>(out var s) ? s : "").Trim().TrimEnd('.').ToLowerInvariant();
        if (want.Length == 0) return 0;
        // "bücher.de" and "xn--bcher-kva.de" are the same name, as the page's own domain is compared.
        try { want = new System.Globalization.IdnMapping().GetAscii(want); }
        catch (ArgumentException) { return RpIdMismatch; }
        if (want == domain) return 0;
        if (!domain.EndsWith("." + want, StringComparison.Ordinal)) return RpIdMismatch;
        // At least one label more than the public suffix: "azienda.it", not "it".
        if (IsPublicSuffix(want)) return RpIdMismatch;
        rpId = want;
        return 0;
    }

    /// <summary>
    /// True for a name anyone can register under, from the Public Suffix List the browsers use:
    /// "it", "co.uk", but also "github.io" or "blogspot.com", where each user gets a name of their own.
    /// </summary>
    internal static bool IsPublicSuffix(string name)
    {
        var list = Suffixes.Value;
        if (list.Exceptions.Contains(name)) return false;
        if (list.Rules.Contains(name)) return true;
        var dot = name.IndexOf('.');
        if (dot < 0) return true;
        return list.Wildcards.Contains(name[(dot + 1)..]);
    }

    private sealed record SuffixList(HashSet<string> Rules, HashSet<string> Wildcards, HashSet<string> Exceptions);

    private static readonly Lazy<SuffixList> Suffixes = new(() =>
    {
        var list = new SuffixList(new(StringComparer.Ordinal), new(StringComparer.Ordinal), new(StringComparer.Ordinal));
        var idn = new System.Globalization.IdnMapping();
        using var stream = typeof(WebAuthn).Assembly.GetManifestResourceStream("public_suffix_list.dat")
            ?? throw new InvalidOperationException("public_suffix_list.dat missing");
        using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
        while (reader.ReadLine() is { } line)
        {
            var rule = line.Trim();
            if (rule.Length == 0 || rule.StartsWith("//", StringComparison.Ordinal)) continue;
            var set = list.Rules;
            if (rule.StartsWith('!')) { set = list.Exceptions; rule = rule[1..]; }
            else if (rule.StartsWith("*.", StringComparison.Ordinal)) { set = list.Wildcards; rule = rule[2..]; }
            try { set.Add(idn.GetAscii(rule.ToLowerInvariant())); }
            catch (ArgumentException) { }
        }
        return list;
    });

    private static string S(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";

    private static string ClientData(string type, string challenge, string origin) =>
        // As KeePassXC writes it; the site checks type, challenge and origin.
        $"{{\"type\":\"{type}\",\"challenge\":\"{challenge}\",\"origin\":\"{Escape(origin)}\",\"crossOrigin\":false}}";

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static bool IsBase64Url(string s) => s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static JsonObject Extensions(JsonNode? asked)
    {
        var result = new JsonObject();
        if (asked is JsonObject o && o["credProps"] is JsonValue cp && cp.TryGetValue<bool>(out var want) && want)
            result["credProps"] = new JsonObject { ["rk"] = true };
        return result;
    }

    private static IReadOnlyList<string> Ids(JsonNode? list) =>
        (list as JsonArray ?? []).OfType<JsonObject>().Where(c => S(c["type"]) is "public-key" or "").Select(c => S(c["id"])).Where(i => i.Length > 0).ToList();

    /// <summary>Reads what the page asks to create; an error code when it cannot be done.</summary>
    public static int ReadRegistration(JsonObject publicKey, string origin, out Registration? reg)
    {
        reg = null;
        if (!OriginAllowed(origin)) return InvalidUrl;
        var challenge = S(publicKey["challenge"]);
        if (challenge.Length < 16 || !IsBase64Url(challenge)) return InvalidChallenge;
        var user = publicKey["user"] as JsonObject;
        var userId = S(user?["id"]);
        var userBytes = TryDecode(userId);
        if (userBytes is not { Length: >= 1 and <= 64 }) return InvalidUserId;
        if (EffectiveDomain(origin, out var domain) is var e && e != 0) return e;
        var rp = publicKey["rp"] as JsonObject;
        if (RpId(rp?["id"], domain, out var rpId) is var r && r != 0) return r;
        // ES256 only: if the site names its algorithms, ES256 must be one of them.
        if (publicKey["pubKeyCredParams"] is JsonArray algs && algs.Count > 0
            && !algs.OfType<JsonObject>().Any(a => S(a["type"]) == "public-key" && a["alg"] is JsonValue alg && alg.TryGetValue<int>(out var n) && n == Es256))
            return NoSupportedAlgorithms;
        var sel = publicKey["authenticatorSelection"] as JsonObject;
        var resident = S(sel?["residentKey"]) is "required" or "preferred" || (S(sel?["residentKey"]) == "" && sel?["requireResidentKey"] is JsonValue rr && rr.TryGetValue<bool>(out var b) && b);
        var name = S(user?["name"]);
        reg = new Registration(rpId, S(rp?["name"]) is { Length: > 0 } rn ? rn : rpId, name.Length > 0 ? name : S(user?["displayName"]),
            userId, Ids(publicKey["excludeCredentials"]), resident, ClientData("webauthn.create", challenge, origin), Extensions(publicKey["extensions"]));
        return 0;
    }

    /// <summary>Reads what the page asks to sign in with.</summary>
    public static int ReadAssertion(JsonObject publicKey, string origin, out Assertion? a)
    {
        a = null;
        if (!OriginAllowed(origin)) return InvalidUrl;
        var challenge = S(publicKey["challenge"]);
        if (challenge.Length < 16 || !IsBase64Url(challenge)) return InvalidChallenge;
        if (EffectiveDomain(origin, out var domain) is var e && e != 0) return e;
        if (RpId(publicKey["rpId"], domain, out var rpId) is var r && r != 0) return r;
        a = new Assertion(rpId, Ids(publicKey["allowCredentials"]), ClientData("webauthn.get", challenge, origin), Extensions(publicKey["extensions"]));
        return 0;
    }

    // ---------------------------------------------------------------- create and sign

    /// <summary>A new key for the site, and the answer the page receives (no attestation, as most authenticators).</summary>
    public static (Passkey Key, JsonObject Credential) Create(Registration reg)
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = ec.ExportParameters(false);
        var idBytes = RandomNumberGenerator.GetBytes(32);
        var credentialId = B64Url(idBytes);
        var cose = Cbor.Map(
            (Cbor.Int(1), Cbor.Int(2)), (Cbor.Int(3), Cbor.Int(Es256)), (Cbor.Int(-1), Cbor.Int(1)),
            (Cbor.Int(-2), Cbor.Bytes(Pad32(p.Q.X!))), (Cbor.Int(-3), Cbor.Bytes(Pad32(p.Q.Y!))));
        var authData = AuthData(reg.RpId, attested: true)
            .Concat(Aaguid).Concat(new[] { (byte)(idBytes.Length >> 8), (byte)idBytes.Length }).Concat(idBytes).Concat(cose).ToArray();
        var attestation = Cbor.Map(
            (Cbor.Text("fmt"), Cbor.Text("none")), (Cbor.Text("attStmt"), Cbor.Map()), (Cbor.Text("authData"), Cbor.Bytes(authData)));
        var pem = ec.ExportPkcs8PrivateKeyPem().ReplaceLineEndings("\n") + "\n";
        var key = new Passkey(credentialId, pem, reg.RpId, reg.UserName, reg.UserHandle);
        var credential = new JsonObject
        {
            ["authenticatorAttachment"] = "platform",
            ["id"] = credentialId,
            ["response"] = new JsonObject
            {
                ["attestationObject"] = B64Url(attestation),
                ["clientDataJSON"] = B64Url(Encoding.UTF8.GetBytes(reg.ClientDataJson)),
                ["clientExtensionResults"] = reg.ClientExtensionResults.DeepClone(),
                ["authenticatorData"] = B64Url(authData),
                ["publicKey"] = B64Url(ec.ExportSubjectPublicKeyInfo()),
                ["publicKeyAlgorithm"] = Es256,
            },
            ["type"] = "public-key",
        };
        return (key, credential);
    }

    /// <summary>The signed answer that signs in with <paramref name="key"/>.</summary>
    public static JsonObject Sign(Assertion a, Passkey key)
    {
        var authData = AuthData(a.RpId, attested: false);
        var clientData = Encoding.UTF8.GetBytes(a.ClientDataJson);
        var signature = SignWith(key.PrivateKeyPem, authData.Concat(SHA256.HashData(clientData)).ToArray());
        return new JsonObject
        {
            ["authenticatorAttachment"] = "platform",
            ["id"] = key.CredentialId,
            ["response"] = new JsonObject
            {
                ["authenticatorData"] = B64Url(authData),
                ["clientDataJSON"] = B64Url(clientData),
                ["clientExtensionResults"] = a.ClientExtensionResults.DeepClone(),
                ["signature"] = B64Url(signature),
                ["userHandle"] = key.UserHandle,
            },
            ["type"] = "public-key",
        };
    }

    /// <summary>
    /// Signs as the key's algorithm wants: ES256 (made here), and the Ed25519 and RS256 keys KeePassXC also makes,
    /// so a KeePassXC archive's passkeys all work.
    /// </summary>
    private static byte[] SignWith(string pem, byte[] data)
    {
        switch (KindOf(pem))
        {
            case KeyKind.Es256:
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(pem);
                return ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }
            case KeyKind.Rs256:
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(pem);
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            case KeyKind.Ed25519:
            {
                var signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
                signer.Init(true, Org.BouncyCastle.Security.PrivateKeyFactory.CreateKey(Der(pem)));
                signer.BlockUpdate(data, 0, data.Length);
                return signer.GenerateSignature();
            }
            default: throw new CryptographicException("Unsupported passkey");
        }
    }

    private enum KeyKind { None, Es256, Rs256, Ed25519 }

    private static byte[] Der(string pem)
    {
        var body = string.Concat(pem.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal)));
        return Convert.FromBase64String(body);
    }

    private static KeyKind KindOf(string pem)
    {
        try
        {
            var info = Org.BouncyCastle.Asn1.Pkcs.PrivateKeyInfo.GetInstance(Der(pem));
            var oid = info.PrivateKeyAlgorithm.Algorithm.Id;
            if (oid == "1.3.101.112") return KeyKind.Ed25519;
            if (oid == "1.2.840.113549.1.1.1") return KeyKind.Rs256;
            if (oid == "1.2.840.10045.2.1")
            {
                using var ec = ECDsa.Create();
                ec.ImportFromPem(pem);
                return ec.KeySize == 256 ? KeyKind.Es256 : KeyKind.None;
            }
        }
        catch (Exception e) when (e is ArgumentException or CryptographicException or FormatException or InvalidCastException or InvalidOperationException) { }
        return KeyKind.None;
    }

    /// <summary>True when the key can sign here (ES256, or KeePassXC's Ed25519 and RS256).</summary>
    public static bool CanSign(Passkey key) => KindOf(key.PrivateKeyPem) != KeyKind.None;

    /// <summary>True for an ECDSA P-256 key: the only kind a Bitwarden server keeps as a passkey.</summary>
    public static bool IsEs256(Passkey key) => KindOf(key.PrivateKeyPem) == KeyKind.Es256;

    /// <summary>Site hash, flags (user present and verified, backed up), counter 0 as KeePassXC and Bitwarden do.</summary>
    private static byte[] AuthData(string rpId, bool attested)
    {
        const byte up = 1, uv = 4, be = 8, bs = 16, at = 64;
        var flags = (byte)(up | uv | be | bs | (attested ? at : 0));
        return SHA256.HashData(Encoding.UTF8.GetBytes(rpId)).Append(flags).Concat(new byte[4]).ToArray();
    }

    private static byte[] Pad32(byte[] b) => b.Length >= 32 ? b : new byte[32 - b.Length].Concat(b).ToArray();

    public static string B64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[]? TryDecode(string s)
    {
        try
        {
            var b = s.Replace('-', '+').Replace('_', '/');
            return Convert.FromBase64String(b.PadRight(b.Length + (4 - b.Length % 4) % 4, '='));
        }
        catch (FormatException) { return null; }
    }

    /// <summary>The few CBOR items WebAuthn needs (RFC 8949), in canonical form.</summary>
    private static class Cbor
    {
        private static byte[] Head(int major, long n)
        {
            var m = (byte)(major << 5);
            if (n < 24) return [(byte)(m | n)];
            if (n < 0x100) return [(byte)(m | 24), (byte)n];
            if (n < 0x10000) return [(byte)(m | 25), (byte)(n >> 8), (byte)n];
            return [(byte)(m | 26), (byte)(n >> 24), (byte)(n >> 16), (byte)(n >> 8), (byte)n];
        }

        public static byte[] Int(long v) => v >= 0 ? Head(0, v) : Head(1, -1 - v);
        public static byte[] Bytes(byte[] b) => Head(2, b.Length).Concat(b).ToArray();
        public static byte[] Text(string s) { var b = Encoding.UTF8.GetBytes(s); return Head(3, b.Length).Concat(b).ToArray(); }
        public static byte[] Map(params (byte[] Key, byte[] Value)[] pairs) =>
            Head(5, pairs.Length).Concat(pairs.SelectMany(p => p.Key.Concat(p.Value))).ToArray();
    }
}
