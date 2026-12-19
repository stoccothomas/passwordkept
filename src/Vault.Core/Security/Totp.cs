// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;
using System.Text;

namespace Vault.Core.Security;

/// <summary>
/// The six-digit codes of two-step sign-in (TOTP, RFC 6238). The secret is kept in the "otp" field of the entry, the
/// same field KeePassXC and Bitwarden use: an otpauth:// link (what the QR code holds) or the bare secret in Base32.
/// </summary>
public sealed class Totp
{
    /// <summary>The field that keeps the secret: KeePassXC writes it so, and Bitwarden's totp arrives there.</summary>
    public const string FieldName = "otp";

    public byte[] Secret { get; }
    public int Digits { get; }
    public int Period { get; }
    public HashAlgorithmName Algorithm { get; }
    /// <summary>From the link: the site ("Microsoft") and the account, when there.</summary>
    public string Issuer { get; }
    public string Account { get; }

    private Totp(byte[] secret, int digits, int period, HashAlgorithmName algorithm, string issuer, string account)
    {
        Secret = secret; Digits = digits; Period = period; Algorithm = algorithm; Issuer = issuer; Account = account;
    }

    /// <summary>True for the field that keeps the secret, written in any case.</summary>
    public static bool IsField(string name) => string.Equals(name, FieldName, StringComparison.OrdinalIgnoreCase);

    /// <summary>An otpauth://totp/ link or a Base32 secret (spaces and dashes allowed); null when it is neither.</summary>
    public static Totp? Parse(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text)) return null;
        if (!text.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
            return Base32(text) is { Length: >= 10 } bare ? new Totp(bare, 6, 30, HashAlgorithmName.SHA1, "", "") : null;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || !string.Equals(uri.Host, "totp", StringComparison.OrdinalIgnoreCase)) return null;
        var q = Query(uri.Query);
        if (Base32(q.GetValueOrDefault("secret")) is not { Length: >= 10 } secret) return null;
        int digits = int.TryParse(q.GetValueOrDefault("digits"), out var d) && d is >= 6 and <= 8 ? d : 6;
        int period = int.TryParse(q.GetValueOrDefault("period"), out var p) && p is >= 10 and <= 300 ? p : 30;
        var algorithm = (q.GetValueOrDefault("algorithm") ?? "SHA1").ToUpperInvariant() switch
        {
            "SHA1" => HashAlgorithmName.SHA1,
            "SHA256" => HashAlgorithmName.SHA256,
            "SHA512" => HashAlgorithmName.SHA512,
            _ => (HashAlgorithmName?)null,
        };
        if (algorithm is null) return null;
        // The label is "Issuer:account" or "account".
        var label = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
        var colon = label.IndexOf(':');
        var issuer = q.GetValueOrDefault("issuer") ?? (colon > 0 ? label[..colon] : "");
        var account = colon >= 0 ? label[(colon + 1)..].Trim() : label;
        return new Totp(secret, digits, period, algorithm.Value, issuer.Trim(), account);
    }

    /// <summary>
    /// The secret of an entry: its "otp" field, or the fields KeePass 2 writes itself ("TimeOtp-Secret-Base32" and the
    /// others, with "TimeOtp-Length", "-Period", "-Algorithm"). Null when it has neither.
    /// </summary>
    public static Totp? FromEntry(IEnumerable<(string Name, string Value)> fields)
    {
        var list = fields.ToList();
        if (list.FirstOrDefault(f => IsField(f.Name)) is { Value: { Length: > 0 } otp } && Parse(otp) is { } found) return found;
        string? Get(string name) => list.FirstOrDefault(f => f.Name == name).Value is { Length: > 0 } v ? v : null;
        byte[]? secret = null;
        try
        {
            secret = Get("TimeOtp-Secret-Base32") is { } b32 ? Base32(b32)
                : Get("TimeOtp-Secret-Hex") is { } hex ? Convert.FromHexString(new string(hex.Where(Uri.IsHexDigit).ToArray()))
                : Get("TimeOtp-Secret-Base64") is { } b64 ? Convert.FromBase64String(b64.Trim())
                : Get("TimeOtp-Secret") is { } utf8 ? Encoding.UTF8.GetBytes(utf8)
                : null;
        }
        catch (FormatException) { return null; }
        if (secret is not { Length: > 0 }) return null;
        int digits = int.TryParse(Get("TimeOtp-Length"), out var d) && d is >= 6 and <= 8 ? d : 6;
        int period = int.TryParse(Get("TimeOtp-Period"), out var p) && p is >= 10 and <= 300 ? p : 30;
        var algorithm = (Get("TimeOtp-Algorithm") ?? "HMAC-SHA-1").ToUpperInvariant() switch
        {
            "HMAC-SHA-256" => HashAlgorithmName.SHA256,
            "HMAC-SHA-512" => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA1,
        };
        return new Totp(secret, digits, period, algorithm, "", "");
    }

    /// <summary>True for the KeePass 2 fields of the secret: shown as the code, not as fields.</summary>
    public static bool IsKeePassField(string name) => name.StartsWith("TimeOtp-", StringComparison.Ordinal);

    /// <summary>
    /// What to keep in the field: a link as it is, a bare secret made into a link (KeePassXC reads only links; Bitwarden
    /// and the others read both). The site and the account name it, as the apps that read it show them.
    /// </summary>
    public static string ToStored(string text, string issuer, string account)
    {
        text = text.Trim();
        if (text.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) || Base32(text) is not { Length: >= 10 }) return text;
        var secret = new string(text.Where(c => c is not (' ' or '-' or '=')).Select(char.ToUpperInvariant).ToArray());
        string E(string v) => Uri.EscapeDataString(v.Trim());
        var label = issuer.Trim().Length > 0 ? E(issuer) + (account.Trim().Length > 0 ? ":" + E(account) : "") : E(account.Trim().Length > 0 ? account : "Passwordkept");
        return $"otpauth://totp/{label}?secret={secret}&period=30&digits=6" + (issuer.Trim().Length > 0 ? "&issuer=" + E(issuer) : "");
    }

    /// <summary>The same secret as an otpauth:// link.</summary>
    public string ToLink()
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var sb = new StringBuilder();
        int buffer = 0, bits = 0;
        foreach (var b in Secret)
        {
            buffer = (buffer << 8) | b; bits += 8;
            while (bits >= 5) { sb.Append(alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(alphabet[(buffer << (5 - bits)) & 31]);
        var algorithm = Algorithm == HashAlgorithmName.SHA256 ? "SHA256" : Algorithm == HashAlgorithmName.SHA512 ? "SHA512" : "SHA1";
        return $"otpauth://totp/Passwordkept?secret={sb}&period={Period}&digits={Digits}&algorithm={algorithm}";
    }

    /// <summary>The code valid at that moment.</summary>
    public string Code(DateTimeOffset now) => CodeAt(now.ToUnixTimeSeconds() / Period);

    /// <summary>Seconds before the code changes.</summary>
    public int SecondsLeft(DateTimeOffset now) => Period - (int)(now.ToUnixTimeSeconds() % Period);

    internal string CodeAt(long counter)
    {
        Span<byte> message = stackalloc byte[8];
        for (int i = 7; i >= 0; i--) { message[i] = (byte)counter; counter >>= 8; }
        byte[] hash = Algorithm == HashAlgorithmName.SHA256 ? HMACSHA256.HashData(Secret, message)
            : Algorithm == HashAlgorithmName.SHA512 ? HMACSHA512.HashData(Secret, message)
            : HMACSHA1.HashData(Secret, message);
        int offset = hash[^1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        int mod = 1;
        for (int i = 0; i < Digits; i++) mod *= 10;
        return (binary % mod).ToString().PadLeft(Digits, '0');
    }

    private static Dictionary<string, string> Query(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var pair in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            result.TryAdd(Uri.UnescapeDataString(pair[..eq]), Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' ')));
        }
        return result;
    }

    /// <summary>RFC 4648 Base32, without padding; null on any other character.</summary>
    internal static byte[]? Base32(string? text)
    {
        if (text is null) return null;
        var clean = new StringBuilder();
        foreach (var ch in text)
        {
            if (ch is ' ' or '-' or '=') continue;
            clean.Append(char.ToUpperInvariant(ch));
        }
        var bytes = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var ch in clean.ToString())
        {
            int v = ch is >= 'A' and <= 'Z' ? ch - 'A' : ch is >= '2' and <= '7' ? ch - '2' + 26 : -1;
            if (v < 0) return null;
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bytes.Add((byte)(buffer >> (bits - 8))); bits -= 8; }
        }
        return bytes.ToArray();
    }
}
