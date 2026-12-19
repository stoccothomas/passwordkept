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
