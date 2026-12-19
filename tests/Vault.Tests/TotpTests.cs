// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;
using Vault.Core.Security;
using Xunit;

namespace Vault.Tests;

/// <summary>The six-digit codes, checked against the test values of RFC 6238 (appendix B).</summary>
public sealed class TotpTests
{
    private static string B32(string ascii)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var sb = new StringBuilder();
        int buffer = 0, bits = 0;
        foreach (var b in Encoding.ASCII.GetBytes(ascii))
        {
            buffer = (buffer << 8) | b; bits += 8;
            while (bits >= 5) { sb.Append(alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    private const string Seed1 = "12345678901234567890";
    private const string Seed256 = "12345678901234567890123456789012";
    private const string Seed512 = "1234567890123456789012345678901234567890123456789012345678901234";

    [Theory]
    [InlineData(59L, "SHA1", Seed1, "94287082")]
    [InlineData(1111111109L, "SHA1", Seed1, "07081804")]
    [InlineData(1234567890L, "SHA1", Seed1, "89005924")]
    [InlineData(2000000000L, "SHA1", Seed1, "69279037")]
    [InlineData(59L, "SHA256", Seed256, "46119246")]
    [InlineData(1111111109L, "SHA256", Seed256, "68084774")]
    [InlineData(59L, "SHA512", Seed512, "90693936")]
    [InlineData(1111111109L, "SHA512", Seed512, "25091201")]
    public void Codes_match_the_rfc(long time, string algorithm, string seed, string expected)
    {
        var totp = Totp.Parse($"otpauth://totp/Test:mario?secret={B32(seed)}&digits=8&algorithm={algorithm}")!;
        Assert.Equal(expected, totp.Code(DateTimeOffset.FromUnixTimeSeconds(time)));
    }

    [Fact]
    public void A_bare_secret_gives_six_digits_every_thirty_seconds()
    {
        var spaced = string.Join(' ', B32(Seed1).Chunk(4).Select(c => new string(c))).ToLowerInvariant();
        var totp = Totp.Parse(spaced)!;
        Assert.Equal(6, totp.Digits);
        Assert.Equal(30, totp.Period);
        Assert.Equal("287082", totp.Code(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(1, totp.SecondsLeft(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal(30, totp.SecondsLeft(DateTimeOffset.FromUnixTimeSeconds(60)));
    }

    [Fact]
    public void The_link_says_site_and_account()
    {
        var totp = Totp.Parse($"otpauth://totp/Microsoft%3Amario%40example.com?secret={B32(Seed1)}&issuer=Microsoft")!;
        Assert.Equal("Microsoft", totp.Issuer);
        Assert.Equal("mario@example.com", totp.Account);
    }

    [Fact]
    public void A_bare_secret_is_kept_as_a_link_others_read()
    {
        var stored = Totp.ToStored("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", "Banca Esempio", "anna@esempio.it");
        Assert.Equal("otpauth://totp/Banca%20Esempio:anna%40esempio.it?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Banca%20Esempio", stored);
        Assert.Equal("Banca Esempio", Totp.Parse(stored)!.Issuer);
        var link = "otpauth://totp/X:y?secret=GEZDGNBVGY3TQOJQ&digits=8";
        Assert.Equal(link, Totp.ToStored(link, "A", "b"));
    }

    [Fact]
    public void KeePass_2_fields_give_the_same_codes()
    {
        var hex = Convert.ToHexString(Encoding.ASCII.GetBytes(Seed256));
        var totp = Totp.FromEntry([("TimeOtp-Secret-Hex", hex), ("TimeOtp-Length", "8"), ("TimeOtp-Algorithm", "HMAC-SHA-256")])!;
        Assert.Equal("46119246", totp.Code(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal("94287082", Totp.FromEntry([("TimeOtp-Secret", Seed1), ("TimeOtp-Length", "8")])!.Code(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal("287082", Totp.FromEntry([("TimeOtp-Secret-Base32", B32(Seed1))])!.Code(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Equal("46119246", Totp.Parse(totp.ToLink())!.Code(DateTimeOffset.FromUnixTimeSeconds(59)));
        Assert.Null(Totp.FromEntry([("Note", "x")]));
    }

    [Theory]
    [InlineData("")]
    [InlineData("password123")]
    [InlineData("ABC")]
    [InlineData("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1")]
    [InlineData("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5")]
    [InlineData("otpauth://totp/x")]
    public void Anything_else_is_not_a_secret(string text) => Assert.Null(Totp.Parse(text));
}
