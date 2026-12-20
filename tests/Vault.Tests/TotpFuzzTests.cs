// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text;
using Vault.Core.Security;
using Xunit;

namespace Vault.Tests;

/// <summary>
/// Thousands of random texts and links in the OTP field: never an exception, a code always as long as the link says,
/// and what is kept in the field reads back to the same codes.
/// </summary>
public sealed class TotpFuzzTests
{
    private const string Base32Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abcdefghijklmnopqrstuvwxyz";
    private const string Noise = " -=%+&?:/#@!\"'\\<>;,.~`^|{}[]()*\t\n\r\0éß☃😀\u200b\uFFFF";

    private static string Pick(Random rng, string chars, int max)
    {
        var sb = new StringBuilder();
        var n = rng.Next(max + 1);
        for (var i = 0; i < n; i++) sb.Append(chars[rng.Next(chars.Length)]);
        return sb.ToString();
    }

    private static string Part(Random rng) => rng.Next(4) switch
    {
        0 => Pick(rng, Base32Chars, 40),
        1 => Pick(rng, Noise, 10),
        2 => Pick(rng, Base32Chars + Noise, 30),
        _ => rng.Next(-5, 100_000).ToString(),
    };

    private static string RandomText(Random rng)
    {
        switch (rng.Next(6))
        {
            case 0: return Pick(rng, Base32Chars, 80);
            case 1: return Pick(rng, Base32Chars + " -=", 80);
            case 2: return Pick(rng, Base32Chars + Noise, 80);
            default:
            {
                // A link with random pieces, some left out, some repeated or out of range.
                var sb = new StringBuilder(rng.Next(3) == 0 ? "OTPAUTH://TOTP/" : "otpauth://totp/");
                sb.Append(Part(rng));
                if (rng.Next(4) > 0) sb.Append(':').Append(Part(rng));
                var names = new[] { "secret", "digits", "period", "algorithm", "issuer", "encoder", "SECRET", "x" };
                var sep = '?';
                for (var i = rng.Next(7); i > 0; i--)
                {
                    var name = names[rng.Next(names.Length)];
                    var value = name.Equals("secret", StringComparison.OrdinalIgnoreCase) && rng.Next(3) > 0 ? Pick(rng, Base32Chars, 40)
                        : name == "algorithm" ? new[] { "SHA1", "sha256", "SHA512", "MD5", "" }[rng.Next(5)]
                        : Part(rng);
                    sb.Append(sep).Append(name);
                    if (rng.Next(6) > 0) sb.Append('=').Append(rng.Next(2) == 0 ? value : Uri.EscapeDataString(value));
                    sep = '&';
                }
                return sb.ToString();
            }
        }
    }

    private static readonly DateTimeOffset[] Moments =
    [
        DateTimeOffset.FromUnixTimeSeconds(0), DateTimeOffset.FromUnixTimeSeconds(59), DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
        DateTimeOffset.FromUnixTimeSeconds(4_102_444_800), DateTimeOffset.FromUnixTimeSeconds(253_000_000_000),
    ];

    private static void AssertCodes(Totp totp)
    {
        Assert.InRange(totp.Digits, 1, 10);
        Assert.InRange(totp.Period, 1, 86400);
        foreach (var now in Moments)
        {
            var code = totp.Code(now);
            Assert.Equal(totp.Digits, code.Length);
            Assert.All(code, c => Assert.True(char.IsAsciiDigit(c)));
            Assert.Equal(totp.Digits, totp.CodeToCopy(now).Length);
            Assert.InRange(totp.SecondsLeft(now), 1, totp.Period);
        }
    }

    [Fact]
    public void Random_texts_never_throw_and_give_full_length_codes()
    {
        var rng = new Random(6238);
        var parsed = 0;
        for (var i = 0; i < 20_000; i++)
        {
            var text = RandomText(rng);
            var totp = Totp.Parse(text);
            if (totp is null) continue;
            parsed++;
            AssertCodes(totp);
        }
        // The generator must reach the code paths, not only the refusals.
        Assert.True(parsed > 2_000, $"only {parsed} parsed");
    }

    [Fact]
    public void What_is_kept_reads_back_to_the_same_codes()
    {
        var rng = new Random(4648);
        for (var i = 0; i < 20_000; i++)
        {
            var text = RandomText(rng);
            var issuer = rng.Next(3) == 0 ? "" : Part(rng);
            var account = rng.Next(3) == 0 ? "" : Part(rng);
            var stored = Totp.ToStored(text, issuer, account);
            if (Totp.Parse(text) is not { } before) continue;
            var after = Totp.Parse(stored);
            Assert.True(after is not null, $"'{text}' kept as '{stored}' no longer reads");
            Assert.Equal(before.Digits, after.Digits);
            Assert.Equal(before.Period, after.Period);
            foreach (var now in Moments) Assert.Equal(before.Code(now), after.Code(now));
        }
    }

    /// <summary>A bare secret kept with a site and an account: the link names them exactly as they were given.</summary>
    [Theory]
    [InlineData("C++ Builder", "mario+test@example.com")]
    [InlineData("A & B", "x=y?z")]
    [InlineData("100% Site", "a%20b")]
    [InlineData("Società", "ü☃")]
    public void Site_and_account_survive_the_link(string issuer, string account)
    {
        var stored = Totp.ToStored("JBSWY3DPEHPK3PXP", issuer, account);
        var totp = Totp.Parse(stored)!;
        Assert.Equal(issuer, totp.Issuer);
        Assert.Equal(account, totp.Account);
    }

    [Fact]
    public void A_very_long_secret_still_reads_back()
    {
        var secret = new string('A', 100_000);
        var stored = Totp.ToStored(secret, "Site", "me");
        Assert.NotNull(Totp.Parse(secret));
        Assert.NotNull(Totp.Parse(stored));
    }
}
