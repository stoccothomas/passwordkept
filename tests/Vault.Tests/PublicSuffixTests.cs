// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;
using Vault.Core.Browser;
using Xunit;

namespace Vault.Tests;

public class PublicSuffixTests
{
    [Theory]
    [InlineData("us04web.zoom.us", "zoom.us")]
    [InlineData("zoom.us", "zoom.us")]
    [InlineData("login.banca.it", "banca.it")]
    [InlineData("bbc.co.uk", "bbc.co.uk")]
    [InlineData("www.comune.roma.it", "comune.roma.it")]
    [InlineData("anna.github.io", "anna.github.io")]
    [InlineData("azienda.sharepoint.com", "azienda.sharepoint.com")]
    [InlineData("azienda-my.sharepoint.com", "azienda-my.sharepoint.com")]
    [InlineData("acme.atlassian.net", "acme.atlassian.net")]
    [InlineData("10.0.0.10", "10.0.0.10")]
    [InlineData("nas", "nas")]
    public void The_site_of_a_host(string host, string site) => Assert.Equal(site, PublicSuffix.SiteOf(host));

    [Fact]
    public void The_list_inside_the_program_has_a_version() => Assert.Matches(@"^\d{4}-\d{2}-\d{2}", PublicSuffix.Version);

    [Fact]
    public async Task A_page_that_is_not_the_list_is_not_saved()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            Assert.False(await PublicSuffix.UpdateAsync(dir, new Answer("<html>Wi-Fi dell'albergo</html>")));
            Assert.False(File.Exists(Path.Combine(dir, "public_suffix_list.dat")));
            Assert.False(await PublicSuffix.UpdateAsync(dir, new Answer(null)));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task The_list_is_saved_and_asked_again_only_after_a_week()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var text = await File.ReadAllTextAsync(Source());
            var answer = new Answer(text);
            await PublicSuffix.UpdateAsync(dir, answer); // same version as inside: saved, nothing changes
            Assert.Equal(1, answer.Calls);
            Assert.True(File.Exists(Path.Combine(dir, "public_suffix_list.dat")));
            await PublicSuffix.UpdateAsync(dir, answer);
            Assert.Equal(1, answer.Calls);
        }
        finally { Directory.Delete(dir, true); }
    }

    private static string Source()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            var f = Path.Combine(d.FullName, "src", "Vault.Core", "Browser", "public_suffix_list.dat");
            if (File.Exists(f)) return f;
        }
        throw new FileNotFoundException("public_suffix_list.dat");
    }

    private sealed class Answer(string? body) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            Assert.Equal(PublicSuffix.Url, request.RequestUri!.ToString());
            return Task.FromResult(body is null ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    [Fact]
    public async Task A_list_with_a_new_exception_is_refused()
    {
        var text = await File.ReadAllTextAsync(Source());
        var version = System.Text.RegularExpressions.Regex.Match(text, @"// VERSION: (\S+)").Groups[1].Value;
        var later = DateTime.ParseExact(version, "yyyy-MM-dd_HH-mm-ss_'UTC'", System.Globalization.CultureInfo.InvariantCulture).AddHours(1);
        var newer = text.Replace(version, later.ToString("yyyy-MM-dd_HH-mm-ss_'UTC'"));
        Assert.True(PublicSuffix.IsAcceptable(newer, later.AddHours(1)));
        // "!github.io" would make every github.io page the same site.
        Assert.False(PublicSuffix.IsAcceptable(newer + "\n!github.io\n", later.AddHours(1)));
    }
}
