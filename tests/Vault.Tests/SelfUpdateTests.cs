// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net;
using System.Security.Cryptography;
using System.Text;
using Vault.Core.Updates;
using Xunit;

namespace Vault.Tests;

public class SelfUpdateTests
{
    private const string Base = "https://github.com/stoccothomas/passwordkept/releases/download/v9.9.9-test/";

    /// <summary>GitHub as seen by the program: the sums and the file of the release.</summary>
    private sealed class FakeGitHub(byte[] exe, string sums) : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var url = request.RequestUri!.ToString();
            Asked.Add(url);
            HttpContent? body = url.EndsWith("SHA256SUMS.txt") ? new StringContent(sums)
                : url.EndsWith("Passwordkept-Windows.exe") ? new ByteArrayContent(exe) : null;
            return Task.FromResult(body is null ? new HttpResponseMessage(HttpStatusCode.NotFound) : new HttpResponseMessage(HttpStatusCode.OK) { Content = body });
        }
    }

    private static AppRelease Release => new(new Version(9, 9, 9), "v9.9.9-test", Base + "Passwordkept-Windows.exe", "https://github.com/stoccothomas/passwordkept/releases/tag/v9.9.9-test");

    private static string Folder()
    {
        var dir = Directory.CreateTempSubdirectory("pk-update-").FullName;
        File.WriteAllText(Path.Combine(dir, "Passwordkept.exe"), "old program");
        return dir;
    }

    private static string Sums(byte[] exe) =>
        $"{Convert.ToHexStringLower(SHA256.HashData(exe))}  Passwordkept-Windows.exe\naaaa  Passwordkept-Linux.tar.gz\n";

    [Fact]
    public void ExpectedHash_FindsTheLineOfThePackage()
    {
        var h = new string('a', 64);
        Assert.Equal(h, SelfUpdate.ExpectedHash($"{new string('b', 64)}  Passwordkept-Linux.tar.gz\n{h.ToUpperInvariant()} *Passwordkept-Windows.exe\r\n", "Passwordkept-Windows.exe"));
        Assert.Null(SelfUpdate.ExpectedHash("short  Passwordkept-Windows.exe", "Passwordkept-Windows.exe"));
    }

    [Fact]
    public async Task DownloadAndSwap_PutsTheNewProgramInPlace_AndTheOldOneAsideUntilCleanUp()
    {
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        var path = await SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh)));
        Assert.Equal(dir, Path.GetDirectoryName(path)); // next to the program, same disk
        SelfUpdate.Swap(path, exe);
        Assert.Equal("new program", File.ReadAllText(exe));
        var old = Assert.Single(Directory.GetFiles(dir, "Passwordkept" + SelfUpdate.OldMark + "*.exe"));
        Assert.Equal("old program", File.ReadAllText(old));
        Assert.False(File.Exists(path));
        SelfUpdate.CleanUp(exe);
        Assert.Equal([exe], Directory.GetFiles(dir));
    }

    [Fact]
    public async Task Download_RefusesAFileThatDoesNotMatchTheSums_AndLeavesNothing()
    {
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        await Assert.ThrowsAsync<IOException>(() =>
            SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(Encoding.UTF8.GetBytes("tampered"), Sums(fresh))));
        Assert.Equal([exe], Directory.GetFiles(dir));
        Assert.Equal("old program", File.ReadAllText(exe));
    }

    [Fact]
    public async Task Download_OnlyFromGitHub()
    {
        var dir = Folder();
        var bad = Release with { DownloadUrl = "https://example.com/Passwordkept-Windows.exe" };
        await Assert.ThrowsAsync<IOException>(() => SelfUpdate.DownloadAsync(bad, Path.Combine(dir, "Passwordkept.exe"), "0.3.26", handler: new FakeGitHub([], "")));
    }

    [Fact]
    public async Task Swap_Refused_KeepsTheOldProgram_AndTheDownloadForAnotherTry()
    {
        if (OperatingSystem.IsWindows()) return; // the refusal is made here with folder permissions (Unix)
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        var path = await SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh)));
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try { Assert.Throws<SelfUpdate.InUseException>(() => SelfUpdate.Swap(path, exe)); }
        finally { File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
        Assert.Equal("old program", File.ReadAllText(exe));
        Assert.True(File.Exists(path));
        SelfUpdate.Swap(path, exe); // "Riprova"
        Assert.Equal("new program", File.ReadAllText(exe));
    }
}
