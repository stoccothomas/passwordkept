// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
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
    private sealed class FakeGitHub(byte[] exe, string sums, string? signature = "") : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var url = request.RequestUri!.ToString();
            Asked.Add(url);
            HttpContent? body = url.EndsWith("SHA256SUMS.txt") ? new StringContent(sums)
                : url.EndsWith("SHA256SUMS.txt.sig") ? (signature is null ? null : new StringContent(signature.Length > 0 ? signature : Sign(sums)))
                : url.EndsWith("Passwordkept-Windows.exe") ? new ByteArrayContent(exe) : null;
            return Task.FromResult(body is null ? new HttpResponseMessage(HttpStatusCode.NotFound) : new HttpResponseMessage(HttpStatusCode.OK) { Content = body });
        }
    }

    // A key of the tests: the real one never leaves the maintainer's computer.
    private static readonly Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters TestKey = new(new Org.BouncyCastle.Security.SecureRandom());
    private static readonly string TestPublic = Convert.ToBase64String(TestKey.GeneratePublicKey().GetEncoded());

    private static string Sign(string text, Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters? key = null)
    {
        var data = Encoding.UTF8.GetBytes(text);
        var signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
        signer.Init(true, key ?? TestKey);
        signer.BlockUpdate(data, 0, data.Length);
        return Convert.ToBase64String(signer.GenerateSignature());
    }

    private static AppRelease Release => new(new Version(9, 9, 9), "v9.9.9-test", Base + "Passwordkept-Windows.exe", "https://github.com/stoccothomas/passwordkept/releases/tag/v9.9.9-test");

    private static string Folder()
    {
        var dir = Directory.CreateTempSubdirectory("pk-update-").FullName;
        File.WriteAllText(Path.Combine(dir, "Passwordkept.exe"), "old program");
        return dir;
    }

    private static string Sums(byte[] exe, string version = "9.9.9") =>
        $"{Convert.ToHexStringLower(SHA256.HashData(exe))}  Passwordkept-Windows.exe\naaaa  Passwordkept-Linux.tar.gz\n# Passwordkept {version}\n";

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
        var path = await SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh)), publicKey: TestPublic);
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
            SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(Encoding.UTF8.GetBytes("tampered"), Sums(fresh)), publicKey: TestPublic));
        Assert.Equal([exe], Directory.GetFiles(dir));
        Assert.Equal("old program", File.ReadAllText(exe));
    }

    [Fact]
    public async Task Download_OnlyFromGitHub()
    {
        var dir = Folder();
        var bad = Release with { DownloadUrl = "https://example.com/Passwordkept-Windows.exe" };
        await Assert.ThrowsAsync<IOException>(() => SelfUpdate.DownloadAsync(bad, Path.Combine(dir, "Passwordkept.exe"), "0.3.26", handler: new FakeGitHub([], ""), publicKey: TestPublic));
    }

    [Fact]
    public async Task Swap_Refused_KeepsTheOldProgram_AndTheDownloadForAnotherTry()
    {
        if (OperatingSystem.IsWindows()) return; // the refusal is made here with folder permissions (Unix)
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        var path = await SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh)), publicKey: TestPublic);
        File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try { Assert.Throws<SelfUpdate.InUseException>(() => SelfUpdate.Swap(path, exe)); }
        finally { File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
        Assert.Equal("old program", File.ReadAllText(exe));
        Assert.True(File.Exists(path));
        SelfUpdate.Swap(path, exe); // "Riprova"
        Assert.Equal("new program", File.ReadAllText(exe));
    }

    [Fact]
    public async Task A_release_not_signed_with_the_key_is_refused()
    {
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        await Assert.ThrowsAsync<SelfUpdate.UnsignedException>(() =>
            SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh), signature: null), publicKey: TestPublic));
        var other = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
        await Assert.ThrowsAsync<SelfUpdate.UnsignedException>(() =>
            SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh), Sign(Sums(fresh), other)), publicKey: TestPublic));
        // With the real key of the program, a release signed by anyone else is refused too.
        await Assert.ThrowsAsync<SelfUpdate.UnsignedException>(() =>
            SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh))));
        Assert.Equal(["Passwordkept.exe"], Directory.GetFiles(dir).Select(Path.GetFileName));
    }

    [Fact]
    public async Task Only_files_of_this_project_are_downloaded()
    {
        var dir = Folder();
        var fresh = Encoding.UTF8.GetBytes("new program");
        var elsewhere = Release with { DownloadUrl = "https://github.com/someone/else/releases/download/v9.9.9/Passwordkept-Windows.exe" };
        await Assert.ThrowsAsync<IOException>(() => SelfUpdate.DownloadAsync(elsewhere, Path.Combine(dir, "Passwordkept.exe"), "0.3.26",
            handler: new FakeGitHub(fresh, Sums(fresh)), publicKey: TestPublic));
    }

    [Fact]
    public async Task A_file_changed_after_the_check_does_not_take_the_place_of_the_program()
    {
        var dir = Folder();
        var exe = Path.Combine(dir, "Passwordkept.exe");
        var fresh = Encoding.UTF8.GetBytes("new program");
        var path = await SelfUpdate.DownloadAsync(Release, exe, "0.3.26", handler: new FakeGitHub(fresh, Sums(fresh)), publicKey: TestPublic);
        File.WriteAllText(path, "something else");
        Assert.Throws<IOException>(() => SelfUpdate.Swap(path, exe));
        Assert.Equal("old program", File.ReadAllText(exe));
    }

    [Fact]
    public async Task An_older_signed_release_is_not_taken_for_a_newer_one()
    {
        var dir = Folder();
        var fresh = Encoding.UTF8.GetBytes("old but signed program");
        // The files of release 0.3.20, signed then, put under a tag that says 9.9.9.
        await Assert.ThrowsAsync<SelfUpdate.UnsignedException>(() => SelfUpdate.DownloadAsync(Release, Path.Combine(dir, "Passwordkept.exe"), "0.3.26",
            handler: new FakeGitHub(fresh, Sums(fresh, "0.3.20")), publicKey: TestPublic));
        Assert.Equal("0.3.20", SelfUpdate.SignedVersion(Sums(fresh, "0.3.20")));
    }
}
