using System.Runtime.InteropServices;
using Vault.Core.Updates;

namespace Vault.Tests;

public class ReleaseCheckTests
{
    private const string Releases = """
    [
      {"tag_name":"v0.4.0-test","draft":true,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v0.4.0-test","assets":[]},
      {"tag_name":"v0.3.14-test","draft":false,"prerelease":true,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v0.3.14-test",
       "assets":[
         {"name":"Passwordkept-Windows.exe","browser_download_url":"https://github.com/stoccothomas/passwordkept/releases/download/v0.3.14-test/Passwordkept-Windows.exe"},
         {"name":"Passwordkept-macOS-AppleSilicon.zip","browser_download_url":"https://github.com/stoccothomas/passwordkept/releases/download/v0.3.14-test/Passwordkept-macOS-AppleSilicon.zip"},
         {"name":"Passwordkept-Linux.tar.gz","browser_download_url":"https://evil.example/Passwordkept-Linux.tar.gz"}
       ]},
      {"tag_name":"v0.3.13-test","draft":false,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v0.3.13-test","assets":[]},
      {"tag_name":"nightly","draft":false}
    ]
    """;

    [Fact]
    public void NewerReleasePicksTheFileForThisSystemAndSkipsDrafts()
    {
        var r = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-Windows.exe", includeTests: true);
        Assert.NotNull(r);
        Assert.Equal(new Version(0, 3, 14), r!.Version);
        Assert.Equal("v0.3.14-test", r.Tag);
        Assert.EndsWith("/v0.3.14-test/Passwordkept-Windows.exe", r.DownloadUrl);
    }

    [Fact]
    public void SameOrNewerVersionMeansNothingToDo()
    {
        Assert.Null(ReleaseCheck.Newer(Releases, "0.3.14", "Passwordkept-Windows.exe", includeTests: true));
        Assert.Null(ReleaseCheck.Newer(Releases, "0.3.15", "Passwordkept-Windows.exe", includeTests: true));
    }

    [Fact]
    public void MissingFileOrForeignLinkFallsBackToTheReleasePage()
    {
        var mac = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-macOS-Intel.zip", includeTests: true)!;
        Assert.Equal("https://github.com/stoccothomas/passwordkept/releases/tag/v0.3.14-test", mac.DownloadUrl);
        var linux = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-Linux.tar.gz", includeTests: true)!;
        Assert.StartsWith("https://github.com/", linux.DownloadUrl);
    }

    [Fact]
    public void BrokenAnswersAreIgnored()
    {
        Assert.Null(ReleaseCheck.Newer("not json", "0.3.13", "x"));
        Assert.Null(ReleaseCheck.Newer("{\"message\":\"API rate limit exceeded\"}", "0.3.13", "x"));
        Assert.Null(ReleaseCheck.Newer("[]", "0.3.13", "x"));
    }

    [Fact]
    public void TagsAndPackages()
    {
        Assert.Equal(new Version(0, 3, 14), ReleaseCheck.Parse("v0.3.14-test"));
        Assert.Equal(new Version(1, 0, 0), ReleaseCheck.Parse("V1.0"));
        Assert.Null(ReleaseCheck.Parse("nightly"));
        Assert.Equal(new Version(1, 2, 1), ReleaseCheck.Parse("test-1.2.1"));
        Assert.Equal("Passwordkept-macOS-AppleSilicon.zip", ReleaseCheck.PackageFor(OSPlatform.OSX, Architecture.Arm64));
        Assert.Equal("Passwordkept-macOS-Intel.zip", ReleaseCheck.PackageFor(OSPlatform.OSX, Architecture.X64));
        Assert.Equal("Passwordkept-Windows.exe", ReleaseCheck.PackageFor(OSPlatform.Windows, Architecture.X64));
        Assert.Equal("Passwordkept-Linux.tar.gz", ReleaseCheck.PackageFor(OSPlatform.Linux, Architecture.X64));
    }

    private const string Mixed = """
    [
      {"tag_name":"test-1.2.2","draft":false,"prerelease":true,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/test-1.2.2","assets":[]},
      {"tag_name":"test-1.2.1","draft":false,"prerelease":false,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/test-1.2.1","assets":[]},
      {"tag_name":"v1.1.4-test","draft":false,"prerelease":false,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v1.1.4-test","assets":[]},
      {"tag_name":"v1.2.0","draft":false,"prerelease":false,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v1.2.0","assets":[]},
      {"tag_name":"v1.0.0","draft":false,"prerelease":false,"html_url":"https://github.com/stoccothomas/passwordkept/releases/tag/v1.0.0","assets":[]}
    ]
    """;

    [Fact]
    public void TestVersionsOnlyForWhoAsksForThem()
    {
        // Setting off (the default): only the released versions, whatever the test builds are called or marked.
        Assert.Equal("v1.2.0", ReleaseCheck.Newer(Mixed, "1.0.0", "Passwordkept-Windows.exe")!.Tag);
        Assert.Null(ReleaseCheck.Newer(Mixed, "1.2.0", "Passwordkept-Windows.exe"));
        // Setting on: the newest of all.
        Assert.Equal("test-1.2.2", ReleaseCheck.Newer(Mixed, "1.0.0", "Passwordkept-Windows.exe", includeTests: true)!.Tag);
        Assert.Equal("test-1.2.2", ReleaseCheck.Newer(Mixed, "1.2.0", "Passwordkept-Windows.exe", includeTests: true)!.Tag);
        Assert.True(ReleaseCheck.IsTestTag("test-1.2.1"));
        Assert.True(ReleaseCheck.IsTestTag("v1.1.4-test"));
        Assert.False(ReleaseCheck.IsTestTag("v1.2.0"));
    }
}
