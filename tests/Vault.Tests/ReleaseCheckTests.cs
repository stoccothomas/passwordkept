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
        var r = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-Windows.exe");
        Assert.NotNull(r);
        Assert.Equal(new Version(0, 3, 14), r!.Version);
        Assert.Equal("v0.3.14-test", r.Tag);
        Assert.EndsWith("/v0.3.14-test/Passwordkept-Windows.exe", r.DownloadUrl);
    }

    [Fact]
    public void SameOrNewerVersionMeansNothingToDo()
    {
        Assert.Null(ReleaseCheck.Newer(Releases, "0.3.14", "Passwordkept-Windows.exe"));
        Assert.Null(ReleaseCheck.Newer(Releases, "0.3.15", "Passwordkept-Windows.exe"));
    }

    [Fact]
    public void MissingFileOrForeignLinkFallsBackToTheReleasePage()
    {
        var mac = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-macOS-Intel.zip")!;
        Assert.Equal("https://github.com/stoccothomas/passwordkept/releases/tag/v0.3.14-test", mac.DownloadUrl);
        var linux = ReleaseCheck.Newer(Releases, "0.3.13", "Passwordkept-Linux.tar.gz")!;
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
        Assert.Equal("Passwordkept-macOS-AppleSilicon.zip", ReleaseCheck.PackageFor(OSPlatform.OSX, Architecture.Arm64));
        Assert.Equal("Passwordkept-macOS-Intel.zip", ReleaseCheck.PackageFor(OSPlatform.OSX, Architecture.X64));
        Assert.Equal("Passwordkept-Windows.exe", ReleaseCheck.PackageFor(OSPlatform.Windows, Architecture.X64));
        Assert.Equal("Passwordkept-Linux.tar.gz", ReleaseCheck.PackageFor(OSPlatform.Linux, Architecture.X64));
    }
}
