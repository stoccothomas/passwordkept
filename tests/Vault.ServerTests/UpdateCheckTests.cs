using Vault.Server.Services;

namespace Vault.ServerTests;

public class UpdateCheckTests
{
    private static UpdateCheck With(string json, bool on = true) => new(new ServerSettings { UpdateCheck = on }) { Source = () => Task.FromResult(json) };

    [Fact]
    public async Task A_newer_release_is_noticed_an_older_or_same_one_is_not()
    {
        var mine = UpdateCheck.Parse(UpdateCheck.Current)!;
        var newer = $"v{mine.Major}.{mine.Minor}.{mine.Build + 1}-test";
        var same = $"v{mine.Major}.{mine.Minor}.{mine.Build}-test";
        Assert.Equal(newer, await With($"[{{\"tag_name\":\"{same}\"}},{{\"tag_name\":\"{newer}\"}},{{\"tag_name\":\"v0.1.0\"}}]").NewerAsync());
        Assert.Null(await With($"[{{\"tag_name\":\"{same}\"}},{{\"tag_name\":\"v0.1.0\"}}]").NewerAsync());
        Assert.Null(await With($"[{{\"tag_name\":\"{newer}\",\"draft\":true}}]").NewerAsync());
        // A test version is not offered to a server: only released versions.
        Assert.Null(await With($"[{{\"tag_name\":\"{newer}\",\"prerelease\":true}}]").NewerAsync());
        Assert.Null(await With($"[{{\"tag_name\":\"test-{mine.Major}.{mine.Minor}.{mine.Build + 1}\",\"prerelease\":true}}]").NewerAsync());
        Assert.Null(await With($"[{{\"tag_name\":\"{newer}\"}}]", on: false).NewerAsync());
        Assert.Null(await With("<html>non è json</html>").NewerAsync());
    }

    [Fact]
    public void Tags_are_read_as_versions()
    {
        Assert.Equal(new Version(0, 3, 2), UpdateCheck.Parse("v0.3.2-test"));
        Assert.Equal(new Version(1, 0, 0), UpdateCheck.Parse("1.0"));
        Assert.Null(UpdateCheck.Parse("nightly"));
    }
}
