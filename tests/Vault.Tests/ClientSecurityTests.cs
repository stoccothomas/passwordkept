// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using Vault.Core.Browser;
using Vault.Core.Import;
using Vault.Core.IO;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Vault.Core.Security;

namespace Vault.Tests;

/// <summary>Files that grow without end, the downloaded list of public names, the clipboard and the program's own files.</summary>
public sealed class ClientSecurityTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }
    private string F(string name) => Path.Combine(_dir, name);

    // ------------------------------------------------------------ sizes once uncompressed

    [Fact]
    public void A_1Password_export_larger_than_allowed_once_uncompressed_is_refused()
    {
        var path = F("grande.1pux");
        using (var zip = ZipFile.Open(path, ZipArchiveMode.Create))
        using (var w = new StreamWriter(zip.CreateEntry("export.data").Open()))
            w.Write("{\"accounts\":[]" + new string(' ', 3 << 20) + "}");
        Assert.True(new FileInfo(path).Length < 100_000);
        var e = Assert.Throws<InvalidDataException>(() => OnePasswordPux.Read(path, "g", "a", maxBytes: 1 << 20));
        Assert.True(LimitedReadStream.IsTooLarge(e));
        Assert.Contains("1 MB", e.Message);
        Assert.Empty(OnePasswordPux.Read(path, "g", "a"));
    }

    [Fact]
    public void A_1Password_vault_larger_than_allowed_is_refused()
    {
        var folder = Directory.CreateDirectory(F("vault/default")).FullName;
        File.WriteAllText(Path.Combine(folder, "profile.js"), "var profile={\"salt\":\"AAAA\",\"iterations\":1};");
        File.WriteAllText(Path.Combine(folder, "band_0.js"), "ld({" + new string(' ', 2 << 20) + "});");
        var e = Assert.Throws<InvalidDataException>(() => OnePasswordOpVault.Read(F("vault"), "pw", "g", maxBytes: 1 << 20));
        Assert.True(LimitedReadStream.IsTooLarge(e));
    }

    private static byte[] Archive(int attachmentBytes)
    {
        var v = VaultDatabase.Create("Prova", new CompositeKey("pw"), Kdf.NewArgon2id(iterations: 1, memory: 1 << 20));
        var e = v.Root.AddEntry("Con allegato", "io", "pw");
        e.Edit(x => x.AddAttachment("zeri.bin", new byte[attachmentBytes]));
        using var m = new MemoryStream();
        v.Save(m);
        return m.ToArray();
    }

    [Fact]
    public void An_archive_larger_than_allowed_once_uncompressed_is_refused()
    {
        var bytes = Archive(3 << 20);
        Assert.True(bytes.Length < 200_000); // zeros compress to almost nothing
        var e = Assert.Throws<InvalidDataException>(() => KdbxFile.Read(new MemoryStream(bytes), new CompositeKey("pw"), maxContentBytes: 1 << 20));
        Assert.True(LimitedReadStream.IsTooLarge(e));
        Assert.Single(KdbxFile.Read(new MemoryStream(bytes), new CompositeKey("pw")).Binaries);
    }

    [Fact]
    public void A_block_size_the_file_does_not_have_is_refused_before_memory_is_taken()
    {
        var bytes = Archive(10);
        // Past the header (fields until the one with id 0), its hash and its HMAC: the first block's MAC, then its size.
        var pos = 12;
        while (true)
        {
            var id = bytes[pos];
            var size = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(pos + 1));
            pos += 5 + size;
            if (id == 0) break;
        }
        pos += 32 + 32 + 32;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(pos), 0x7FFFFFF0);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var e = Assert.Throws<InvalidDataException>(() => KdbxFile.Read(new MemoryStream(bytes), new CompositeKey("pw")));
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 256L << 20, "no room set aside for the size claimed");
        Assert.Contains("too large", e.Message);
    }

    [Fact]
    public void The_limited_stream_counts_what_is_really_read()
    {
        using var s = new LimitedReadStream(new MemoryStream(new byte[100]), 60, "Prova");
        var buffer = new byte[50];
        Assert.Equal(50, s.Read(buffer));
        Assert.True(LimitedReadStream.IsTooLarge(Assert.Throws<InvalidDataException>(() => s.Read(buffer))));
    }

    // ------------------------------------------------------------ the downloaded list of public names

    private static string ListText()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
        {
            var f = Path.Combine(d.FullName, "src", "Vault.Core", "Browser", "public_suffix_list.dat");
            if (File.Exists(f)) return File.ReadAllText(f);
        }
        throw new FileNotFoundException("public_suffix_list.dat");
    }

    private static string WithVersion(string text, string version) =>
        System.Text.RegularExpressions.Regex.Replace(text, @"// VERSION: \S+", "// VERSION: " + version);

    [Fact]
    public void A_downloaded_list_needs_a_real_version_not_from_the_future_and_nearly_all_the_rules()
    {
        var now = new DateTime(2026, 12, 12, 10, 0, 0, DateTimeKind.Utc);
        var text = ListText();
        Assert.True(PublicSuffix.IsAcceptable(WithVersion(text, "2026-12-12_08-00-00_UTC"), now));
        Assert.True(PublicSuffix.IsAcceptable(WithVersion(text, "2026-12-13_08-00-00_UTC"), now)); // clocks a little off
        Assert.False(PublicSuffix.IsAcceptable(WithVersion(text, "2026-12-14_08-00-00_UTC"), now));
        Assert.False(PublicSuffix.IsAcceptable(WithVersion(text, "9999-12-31_23-59-59_UTC"), now));
        Assert.False(PublicSuffix.IsAcceptable(WithVersion(text, "zzzz"), now));
        Assert.False(PublicSuffix.IsAcceptable(WithVersion(text, "2026-12-12"), now));
        Assert.False(PublicSuffix.IsAcceptable(text.Replace("// VERSION:", "// VERSIONE:"), now));

        // Rules taken away: a list made to drop some names (here one in twenty) is refused.
        var lines = text.Split('\n');
        var rule = 0;
        var fewer = string.Join('\n', lines.Where(l => l.Length == 0 || l.StartsWith("//", StringComparison.Ordinal) || l is "com" or "co.uk" or "github.io" || rule++ % 20 != 0));
        Assert.False(PublicSuffix.IsAcceptable(WithVersion(fewer, "2026-12-12_08-00-00_UTC"), now));
    }

    [Fact]
    public async Task A_list_from_the_future_is_neither_saved_nor_used()
    {
        var dir = Directory.CreateDirectory(F("psl")).FullName;
        var version = PublicSuffix.Version;
        Assert.False(await PublicSuffix.UpdateAsync(dir, new Answer(WithVersion(ListText(), "2999-01-01_00-00-00_UTC"))));
        Assert.False(File.Exists(Path.Combine(dir, "public_suffix_list.dat")));
        File.WriteAllText(Path.Combine(dir, "public_suffix_list.dat"), WithVersion(ListText(), "2999-01-01_00-00-00_UTC"));
        PublicSuffix.LoadSaved(dir);
        Assert.Equal(version, PublicSuffix.Version);
    }

    private sealed class Answer(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(body) });
    }

    // ------------------------------------------------------------ clipboard

    [Fact]
    public void A_copied_secret_is_marked_to_stay_out_of_history_and_cloud()
    {
        var win = ClipboardPrivacy.Marks(ClipboardPrivacy.Platform.Windows).ToDictionary(m => m.Format, m => m.Data);
        Assert.True(win.ContainsKey("ExcludeClipboardContentFromMonitorProcessing"));
        Assert.Equal(new byte[4], win["CanIncludeInClipboardHistory"]);
        Assert.Equal(new byte[4], win["CanUploadToCloudClipboard"]);
        Assert.Contains(ClipboardPrivacy.Marks(ClipboardPrivacy.Platform.MacOS), m => m.Format == "org.nspasteboard.ConcealedType");
        Assert.Contains(ClipboardPrivacy.Marks(ClipboardPrivacy.Platform.Linux), m => m.Format == "x-kde-passwordManagerHint" && Encoding.ASCII.GetString(m.Data) == "secret");
    }

    [Fact]
    public async Task At_the_end_the_clipboard_is_waited_for_one_second_at_most()
    {
        var watch = Stopwatch.StartNew();
        Assert.False(await ClipboardPrivacy.WaitAtMostAsync(new TaskCompletionSource().Task, TimeSpan.FromSeconds(1)));
        Assert.InRange(watch.ElapsedMilliseconds, 900, 5000);
        Assert.True(await ClipboardPrivacy.WaitAtMostAsync(Task.CompletedTask, TimeSpan.FromSeconds(1)));
    }

    // ------------------------------------------------------------ the program's own files

    [Fact]
    public void The_programs_files_are_readable_by_the_user_only()
    {
        if (OperatingSystem.IsWindows()) return;
        var path = F("settings.json");
        File.WriteAllText(path, "{}");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        File.WriteAllText(path + ".tmp", "rimasto");
        File.SetUnixFileMode(path + ".tmp", UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);
        PrivateFile.WriteAllText(path, "{\"Language\":\"it\"}");
        Assert.Equal("{\"Language\":\"it\"}", File.ReadAllText(path));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
        Assert.False(File.Exists(path + ".tmp"));
    }
}
