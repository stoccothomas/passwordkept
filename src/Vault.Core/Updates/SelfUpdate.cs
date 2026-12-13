// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Net.Http.Headers;
using System.Security.Cryptography;

namespace Vault.Core.Updates;

/// <summary>
/// The Windows program updates itself where it is, also in a shared folder used by several computers.
/// A running .exe cannot be overwritten or deleted, but it can be renamed: the new file is downloaded next to it,
/// checked against SHA256SUMS.txt of the same release, the running one is renamed aside and the new one takes its name.
/// SHA256SUMS.txt must carry the Ed25519 signature of the maintainer (SHA256SUMS.txt.sig, made by
/// packaging/sign-release.cs with a key kept outside the repository): a release put on GitHub by anyone else is refused.
/// Whoever is still using the old one (another computer, the browser's helper) goes on with it until they reopen;
/// the old files are deleted at a later start, when nobody uses them any more.
/// </summary>
public static class SelfUpdate
{
    /// <summary>The public key that signs the releases (Ed25519, base64). Its private half never enters the repository.</summary>
    public const string ReleaseKey = "rOJGoykrvQHoOu8xkzXPWqCjjEGzt4qfvguiwrWpxSM=";

    /// <summary>Only the files of this project's releases are downloaded.</summary>
    public const string DownloadPrefix = "https://github.com/stoccothomas/passwordkept/releases/download/";

    /// <summary>True when <paramref name="signature"/> (base64) is the Ed25519 signature of <paramref name="data"/> by <paramref name="publicKey"/>.</summary>
    public static bool SignatureValid(byte[] data, string signature, string publicKey = ReleaseKey)
    {
        try
        {
            var verifier = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
            verifier.Init(false, new Org.BouncyCastle.Crypto.Parameters.Ed25519PublicKeyParameters(Convert.FromBase64String(publicKey)));
            verifier.BlockUpdate(data, 0, data.Length);
            return verifier.VerifySignature(Convert.FromBase64String(signature.Trim()));
        }
        catch (Exception e) when (e is FormatException or ArgumentException) { return false; }
    }

    /// <summary>The hash each downloaded file had when checked: compared again just before it takes the program's place.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> Checked = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>"Passwordkept.old-1a2b3c4d.exe": the file set aside, hidden.</summary>
    public const string OldMark = ".old-";

    /// <summary>Only the Windows .exe replaces itself; the macOS and Linux packages are opened in the browser as before.</summary>
    public static bool Supported => OperatingSystem.IsWindows() && Environment.ProcessPath is { } p
        && p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

    /// <summary>The version a signed SHA256SUMS.txt is for ("# Passwordkept 0.3.35" line), or null.</summary>
    public static string? SignedVersion(string sums) =>
        sums.Split('\n').Select(l => l.Trim()).Where(l => l.StartsWith("# Passwordkept ", StringComparison.Ordinal))
            .Select(l => l["# Passwordkept ".Length..].Trim()).FirstOrDefault();

    /// <summary>The hash of <paramref name="package"/> in a SHA256SUMS.txt ("hash  name" lines), or null.</summary>
    public static string? ExpectedHash(string sums, string package) =>
        sums.Split('\n')
            .Select(l => l.Trim().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Where(p => p.Length == 2 && p[1].TrimStart('*') == package && p[0].Length == 64)
            .Select(p => p[0].ToLowerInvariant())
            .FirstOrDefault();

    /// <summary>The program cannot be renamed: some process keeps it open in a way that forbids it. Closing them and retrying helps.</summary>
    public sealed class InUseException(Exception inner) : IOException(inner.Message, inner);

    /// <summary>
    /// Downloads the new program next to <paramref name="exe"/> and checks it against SHA256SUMS.txt of the same release.
    /// Returns the path of the checked file, for <see cref="Swap"/>. Throws with a reason; nothing is left behind then.
    /// </summary>
    public static async Task<string> DownloadAsync(AppRelease release, string exe, string currentVersion, IProgress<double>? progress = null,
        CancellationToken ct = default, HttpMessageHandler? handler = null, string publicKey = ReleaseKey)
    {
        var package = ReleaseCheck.PackageFor(System.Runtime.InteropServices.OSPlatform.Windows, System.Runtime.InteropServices.Architecture.X64);
        if (!release.DownloadUrl.EndsWith("/" + package, StringComparison.Ordinal)
            || !release.DownloadUrl.StartsWith(DownloadPrefix, StringComparison.Ordinal)
            || release.DownloadUrl.Contains("..", StringComparison.Ordinal))
            throw new IOException("the release has no file for Windows");
        var sumsUrl = release.DownloadUrl[..(release.DownloadUrl.LastIndexOf('/') + 1)] + "SHA256SUMS.txt";

        using var http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: false);
        http.Timeout = TimeSpan.FromMinutes(10);
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Passwordkept", currentVersion));
        var sums = await http.GetByteArrayAsync(sumsUrl, ct);
        string signature;
        try { signature = await http.GetStringAsync(sumsUrl + ".sig", ct); }
        catch (HttpRequestException) { throw new UnsignedException(); }
        if (!SignatureValid(sums, signature, publicKey)) throw new UnsignedException();
        var sumsText = System.Text.Encoding.UTF8.GetString(sums);
        // The signed list names its version: the files of an older release, signed then, are not taken for a newer one.
        if (SignedVersion(sumsText) != release.Version.ToString(3)) throw new UnsignedException();
        var expected = ExpectedHash(sumsText, package)
            ?? throw new IOException("SHA256SUMS.txt does not list " + package);

        // Next to the program: the same disk, so the names can be swapped; it also tells whether this folder can be written.
        var fresh = Path.Combine(Path.GetDirectoryName(exe)!, Path.GetFileName(exe) + ".new-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            using var response = await http.GetAsync(release.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            response.EnsureSuccessStatusCode();
            var total = response.Content.Headers.ContentLength;
            await using var src = await response.Content.ReadAsStreamAsync(ct);
            await using var dst = new FileStream(fresh, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[1 << 16];
            long done = 0;
            int n;
            while ((n = await src.ReadAsync(buffer, ct)) > 0)
            {
                sha.AppendData(buffer, 0, n);
                await dst.WriteAsync(buffer.AsMemory(0, n), ct);
                done += n;
                if (total > 0) progress?.Report((double)done / total.Value);
            }
            if (Convert.ToHexStringLower(sha.GetHashAndReset()) != expected)
                throw new IOException("the downloaded file does not match SHA256SUMS.txt");
            Checked[fresh] = expected;
            return fresh;
        }
        catch
        {
            Discard(fresh);
            throw;
        }
    }

    /// <summary>
    /// The running program renamed aside (hidden), the checked file in its place. When the rename is refused,
    /// <see cref="InUseException"/>: the old program stays where it was and the new file stays ready for another try.
    /// </summary>
    public static void Swap(string fresh, string exe)
    {
        // Checked again now: in a shared folder someone could have replaced the file while the question was open.
        if (!Checked.TryGetValue(fresh, out var expected) || Hash(fresh) != expected)
            throw new IOException("the downloaded file changed after it was checked");
        var dir = Path.GetDirectoryName(exe)!;
        var old = Path.Combine(dir, Path.GetFileNameWithoutExtension(exe) + OldMark + Guid.NewGuid().ToString("N")[..8] + ".exe");
        try { File.Move(exe, old); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new InUseException(e); }
        try { File.Move(fresh, exe); }
        catch
        {
            File.Move(old, exe);
            throw;
        }
        try { File.SetAttributes(old, File.GetAttributes(old) | FileAttributes.Hidden); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static string Hash(string path)
    {
        using var f = File.OpenRead(path);
        return Convert.ToHexStringLower(SHA256.HashData(f));
    }

    /// <summary>The release is not signed with the maintainer's key: it is not installed (it can still be downloaded by hand).</summary>
    public sealed class UnsignedException() : IOException("the release is not signed by the maintainer of Passwordkept");

    /// <summary>A downloaded file not used (update given up).</summary>
    public static void Discard(string fresh)
    {
        Checked.TryRemove(fresh, out _);
        try { if (File.Exists(fresh)) File.Delete(fresh); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>At start: the programs set aside by earlier updates, deleted when nobody runs them any more (otherwise next time).</summary>
    public static void CleanUp(string exe)
    {
        try
        {
            var dir = Path.GetDirectoryName(exe)!;
            var stem = Path.GetFileNameWithoutExtension(exe);
            foreach (var f in Directory.EnumerateFiles(dir, stem + OldMark + "*.exe"))
                try { File.SetAttributes(f, FileAttributes.Normal); File.Delete(f); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            // A download interrupted long ago (one under way on another computer is recent).
            foreach (var f in Directory.EnumerateFiles(dir, Path.GetFileName(exe) + ".new-*"))
                try { if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-1)) File.Delete(f); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
