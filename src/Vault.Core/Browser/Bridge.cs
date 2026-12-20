// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text;

namespace Vault.Core.Browser;

/// <summary>
/// The link between the browser and the open Passwordkept. The browser starts Passwordkept as its
/// "native messaging host" (<see cref="NativeHost"/>); that process passes each message, one JSON per
/// line, through a local pipe only this user can open to the running program (<see cref="BridgeServer"/>),
/// and passes back the answers and the "locked"/"unlocked" signals.
/// </summary>
public static class Bridge
{
    /// <summary>
    /// One pipe per user of the computer, and on Windows per session: two people signed in at once on the same
    /// machine (or the same person twice, through Remote Desktop) each reach their own Passwordkept.
    /// On Linux the socket is in the user's own runtime folder rather than in the shared /tmp.
    /// </summary>
    public static string PipeName { get; } = PipeNameFor(
        Environment.UserName, System.Diagnostics.Process.GetCurrentProcess().SessionId,
        OperatingSystem.IsWindows(), OperatingSystem.IsLinux(),
        Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR"), Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    /// <summary>
    /// The pipe's name as both ends compute it. On Windows a plain name with the session in it; on Linux a full
    /// path in <paramref name="runtimeDir"/>, or without one in a folder of the home only the user can open;
    /// on macOS a plain name: .NET puts it in the user's own temporary folder.
    /// </summary>
    public static string PipeNameFor(string user, int sessionId, bool windows, bool linux, string? runtimeDir, string home)
    {
        var name = "passwordkept-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(user.ToLowerInvariant())))[..16].ToLowerInvariant();
        if (windows) return name + "-" + sessionId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (!linux) return name;
        if (runtimeDir is { Length: > 0 } && Path.IsPathRooted(runtimeDir)) return Path.Combine(runtimeDir, name);
        return Path.Combine(home, ".passwordkept", name);
    }

    /// <summary>
    /// The folder of a socket given as a full path: made if missing, and readable by the user only, also when
    /// someone made it before with wider rights.
    /// </summary>
    internal static void PrepareFolder(string pipeName)
    {
        if (OperatingSystem.IsWindows() || !Path.IsPathRooted(pipeName)) return;
        var folder = Path.GetDirectoryName(pipeName)!;
        const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        // The runtime folder already belongs to the user alone (the system makes it so): left as it is.
        if (Directory.Exists(folder) && folder == Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR")) return;
        Directory.CreateDirectory(folder, Private);
        File.SetUnixFileMode(folder, Private);
    }

    internal const int MaxLine = 1024 * 1024;

    /// <summary>
    /// The next line, or null at the end. A line longer than <see cref="MaxLine"/> is read to its end and dropped (an
    /// empty line, which both sides skip): stopping there would leave the rest unread, the other side blocked on it, and
    /// every later message lost.
    /// </summary>
    internal static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new MemoryStream();
        var one = new byte[1];
        var tooLong = false;
        while (true)
        {
            var n = await stream.ReadAsync(one, ct);
            if (n == 0) return buffer.Length > 0 ? Encoding.UTF8.GetString(buffer.ToArray()) : tooLong ? "" : null;
            if (one[0] == (byte)'\n') return Encoding.UTF8.GetString(buffer.ToArray());
            if (buffer.Length >= MaxLine) { tooLong = true; buffer.SetLength(0); }
            if (!tooLong) buffer.WriteByte(one[0]);
        }
    }
}

/// <summary>Inside the running program: answers the messages that arrive on the pipe, and can send signals to every browser.</summary>
public sealed class BridgeServer : IDisposable
{
    private readonly Func<string, Task<string?>> _handle;
    private readonly string _pipeName;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<NamedPipeServerStream, SemaphoreSlim> _clients = new();

    /// <param name="handle">Answers one message; null for no answer.</param>
    public BridgeServer(Func<string, Task<string?>> handle, string? pipeName = null)
    {
        _handle = handle;
        _pipeName = pipeName ?? Bridge.PipeName;
    }

    public void Start()
    {
        try { Bridge.PrepareFolder(_pipeName); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        _ = Task.Run(() => AcceptAsync(_stop.Token));
    }

    private async Task AcceptAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = new NamedPipeServerStream(_pipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException)
            {
                // Close the waiting end too: left open, a browser could still connect to it and get no answer.
                pipe?.Dispose();
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                pipe?.Dispose();
                // Another copy of Passwordkept owns the pipe: try again later.
                try { await Task.Delay(2000, ct); } catch (OperationCanceledException) { return; }
                continue;
            }
            _clients[pipe] = new SemaphoreSlim(1, 1);
            _ = Task.Run(() => ServeAsync(pipe, ct));
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            while (await Bridge.ReadLineAsync(pipe, ct) is { } line)
            {
                if (line.Length == 0) continue;
                string? answer;
                // A message the program cannot answer gets no answer; the link with the browser stays.
                try { answer = await _handle(line); }
                catch (Exception ex) when (ex is not OperationCanceledException) { answer = null; }
                if (answer is not null) await SendAsync(pipe, answer, ct);
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or InvalidDataException or ObjectDisposedException) { }
        finally
        {
            _clients.TryRemove(pipe, out _);
            await pipe.DisposeAsync();
        }
    }

    private async Task SendAsync(NamedPipeServerStream pipe, string message, CancellationToken ct)
    {
        if (!_clients.TryGetValue(pipe, out var gate)) return;
        await gate.WaitAsync(ct);
        try
        {
            await pipe.WriteAsync(Encoding.UTF8.GetBytes(message.Replace('\n', ' ') + "\n"), ct);
            await pipe.FlushAsync(ct);
        }
        finally { gate.Release(); }
    }

    /// <summary>A message to every connected browser, such as "the archive is now locked".</summary>
    public async Task BroadcastAsync(string message)
    {
        foreach (var pipe in _clients.Keys)
        {
            try { await SendAsync(pipe, message, _stop.Token); }
            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    public int ConnectedClients => _clients.Count;

    public void Dispose()
    {
        _stop.Cancel();
        foreach (var pipe in _clients.Keys)
        {
            try { pipe.Dispose(); }
            catch (IOException) { }
        }
    }
}

/// <summary>
/// The program as the browser starts it: passes the extension's messages from standard input to the
/// running Passwordkept, and everything Passwordkept sends back to standard output. When Passwordkept is
/// not running the messages get no answer, and the extension says it cannot reach it.
/// </summary>
public static class NativeHost
{
    public static int Run(Stream input, Stream output, string? pipeName = null)
    {
        pipeName ??= Bridge.PipeName;
        var outputLock = new object();
        NamedPipeClientStream? pipe = null;

        void Deliver(string json)
        {
            lock (outputLock) NativeMessaging.Write(output, Encoding.UTF8.GetBytes(json));
        }

        NamedPipeClientStream? Connect()
        {
            if (pipe is { IsConnected: true }) return pipe;
            pipe?.Dispose();
            pipe = null;
            var p = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            try { p.Connect(1000); }
            catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException) { p.Dispose(); return null; }
            pipe = p;
            // Answers and signals from Passwordkept, in their own thread.
            _ = Task.Run(async () =>
            {
                try
                {
                    while (await Bridge.ReadLineAsync(p, CancellationToken.None) is { } line)
                        if (line.Length > 0) Deliver(line);
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or ObjectDisposedException) { }
            });
            return p;
        }

        while (NativeMessaging.Read(input) is { } message)
        {
            var p = Connect();
            if (p is null) continue;
            try
            {
                var bytes = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(message).Replace('\n', ' ') + "\n");
                p.Write(bytes);
                p.Flush();
            }
            catch (IOException) { pipe?.Dispose(); pipe = null; }
        }
        pipe?.Dispose();
        return 0;
    }
}
