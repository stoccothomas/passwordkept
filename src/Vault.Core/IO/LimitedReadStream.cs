// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Core.IO;

/// <summary>
/// Reads from another stream and stops with an error once more than a given number of bytes came out of it.
/// Put in front of a decompressor, it counts what the file really gives once uncompressed, not what its
/// header says: a small file made to grow into gigabytes stops at the limit.
/// </summary>
public sealed class LimitedReadStream(Stream inner, long limit, string what, bool leaveOpen = false) : Stream
{
    private long _read;

    /// <summary>The bytes given so far.</summary>
    public long BytesRead => _read;

    /// <summary>The error for something larger than <paramref name="limit"/> bytes: its message names the limit.</summary>
    public static InvalidDataException TooLarge(string what, long limit)
    {
        var e = new InvalidDataException($"{what} is too large once uncompressed (more than {limit / (1024 * 1024)} MB)");
        e.Data[TooLargeKey] = limit;
        return e;
    }

    private const string TooLargeKey = "Passwordkept.TooLarge";

    /// <summary>True for the error of <see cref="TooLarge"/>.</summary>
    public static bool IsTooLarge(Exception e) => e is InvalidDataException && e.Data.Contains(TooLargeKey);

    public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));
    public override int Read(Span<byte> buffer) => Count(inner.Read(buffer));
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => Count(await inner.ReadAsync(buffer, ct));
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    private int Count(int n)
    {
        _read += n;
        if (_read > limit) throw TooLarge(what, limit);
        return n;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => _read; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !leaveOpen) inner.Dispose();
        base.Dispose(disposing);
    }
}

