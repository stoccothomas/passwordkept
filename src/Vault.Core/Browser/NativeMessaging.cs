// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Buffers.Binary;

namespace Vault.Core.Browser;

/// <summary>
/// The browser's "native messaging" framing: each message is UTF-8 JSON preceded by its length in
/// four bytes, in the computer's byte order (little-endian on every platform Passwordkept runs on).
/// </summary>
public static class NativeMessaging
{
    /// <summary>The browser accepts at most 1 MB from the program, and sends at most 64 MB.</summary>
    public const int MaxFromBrowser = 64 * 1024 * 1024;
    public const int MaxToBrowser = 1024 * 1024;

    /// <summary>The next message, or null when the browser has closed the stream.</summary>
    public static byte[]? Read(Stream input)
    {
        Span<byte> len = stackalloc byte[4];
        var got = 0;
        while (got < 4)
        {
            var n = input.Read(len[got..]);
            if (n == 0) return got == 0 ? null : throw new EndOfStreamException();
            got += n;
        }
        var length = BinaryPrimitives.ReadInt32LittleEndian(len);
        if (length < 0 || length > MaxFromBrowser) throw new InvalidDataException("Message too long");
        var data = new byte[length];
        input.ReadExactly(data);
        return data;
    }

    public static void Write(Stream output, ReadOnlySpan<byte> json)
    {
        if (json.Length > MaxToBrowser) throw new InvalidDataException("Message too long");
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(len, json.Length);
        output.Write(len);
        output.Write(json);
        output.Flush();
    }
}
