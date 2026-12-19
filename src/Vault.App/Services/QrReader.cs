// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using ZXing;
using ZXing.Common;

namespace Vault.App.Services;

/// <summary>Reads the QR code in a picture (a screenshot of the page that shows it): its text, or null.</summary>
public static class QrReader
{
    /// <summary>The picture is decoded away from the window: a full-screen screenshot takes a moment.</summary>
    public static async Task<string?> ReadFileAsync(string path)
    {
        try
        {
            // Opened away from the window too: a large picture takes a moment to unpack.
            return await Task.Run(async () =>
            {
                await using var stream = File.OpenRead(path);
                using var bitmap = new Bitmap(stream);
                return await ReadAsync(bitmap).ConfigureAwait(false);
            }).ConfigureAwait(false);
        }
        catch (Exception) { return null; }
    }


    private const long MaxPixels = 40_000_000;

    public static Task<string?> ReadAsync(Bitmap bitmap)
    {
        var size = bitmap.PixelSize;
        // A screenshot is a few million pixels; a picture made to fill the memory is refused.
        if ((long)size.Width * size.Height > MaxPixels || size.Width <= 0 || size.Height <= 0) return Task.FromResult<string?>(null);
        int stride = size.Width * 4;
        var pixels = new byte[stride * size.Height];
        var handle = GCHandle.Alloc(pixels, GCHandleType.Pinned);
        try { bitmap.CopyPixels(new PixelRect(size), handle.AddrOfPinnedObject(), pixels.Length, stride); }
        finally { handle.Free(); }
        var format = bitmap.Format == PixelFormats.Rgba8888 ? RGBLuminanceSource.BitmapFormat.RGBA32 : RGBLuminanceSource.BitmapFormat.BGRA32;
        return Task.Run(() =>
        {
            try { return Decode(pixels, size.Width, size.Height, format); }
            finally { Array.Clear(pixels); }
        });
    }

    private static string? Decode(byte[] pixels, int width, int height, RGBLuminanceSource.BitmapFormat format)
    {
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions { TryHarder = true, PossibleFormats = [BarcodeFormat.QR_CODE] },
        };
        return reader.Decode(new RGBLuminanceSource(pixels, width, height, format))?.Text;
    }
}
