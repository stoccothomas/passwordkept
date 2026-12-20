// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Diagnostics;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;

namespace Vault.App.Services;

/// <summary>What the view models need from the window: clipboard, file pickers, links.</summary>
public static class Ui
{
    public static TopLevel? TopLevel { get; set; }

    /// <summary>Shows the window above the browser, for a question the browser asked.</summary>
    public static void BringToFront()
    {
        if (TopLevel is not Window w) return;
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
        w.Topmost = true;
        w.Topmost = false;
    }
    private static CancellationTokenSource? _clipboardTimer;
    private static string? _copied;
    private static Task? _clearing;

    private static readonly IReadOnlyList<(DataFormat<byte[]> Format, byte[] Data)> SecretMarks =
        Vault.Core.Security.ClipboardPrivacy.Marks(Vault.Core.Security.ClipboardPrivacy.Current)
            .Select(m => (DataFormat.CreateBytesPlatformFormat(m.Format), m.Data)).ToList();

    /// <summary>Copies a value. A secret is removed from the clipboard after the seconds set, if it is still there.</summary>
    public static async Task CopyAsync(string text, bool secret, int clearAfterSeconds)
    {
        if (TopLevel?.Clipboard is not { } clipboard) return;
        try
        {
            if (secret) await clipboard.SetDataAsync(SecretData(text));
            else await clipboard.SetTextAsync(text);
        }
        catch (Exception) { return; }
        _clipboardTimer?.Cancel();
        if (!secret || clearAfterSeconds <= 0) return;
        _copied = text;
        var cts = _clipboardTimer = new CancellationTokenSource();
        _ = Task.Delay(TimeSpan.FromSeconds(clearAfterSeconds), cts.Token).ContinueWith(t =>
        {
            if (!t.IsCanceled) Dispatcher.UIThread.Post(() => _ = ClearIfOursAsync());
        }, TaskScheduler.Default);
    }

    /// <summary>
    /// The text with the marks that keep it out of the clipboard history and off other devices
    /// (Windows, macOS clipboard managers, KDE): see <see cref="Vault.Core.Security.ClipboardPrivacy"/>.
    /// </summary>
    private static DataTransfer SecretData(string text)
    {
        var item = new DataTransferItem();
        item.SetText(text);
        foreach (var (format, data) in SecretMarks) item.Set(format, data);
        var transfer = new DataTransfer();
        transfer.Add(item);
        return transfer;
    }

    /// <summary>True while a copied secret may still be on the clipboard.</summary>
    public static bool HoldsSecret => _copied is not null || _clearing is { IsCompleted: false };

    /// <summary>Clears the clipboard only if it still holds what we put there: never what the user copied since.</summary>
    public static Task ClearIfOursAsync()
    {
        if (_clearing is { IsCompleted: false } running) return running;
        return _clearing = ClearNowAsync();
    }

    private static async Task ClearNowAsync()
    {
        if (TopLevel?.Clipboard is not { } clipboard || _copied is null) return;
        try
        {
            var now = await clipboard.TryGetTextAsync();
            if (now == _copied) await clipboard.ClearAsync();
        }
        catch (Exception) { }
        _copied = null;
    }

    /// <summary>At the program's end: the secret taken off the clipboard, waiting one second at most.</summary>
    public static Task<bool> ClearBeforeExitAsync() =>
        Vault.Core.Security.ClipboardPrivacy.WaitAtMostAsync(ClearIfOursAsync(), TimeSpan.FromSeconds(1));

    public static void OpenUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return;
        if (!url.Contains("://")) url = "https://" + url;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")) return;
        try { Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true }); } catch (Exception) { }
    }

    /// <summary>Opens a local text file Passwordkept wrote itself (the licence) with the system's viewer.</summary>
    public static void OpenOwnFile(string path)
    {
        try { Process.Start(new ProcessStartInfo(path) { UseShellExecute = true }); } catch (Exception) { }
    }

    private static readonly FilePickerFileType Kdbx = new("KeePass") { Patterns = ["*.kdbx"] };

    public static async Task<string?> PickArchiveToOpenAsync(string title)
    {
        if (TopLevel?.StorageProvider is not { } sp) return null;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions { Title = title, AllowMultiple = false, FileTypeFilter = [Kdbx, FilePickerFileTypes.All] });
        return files.FirstOrDefault()?.TryGetLocalPath();
    }

    public static async Task<string?> PickArchiveToSaveAsync(string title, string suggestedName)
    {
        if (TopLevel?.StorageProvider is not { } sp) return null;
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions { Title = title, SuggestedFileName = suggestedName, DefaultExtension = "kdbx", FileTypeChoices = [Kdbx] });
        return file?.TryGetLocalPath();
    }

    public static async Task<string?> PickSaveAnyAsync(string title, string suggestedName)
    {
        if (TopLevel?.StorageProvider is not { } sp) return null;
        var file = await sp.SaveFilePickerAsync(new FilePickerSaveOptions { Title = title, SuggestedFileName = suggestedName });
        return file?.TryGetLocalPath();
    }

    /// <summary>Empties the clipboard (the QR code picture once read).</summary>
    public static async Task ClearClipboardAsync()
    {
        if (TopLevel?.Clipboard is not { } clipboard) return;
        try { await clipboard.ClearAsync(); }
        catch (Exception) { }
    }

    /// <summary>The text of the QR code in the picture on the clipboard, or null.</summary>
    public static async Task<string?> ReadQrFromClipboardAsync()
    {
        if (TopLevel?.Clipboard is not { } clipboard) return null;
        try
        {
            using var bitmap = await clipboard.TryGetBitmapAsync();
            return bitmap is null ? null : await QrReader.ReadAsync(bitmap);
        }
        catch (Exception) { return null; }
    }

    public static async Task<string?> PickImageAsync(string title)
    {
        if (TopLevel?.StorageProvider is not { } sp) return null;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions { Title = title, AllowMultiple = false, FileTypeFilter = [FilePickerFileTypes.ImageAll] });
        return files.FirstOrDefault()?.TryGetLocalPath();
    }

    public static async Task<string?> PickAnyFileAsync(string title)
    {
        if (TopLevel?.StorageProvider is not { } sp) return null;
        var files = await sp.OpenFilePickerAsync(new FilePickerOpenOptions { Title = title, AllowMultiple = false });
        return files.FirstOrDefault()?.TryGetLocalPath();
    }
}
