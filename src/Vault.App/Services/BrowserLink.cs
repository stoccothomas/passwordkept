// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using Avalonia.Threading;
using Microsoft.Win32;
using Vault.App.ViewModels;
using Vault.Core.Browser;
using Vault.Core.Model;

namespace Vault.App.Services;

/// <summary>
/// The browser side of Passwordkept: answers the KeePassXC-Browser extension (on the interface thread,
/// so it sees the archive as the window does) and tells it when the archive locks or unlocks.
/// </summary>
public sealed class BrowserLink : IBrowserVault, IDisposable
{
    private readonly ShellViewModel _shell;
    private readonly KeePassXcProtocol _protocol;
    private readonly BridgeServer _server;

    public BrowserLink(ShellViewModel shell)
    {
        _shell = shell;
        _protocol = new KeePassXcProtocol(this);
        _server = new BridgeServer(line => Dispatcher.UIThread.InvokeAsync(() => _protocol.HandleAsync(line)));
        _server.Start();
    }

    private MainViewModel? Main => _shell.CurrentPage as MainViewModel;

    public bool IsUnlocked => Main is not null;

    public string RootUuidHex =>
        Main is { } m ? Convert.ToHexString(Convert.FromBase64String(m.Database.Root.Uuid)).ToLowerInvariant() : "";

    public string? LinkKey(string id) =>
        id.Length > 0 && Main?.Database.CustomData.GetValueOrDefault(KeePassXcProtocol.LinkPrefix + id) is { Length: > 0 } key ? key : null;

    /// <summary>True when the archive has a browser link with this name already: a new link never takes its place.</summary>
    public static bool IsLinkNameTaken(VaultDatabase db, string name) =>
        db.CustomData.ContainsKey(KeePassXcProtocol.LinkPrefix + name.Trim());

    public async Task<string?> LinkAsync(string idKey)
    {
        if (Main is not { } main) return null;
        Ui.BringToFront();
        var name = await main.AskBrowserLinkAsync();
        if (name is null || Main != main) return null;
        // The key of a browser linked before is never replaced by a new one under the same name.
        if (IsLinkNameTaken(main.Database, name)) return null;
        main.Database.SetCustomData(KeePassXcProtocol.LinkPrefix + name, idKey);
        main.Database.SetCustomData("KPXC_CREATED_" + name, DateTime.Now.ToString("g", Loc.Instance.Culture));
        await main.SaveAsync();
        return name;
    }

    public async Task<IReadOnlyList<BrowserLogin>> LoginsAsync(string url, string submitUrl, bool httpAuth = false)
    {
        if (Main is not { } main) return [];
        var page = main;
        var found = main.Database.Entries()
            .Where(e => !e.IsNote && (e.UserName.Length > 0 || e.Password.Length > 0 || main.Server?.Rights(e) is { NeedsFetch: true }))
            .Where(e => Sites(e).Any(site => SiteMatch.Matches(site, url)))
            // KeePassXC's options kept in the archive: hidden from the browser, only for (or never for) the browser's sign-in box.
            .Where(e => !BrowserOptions.IsOn(e, BrowserOptions.HideEntry)
                        && !(httpAuth ? BrowserOptions.IsOn(e, BrowserOptions.NotHttpAuth) : BrowserOptions.IsOn(e, BrowserOptions.OnlyHttpAuth)))
            .ToList();
        // Items of a reserved collection come from the server only now, one by one (each opening is logged there).
        if (main.Server is { } server)
            foreach (var e in found.Where(e => server.Rights(e) is { NeedsFetch: true }).ToList())
            {
                try { await server.EnsureFullAsync(e); }
                catch (Exception ex) when (ex is Vault.Core.Server.ServerRefusedException or HttpRequestException or TaskCanceledException) { found.Remove(e); }
            }
        // Locked or another archive opened meanwhile: nothing of the old one is handed out.
        if (Main != page) return [];
        return found
            .OrderBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase)
            .Select(e => new BrowserLogin(
                Convert.ToHexString(Convert.FromBase64String(e.Uuid)).ToLowerInvariant(), e.Title,
                // A cloned entry that points at another one's user name or password gives that value, as in KeePassXC.
                BrowserOptions.Resolve(main.Database, e.UserName), BrowserOptions.Resolve(main.Database, e.Password),
                e.Group.IsRoot ? "" : e.Group.Name, e.Expires && e.ExpiryTime < DateTime.UtcNow)
            {
                // Also for an item whose password the organization hides: the browser fills the code as it fills the password,
                // and the person sees neither (Passwordkept shows them only "hidden by the company").
                Otp = e.CustomFields.FirstOrDefault(c => Vault.Core.Security.Totp.IsField(c.Name))?.Value,
                PageFields = BrowserOptions.PageFields(e),
                SkipAutoSubmit = BrowserOptions.SkipsAutoSubmit(e),
            })
            .ToList();
    }

    /// <summary>The site of an account, and the further ones KeePassXC and Keepass2Android keep in "KP2A_URL" fields.</summary>
    private static IEnumerable<string> Sites(VaultEntry e) =>
        new[] { e.Url }.Concat(e.CustomFields.Where(c => c.Name.StartsWith("KP2A_URL", StringComparison.Ordinal)).Select(c => c.Value));

    public Task<string?> OtpAsync(string uuid)
    {
        if (Main is not { } main || LoginUpdate.ArchiveId(uuid) is not { } id || main.Database.FindEntry(id) is not { IsInRecycleBin: false } e)
            return Task.FromResult<string?>(null);
        return Task.FromResult(e.CustomFields.FirstOrDefault(c => Vault.Core.Security.Totp.IsField(c.Name))?.Value);
    }

    public Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid) => SaveLoginAsync(url, userName, password, uuid, null);

    /// <summary>The folders for the browser's save box: those a new item may go in, without the recycle bin.</summary>
    public BrowserGroup? Groups()
    {
        if (Main is not { } main) return null;
        BrowserGroup Node(VaultGroup g) => new(g.IsRoot ? Loc.Instance["Edit_NoFolder"] : g.Name, Hex(g.Uuid),
            g.Groups.Where(c => !c.IsRecycleBin && main.Server?.CanPlace(null, c) != false).Select(Node).ToList());
        return Node(main.Database.Root);
    }

    private static string Hex(string uuid) => Convert.ToHexString(Convert.FromBase64String(uuid)).ToLowerInvariant();

    public async Task<bool> SaveLoginAsync(string url, string userName, string password, string? uuid, string? groupUuid)
    {
        if (Main is not { } main) return false;
        VaultEntry entry;
        if (uuid is null)
        {
            var title = SiteMatch.Host(url) ?? url;
            // In the folder the person chose in the browser, when it is one a new item may go in; otherwise at the top.
            var folder = groupUuid is not null && LoginUpdate.ArchiveId(groupUuid) is { } gid && main.Database.FindGroup(gid) is { IsRecycleBin: false } g
                         && main.Server?.CanPlace(null, g) != false ? g : main.Database.Root;
            entry = folder.AddEntry(title, userName, password, url);
            entry.Element.Element("History")?.RemoveNodes();
        }
        else
        {
            // An item the page names: it must exist, be of that page's site, and not be in a collection of the company
            // (a shared password is changed in Passwordkept, where the person sees which one it is).
            // Never one in the recycle bin: the page could not have been offered it.
            if (LoginUpdate.ArchiveId(uuid) is not { } id || main.Database.FindEntry(id) is not { IsInRecycleBin: false } found) return false;
            var rights = main.Server?.Rights(found);
            var mayEdit = rights is not ({ CanEdit: false } or { CanViewPassword: false } or { NeedsFetch: true });
            var refusal = LoginUpdate.Check(Sites(found), url, rights is { IsShared: true }, mayEdit);
            // A company password is changed in Passwordkept: said there, since the browser only shows a generic error.
            if (refusal == LoginUpdateRefusal.Company) main.ShowNotice(Loc.Instance.Format("Browser_CompanyItem", found.Title));
            if (refusal != LoginUpdateRefusal.None) return false;
            entry = found;
            entry.Edit(e => { e.UserName = userName; e.Password = password; });
        }
        // An editor the person has open stays open.
        await main.CommitAsync(entry, closeEditor: false);
        return main.SaveError is null;
    }

    // ---------------------------------------------------------------- passkeys

    /// <summary>Accounts with a passkey for the site. Items of a reserved collection are read from the server first.</summary>
    private async Task<List<VaultEntry>> PasskeyEntriesAsync(MainViewModel main, string rpId)
    {
        var site = "https://" + rpId;
        var found = main.Database.Entries().Where(e => e.Passkey?.RpId == rpId
            || (main.Server?.Rights(e) is { NeedsFetch: true } && Sites(e).Any(u => SiteMatch.Matches(u, site)))).ToList();
        if (main.Server is { } server)
            foreach (var e in found.Where(e => server.Rights(e) is { NeedsFetch: true }).ToList())
            {
                try { await server.EnsureFullAsync(e); }
                catch (Exception ex) when (ex is Vault.Core.Server.ServerRefusedException or HttpRequestException or TaskCanceledException) { found.Remove(e); }
            }
        return found.Where(e => e.Passkey?.RpId == rpId).ToList();
    }

    public async Task<bool> HasPasskeyAsync(string rpId, IReadOnlyList<string> credentialIds) =>
        Main is { } main && (await PasskeyEntriesAsync(main, rpId)).Any(e => credentialIds.Contains(e.Passkey!.CredentialId));

    public async Task<(Passkey? Key, int Error)> ChoosePasskeyAsync(string rpId, IReadOnlyList<string> allowed)
    {
        if (Main is not { } main) return (null, WebAuthn.NoLogins);
        var entries = (await PasskeyEntriesAsync(main, rpId))
            .Where(e => allowed.Count == 0 || allowed.Contains(e.Passkey!.CredentialId))
            .OrderBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
        if (entries.Count == 0) return (null, WebAuthn.NoLogins);
        // Always asked, also with one passkey: a page must not sign in without the person knowing.
        Ui.BringToFront();
        var loc = Loc.Instance;
        var pick = await main.AskChoiceAsync(loc.Format("Passkey_AskUse", rpId), entries.Select(Describe).ToList(), loc["Passkey_Use"]);
        if (pick is not { } i || Main != main) return (null, WebAuthn.Canceled);
        var key = entries[i].Passkey!;
        // A passkey that counts (made by a Bitwarden app): one more at every sign-in, kept before the page gets it, where
        // the person may change the item (elsewhere the count stays, as the server keeps it). The item shown stays.
        var mayEdit = main.Server?.Rights(entries[i]) is not ({ CanEdit: false } or { CanViewPassword: false });
        if (key.Counter is > 0 and < uint.MaxValue && mayEdit)
        {
            key = key with { Counter = key.Counter + 1 };
            var next = key.Counter;
            entries[i].EditWithoutHistory(x => x.Set(Passkey.CounterField, next.ToString(), false));
            await main.CommitAsync(null, closeEditor: false);
        }
        return (key, 0);
    }

    private static string Describe(VaultEntry e)
    {
        var user = e.Passkey?.UserName is { Length: > 0 } u ? u : e.UserName;
        return user.Length > 0 && user != e.Title ? $"{e.Title} · {user}" : e.Title;
    }

    public async Task<bool> SavePasskeyAsync(string origin, string rpName, Passkey key)
    {
        if (Main is not { } main) return false;
        var loc = Loc.Instance;
        bool Writable(VaultEntry e) => main.Server?.Rights(e) is not ({ CanEdit: false } or { CanViewPassword: false } or { NeedsFetch: true });
        // Where it can go: the account that already has a passkey for this person on the site (replaced),
        // an account of the site with no passkey, or a new account.
        var site = main.Database.Entries()
            .Where(e => !e.IsNote && Writable(e) && (e.Passkey?.RpId == key.RpId || (e.Passkey is null && Sites(e).Any(u => SiteMatch.Matches(u, origin)))))
            .OrderByDescending(e => e.Passkey is { } k && k.UserHandle == key.UserHandle)
            .ThenByDescending(e => e.UserName == key.UserName)
            .ThenBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
        var choices = new List<string> { loc.Format("Passkey_NewAccount", rpName) };
        choices.AddRange(site.Select(e => e.Passkey is null ? loc.Format("Passkey_AddTo", Describe(e)) : loc.Format("Passkey_Replace", Describe(e))));
        Ui.BringToFront();
        var user = key.UserName.Length > 0 ? key.UserName : rpName;
        var pick = await main.AskChoiceAsync(loc.Format("Passkey_AskSave", key.RpId, user), choices, loc["Passkey_Save"]);
        if (pick is not { } i || Main != main) return false;
        VaultEntry entry;
        var before = i == 0 ? null : new System.Xml.Linq.XElement(site[i - 1].Element);
        if (i == 0)
        {
            entry = main.Database.Root.AddEntry(loc.Format("Passkey_Title", rpName), key.UserName, "", origin);
            entry.Edit(e => e.SetPasskey(key));
            entry.Element.Element("History")?.RemoveNodes();
        }
        else
        {
            entry = site[i - 1];
            entry.Edit(e => e.SetPasskey(key));
        }
        await main.CommitAsync(entry, closeEditor: false);
        // Server unreachable: the passkey is here and goes to the server as soon as it answers.
        if (main.SaveError is null || main.ServerOffline) return true;
        // Not saved: taken back, so that no passkey the site does not know is kept (the site is told it failed).
        if (before is null) entry.Element.Remove();
        else entry.Element.ReplaceWith(before);
        main.Reload();
        return false;
    }

    public string GeneratePassword()
    {
        var generator = new GeneratorViewModel(_shell.Settings, _shell.Leaks, _ => { });
        return generator.Draw(GeneratedKind.Mixed);
    }

    public void Lock() => _shell.Lock();

    public void ShowForUnlock() => Ui.BringToFront();

    /// <summary>
    /// Tells the extension when the archive locks or unlocks, so it updates its icon. Every change of page (locked,
    /// another archive opened) ends the browsers' links: each one proves its link again on the archive open now.
    /// </summary>
    public void PageChanged(bool unlocked)
    {
        _protocol.ArchiveChanged();
        _ = _server.BroadcastAsync(unlocked ? KeePassXcProtocol.UnlockedSignal : KeePassXcProtocol.LockedSignal);
    }

    public void Dispose() => _server.Dispose();
}

/// <summary>
/// Tells Edge and Chrome where Passwordkept is, so that the KeePassXC-Browser extension starts it:
/// a small JSON file per browser, and on Windows a registry key that points to it.
/// </summary>
public static class BrowserRegistration
{
    private static string ManifestJson => new JsonObject
    {
        ["name"] = KeePassXcProtocol.HostName,
        ["description"] = "Passwordkept",
        ["path"] = Environment.ProcessPath ?? "",
        ["type"] = "stdio",
        ["allowed_origins"] = new JsonArray(KeePassXcProtocol.AllowedOrigins.Select(o => (JsonNode)o).ToArray()),
    }.ToJsonString(new JsonSerializerOptions { WriteIndented = true });

    private static readonly string[] WindowsKeys = [@"Software\Microsoft\Edge\NativeMessagingHosts\", @"Software\Google\Chrome\NativeMessagingHosts\"];

    private static IEnumerable<string> ManifestFolders()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (OperatingSystem.IsMacOS())
            return [Path.Combine(home, "Library/Application Support/Microsoft Edge/NativeMessagingHosts"), Path.Combine(home, "Library/Application Support/Google/Chrome/NativeMessagingHosts")];
        if (OperatingSystem.IsLinux())
            return [Path.Combine(home, ".config/microsoft-edge/NativeMessagingHosts"), Path.Combine(home, ".config/google-chrome/NativeMessagingHosts")];
        return [AppSettings.Directory];
    }

    private static string FileName => KeePassXcProtocol.HostName + ".json";

    /// <summary>True when the browsers currently start another program for the extension, such as KeePassXC.</summary>
    public static bool OtherProgramRegistered()
    {
        foreach (var manifest in RegisteredManifests())
        {
            try
            {
                var path = JsonNode.Parse(File.ReadAllText(manifest))?["path"]?.GetValue<string>();
                if (path is { Length: > 0 } && !string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return true;
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidOperationException) { }
        }
        return false;
    }

    private static IEnumerable<string> RegisteredManifests()
    {
        if (OperatingSystem.IsWindows()) return WindowsManifests();
        return ManifestFolders().Select(f => Path.Combine(f, FileName)).Where(File.Exists);
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<string> WindowsManifests()
    {
        foreach (var key in WindowsKeys)
            if (Registry.CurrentUser.OpenSubKey(key + KeePassXcProtocol.HostName)?.GetValue(null) is string p && File.Exists(p)) yield return p;
    }

    public static void Register()
    {
        try
        {
            foreach (var folder in ManifestFolders())
            {
                Directory.CreateDirectory(folder);
                File.WriteAllText(Path.Combine(folder, FileName), ManifestJson);
            }
            if (OperatingSystem.IsWindows()) RegisterWindows(Path.Combine(AppSettings.Directory, FileName));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    [SupportedOSPlatform("windows")]
    private static void RegisterWindows(string manifest)
    {
        foreach (var key in WindowsKeys)
        {
            using var k = Registry.CurrentUser.CreateSubKey(key + KeePassXcProtocol.HostName);
            k.SetValue(null, manifest);
        }
    }

    /// <summary>Removes what <see cref="Register"/> wrote, only where it points to this program.</summary>
    public static void Unregister()
    {
        try
        {
            foreach (var manifest in RegisteredManifests().ToList())
            {
                var path = JsonNode.Parse(File.ReadAllText(manifest))?["path"]?.GetValue<string>();
                if (!string.Equals(path, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) continue;
                File.Delete(manifest);
                if (OperatingSystem.IsWindows()) UnregisterWindows();
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException or InvalidOperationException) { }
    }

    [SupportedOSPlatform("windows")]
    private static void UnregisterWindows()
    {
        foreach (var key in WindowsKeys) Registry.CurrentUser.DeleteSubKey(key + KeePassXcProtocol.HostName, throwOnMissingSubKey: false);
    }
}
