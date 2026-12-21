// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Text.Json;

namespace Vault.App.Services;

/// <summary>Preferences of the program. Never a password, a key or the contents of an archive.</summary>
public sealed class AppSettings
{
    public static string Directory { get; } = Environment.GetEnvironmentVariable("VAULT_APP_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Passwordkept");
    private static string FilePath => Path.Combine(Directory, "settings.json");

    /// <summary>Empty = follow the operating system.</summary>
    public string Language { get; set; } = "";
    /// <summary>The archives opened lately, the last one first.</summary>
    public List<string> RecentFiles { get; set; } = [];
    /// <summary>Minutes without use before the archive locks itself; 0 = never.</summary>
    public int AutoLockMinutes { get; set; } = 5;
    /// <summary>Seconds after which a copied password is removed from the clipboard; 0 = never.</summary>
    public int ClearClipboardSeconds { get; set; } = 30;
    /// <summary>Lock when the window is minimized.</summary>
    public bool LockOnMinimize { get; set; } = true;
    /// <summary>Edge and Chrome start Passwordkept for the KeePassXC-Browser extension.</summary>
    public bool BrowserIntegration { get; set; }
    /// <summary>The options of the password generator (Passwordlisted's, shared form).</summary>
    public GeneratorOptions Generator { get; set; } = new();
    /// <summary>Look on GitHub for a newer version of the program (only the public list of releases is read).</summary>
    public bool CheckUpdates { get; set; } = true;
    /// <summary>Offer the test builds too, not only the released versions. Off unless the person turns it on.</summary>
    public bool TestVersions { get; set; }

    public string? LastFile => RecentFiles.FirstOrDefault();

    /// <summary>The unlock screen opens on the company server rather than on a file.</summary>
    public bool UseServer { get; set; }
    public string ServerUrl { get; set; } = "";
    public string ServerEmail { get; set; } = "";
    /// <summary>The name of this computer for the server: random, made once; the server lists it among the devices.</summary>
    public string DeviceId { get; set; } = "";
    /// <summary>Organizations (server, e-mail, organization) whose optional account recovery was offered once already.</summary>
    public List<string> RecoveryAsked { get; set; } = [];
    /// <summary>Domains with one address per customer, added on this computer ("azienda.it"): their addresses are separate sites.</summary>
    public List<string> TenantDomains { get; set; } = [];
    /// <summary>The keys of each organization seen on this computer ("server|e-mail|organization" → fingerprints): see Vault.Core.Server.OrgKeyPins.</summary>
    public Dictionary<string, string> OrgKeyPins { get; set; } = [];
    /// <summary>
    /// The member keys an administrator checked with the person ("server|administrator e-mail|organization|member user" →
    /// fingerprint): keys are handed over by themselves only to these, see Vault.Core.Server.MemberKeyPins.
    /// </summary>
    public Dictionary<string, string> MemberKeyPins { get; set; } = [];
    /// <summary>The item keys seen on this computer for each account ("server|e-mail|" → record): see Vault.Core.Server.ItemKeyRecord.</summary>
    public Dictionary<string, string> ItemKeyRecords { get; set; } = [];
    /// <summary>
    /// The accounts whose server says the administrator updates the clients ("server|e-mail|", see ServerAccount
    /// .ClientUpdateNotices), as last known here: before signing in, no "Aggiorna ora" for the last one used if it is one.
    /// </summary>
    public List<string> UpdatesManagedAccounts { get; set; } = [];

    /// <summary>Remembers whether the server of this account lets the administrator update the clients (see <see cref="UpdatesManagedAccounts"/>).</summary>
    public void NoteUpdatesManaged(string url, string email, bool managed)
    {
        var key = ForgetKey(url, email);
        if (managed == UpdatesManagedAccounts.Contains(key)) return;
        if (managed) UpdatesManagedAccounts.Add(key);
        else UpdatesManagedAccounts.Remove(key);
        Save();
    }

    /// <summary>Whether the last account used on this computer had its updates managed by the administrator, as last known.</summary>
    public bool LastAccountUpdatesManaged => UseServer && ServerUrl.Length > 0 && UpdatesManagedAccounts.Contains(ForgetKey(ServerUrl, ServerEmail));

    public string EnsureDeviceId()
    {
        if (DeviceId.Length == 0) { DeviceId = Guid.NewGuid().ToString(); Save(); }
        return DeviceId;
    }

    /// <summary>
    /// Where the data of a server account kept on this computer go (the browser links), sealed with a key
    /// of the account: useless without the master password.
    /// </summary>
    public static string ServerLocalFile(string url, string email) => ServerFile(url, email, ".links");

    /// <summary>
    /// The copy of a server account on this computer, when the administrator allows it: sealed with a key of the
    /// account, opened with the master password when the server cannot be reached.
    /// </summary>
    public static string ServerOfflineFile(string url, string email) => ServerFile(url, email, ".offline");

    /// <summary>
    /// Copies put aside because the master password changed elsewhere (".offline.old-…") are deleted after 30 days:
    /// they open only with a password that is no longer valid, and that password may be the leaked one.
    /// </summary>
    public static void DeleteOldOfflineCopies()
    {
        try
        {
            var dir = Path.Combine(Directory, "server");
            if (!System.IO.Directory.Exists(dir)) return;
            foreach (var f in System.IO.Directory.EnumerateFiles(dir, "*.offline.old-*"))
                if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-30)) File.Delete(f);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>
    /// Counts the servers removed from this computer while the program runs (not saved): what an account signed in before
    /// would pin afterwards (a save under way) is ignored, see UnlockViewModel.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public int ForgetGeneration => Volatile.Read(ref _forgetGeneration);
    private int _forgetGeneration;

    /// <summary>
    /// Removes this server and e-mail from this computer, after the person was asked: what was remembered of the keys of
    /// its organization and of its list of collections, the member keys checked there, the questions already asked, the
    /// browser links and the copy for working without the server. A copy holding changes not sent yet is put aside
    /// (".offline.old-…", deleted after 30 days like the others), never deleted: its path is returned, to be said to the
    /// person (null when none was). The next sign-in is a first one: its fingerprints are compared again with whoever
    /// administers.
    /// </summary>
    public string? ForgetServer(string url, string email)
    {
        try { return ForgetServerCore(url, email); }
        finally { lock (_forgetting) _forgetting.Remove(ForgetKey(url, email)); }
    }

    /// <summary>
    /// The removal of this server and e-mail begins (the archive is being closed, a save under way may still end): from now
    /// on what an account signed in before would pin is ignored, and signing in to it again waits until
    /// <see cref="ForgetServer"/> is done (see <see cref="Forgetting"/>).
    /// </summary>
    public void BeginForget(string url, string email)
    {
        Interlocked.Increment(ref _forgetGeneration);
        lock (_forgetting) _forgetting.Add(ForgetKey(url, email));
    }

    /// <summary>Whether this server and e-mail are being removed from this computer right now (see <see cref="BeginForget"/>).</summary>
    public bool Forgetting(string url, string email)
    {
        lock (_forgetting) return _forgetting.Contains(ForgetKey(url, email));
    }

    private readonly HashSet<string> _forgetting = [];

    private static string ForgetKey(string url, string email)
    {
        try { return Vault.Core.Server.OrgKeyPins.Prefix(url, email); }
        catch (Exception e) when (e is ArgumentException or FormatException) { return url.Trim().TrimEnd('/').ToLowerInvariant() + "|" + email.Trim().ToLowerInvariant() + "|"; }
    }

    private string? ForgetServerCore(string url, string email)
    {
        Interlocked.Increment(ref _forgetGeneration);
        string[] prefixes = [Vault.Core.Server.OrgKeyPins.Prefix(url, email)];
        new Vault.Core.Server.OrgKeyPins(OrgKeyPins, items: ItemKeyRecords).Forget(url, email);
        lock (OrgKeyPins)
            foreach (var k in MemberKeyPins.Keys.Where(k => prefixes.Any(p => k.StartsWith(p, StringComparison.Ordinal))).ToList()) MemberKeyPins.Remove(k);
        RecoveryAsked.RemoveAll(k => prefixes.Any(p => k.StartsWith(p, StringComparison.OrdinalIgnoreCase)));
        UpdatesManagedAccounts.RemoveAll(k => prefixes.Contains(k, StringComparer.OrdinalIgnoreCase));
        Save();
        string? aside = null;
        try
        {
            WriteLocalOrThrow(ServerLocalFile(url, email), null);
            var offline = ServerOfflineFile(url, email);
            if (File.Exists(offline))
            {
                if (Vault.Core.Server.ServerVault.ReadOfflineHeader(File.ReadAllText(offline)) is { Pending: true })
                {
                    var moved = offline + ".old-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    File.Move(offline, moved, overwrite: false);
                    File.SetLastWriteTimeUtc(moved, DateTime.UtcNow);
                    aside = moved;
                }
                else File.Delete(offline);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return aside;
    }

    private static string ServerFile(string url, string email, string extension) =>
        Path.Combine(Directory, "server", Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(url.TrimEnd('/').ToLowerInvariant() + "|" + email.Trim().ToLowerInvariant())))[..24] + extension);

    /// <summary>Writes a file of this folder whole or not at all (another file first, then renamed), readable by the user only; null deletes it.</summary>
    public static void WriteLocal(string path, string? text)
    {
        try { WriteLocalOrThrow(path, text); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>The same, telling when it fails (a full disk, a file held by another program): for what must not be lost.</summary>
    public static void WriteLocalOrThrow(string path, string? text)
    {
        if (text is null) { if (File.Exists(path)) File.Delete(path); return; }
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        Vault.Core.IO.PrivateFile.WriteAllText(path, text);
    }

    /// <summary>
    /// The key file used with each archive, as KeePass remembers it: only where it is, never its content.
    /// Without the file itself the path is no use to anyone.
    /// </summary>
    public Dictionary<string, string> KeyFiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public string? KeyFileFor(string? archive) =>
        archive is not null && KeyFiles.TryGetValue(archive, out var k) && File.Exists(k) ? k : null;

    public void RememberKeyFile(string archive, string? keyFile)
    {
        if (keyFile is null) KeyFiles.Remove(archive); else KeyFiles[archive] = keyFile;
        Save();
    }

    public void Remember(string path)
    {
        RecentFiles.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
        RecentFiles.Insert(0, path);
        if (RecentFiles.Count > 8) RecentFiles.RemoveRange(8, RecentFiles.Count - 8);
        Save();
    }

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath)) return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new();
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
        return new();
    }

    /// <summary>
    /// Writes the settings. Under the lock of <see cref="OrgKeyPins"/> (the one Vault.Core.Server.OrgKeyPins takes for every
    /// read and write of the pins): a list of collections written here is pinned at once, from whichever thread wrote it, and a
    /// save never reads the pins half written; two saves never write the file at once.
    /// </summary>
    public void Save()
    {
        lock (OrgKeyPins)
        {
            try
            {
                System.IO.Directory.CreateDirectory(Directory);
                // Readable by the user only: the settings name the archives, the key files and the server account.
                Vault.Core.IO.PrivateFile.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }
}

public sealed class GeneratorOptions
{
    public int WordCount { get; set; } = 6;
    public string WordLanguage { get; set; } = "";
    public string Separator { get; set; } = "-";
    public bool Capitalize { get; set; }
    public bool AddDigit { get; set; }
    public int Length { get; set; } = 16;
    public bool UseUppercase { get; set; } = true;
    public bool UseLowercase { get; set; } = true;
    public bool UseDigits { get; set; } = true;
    public bool UseSymbols { get; set; } = true;
    public bool UseHex { get; set; }
    public string Symbols { get; set; } = Passwordlisted.Core.PasswordGenerator.Symbols;
    public bool ExcludeLookAlike { get; set; }
}
