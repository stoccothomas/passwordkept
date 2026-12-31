// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Security.Cryptography;

namespace Vault.Server.Services;

/// <summary>
/// Settings from the environment (Docker): where the data are, the address of the server, the admin
/// token, the limits. The signing key of the tokens is generated at the first start and kept in the
/// data folder.
/// </summary>
public sealed class ServerSettings
{
    public string DataDirectory { get; init; } = "/data";
    /// <summary>"sqlite" (a file in the data folder) or "postgres" with <see cref="ConnectionString"/>.</summary>
    public string Database { get; init; } = "sqlite";
    public string? ConnectionString { get; init; }
    /// <summary>The public address, such as https://vault.example.local: the issuer of the tokens.</summary>
    public string PublicUrl { get; init; } = "http://localhost:8080";
    /// <summary>Opens the admin console. Empty = console disabled.</summary>
    public string? AdminToken { get; init; }
    public int AccessTokenMinutes { get; init; } = 60;
    public int RefreshTokenDays { get; init; } = 30;
    /// <summary>Items opened one by one by a user in a minute before the server slows them down and warns the admin.</summary>
    public int MaxItemViewsPerMinute { get; init; } = 30;
    public int MaxItemViewsPerHour { get; init; } = 200;
    /// <summary>
    /// Items an owner or administrator holding the reserved key fetches whole to decide the kind of a collection (each logged
    /// as opened, with the reason): counted apart from the limit above, which would refuse a decision on a large collection
    /// half way, with a limit of their own (PK_MAX_DECISION_VIEWS_PER_MINUTE, PK_MAX_DECISION_VIEWS_PER_HOUR).
    /// </summary>
    public int MaxDecisionViewsPerMinute { get; init; } = 300;
    public int MaxDecisionViewsPerHour { get; init; } = 2000;
    public int MaxFailedLogins { get; init; } = 10;
    /// <summary>Failed password sign-ins accepted per minute from one address (PK_MAX_LOGINS_PER_MINUTE); then 429 for the rest of the minute.</summary>
    public int MaxLoginsPerMinutePerAddress { get; init; } = 60;
    /// <summary>Wrong invitation codes accepted from one address in 15 minutes; then refused until the 15 minutes are over.</summary>
    public int MaxWrongInviteCodesPerAddress { get; init; } = 20;
    public int EventRetentionDays { get; init; } = 365;
    /// <summary>
    /// Whether the Bitwarden apps may sign in. Off, only Passwordkept does: then no key is ever handed over
    /// with RSA, and everything is post-quantum.
    /// </summary>
    public bool BitwardenApps { get; init; } = true;
    /// <summary>Looks on GitHub whether a newer server is out (the console shows a notice). Off for closed networks.</summary>
    public bool UpdateCheck { get; init; } = true;
    /// <summary>
    /// Whether the server keeps the leaked-password database for the clients (about 6 GB, downloaded and kept up to
    /// date by itself). Only the starting value: once the console's switch is used, the console decides.
    /// </summary>
    public bool LeakDatabase { get; init; }
    /// <summary>Seconds after start before the leaked-password database is looked at (0 in the tests).</summary>
    public int LeakStartDelaySeconds { get; init; } = 20;
    /// <summary>Days between the automatic checks for newer lists (PK_LEAK_UPDATE_DAYS); 0: only "Aggiorna ora" in the console.</summary>
    public int LeakUpdateDays { get; init; } = 7;
    /// <summary>Where the list of releases is read (GitHub's API format); another address for a mirror of the company.</summary>
    public string UpdateUrl { get; init; } = Services.UpdateCheck.Releases;
    /// <summary>
    /// The folders of the Update button (installed with install.sh): <c>state</c> written by the computer, <c>request</c>
    /// where the console leaves its requests. Missing, the console shows how to update by hand.
    /// </summary>
    public string HostUpdateDirectory { get; init; } = "/update";
    /// <summary>
    /// The reverse proxies whose X-Forwarded-For and X-Forwarded-Proto are believed: addresses or networks
    /// ("172.18.0.0/16"). Empty, the server is reached directly: those headers are ignored, so a client cannot
    /// make up its address (in the log, in the limits of the console) nor pretend to use HTTPS.
    /// </summary>
    public IReadOnlyList<string> TrustedProxies { get; init; } = [];
    public byte[] SigningKey { get; private set; } = [];

    public static ServerSettings FromEnvironment()
    {
        string? E(string n) => Environment.GetEnvironmentVariable(n);
        int I(string n, int d) => int.TryParse(E(n), out var v) ? v : d;
        var s = new ServerSettings
        {
            DataDirectory = E("PK_DATA") ?? "/data",
            Database = E("PK_DATABASE") ?? "sqlite",
            ConnectionString = E("PK_CONNECTION_STRING"),
            PublicUrl = Origin(E("PK_PUBLIC_URL") ?? "http://localhost:8080"),
            AdminToken = E("PK_ADMIN_TOKEN"),
            AccessTokenMinutes = I("PK_ACCESS_TOKEN_MINUTES", 60),
            RefreshTokenDays = I("PK_REFRESH_TOKEN_DAYS", 30),
            MaxItemViewsPerMinute = I("PK_MAX_VIEWS_PER_MINUTE", 30),
            MaxItemViewsPerHour = I("PK_MAX_VIEWS_PER_HOUR", 200),
            MaxDecisionViewsPerMinute = I("PK_MAX_DECISION_VIEWS_PER_MINUTE", 300),
            MaxDecisionViewsPerHour = I("PK_MAX_DECISION_VIEWS_PER_HOUR", 2000),
            MaxFailedLogins = I("PK_MAX_FAILED_LOGINS", 10),
            MaxLoginsPerMinutePerAddress = I("PK_MAX_LOGINS_PER_MINUTE", 60),
            EventRetentionDays = I("PK_EVENT_RETENTION_DAYS", 365),
            BitwardenApps = !string.Equals(E("PK_BITWARDEN_APPS"), "false", StringComparison.OrdinalIgnoreCase) && E("PK_BITWARDEN_APPS") != "0",
            UpdateCheck = !string.Equals(E("PK_UPDATE_CHECK"), "false", StringComparison.OrdinalIgnoreCase) && E("PK_UPDATE_CHECK") != "0",
            UpdateUrl = E("PK_UPDATE_URL") ?? Services.UpdateCheck.Releases,
            HostUpdateDirectory = E("PK_HOST_UPDATE_DIR") ?? "/update",
            LeakDatabase = string.Equals(E("PK_LEAK_DATABASE"), "true", StringComparison.OrdinalIgnoreCase) || E("PK_LEAK_DATABASE") == "1",
            LeakUpdateDays = Math.Max(0, I("PK_LEAK_UPDATE_DAYS", 7)),
            TrustedProxies = List(E("PK_TRUSTED_PROXIES")),
        };
        s.LoadSigningKey();
        return s;
    }

    /// <summary>For the tests: a temporary folder, small limits, an admin token.</summary>
    public static ServerSettings ForTests(string dataDirectory, bool bitwardenApps = true, string? trustedProxies = null, string? publicUrl = null, int? loginsPerMinute = null)
    {
        // The tests sign in many times from one address: the limit per address only where a test sets it.
        var s = new ServerSettings { DataDirectory = dataDirectory, AdminToken = "test-admin-token", PublicUrl = Origin(publicUrl ?? "http://localhost"),
            MaxItemViewsPerMinute = 5, MaxItemViewsPerHour = 50, MaxDecisionViewsPerMinute = 12, MaxDecisionViewsPerHour = 100, BitwardenApps = bitwardenApps, UpdateCheck = false, LeakStartDelaySeconds = 0, LeakUpdateDays = 0,
            HostUpdateDirectory = Path.Combine(dataDirectory, "host-update"),
            TrustedProxies = List(trustedProxies), MaxLoginsPerMinutePerAddress = loginsPerMinute ?? 100_000, MaxWrongInviteCodesPerAddress = 100_000 };
        s.LoadSigningKey();
        return s;
    }

    /// <summary>
    /// The address as browsers write it in Origin: lower case, the port only when it is not the usual one
    /// ("https://PK.example.com:443/" is "https://pk.example.com", ":8443" stays), no final slash.
    /// </summary>
    public static string Origin(string url)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u)) return url.Trim().TrimEnd('/');
        return (u.GetLeftPart(UriPartial.Authority) + u.AbsolutePath).TrimEnd('/');
    }

    private static string[] List(string? value) =>
        (value ?? "").Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private void LoadSigningKey()
    {
        Directory.CreateDirectory(DataDirectory);
        var path = Path.Combine(DataDirectory, "token-signing.key");
        if (!File.Exists(path))
        {
            File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(64));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        SigningKey = File.ReadAllBytes(path);
    }
}
