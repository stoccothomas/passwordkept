// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using System.Text.Json.Nodes;
using Passwordlisted.Core;
using Vault.Core.Security;

namespace Vault.Core.Server;

/// <summary>
/// The leaked-password database of the company server. Only the first 5 characters of a hash (one of about a
/// million ranges) go to the server, as with Have I Been Pwned: the server answers with every fingerprint of
/// that range and the comparison happens here. The ranges received are kept for the session.
/// Lookups never wait for the network: a range not fetched yet answers "not yet downloaded" (counted as not
/// found); <see cref="PrefetchAsync"/> fetches the ranges a set of passwords needs, in a few requests.
/// </summary>
public sealed class ServerLeakChecker(Func<string[], Task<JsonObject?>> fetch) : ILeakChecker
{
    public ServerLeakChecker(ServerApi api) : this(prefixes => api.PostAsync("api/pk/leaks/ranges", new { prefixes })) { }

    /// <summary>Ranges per request: hundreds of passwords are checked with a handful of calls.</summary>
    public const int BatchSize = 200;
    private readonly ConcurrentDictionary<int, byte[]> _ranges = new();
    private readonly SemaphoreSlim _fetching = new(1, 1);

    /// <summary>The last fetch failed (server unreachable or database gone): the check falls back to weak and reused.</summary>
    public bool Failed { get; private set; }

    public LookupResult Check(PasswordHash hash) =>
        _ranges.TryGetValue(hash.Prefix, out var blob)
            ? RiceCoding.Contains(blob, hash.Fingerprint) ? LookupResult.Found : LookupResult.NotFound
            : LookupResult.NotYetDownloaded;

    /// <summary>Whether every range these passwords need is already here.</summary>
    public bool Has(IEnumerable<string> passwords) =>
        passwords.SelectMany(LeakLookup.HashesFor).All(h => _ranges.ContainsKey(h.Prefix));

    /// <summary>Fetches the ranges these passwords need and are not here yet. True when they all arrived.</summary>
    public async Task<bool> PrefetchAsync(IEnumerable<string> passwords, CancellationToken ct = default)
    {
        var missing = passwords.SelectMany(LeakLookup.HashesFor).Select(h => h.Prefix).Distinct().Where(p => !_ranges.ContainsKey(p)).ToList();
        if (missing.Count == 0) return true;
        await _fetching.WaitAsync(ct);
        try
        {
            missing.RemoveAll(_ranges.ContainsKey);
            foreach (var chunk in missing.Chunk(BatchSize))
            {
                ct.ThrowIfCancellationRequested();
                var answer = await fetch(chunk.Select(PasswordHash.FormatPrefix).ToArray());
                if (answer?["ranges"] is not JsonObject ranges) { Failed = true; return false; }
                foreach (var (prefix, value) in ranges)
                    if (int.TryParse(prefix, System.Globalization.NumberStyles.HexNumber, null, out var p) && value?.ToString() is { } b64)
                        _ranges[p] = Convert.FromBase64String(b64);
            }
            Failed = false;
            return true;
        }
        catch (Exception e) when (e is HttpRequestException or ServerRefusedException or TaskCanceledException or FormatException)
        {
            Failed = true;
            return false;
        }
        finally { _fetching.Release(); }
    }
}
