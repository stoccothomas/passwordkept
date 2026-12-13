// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Passwordlisted.Core;
using Vault.Core.Model;

namespace Vault.Core.Security;

[Flags]
public enum PasswordIssue
{
    None = 0,
    /// <summary>The password is in the leaked lists.</summary>
    Leaked = 1,
    /// <summary>A simpler form of it is (without added digits, look-alike symbols turned back into letters).</summary>
    SimpleFormLeaked = 2,
    /// <summary>Fewer than 8 characters once the predictable pieces are left out.</summary>
    Weak = 4,
    /// <summary>The same password is used by another account.</summary>
    Reused = 8,
}

public sealed record EntryCheck(VaultEntry Entry, PasswordIssue Issues, string? LeakedForm);

/// <summary>
/// The security check of the whole archive: leaked passwords (Passwordlisted database, the same file
/// Passwordlisted uses, or the one of the company server, asked only by hash ranges), weak ones and reused ones.
/// </summary>
public static class SecurityCheck
{
    /// <summary>The leaked-password database installed on this computer, if any (Passwordlisted's settings decide where).</summary>
    public static LeakDatabase? OpenLeakDatabase()
    {
        var path = AppPaths.DatabasePath;
        if (!File.Exists(path) || !LeakDatabase.TryValidate(path, out _)) return null;
        try { return LeakDatabase.Open(path); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { return null; }
    }

    public static PasswordIssue CheckOne(string password, LeakDatabase? leaks, out string? leakedForm) =>
        CheckOne(password, leaks is null ? null : new LocalLeakChecker(leaks), out leakedForm);

    /// <summary>One password, against the database of this computer or the one of the server (or neither: only weak).</summary>
    public static PasswordIssue CheckOne(string password, ILeakChecker? leaks, out string? leakedForm)
    {
        leakedForm = null;
        if (password.Length == 0) return PasswordIssue.None;
        var issues = PasswordIssue.None;
        if (leaks is not null)
        {
            try
            {
                if (LeakLookup.Check(leaks, password) == LookupResult.Found) issues |= PasswordIssue.Leaked;
                else if (PasswordPatterns.BaseVariants(password).FirstOrDefault(v => LeakLookup.Check(leaks, v) == LookupResult.Found) is { } form)
                {
                    issues |= PasswordIssue.SimpleFormLeaked;
                    leakedForm = form;
                }
            }
            catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ObjectDisposedException) { }
        }
        if (PasswordPatterns.Find(password).RemainingLength < PasswordStrength.OldRulesMinLength) issues |= PasswordIssue.Weak;
        return issues;
    }

    /// <summary>Every account with at least one issue, the worst first.</summary>
    public static IReadOnlyList<EntryCheck> Run(IEnumerable<VaultEntry> entries, LeakDatabase? leaks) =>
        Run(entries, leaks is null ? null : new LocalLeakChecker(leaks));

    public static IReadOnlyList<EntryCheck> Run(IEnumerable<VaultEntry> entries, ILeakChecker? leaks)
    {
        var list = entries.ToList();
        var reused = list.Where(e => e.Password.Length > 0).GroupBy(e => e.Password, StringComparer.Ordinal)
            .Where(g => g.Count() > 1).SelectMany(g => g).Select(e => e.Uuid).ToHashSet();
        var results = new List<EntryCheck>();
        foreach (var e in list)
        {
            var issues = CheckOne(e.Password, leaks, out var form);
            if (reused.Contains(e.Uuid)) issues |= PasswordIssue.Reused;
            if (issues != PasswordIssue.None) results.Add(new EntryCheck(e, issues, form));
        }
        return results.OrderBy(r => r.Issues.HasFlag(PasswordIssue.Leaked) ? 0 : r.Issues.HasFlag(PasswordIssue.SimpleFormLeaked) ? 1 : r.Issues.HasFlag(PasswordIssue.Reused) ? 2 : 3)
            .ThenBy(r => r.Entry.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
    }
}
