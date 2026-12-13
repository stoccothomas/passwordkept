// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Passwordlisted.Core;

namespace Vault.Core.Security;

/// <summary>Where a hash is looked up among the leaked passwords: the file on this computer or the server of the company.</summary>
public interface ILeakChecker
{
    LookupResult Check(PasswordHash hash);
}

/// <summary>The database on this computer (the same file Passwordlisted uses).</summary>
public sealed class LocalLeakChecker(LeakDatabase database) : ILeakChecker
{
    public LeakDatabase Database { get; } = database;
    public LookupResult Check(PasswordHash hash) => Database.Check(hash);
}

public static class LeakLookup
{
    /// <summary>
    /// A password, as <see cref="LeakDatabase.Check(string)"/> does it: under its NTLM hash and, for one with
    /// non-ASCII letters, under the hash of its UTF-8 bytes read as Windows-1252.
    /// </summary>
    public static LookupResult Check(ILeakChecker checker, string password)
    {
        var result = checker.Check(PasswordHash.FromPassword(password));
        if (result == LookupResult.Found || PasswordHash.Utf8ReadAsWindows1252(password) is not { } form) return result;
        var second = checker.Check(PasswordHash.FromPassword(form));
        return second == LookupResult.Found ? LookupResult.Found : result != LookupResult.NotFound ? result : second;
    }

    /// <summary>Every hash a check of this password may look up: the password, its simpler forms, their Windows-1252 readings.</summary>
    public static IEnumerable<PasswordHash> HashesFor(string password)
    {
        if (password.Length == 0) yield break;
        foreach (var p in PasswordPatterns.BaseVariants(password).Prepend(password))
        {
            yield return PasswordHash.FromPassword(p);
            if (PasswordHash.Utf8ReadAsWindows1252(p) is { } form) yield return PasswordHash.FromPassword(form);
        }
    }
}
