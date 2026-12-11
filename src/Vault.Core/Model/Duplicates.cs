// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.Core.Browser;

namespace Vault.Core.Model;

/// <summary>
/// Accounts entered twice, often by importing the same passwords from two programs: the same site,
/// the same user name and the same password. Merging keeps the oldest one, adds to it what only the
/// others have (notes, extra fields, attachments, tags, other addresses) and moves the others to the
/// recycle bin, so nothing is lost.
/// </summary>
public static class Duplicates
{
    /// <summary>
    /// What makes two accounts the same: site (or title when there is no address), user name, password.
    /// The site is the registered name, so "us04web.zoom.us" and "zoom.us" are one; see <see cref="SiteMatch.Site"/>.
    /// </summary>
    public static string? Key(VaultEntry e)
    {
        if (e.IsNote || e.Password.Length == 0) return null;
        var site = SiteMatch.Site(e.Url) ?? (e.Url.Trim().Length > 0 ? e.Url.Trim().ToLowerInvariant() : "title:" + e.Title.Trim().ToLowerInvariant());
        return site + "\n" + e.UserName.Trim().ToLowerInvariant() + "\n" + e.Password;
    }

    /// <summary>
    /// The groups of duplicates, outside the recycle bin; in each group the account kept comes first.
    /// <paramref name="apart"/>: two accounts the user said are different (two customers of the same service),
    /// never put in the same group.
    /// </summary>
    public static List<List<VaultEntry>> Find(IEnumerable<VaultEntry> entries, Func<VaultEntry, VaultEntry, bool>? apart = null) =>
        entries.Where(e => !e.IsInRecycleBin)
            .Select((e, i) => (Entry: e, Key: Key(e), Index: i))
            .Where(x => x.Key is not null)
            .GroupBy(x => x.Key!, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            // Two different passkeys are two accounts on the site: not merged, one would be lost.
            .Where(g => g.Select(x => x.Entry.Passkey?.CredentialId).OfType<string>().Distinct(StringComparer.Ordinal).Count() <= 1)
            // Same creation second (an import): the one that comes first in the archive, every time.
            .Select(g => g.OrderBy(x => x.Entry.Created).ThenBy(x => x.Index).Select(x => x.Entry).ToList())
            .SelectMany(g => apart is null ? [g] : Split(g, apart))
            .Where(g => g.Count > 1)
            .OrderBy(g => g[0].Title, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

    /// <summary>A group divided so that no two accounts said to be different end up together; the order stays.</summary>
    private static IEnumerable<List<VaultEntry>> Split(List<VaultEntry> group, Func<VaultEntry, VaultEntry, bool> apart)
    {
        var parts = new List<List<VaultEntry>>();
        foreach (var e in group)
        {
            var part = parts.FirstOrDefault(p => !p.Any(o => apart(o, e)));
            if (part is null) parts.Add([e]);
            else part.Add(e);
        }
        return parts;
    }

    /// <summary>The key that remembers two accounts are different, the same whichever comes first.</summary>
    public static string PairKey(VaultEntry a, VaultEntry b) =>
        string.CompareOrdinal(a.Uuid, b.Uuid) < 0 ? a.Uuid + "|" + b.Uuid : b.Uuid + "|" + a.Uuid;

    /// <summary>Merges a group (as <see cref="Find"/> gives it) into its first account and returns it.</summary>
    public static VaultEntry Merge(IReadOnlyList<VaultEntry> group)
    {
        var keep = group[0];
        var others = group.Skip(1).ToList();
        keep.Edit(ed =>
        {
            if (keep.Title.Trim().Length == 0 && others.FirstOrDefault(o => o.Title.Trim().Length > 0) is { } titled) ed.Title = titled.Title;
            if (keep.Url.Trim().Length == 0 && others.FirstOrDefault(o => o.Url.Trim().Length > 0) is { } withUrl) ed.Url = withUrl.Url;

            // Notes: each different text once.
            var notes = keep.Notes.Trim();
            foreach (var o in others)
            {
                var n = o.Notes.Trim();
                if (n.Length == 0 || notes.Contains(n, StringComparison.Ordinal)) continue;
                notes = notes.Length == 0 ? n : notes + "\n\n" + n;
            }
            if (notes != keep.Notes.Trim()) ed.Notes = notes;

            // Addresses: the other sites go into "KP2A_URL" fields, as KeePassXC and Keepass2Android keep them.
            var urls = new List<string> { Address(keep.Url) };
            urls.AddRange(keep.CustomFields.Where(c => c.Name.StartsWith("KP2A_URL", StringComparison.Ordinal)).Select(c => Address(c.Value)));
            foreach (var u in others.SelectMany(o => new[] { o.Url }.Concat(o.CustomFields.Where(c => c.Name.StartsWith("KP2A_URL", StringComparison.Ordinal)).Select(c => c.Value))))
            {
                var url = u.Trim();
                if (url.Length == 0 || urls.Contains(Address(url), StringComparer.Ordinal)) continue;
                urls.Add(Address(url));
                ed.Set(FreeName(keep, "KP2A_URL"), url, protect: false);
            }

            // Extra fields: a missing one is added; a field with the same name and another value is kept as "name (2)".
            foreach (var f in others.SelectMany(o => o.CustomFields).Where(c => !c.Name.StartsWith("KP2A_URL", StringComparison.Ordinal)
                                                                              && !c.Name.StartsWith(Passkey.Prefix, StringComparison.Ordinal)))
            {
                var mine = keep.CustomFields.FirstOrDefault(c => c.Name == f.Name);
                if (mine is not null && mine.Value == f.Value) continue;
                if (keep.CustomFields.Any(c => c.Value == f.Value && c.Name.StartsWith(f.Name, StringComparison.Ordinal))) continue;
                ed.Set(mine is null ? f.Name : FreeName(keep, f.Name), f.Value, f.Protected);
            }

            // The passkey, whole: the one of another copy when this one has none.
            if (keep.Passkey is null && others.Select(o => o.Passkey).FirstOrDefault(k => k is not null) is { } passkey) ed.SetPasskey(passkey);

            // Attachments, tags and the favourite star.
            foreach (var o in others)
                foreach (var a in o.Attachments)
                {
                    if (keep.Attachments.Any(k => k.Name == a.Name && k.Size == a.Size)) continue;
                    if (o.AttachmentData(a.Name) is not { } data) continue;
                    ed.AddAttachment(keep.Attachments.Any(k => k.Name == a.Name) ? FreeAttachmentName(keep, a.Name) : a.Name, data);
                }
            ed.Tags = keep.Tags.Concat(others.SelectMany(o => o.Tags)).ToList();
        });
        foreach (var o in others) o.Delete();
        return keep;
    }

    /// <summary>An address written so that "https://www.amazon.it/" and "amazon.it" count as the same.</summary>
    private static string Address(string url)
    {
        url = url.Trim();
        if (SiteMatch.Host(url) is not { } host) return url.ToLowerInvariant();
        var withScheme = url.Contains("://", StringComparison.Ordinal) ? url : "https://" + url;
        var path = Uri.TryCreate(withScheme, UriKind.Absolute, out var u) ? u.PathAndQuery.TrimEnd('/') : "";
        return host + path;
    }

    private static string FreeName(VaultEntry e, string name)
    {
        if (name == "KP2A_URL")
        {
            for (var i = 1; ; i++)
                if (!e.CustomFields.Any(c => c.Name == $"KP2A_URL_{i}")) return $"KP2A_URL_{i}";
        }
        for (var i = 2; ; i++)
            if (!e.CustomFields.Any(c => c.Name == $"{name} ({i})")) return $"{name} ({i})";
    }

    private static string FreeAttachmentName(VaultEntry e, string name)
    {
        var stem = Path.GetFileNameWithoutExtension(name);
        var ext = Path.GetExtension(name);
        for (var i = 2; ; i++)
            if (!e.Attachments.Any(a => a.Name == $"{stem} ({i}){ext}")) return $"{stem} ({i}){ext}";
    }
}
