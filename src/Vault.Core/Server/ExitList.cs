// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Model;

namespace Vault.Core.Server;

/// <summary>A member who left the organization: their exit list stays available.</summary>
public sealed record FormerMember(Guid Id, string Email, string? Name, DateTime? Ended);

/// <summary>What a member could reach in one collection (as the server recorded it).</summary>
public sealed record ExitCollection(Guid Id, bool CanEdit, bool SawPasswords, bool Reserved, bool Current);

/// <summary>What the server knows of a member who leaves: ids, permissions and dates, nothing of the items.</summary>
public sealed record ExitListData(Guid MemberId, string Email, string? Name, string Status, DateTime? Reference, DateTime? Ended, DateTime? LastSync,
    bool AllItems, IReadOnlyList<ExitCollection> Collections, IReadOnlyList<(Guid Id, IReadOnlyList<Guid> Collections)> Items,
    IReadOnlyDictionary<Guid, DateTime> Opened, IReadOnlyDictionary<Guid, DateTime> Marks)
{
    public static ExitListData Parse(JsonObject r)
    {
        static DateTime? Date(JsonNode? n) =>
            DateTime.TryParse(n?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : null;
        Dictionary<Guid, DateTime> Dates(string name) => (r[name]?.AsArray() ?? []).OfType<JsonObject>()
            .Where(o => Guid.TryParse(o["id"]?.ToString(), out _) && Date(o["date"]) is not null)
            .GroupBy(o => Guid.Parse(o["id"]!.ToString())).ToDictionary(g => g.Key, g => g.Max(o => Date(o["date"])!.Value));
        return new ExitListData(
            Guid.Parse(r["id"]!.ToString()), r["email"]?.ToString() ?? "", r["name"]?.ToString() is { Length: > 0 } n ? n : null,
            r["status"]?.ToString() ?? "active", Date(r["reference"]), Date(r["ended"]), Date(r["lastSync"]), (bool?)r["allItems"] ?? false,
            (r["collections"]?.AsArray() ?? []).OfType<JsonObject>().Select(c => new ExitCollection(Guid.Parse(c["id"]!.ToString()),
                (bool?)c["canEdit"] ?? true, (bool?)c["sawPasswords"] ?? true, (bool?)c["reserved"] ?? false, (bool?)c["current"] ?? false)).ToList(),
            (r["items"]?.AsArray() ?? []).OfType<JsonObject>().Select(i => (Guid.Parse(i["id"]!.ToString()),
                (IReadOnlyList<Guid>)(i["collectionIds"]?.AsArray() ?? []).Select(x => Guid.Parse(x!.ToString())).ToList())).ToList(),
            Dates("openedItems"), Dates("marks"));
    }
}

/// <summary>How urgent changing an item is.</summary>
public enum ExitPriority
{
    /// <summary>Of a reserved collection, and the member opened it: the server logged it.</summary>
    Opened = 0,
    /// <summary>Of a normal collection: the member's devices received it (the Bitwarden apps keep a copy).</summary>
    Received = 1,
    /// <summary>Of a reserved collection, never opened: the member never had its password.</summary>
    NoNeed = 2,
}

public enum ExitReason { OpenedReserved, CouldEdit, ReadOnly, PasswordHidden, ReservedNotOpened }

/// <summary>One line of the exit list, built by an administrator's Passwordkept with the items it can open.</summary>
public sealed record ExitItem(Guid CipherId, VaultEntry Entry, string Collection, ExitPriority Priority, ExitReason Reason,
    DateTime? LastOpened, DateTime? Changed, bool ChangedSince, bool Marked)
{
    public bool Done => ChangedSince || Marked;
}

/// <summary>The exit list as shown: the items of the administrator's view, and how many others the administrator cannot see.</summary>
public sealed record ExitList(ExitListData Data, IReadOnlyList<ExitItem> Items, int NotVisible)
{
    public int ToChange => Items.Count(i => i.Priority != ExitPriority.NoNeed && !i.Done);
    public int Changed => Items.Count(i => i.Priority != ExitPriority.NoNeed && i.Done);
    public int NoNeed => Items.Count(i => i.Priority == ExitPriority.NoNeed);

    /// <summary>The list as CSV (no passwords): title, user, address, collection, priority, status, last opened.</summary>
    public string ToCsv(Func<ExitItem, string> priority, Func<ExitItem, string> status)
    {
        // A cell starting like a formula is kept as text by the spreadsheet.
        static string Cell(string s)
        {
            if (s.Length > 0 && "=+-@\t".Contains(s[0])) s = "'" + s;
            return Quoted(s);
        }
        static string Quoted(string s) => s.IndexOfAny([';', ',', '"', '\n', '\r']) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
        var sb = new StringBuilder();
        sb.AppendLine("Title,UserName,URL,Collection,Priority,Status,LastOpened");
        foreach (var i in Items)
            sb.AppendLine(string.Join(",", new[] { i.Entry.Title, i.Entry.UserName, i.Entry.Url, i.Collection, priority(i), status(i),
                i.LastOpened?.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "" }.Select(Cell)));
        return sb.ToString();
    }
}
