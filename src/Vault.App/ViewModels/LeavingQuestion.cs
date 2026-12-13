// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Vault.App.Services;
using Vault.Core.Server;

namespace Vault.App.ViewModels;

/// <summary>
/// How items leaving their key (see ServerVault.PrepareLeavingAsync) are said to the person: one line per item, in plain
/// words, and every secret also found in an item that stays, by name.
/// </summary>
public static class LeavingQuestion
{
    /// <summary>
    /// The question before a move (<paramref name="move"/>) of items leaving their key, or null when none needs a look (see
    /// LeavingItem.NeedsLook): the ones whose content could not be checked with everything that leaves with them, then the
    /// secrets found in other items.
    /// </summary>
    public static string? Text(IReadOnlyList<LeavingItem> details, bool move)
    {
        var parts = new List<string>();
        var unchecked_ = details.Where(d => !d.OwnKey || d.KeyGivenHere || d.Suspect is not null).ToList();
        if (unchecked_.Count > 0) parts.Add(Loc.Instance.Format("Bulk_KeylessAsk", string.Join("\n", unchecked_.Select(Line))));
        if (Same(details, move) is { } same) parts.Add(same);
        return parts.Count == 0 ? null : string.Join("\n\n", parts);
    }

    /// <summary>
    /// One item leaving its key, as listed in the question: its title, and for one whose content could not be checked
    /// everything that leaves with it, in plain words ("nome utente e password"), then in brackets how many old passwords and
    /// hidden fields, and whether its key was given here.
    /// </summary>
    public static string Line(LeavingItem i)
    {
        var loc = Loc.Instance;
        if (i.OwnKey && !i.KeyGivenHere && i.Suspect is null) return "• " + i.Title;
        // Why it looks odd, on a line of its own under it.
        var why = i.Suspect is { } s ? "\n  " + loc["Leaving_Suspect_" + s] : "";
        if (i.Fields is not { } fields) return "• " + loc.Format("Leaving_NotRead", i.Title) + why;
        var words = fields.Where(f => f != "Other").Select(Word).ToList();
        // The extra fields by their own names, never mixed with the standard parts whatever they are called.
        words.AddRange((i.CustomFields ?? []).Select(n => n.Length == 0 ? loc["Leaving_Unnamed"] : loc.Format("Leaving_Field", n)));
        if (fields.Contains("Other")) words.Add(loc["Leaving_Other"]);
        var list = words.Count == 0 ? loc["Leaving_Nothing"] : List(words);
        var notes = new List<string>
        {
            loc.Count("Leaving_History", i.History),
            loc.Count("Leaving_Hidden", i.Hidden),
        };
        if (i.KeyGivenHere) notes.Add(loc["Leaving_KeyGivenHere"]);
        return "• " + loc.Format("Leaving_Line", i.Title, list, string.Join(", ", notes)) + why;
    }

    /// <summary>
    /// Every secret of the items leaving that another item holds too, staying where it is (see SameSecret), one sentence each,
    /// then what to do: null when none.
    /// </summary>
    public static string? Same(IReadOnlyList<LeavingItem> details, bool move)
    {
        var loc = Loc.Instance;
        var same = details.SelectMany(d => (d.Same ?? []).Select(s => (d.Title, s))).ToList();
        if (same.Count == 0) return null;
        var lines = same.Select(x => x.s.What == "Password"
            ? loc.Format(x.s.OtherReserved ? "Leaving_SamePasswordReserved" : "Leaving_SamePasswordPersonal", x.Title, x.s.Other)
            : loc.Format(x.s.OtherReserved ? "Leaving_SameValueReserved" : "Leaving_SameValuePersonal", x.Title, x.s.Other, SecretWord(x.s.What)));
        var stop = loc[move ? "Leaving_DontMove" : "Leaving_DontGoOn"];
        var advice = same.Count == 1 && same[0].s.What == "Password" ? loc.Format("Leaving_SameAdviceOne", stop) : loc.Format("Leaving_SameAdviceMany", stop);
        return string.Join("\n", lines) + "\n" + advice;
    }

    private static string Word(string part) => part switch
    {
        "UserName" => Loc.Instance["Leaving_UserName"],
        "Password" => Loc.Instance["Leaving_Password"],
        "URL" => Loc.Instance["Leaving_Url"],
        "Notes" => Loc.Instance["Leaving_Notes"],
        "OTP" => Loc.Instance["Leaving_Otp"],
        "Passkey" => Loc.Instance["Leaving_Passkey"],
        "Card" => Loc.Instance["Leaving_Card"],
        "Identity" => Loc.Instance["Leaving_Identity"],
        "SshKey" => Loc.Instance["Leaving_SshKey"],
        _ => Loc.Instance["Leaving_Other"],
    };

    /// <summary>What a secret found twice is, in plain words (see SameSecret.What).</summary>
    private static string SecretWord(string what) => what switch
    {
        "History" => Loc.Instance["Leaving_OldPassword"],
        _ when what.StartsWith("Field:", StringComparison.Ordinal) => what.Length == 6 ? Loc.Instance["Leaving_Unnamed"] : Loc.Instance.Format("Leaving_Field", what[6..]),
        _ => Word(what),
    };

    /// <summary>"a, b e c".</summary>
    private static string List(IReadOnlyList<string> words) =>
        words.Count == 1 ? words[0] : string.Join(", ", words.Take(words.Count - 1)) + Loc.Instance["Leaving_And"] + words[^1];
}
