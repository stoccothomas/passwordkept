using Passwordlisted.Core;
using Vault.Core.Kdbx;
using Vault.Core.Model;
using Vault.Core.Security;

namespace Vault.Tests;

/// <summary>Every bucket of the database, holding only the given passwords.</summary>
internal sealed class ListSource(IEnumerable<string> leaked) : IRangeSource
{
    private readonly Dictionary<int, uint[]> _buckets = leaked.Select(PasswordHash.FromPassword)
        .GroupBy(h => h.Prefix).ToDictionary(g => g.Key, g => g.Select(h => h.Fingerprint).Distinct().Order().ToArray());

    public Task<(uint[] Fingerprints, long Bytes)> GetBucketAsync(int prefix, int minOccurrences, CancellationToken ct) =>
        Task.FromResult((_buckets.TryGetValue(prefix, out var f) ? f : [], 0L));
}

public sealed class SecurityTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    private async Task<LeakDatabase> Leaks(params string[] leaked)
    {
        var path = Path.Combine(_dir, "leaks.pwld");
        await new DatabaseBuilder(new ListSource(leaked), path, PasswordHash.BucketCount) { BatchSize = 1 << 20 }.BuildAsync(null, default);
        return LeakDatabase.Open(path);
    }

    [Fact]
    public async Task Finds_leaked_simple_form_weak_and_reused()
    {
        using var leaks = await Leaks("password", "juventus", "123456");
        var db = VaultDatabase.Create("x", new CompositeKey("k"), Kdf.NewArgon2id(iterations: 2, memory: 1 << 20));
        db.Root.AddEntry("Trapelata", "", "password");
        db.Root.AddEntry("Forma semplice", "", "Juventus2024!!");
        db.Root.AddEntry("Corta", "", "kX9!a");
        db.Root.AddEntry("Uno", "", "stessa-password-lunga-e-buona");
        db.Root.AddEntry("Due", "", "stessa-password-lunga-e-buona");
        db.Root.AddEntry("Buona", "", "tigre-lampada-fiume-nuvola-ago");
        db.Root.AddEntry("Vuota", "", "");
        var report = SecurityCheck.Run(db.Entries(), leaks);
        PasswordIssue Of(string t) => report.FirstOrDefault(r => r.Entry.Title == t)?.Issues ?? PasswordIssue.None;
        Assert.True(Of("Trapelata").HasFlag(PasswordIssue.Leaked));
        Assert.Equal(PasswordIssue.SimpleFormLeaked, Of("Forma semplice"));
        Assert.Equal("juventus", report.Single(r => r.Entry.Title == "Forma semplice").LeakedForm);
        Assert.Equal(PasswordIssue.Weak, Of("Corta"));
        Assert.Equal(PasswordIssue.Reused, Of("Uno"));
        Assert.Equal(PasswordIssue.Reused, Of("Due"));
        Assert.Equal(PasswordIssue.None, Of("Buona"));
        Assert.Equal(PasswordIssue.None, Of("Vuota"));
        Assert.Equal("Trapelata", report[0].Entry.Title); // the worst first
    }

    [Fact]
    public async Task Server_ranges_give_the_same_answers_as_the_file()
    {
        using var leaks = await Leaks("password", "juventus", "123456", "kuddüs");
        var db = VaultDatabase.Create("x", new CompositeKey("k"), Kdf.NewArgon2id(iterations: 2, memory: 1 << 20));
        foreach (var (t, p) in new[] { ("Trapelata", "password"), ("Forma semplice", "Juventus2024!!"), ("Accenti", "kuddüs"),
                     ("Corta", "kX9!a"), ("Buona", "tigre-lampada-fiume-nuvola-ago"), ("Uno", "stessa-password-lunga"), ("Due", "stessa-password-lunga") })
            db.Root.AddEntry(t, "", p);
        // The "server": answers each range with the fingerprints of the file, as /api/pk/leaks/ranges does.
        var asked = new List<string>();
        var server = new Vault.Core.Server.ServerLeakChecker(prefixes =>
        {
            asked.AddRange(prefixes);
            var ranges = new System.Text.Json.Nodes.JsonObject();
            foreach (var p in prefixes) ranges[p] = Convert.ToBase64String(RiceCoding.Encode(leaks.ReadBucket(Convert.ToInt32(p, 16))));
            return Task.FromResult<System.Text.Json.Nodes.JsonObject?>(new() { ["ranges"] = ranges });
        });
        var passwords = db.Entries().Select(e => e.Password).ToList();
        // Before the ranges arrive nothing is called leaked (only weak and reused).
        Assert.DoesNotContain(SecurityCheck.Run(db.Entries(), server), r => r.Issues.HasFlag(PasswordIssue.Leaked));
        Assert.False(server.Has(passwords));
        Assert.True(await server.PrefetchAsync(passwords));
        Assert.True(server.Has(passwords));
        Assert.All(asked, p => Assert.Matches("^[0-9A-F]{5}$", p)); // only 5 characters of each hash leave
        var local = SecurityCheck.Run(db.Entries(), leaks).Select(r => (r.Entry.Title, r.Issues, r.LeakedForm)).ToList();
        var remote = SecurityCheck.Run(db.Entries(), server).Select(r => (r.Entry.Title, r.Issues, r.LeakedForm)).ToList();
        Assert.Equal(local, remote);
        Assert.Contains(remote, r => r.Title == "Accenti" && r.Issues.HasFlag(PasswordIssue.Leaked));
        Assert.Contains(remote, r => r.Title == "Forma semplice" && r.Issues == PasswordIssue.SimpleFormLeaked);
        // Asked again, nothing new is fetched.
        var count = asked.Count;
        Assert.True(await server.PrefetchAsync(passwords));
        Assert.Equal(count, asked.Count);
    }

    [Fact]
    public async Task Server_unreachable_leaves_weak_and_reused()
    {
        var server = new Vault.Core.Server.ServerLeakChecker(_ => throw new HttpRequestException("down"));
        Assert.False(await server.PrefetchAsync(["password"]));
        Assert.True(server.Failed);
        Assert.Equal(PasswordIssue.Weak, SecurityCheck.CheckOne("ciao1234", server, out _));
    }

    [Fact]
    public void Without_a_database_only_weak_and_reused()
    {
        Assert.Equal(PasswordIssue.Weak, SecurityCheck.CheckOne("ciao1234", (ILeakChecker?)null, out _));
        Assert.Equal(PasswordIssue.None, SecurityCheck.CheckOne("tigre-lampada-fiume-nuvola-ago", (ILeakChecker?)null, out _));
    }

    [Fact]
    public async Task Generated_passwords_have_no_issue()
    {
        using var leaks = await Leaks("password");
        for (var i = 0; i < 200; i++)
        {
            var p = PasswordGenerator.Characters(16, CharacterKinds.All);
            Assert.Equal(PasswordIssue.None, SecurityCheck.CheckOne(p, leaks, out _) & ~PasswordIssue.Weak);
        }
    }
}
