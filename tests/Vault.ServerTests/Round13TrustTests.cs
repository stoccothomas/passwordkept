using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using Vault.Core.Bitwarden;
using Vault.Core.Server;

namespace Vault.ServerTests;
/// <summary>
/// The kinds of the collections, round 13: a pin written before 0.3.44 remembers nothing of the kinds; two decisions on a
/// kind with one number are never both taken by the server; what is tagged in the background is written to the pins
/// without waiting for the interface and without failing; a collection the server says reserved waits for a confirmation
/// of its own; a group without a name reads back as it was written. Each test must fail without its fix.
/// </summary>
public sealed class Round13TrustTests : IDisposable
{
    private readonly ServerFixture _server = new();
    private const string Pw = "Una password principale lunga 2026!";
    private const string Url = "http://localhost";
    public void Dispose() => _server.Dispose();

    /// <summary>Changes the answers of the server, and keeps what the client sent.</summary>
    private sealed class Lying(HttpMessageHandler inner, Func<string, string, JsonObject, bool> change) : DelegatingHandler(inner)
    {
        public readonly List<(string Method, string Path, string Body)> Sent = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
            lock (Sent) Sent.Add((request.Method.Method, request.RequestUri!.AbsolutePath, body));
            var answer = await base.SendAsync(request, ct);
            if (!answer.IsSuccessStatusCode) return answer;
            var text = await answer.Content.ReadAsStringAsync(ct);
            JsonNode? node;
            try { node = JsonNode.Parse(text); } catch { return answer; }
            if (node is not JsonObject json || !change(request.Method.Method, request.RequestUri!.AbsolutePath, json)) return answer;
            answer.Content = new StringContent(json.ToJsonString(), Encoding.UTF8, "application/json");
            return answer;
        }
    }

    private Lying? _last;

    private async Task<ServerAccount> Account(string email, bool register = true, Func<string, string, JsonObject, bool>? lie = null)
    {
        if (register) await ServerAccount.RegisterAsync(Url, email, Pw, null, _server.Invite(email), _server.Server.CreateHandler());
        var handler = _last = new Lying(_server.Server.CreateHandler(), lie ?? ((_, _, _) => false));
        return await ServerAccount.SignInAsync(Url, email, Pw, "device-" + email, "Test", handler);
    }

    private static async Task<OrgInfo> Reload(ServerAccount a) { await new ServerVault(a).LoadAsync(); return a.Orgs.Values.Single(); }

    private static Func<ServerAccount, string?> Check(OrgKeyPins pins) => a => pins.Check(Url, a) is { } r ? r.Kind + "" : null;

    private string? TagOf(Guid col) => _server.Db(db => db.Collections.Single(c => c.Id == col).KindTag);
    private CollectionKind.Tag? Kind(OrgInfo org, Guid c, string name) => CollectionKind.Read(org.ReservedKey!, org.Id, c, name, TagOf(c));
    private static string Part(string pin, int i) => pin.Split('|') is var p && p.Length > i ? p[i] : "";
    private static bool Reserved(ServerVault v, string group) => v.IsReservedGroup(v.Database.Groups().Single(g => g.Name == group));

    private static async Task WaitUntil(Func<bool> done)
    {
        for (var i = 0; i < 200 && !done(); i++) await Task.Delay(25);
        Assert.True(done());
    }

    private static Dictionary<Guid, CollectionKind.Tag> MadeHere(ServerAccount a, Guid org) =>
        (Dictionary<Guid, CollectionKind.Tag>)typeof(ServerAccount).GetMethod("KindTagsHereOf", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(a, [org])!;

    /// <summary>An owner, its organization (first collection "Clienti"), reserved Banche with one item, Marco confirmed in both.</summary>
    private async Task<(ServerAccount Owner, ServerAdmin A, OrgInfo Org, Guid Banche, Guid Clienti)> OrgWithBanche()
    {
        var owner = await Account("titolare@esempio.it");
        var a = new ServerAdmin(owner, new MemberKeyPins(new Dictionary<string, string>()));
        await a.CreateOrganizationAsync("Azienda", "Clienti");
        var org = await Reload(owner);
        var r = await a.CreateCollectionAsync(org, "Banche", reserved: true);
        var d = (await a.CollectionsAsync(org)).Single(c => c.Name == "Clienti").Id;
        await a.InviteAsync(org, ["marco@esempio.it"], 2, new[] { r, d }.Select(c => new CollectionAccess(c, false, false)));
        await Account("marco@esempio.it");
        foreach (var m in (await a.MembersAsync(org)).Where(m => m.Status == 1)) await a.ConfirmAsync(org, m);
        var ov = new ServerVault(owner); await ov.LoadAsync();
        ov.Database.Groups().Single(g => g.Name == "Banche").AddEntry("Banca esistente", "tt", "pw-old", "https://b.example.com", "");
        ov.Database.Save();
        return (owner, a, org, r, d);
    }

    private async Task<ServerVault> Read(string email, OrgKeyPins pins, Func<string, string, JsonObject, bool>? lie = null)
    {
        var acc = await Account(email, register: false, lie: lie);
        acc.MadeHere = pins.PinMadeHere;
        var v = new ServerVault(acc) { KeyCheck = Check(pins) };
        await v.LoadAsync(); await v.Retagging;
        return v;
    }

    // ================================================================== pins written before 0.3.44

    /// <summary>
    /// A pin written before 0.3.44 with another mark remembers Clienti as reserved in its third part: not read, for the
    /// kinds such a computer is a new one. Clienti, ordinary by its valid tag, is ordinary at once (not held reserved
    /// without a number, nor tagged reserved by the owner's computer), and the pin is written again without it. The keys
    /// of the pin are read as before; Banche, reserved by its tag, is remembered again. Without any mark (as 0.3.44 and
    /// 0.3.45 wrote a pin without a number): Clienti is held reserved here, waiting for an administrator, but never tagged
    /// reserved by the owner's computer (see Round14TrustTests.CR2).
    /// </summary>
    [Theory]
    [InlineData("2")]
    [InlineData("1")]
    [InlineData(null)]
    public async Task A_pin_written_before_0_3_44_remembers_no_reserved_collection(string? mark)
    {
        var (_, _, org, r, d) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        await Read("titolare@esempio.it", op);
        var key = store.Keys.Single();
        var good = store[key].Split('|');
        string[] old = mark is null ? [good[0], good[1], $"{d},{r}"] : [good[0], good[1], $"{d},{r}", good[3], good[4], "", mark, "", ""];
        store[key] = string.Join("|", old);
        var tagBefore = TagOf(d);
        var v = await Read("titolare@esempio.it", op);
        Assert.Equal(mark is null, Reserved(v, "Clienti"));
        Assert.Equal(mark is null, v.Account.Orgs[org.Id].KindUnconfirmed.Contains(d));
        Assert.True(Reserved(v, "Banche"));
        Assert.Equal(tagBefore, TagOf(d));
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, d, "Clienti"));
        Assert.Equal(good[..2], store[key].Split('|')[..2]);
        Assert.DoesNotContain(d.ToString(), Part(store[key], 2));
        Assert.Equal(mark is null, Part(store[key], 9).Contains(d.ToString(), StringComparison.Ordinal));
        Assert.Contains(r.ToString(), Part(store[key], 2));
        Assert.Equal("3", Part(store[key], 6));
    }

    // ================================================================== two decisions with one number

    /// <summary>
    /// The server keeps a tag of a kind only when its number is above the one it holds (the same for a rename): one
    /// numbered alike, or below, is refused as changed meanwhile, and the tag it holds stays. Only the number written in
    /// the tag is read.
    /// </summary>
    [Fact]
    public async Task The_server_keeps_only_a_kind_numbered_above_the_one_it_holds()
    {
        var (owner, _, org, _, d) = await OrgWithBanche();
        var kept = TagOf(d)!;
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, d, "Clienti"));
        async Task<HttpStatusCode> Put(object body)
        {
            try { await owner.Api.PutAsync($"api/organizations/{org.Id}/collections/{d}", body); return HttpStatusCode.OK; }
            catch (ServerRefusedException e) { return e.Status; }
        }
        string Tag(bool reserved, long n, string name = "Clienti") => CollectionKind.Make(org.ReservedKey!, org.Id, d, name, reserved, n);
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { reserved = true, kindTag = Tag(true, 1) }));
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { kindTag = Tag(true, 1) }));
        Assert.Equal(kept, TagOf(d));
        Assert.False(_server.Db(db => db.Collections.Single(c => c.Id == d)).Reserved);
        // The same tag again changes nothing and is no conflict.
        Assert.Equal(HttpStatusCode.OK, await Put(new { kindTag = kept }));
        Assert.Equal(HttpStatusCode.OK, await Put(new { reserved = true, kindTag = Tag(true, 2) }));
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { reserved = false, kindTag = Tag(false, 2) }));
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { kindTag = Tag(false, 1) }));
        // A rename keeps its number: taken at the same one, never below it.
        var renamed = BwCrypto.Encrypt("Clienti 2026", org.Key!);
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { name = renamed, kindTag = Tag(true, 1, "Clienti 2026") }));
        Assert.Equal(HttpStatusCode.OK, await Put(new { name = renamed, kindTag = Tag(true, 2, "Clienti 2026") }));
        Assert.Equal(new CollectionKind.Tag(true, 2), Kind(org, d, "Clienti 2026"));
        // A same number without a new name is no rename.
        Assert.Equal(HttpStatusCode.Conflict, await Put(new { name = renamed, kindTag = Tag(false, 2, "Clienti 2026") }));
        Assert.Equal(new CollectionKind.Tag(true, 2), Kind(org, d, "Clienti 2026"));
    }

    /// <summary>
    /// Two computers of the owner read Clienti ordinary (number 1). One makes it reserved (2); the other, on its reading of
    /// before, decides otherwise (ordinary, confirmed again) at the same number: refused, said as changed meanwhile, read
    /// again. Its next try is above. The very same decision at the same number is the same tag: no conflict.
    /// </summary>
    [Fact]
    public async Task Two_decisions_taken_at_once_on_the_same_reading_are_never_both_kept()
    {
        var (_, _, org, _, d) = await OrgWithBanche();
        var v1 = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var v2 = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        await v1.SetCollectionReservedAsync(org.Id, d, true);
        Assert.Equal(new CollectionKind.Tag(true, 2), Kind(org, d, "Clienti"));
        var mine = TagOf(d);
        await Assert.ThrowsAsync<KindChangedMeanwhileException>(() => v2.SetCollectionReservedAsync(org.Id, d, false, []));
        Assert.Equal(mine, TagOf(d));
        // Read again by the refusal: it sees the reserved decision, and its own decision now is numbered above it.
        Assert.True(Reserved(v2, "Clienti"));
        await v2.SetCollectionReservedAsync(org.Id, d, false, []);
        Assert.Equal(new CollectionKind.Tag(false, 3), Kind(org, d, "Clienti"));
    }

    // ================================================================== tagged in the background

    /// <summary>
    /// Writing to the pins what was tagged in the background fails: written to the error log, never a failed tagging; the
    /// decision stays noted for the next check of the keys.
    /// </summary>
    [Fact]
    public async Task A_failure_while_noting_a_background_tag_is_logged_and_never_fails_the_tagging()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var op = new OrgKeyPins(new Dictionary<string, string>());
        await Read("titolare@esempio.it", op);
        _server.Db(db => { db.Collections.Single(x => x.Id == r).KindTag = null; return db.SaveChanges(); });
        var acc = await Account("titolare@esempio.it", register: false);
        acc.MadeHere = _ => throw new InvalidOperationException("the settings cannot be written");
        var errors = new ConcurrentQueue<Exception>();
        var v = new ServerVault(acc) { KeyCheck = Check(op), ErrorLogged = errors.Enqueue };
        await v.LoadAsync();
        await v.Retagging;
        Assert.True(v.Retagging.IsCompletedSuccessfully);
        Assert.Equal(new CollectionKind.Tag(true, 1), Kind(org, r, "Banche"));
        await WaitUntil(() => !errors.IsEmpty);
        Assert.IsType<InvalidOperationException>(errors.Single());
        Assert.Equal(new CollectionKind.Tag(true, 1), MadeHere(acc, org.Id)[r]);
    }

    /// <summary>A thread of an interface that never gets to what is posted to it (busy, or closing).</summary>
    private sealed class NeverRuns : SynchronizationContext
    {
        public int Posted;
        public override void Post(SendOrPostCallback d, object? state) => Interlocked.Increment(ref Posted);
        public override void Send(SendOrPostCallback d, object? state) => throw new InvalidOperationException("never sent");
    }

    /// <summary>
    /// What was tagged in the background is posted to the thread of the interface, never waited for: with a thread that
    /// never gets to it the tagging still ends, and the next reading takes the decision from what was noted.
    /// </summary>
    [Fact]
    public async Task A_background_tag_never_waits_for_the_interface()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var op = new OrgKeyPins(store);
        var v = await Read("titolare@esempio.it", op);
        var never = new NeverRuns();
        var note = (Task)typeof(ServerVault).GetMethod("NoteRetaggedAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
            .Invoke(v, [org.Id, new List<(Guid, CollectionKind.Tag)> { (r, new CollectionKind.Tag(true, 7)) }, never])!;
        Assert.Same(note, await Task.WhenAny(note, Task.Delay(10_000)));
        await note;
        Assert.Equal(1, never.Posted);
        Assert.DoesNotContain(r + ":7", Part(store.Values.Single(), 8));
        Assert.Equal(new CollectionKind.Tag(true, 7), MadeHere(v.Account, org.Id)[r]);
        await v.LoadAsync();
        Assert.Contains(r + ":7", Part(store.Values.Single(), 8));
    }

    /// <summary>
    /// The pins are written from the thread of the interface and from the tagging in the background at once, through
    /// separate OrgKeyPins on the one store of the settings: every write (and its save) one at a time, and the highest
    /// decision noted is the one remembered.
    /// </summary>
    [Fact]
    public async Task Pins_are_written_one_at_a_time()
    {
        var (_, _, org, r, _) = await OrgWithBanche();
        var store = new Dictionary<string, string>();
        var inside = 0;
        var overlaps = 0;
        void Saved()
        {
            if (Interlocked.Increment(ref inside) > 1) Interlocked.Increment(ref overlaps);
            Thread.Sleep(1);
            Interlocked.Decrement(ref inside);
        }
        var v = await Read("titolare@esempio.it", new OrgKeyPins(store, Saved));
        var acc = v.Account;
        var note = typeof(ServerAccount).GetMethod("NoteDecisionHere", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var start = new ManualResetEventSlim();
        var work = Enumerable.Range(0, 6).Select(t => Task.Run(() =>
        {
            start.Wait();
            for (var i = 1; i <= 40; i++)
            {
                var pins = new OrgKeyPins(store, Saved);
                if (t % 2 == 0)
                {
                    note.Invoke(acc, [org.Id, r, new CollectionKind.Tag(true, 10 + t * 100 + i)]);
                    pins.PinMadeHere(acc);
                }
                else
                {
                    Assert.Null(pins.Check(Url, acc));
                    Assert.Single(pins.PinnedOrganizations(Url, "titolare@esempio.it"));
                }
            }
        })).ToList();
        start.Set();
        await Task.WhenAll(work);
        Assert.Equal(0, overlaps);
        Assert.Single(store);
        Assert.Contains(r + ":" + (10 + 4 * 100 + 40), Part(store.Values.Single(), 8));
    }

    // ================================================================== said reserved by the server alone

    /// <summary>
    /// An administrator without the reserved key (or another program) makes Contratti reserved: no tag, the server alone
    /// says reserved. Listed to confirm, said reserved by the server, and never confirmed as normal together with others:
    /// "all at once" leaves it out; by itself it is confirmed as normal, or as reserved (a reserved tag of its own).
    /// </summary>
    [Fact]
    public async Task A_collection_the_server_says_reserved_is_confirmed_only_by_itself()
    {
        var (owner, a, org, _, _) = await OrgWithBanche();
        async Task<Guid> Make(string name, bool reserved) => Guid.Parse((await owner.Api.PostAsync($"api/organizations/{org.Id}/collections",
            new { name = BwCrypto.Encrypt(name, org.Key!), reserved }))!["id"]!.ToString());
        var x = await Make("Contratti", true);
        var y = await Make("Varie", false);
        var z = await Make("Archivio", true);
        var ov = await Read("titolare@esempio.it", new OrgKeyPins(new Dictionary<string, string>()));
        var oi = ov.Account.Orgs[org.Id];
        Assert.True(new[] { x, y, z }.All(oi.KindUnconfirmed.Contains));
        var cols = await a.CollectionsAsync(oi);
        Assert.True(cols.Single(c => c.Id == x) is { ToConfirm: true, ServerSaysReserved: true, Reserved: true });
        Assert.True(cols.Single(c => c.Id == y) is { ToConfirm: true, ServerSaysReserved: false });
        Assert.All(cols.Where(c => !c.ToConfirm), c => Assert.False(c.ServerSaysReserved));
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(org.Id, [x, y, z]));
        Assert.Null(TagOf(x));
        Assert.Null(TagOf(z));
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, y, "Varie"));
        Assert.Equal(1, await ov.ConfirmOrdinaryAsync(org.Id, [x]));
        Assert.Equal(new CollectionKind.Tag(false, 1), Kind(org, x, "Contratti"));
        await ov.SetCollectionReservedAsync(org.Id, z, true);
        Assert.Equal(new CollectionKind.Tag(true, 1), Kind(org, z, "Archivio"));
        Assert.True(Reserved(ov, "Archivio"));
        Assert.DoesNotContain(z, ov.Account.Orgs[org.Id].KindUnconfirmed);
    }

    // ================================================================== groups without a name

    /// <summary>
    /// A group without a name (under the organization, and a personal one), with a group inside it: written, and read back
    /// with the group without a name where it was and the group inside it one level up (see ServerVault.NormalPath: empty
    /// parts of a name are left out, as the Bitwarden apps show them); never renamed by itself afterwards.
    /// </summary>
    [Fact]
    public async Task A_group_without_a_name_stays_and_a_group_inside_it_reads_one_level_up()
    {
        var (_, _, _, _, _) = await OrgWithBanche();
        var op = new OrgKeyPins(new Dictionary<string, string>());
        var v = await Read("titolare@esempio.it", op);
        var orgGroup = v.Database.Groups().Single(g => g.Name == "Azienda");
        orgGroup.AddGroup("").AddGroup("Dentro").AddEntry("Nella raccolta", "u", "p", "", "");
        v.Database.Root.AddGroup("").AddGroup("Sotto").AddEntry("Personale", "u", "p", "", "");
        v.Database.Save();
        var again = await Read("titolare@esempio.it", op);
        var sent = _last!;
        var orgAgain = again.Database.Groups().Single(g => g.Name == "Azienda");
        Assert.Single(orgAgain.Groups, g => g.Name == "");
        Assert.Contains(orgAgain.Groups.Single(g => g.Name == "Dentro").Entries, e => e.Title == "Nella raccolta");
        Assert.Contains(again.Database.Root.Groups.Single(g => g.Name == "Sotto").Entries, e => e.Title == "Personale");
        again.Database.Save();
        Assert.DoesNotContain(sent.Sent, s => s.Method is "PUT" or "POST" && (s.Path.Contains("/collections", StringComparison.Ordinal) || s.Path.Contains("/folders", StringComparison.Ordinal)));
    }
}
