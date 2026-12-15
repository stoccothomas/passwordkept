using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Vault.Server.Data;
using Vault.Server.Services;
using Xunit;

namespace Vault.ServerTests;

public sealed class EventCleanupTests : IDisposable
{
    private readonly ServerFixture _server = new();
    public void Dispose() => _server.Dispose();

    [Fact]
    public async Task Log_entries_older_than_the_retention_go_while_the_server_runs_not_only_at_start()
    {
        var cleanup = _server.Services.GetServices<IHostedService>().OfType<EventCleanup>().Single();
        _server.Db(db =>
        {
            db.Events.Add(new Event { Date = DateTime.UtcNow.AddDays(-400), Detail = "vecchio" });
            db.Events.Add(new Event { Date = DateTime.UtcNow.AddDays(-10), Detail = "recente" });
            return db.SaveChanges();
        });

        Assert.Equal(1, await cleanup.RunAsync());
        Assert.False(_server.Db(db => db.Events.Any(e => e.Detail == "vecchio")));
        Assert.True(_server.Db(db => db.Events.Any(e => e.Detail == "recente")));
    }
}
