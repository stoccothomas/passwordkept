// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>
/// Removes the activity log entries older than PK_EVENT_RETENTION_DAYS once a day, not only at start: a server that
/// runs for months would otherwise keep them beyond the period the privacy rules allow, and its database would grow.
/// </summary>
public sealed class EventCleanup(IServiceScopeFactory scopes, ServerSettings settings, ILogger<EventCleanup> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromDays(1));
        while (await timer.WaitForNextTickAsync(stop))
        {
            try { await RunAsync(stop); }
            catch (Exception e) when (e is not OperationCanceledException) { log.LogWarning(e, "Old log entries not removed"); }
        }
    }

    public async Task<int> RunAsync(CancellationToken stop = default)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<VaultDb>();
        var before = DateTime.UtcNow.AddDays(-settings.EventRetentionDays);
        return await db.Events.Where(e => e.Date < before).ExecuteDeleteAsync(stop);
    }
}
