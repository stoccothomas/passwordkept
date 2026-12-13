// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>The log, and the brake on mass access: too many items opened in little time are refused and reported.</summary>
public sealed class Audit(ServerSettings settings)
{
    private readonly ConcurrentDictionary<Guid, Queue<DateTime>> _views = new();
    private readonly ConcurrentDictionary<Guid, Queue<DateTime>> _decisionViews = new();
    private readonly ConcurrentDictionary<Guid, DateTime> _alerted = new();
    private readonly ConcurrentDictionary<Guid, DateTime> _limitedLogged = new();

    public static void Log(VaultDb db, int type, Caller? caller, Guid? orgId = null, Guid? cipherId = null, Guid? collectionId = null, Guid? userId = null, string? detail = null, string? ip = null) =>
        db.Events.Add(new Event
        {
            Type = type,
            UserId = userId ?? caller?.User.Id,
            ActingUserId = caller?.User.Id,
            OrganizationId = orgId,
            CipherId = cipherId,
            CollectionId = collectionId,
            ClientId = caller?.ClientId,
            DeviceName = caller?.DeviceIdentifier,
            IpAddress = caller?.Ip ?? ip,
            Detail = detail,
        });

    /// <summary>
    /// Counts one item opened by a user. False when the user is over the limit: the request is refused,
    /// and the first time the admin gets an alert in the log.
    /// </summary>
    public bool AllowView(VaultDb db, Caller caller, Guid? orgId) =>
        Allow(db, caller, orgId, _views, settings.MaxItemViewsPerMinute, settings.MaxItemViewsPerHour);

    /// <summary>
    /// Counts one item fetched whole by an owner or administrator to decide the kind of a collection (see
    /// ServerSettings.MaxDecisionViewsPerMinute): a limit of its own, reported like the other when reached.
    /// </summary>
    public bool AllowDecisionView(VaultDb db, Caller caller, Guid? orgId) =>
        Allow(db, caller, orgId, _decisionViews, settings.MaxDecisionViewsPerMinute, settings.MaxDecisionViewsPerHour);

    private bool Allow(VaultDb db, Caller caller, Guid? orgId, ConcurrentDictionary<Guid, Queue<DateTime>> views, int perMinute, int perHour)
    {
        var now = DateTime.UtcNow;
        var q = views.GetOrAdd(caller.User.Id, _ => new Queue<DateTime>());
        lock (q)
        {
            while (q.Count > 0 && now - q.Peek() > TimeSpan.FromHours(1)) q.Dequeue();
            var lastMinute = q.Count(t => now - t < TimeSpan.FromMinutes(1));
            if (lastMinute >= perMinute || q.Count >= perHour)
            {
                // Written once a minute per user: refused requests must not push the real events out of view.
                if (!_limitedLogged.TryGetValue(caller.User.Id, out var logged) || now - logged > TimeSpan.FromMinutes(1))
                {
                    _limitedLogged[caller.User.Id] = now;
                    Log(db, EventTypes.RateLimited, caller, orgId);
                }
                if (!_alerted.TryGetValue(caller.User.Id, out var last) || now - last > TimeSpan.FromHours(1))
                {
                    _alerted[caller.User.Id] = now;
                    Log(db, EventTypes.BulkAccessAlert, caller, orgId, detail: $"{lastMinute} in un minuto, {q.Count} in un'ora");
                }
                return false;
            }
            q.Enqueue(now);
            return true;
        }
    }
}
