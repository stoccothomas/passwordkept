// Passwordkept - password manager
// Original project by TECH.TEAM Informatica - Stocco Thomas
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.Concurrent;
using Vault.Server.Data;

namespace Vault.Server.Services;

/// <summary>The log, and the brake on mass access: too many items opened in little time are refused and reported.</summary>
public sealed class Audit(ServerSettings settings)
{
    private readonly ConcurrentDictionary<Guid, Queue<DateTime>> _views = new();
    private readonly ConcurrentDictionary<Guid, Queue<DateTime>> _decisionViews = new();
    private readonly ConcurrentDictionary<(Guid User, Limit Limit), DateTime> _alerted = new();
    private readonly ConcurrentDictionary<(Guid User, Limit Limit), DateTime> _limitedLogged = new();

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
    public bool AllowView(VaultDb db, Caller caller, Guid? orgId)
    {
        if (Take(_views, caller.User.Id, settings.MaxItemViewsPerMinute, settings.MaxItemViewsPerHour)) return true;
        Refused(db, caller, orgId, Limit.Normal);
        return false;
    }

    /// <summary>The limit an item opened was counted against (said in the log, see <see cref="AllowDecisionView"/>).</summary>
    public enum Limit { Normal, Decision }

    /// <summary>
    /// Counts one item fetched whole by an owner or administrator holding the reserved key to decide the kind of a reserved
    /// collection: first against the same limit as any item opened (one budget for both), then, over it, against an allowance
    /// of its own for decisions (ServerSettings.MaxDecisionViewsPerMinute), so that a decision on a large collection is not
    /// refused half way. Null when refused (said once in the log, with the limit); otherwise the limit it was counted against.
    /// </summary>
    public Limit? AllowDecisionView(VaultDb db, Caller caller, Guid? orgId)
    {
        if (Take(_views, caller.User.Id, settings.MaxItemViewsPerMinute, settings.MaxItemViewsPerHour)) return Limit.Normal;
        if (Take(_decisionViews, caller.User.Id, settings.MaxDecisionViewsPerMinute, settings.MaxDecisionViewsPerHour)) return Limit.Decision;
        Refused(db, caller, orgId, Limit.Decision);
        return null;
    }

    /// <summary>One more item counted for <paramref name="user"/> in <paramref name="views"/>, unless over the limits.</summary>
    private static bool Take(ConcurrentDictionary<Guid, Queue<DateTime>> views, Guid user, int perMinute, int perHour)
    {
        var now = DateTime.UtcNow;
        var q = views.GetOrAdd(user, _ => new Queue<DateTime>());
        lock (q)
        {
            while (q.Count > 0 && now - q.Peek() > TimeSpan.FromHours(1)) q.Dequeue();
            if (q.Count(t => now - t < TimeSpan.FromMinutes(1)) >= perMinute || q.Count >= perHour) return false;
            q.Enqueue(now);
            return true;
        }
    }

    /// <summary>
    /// A request refused by <paramref name="limit"/>: written once a minute (refused requests must not push the real events out
    /// of view) and the alert once an hour, each limit with its own marks, the limit said.
    /// </summary>
    private void Refused(VaultDb db, Caller caller, Guid? orgId, Limit limit)
    {
        var now = DateTime.UtcNow;
        var key = (caller.User.Id, limit);
        var views = limit == Limit.Decision ? _decisionViews : _views;
        int lastMinute, lastHour;
        var q = views.GetOrAdd(caller.User.Id, _ => new Queue<DateTime>());
        lock (q)
        {
            lastMinute = q.Count(t => now - t < TimeSpan.FromMinutes(1));
            lastHour = q.Count;
        }
        var which = limit == Limit.Decision ? "limite per le decisioni" : "limite normale";
        if (!_limitedLogged.TryGetValue(key, out var logged) || now - logged > TimeSpan.FromMinutes(1))
        {
            _limitedLogged[key] = now;
            Log(db, EventTypes.RateLimited, caller, orgId, detail: which);
        }
        if (!_alerted.TryGetValue(key, out var last) || now - last > TimeSpan.FromHours(1))
        {
            _alerted[key] = now;
            Log(db, EventTypes.BulkAccessAlert, caller, orgId, detail: $"{which}: {lastMinute} in un minuto, {lastHour} in un'ora");
        }
    }
}
