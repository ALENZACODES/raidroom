"""Runbook actions per root-cause category. {svc} and {chg} are filled at run time.
Recommendations only: RaidRoom never executes commands. Rollback actions require a matching deployment."""

RUNBOOK = {
    "bad_deploy": [
        {"title": "Roll back the release", "command": "kubectl rollout undo deploy/{svc}", "risk": "medium", "reversible": True, "needs_deploy": True},
        {"title": "Watch the rollout status", "command": "kubectl rollout status deploy/{svc}", "risk": "low", "reversible": True},
    ],
    "memory_leak": [
        {"title": "Roll back to the last good build", "command": "kubectl rollout undo deploy/{svc}", "risk": "medium", "reversible": True, "needs_deploy": True},
        {"title": "Add replicas while memory recovers", "command": "kubectl scale deploy/{svc} --replicas=6", "risk": "medium", "reversible": True},
    ],
    "config_change": [
        {"title": "Revert the config change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "db_pool_exhaustion": [
        {"title": "Revert the pool change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"title": "Scale out to spread connections", "command": "kubectl scale deploy/{svc} --replicas=8", "risk": "medium", "reversible": True},
    ],
    "cert_expiry": [
        {"title": "Renew the certificate", "command": "certctl renew --service {svc}", "risk": "medium", "reversible": True},
        {"title": "Confirm the new expiry", "command": "curl -sI https://{svc}.internal", "risk": "low", "reversible": True},
    ],
    "disk_full": [
        {"title": "Rotate and compress logs", "command": "logrotate -f /etc/logrotate.d/{svc}", "risk": "medium", "reversible": True},
        {"title": "Revert verbose logging", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"title": "Check free space", "command": "df -h /var/log", "risk": "low", "reversible": True},
    ],
    "dns_failure": [
        {"title": "Revert the resolver change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"title": "Test resolution", "command": "dig db.internal", "risk": "low", "reversible": True},
    ],
    "upstream_rate_limit": [
        {"title": "Turn on request batching for the provider", "command": "flagctl set {svc}.provider_batching on", "risk": "medium", "reversible": True},
        {"title": "Ask the provider for a quota raise", "command": "open ticket with provider (manual)", "risk": "low", "reversible": True},
    ],
    "cache_stampede": [
        {"title": "Turn on request coalescing", "command": "flagctl set {svc}.cache_single_flight on", "risk": "medium", "reversible": True},
        {"title": "Revert the cache change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "clock_skew": [
        {"title": "Re-enable time sync on nodes", "command": "chronyc makestep", "risk": "medium", "reversible": True},
        {"title": "Check the offset", "command": "timedatectl status", "risk": "low", "reversible": True},
    ],
    "queue_backlog": [
        {"title": "Scale consumer workers", "command": "kubectl scale deploy/{svc}-consumer --replicas=12", "risk": "medium", "reversible": True},
        {"title": "Revert consumer change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "thread_pool_exhaustion": [
        {"title": "Revert the concurrency or rule change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"title": "Scale out replicas to relieve worker pressure", "command": "kubectl scale deploy/{svc} --replicas=8", "risk": "medium", "reversible": True},
    ],
    "feature_flag_rollout": [
        {"title": "Roll back the feature flag to 0%", "command": "flagctl set {svc}.rollout_pct 0", "risk": "medium", "reversible": True},
        {"title": "Revert flag config", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "network_partition": [
        {"title": "Revert the network routing change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"title": "Verify cluster quorum and peer reachability", "command": "netctl status --service {svc}", "risk": "low", "reversible": True},
    ],
}


def actions_for(category, svc, change_id, change_kind=None):
    if category in (None, "no_incident", "inconclusive"):
        return []
    out = []
    for a in RUNBOOK.get(category, []):
        if a.get("needs_change") and not change_id:
            continue
        if a.get("needs_deploy") and not (change_id and change_kind == "deploy"):
            continue
        out.append({
            **{k: v for k, v in a.items() if k not in ("needs_change", "needs_deploy")},
            "advisory_only": True,
            "command": a["command"].format(svc=svc or "service", chg=change_id or ""),
        })
    return out
