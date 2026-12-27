"""Runbook actions per root-cause category. {svc} and {chg} are filled at run time.
Recommendations only: RaidRoom never executes commands. Rollback actions require a matching deployment."""

RUNBOOK = {
    "bad_deploy": [
        {"id": "rollback_release", "title": "Roll back the release", "command": "kubectl rollout undo deploy/{svc}", "risk": "medium", "reversible": True, "needs_deploy": True},
        {"id": "watch_rollout", "title": "Watch the rollout status", "command": "kubectl rollout status deploy/{svc}", "risk": "low", "reversible": True},
    ],
    "memory_leak": [
        {"id": "rollback_memory", "title": "Roll back to the last good build", "command": "kubectl rollout undo deploy/{svc}", "risk": "medium", "reversible": True, "needs_deploy": True},
        {"id": "scale_memory_replicas", "title": "Add replicas while memory recovers", "command": "kubectl scale deploy/{svc} --replicas=6", "risk": "medium", "reversible": True},
    ],
    "config_change": [
        {"id": "revert_config", "title": "Revert the config change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "db_pool_exhaustion": [
        {"id": "revert_db_pool", "title": "Revert the pool change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"id": "scale_db_replicas", "title": "Scale out to spread connections", "command": "kubectl scale deploy/{svc} --replicas=8", "risk": "medium", "reversible": True},
    ],
    "cert_expiry": [
        {"id": "renew_cert", "title": "Renew the certificate", "command": "certctl renew --service {svc}", "risk": "medium", "reversible": True},
        {"id": "confirm_cert_expiry", "title": "Confirm the new expiry", "command": "curl -sI https://{svc}.internal", "risk": "low", "reversible": True},
    ],
    "disk_full": [
        {"id": "rotate_logs", "title": "Rotate and compress logs", "command": "logrotate -f /etc/logrotate.d/{svc}", "risk": "medium", "reversible": True},
        {"id": "revert_verbose_logging", "title": "Revert verbose logging", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"id": "check_free_space", "title": "Check free space", "command": "df -h /var/log", "risk": "low", "reversible": True},
    ],
    "dns_failure": [
        {"id": "revert_dns", "title": "Revert the resolver change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"id": "test_dns_resolution", "title": "Test resolution", "command": "dig db.internal", "risk": "low", "reversible": True},
    ],
    "upstream_rate_limit": [
        {"id": "enable_request_batching", "title": "Turn on request batching for the provider", "command": "flagctl set {svc}.provider_batching on", "risk": "medium", "reversible": True},
        {"id": "request_provider_quota", "title": "Ask the provider for a quota raise", "command": "open ticket with provider (manual)", "risk": "low", "reversible": True},
    ],
    "cache_stampede": [
        {"id": "enable_request_coalescing", "title": "Turn on request coalescing", "command": "flagctl set {svc}.cache_single_flight on", "risk": "medium", "reversible": True},
        {"id": "revert_cache_config", "title": "Revert the cache change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "clock_skew": [
        {"id": "resync_time_sync", "title": "Re-enable time sync on nodes", "command": "chronyc makestep", "risk": "medium", "reversible": True},
        {"id": "check_clock_offset", "title": "Check the offset", "command": "timedatectl status", "risk": "low", "reversible": True},
    ],
    "queue_backlog": [
        {"id": "scale_consumers", "title": "Scale consumer workers", "command": "kubectl scale deploy/{svc}-consumer --replicas=12", "risk": "medium", "reversible": True},
        {"id": "revert_consumer_change", "title": "Revert consumer change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "thread_pool_exhaustion": [
        {"id": "revert_concurrency_change", "title": "Revert the concurrency or rule change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"id": "scale_worker_replicas", "title": "Scale out replicas to relieve worker pressure", "command": "kubectl scale deploy/{svc} --replicas=8", "risk": "medium", "reversible": True},
    ],
    "feature_flag_rollout": [
        {"id": "rollback_feature_flag", "title": "Roll back the feature flag to 0%", "command": "flagctl set {svc}.rollout_pct 0", "risk": "medium", "reversible": True},
        {"id": "revert_flag_config", "title": "Revert flag config", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
    ],
    "network_partition": [
        {"id": "revert_network_routing", "title": "Revert the network routing change", "command": "configctl revert {chg}", "risk": "medium", "reversible": True, "needs_change": True},
        {"id": "verify_cluster_quorum", "title": "Verify cluster quorum and peer reachability", "command": "netctl status --service {svc}", "risk": "low", "reversible": True},
    ],
}

FOLLOWUP_ACTIONS = {
    "add_metric_alert": "Add an alert on the first metric that moved",
    "collect_logs": "Collect wider log window and service metrics",
    "inspect_changes": "Inspect recent deployments and config diffs manually",
    "continue_monitoring": "Continue standard monitoring",
    "confirm_alert_thresholds": "Confirm alert thresholds if this alert fired unexpectedly",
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


def allowed_step_map(category, actions):
    """Return ordered {action_id: canonical_title} allowlist for this category and approved non-blocked actions."""
    if category == "no_incident":
        return {
            "continue_monitoring": FOLLOWUP_ACTIONS["continue_monitoring"],
            "confirm_alert_thresholds": FOLLOWUP_ACTIONS["confirm_alert_thresholds"],
        }
    if category == "inconclusive":
        return {
            "collect_logs": FOLLOWUP_ACTIONS["collect_logs"],
            "inspect_changes": FOLLOWUP_ACTIONS["inspect_changes"],
        }
    out = {}
    for act in actions or []:
        if act.get("verdict") != "blocked" and act.get("id"):
            out[act["id"]] = act["title"]
    out["add_metric_alert"] = FOLLOWUP_ACTIONS["add_metric_alert"]
    return out
