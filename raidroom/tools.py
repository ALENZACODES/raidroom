"""Deterministic tools the agents call. Every result carries evidence ids that point at real input."""
import datetime as dt
import math
import re
from collections import Counter, defaultdict

LINE_RE = re.compile(r"^(\d{4}-\d\d-\d\dT[\d:.]+Z?)\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+(\S+)\s+(.*)$")
LEVELS_BAD = {"WARN", "WARNING", "ERROR", "FATAL", "CRITICAL"}


def parse_ts(s):
    if not s:
        return None
    s = s.rstrip("Z")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M"):
        try:
            return dt.datetime.strptime(s, fmt)
        except ValueError:
            pass
    return None


def hhmm(t):
    return t.strftime("%H:%M") if t else "?"


def normalize(msg):
    m = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", msg)
    m = re.sub(r"0x[0-9a-fA-F]+", "<hex>", m)
    m = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+Z?", "<ts>", m)
    m = re.sub(r"\d+(\.\d+)?", "#", m)
    return m[:180]


def parse_logs(lines):
    out = []
    for i, raw in enumerate(lines, start=1):
        m = LINE_RE.match(raw.strip())
        if m:
            out.append({"id": "L%d" % i, "ts": parse_ts(m.group(1)), "level": m.group(2).replace("WARNING", "WARN"), "service": m.group(3), "msg": m.group(4), "raw": raw})
        elif raw.strip():
            lvl = "ERROR" if re.search(r"error|exception|fatal|fail", raw, re.I) else "INFO"
            out.append({"id": "L%d" % i, "ts": None, "level": lvl, "service": "?", "msg": raw.strip()[:400], "raw": raw})
    return out


def log_scan(lines):
    """Cluster WARN+ lines into signatures and find when errors started."""
    recs = parse_logs(lines)
    bad = [r for r in recs if r["level"] in LEVELS_BAD]
    per_min = Counter(r["ts"].replace(second=0, microsecond=0) for r in bad if r["ts"])
    onset = None
    all_ts = [r["ts"] for r in recs if r["ts"]]
    if per_min and all_ts:
        start = min(all_ts).replace(second=0, microsecond=0)
        end = max(all_ts).replace(second=0, microsecond=0)
        mins = []
        m = start
        while m <= end and len(mins) < 100000:
            mins.append(m)
            m += dt.timedelta(minutes=1)
        counts = [per_min.get(m, 0) for m in mins]
        head = sorted(counts[: max(3, len(counts) // 3)])
        base = head[len(head) // 2] if head else 0
        thr = max(5, 3 * base)
        for i, m in enumerate(mins):
            nxt = [per_min.get(m + dt.timedelta(minutes=k), 0) for k in range(3)]
            if per_min[m] >= thr and sum(1 for c in nxt if c >= thr) >= 2:
                onset = m
                break
    groups = defaultdict(list)
    for r in bad:
        groups[(r["service"], r["level"], normalize(r["msg"]))].append(r)
    sigs = []
    for (svc, lvl, sig), rs in groups.items():
        after = sum(1 for r in rs if onset and r["ts"] and r["ts"] >= onset)
        new_ratio = after / len(rs) if onset else 0.0
        sigs.append({"service": svc, "level": lvl, "signature": sig, "count": len(rs), "new_after_onset": round(new_ratio, 2),
                     "first_ts": min((r["ts"] for r in rs if r["ts"]), default=None), "evidence": [r["id"] for r in rs[:3]],
                     "sample": rs[0]["msg"][:240]})
    sigs.sort(key=lambda s: (-(s["new_after_onset"] >= 0.8), -s["count"]))
    svc_err = Counter(r["service"] for r in bad if r["level"] in ("ERROR", "FATAL", "CRITICAL") and (not onset or (r["ts"] and r["ts"] >= onset)))
    return {"lines": len(lines), "parsed": len(recs), "warn_or_worse": len(bad), "onset": onset,
            "signatures": sigs[:8], "erroring_services": svc_err.most_common(4), "records": recs}


def _series(rows):
    g = defaultdict(list)
    for r in rows:
        t = parse_ts(r["ts"])
        if t:
            g[(r.get("service", ""), r["metric"])].append((t, r["value"]))
    for k in g:
        g[k].sort()
    return g


def metric_scan(rows):
    """Robust change detection: baseline median and MAD, onset when 3 points in a row sit beyond 6 robust sigmas."""
    out = []
    for (svc, metric), pts in _series(rows).items():
        if len(pts) < 12:
            continue
        nb = max(8, len(pts) * 3 // 10)
        base = sorted(v for _, v in pts[:nb])
        med = base[len(base) // 2]
        mad = sorted(abs(v - med) for v in base)[len(base) // 2]
        scale = max(1.4826 * mad, 0.02 * abs(med), 0.5)
        z = [(v - med) / scale for _, v in pts]
        for i in range(nb, len(pts) - 2):
            if all(abs(z[i + k]) > 6 and (z[i + k] > 0) == (z[i] > 0) for k in range(3)):
                vals = [v for _, v in pts[i:]]
                peak = max(vals) if z[i] > 0 else min(vals)
                # walk back to where the drift began (ramp start)
                j = i
                while j > nb and abs(z[j - 1]) > 2 and (z[j - 1] > 0) == (z[i] > 0):
                    j -= 1
                out.append({"service": svc, "metric": metric, "direction": "up" if z[i] > 0 else "down", "baseline": round(med, 2),
                            "peak": round(peak, 2), "onset": pts[i][0], "drift_start": pts[j][0],
                            "evidence": "M:%s@%s" % (metric, hhmm(pts[i][0])),
                            "text": "%s %s from %.4g to %.4g at %s" % (metric, "rose" if z[i] > 0 else "fell", med, peak, hhmm(pts[i][0]))})
                break
    out.sort(key=lambda a: a["onset"])
    return out


def change_scan(changes, onset, services, window_min=180):
    """Rank changes that landed before the incident by time proximity and service match."""
    res = []
    if not onset:
        return res
    for c in changes:
        t = parse_ts(c["ts"])
        if not t:
            continue
        delta = (onset - t).total_seconds() / 60.0
        if delta < -2 or delta > window_min:
            continue
        prox = math.exp(-max(delta, 0) / 45.0)
        same = 1.0 if c.get("service") in services else 0.0
        res.append({**c, "minutes_before_onset": round(delta, 1), "proximity": round(prox, 3), "same_service": bool(same),
                    "score": round(prox + same, 3), "evidence": "C:%s" % c["id"]})
    res.sort(key=lambda r: -r["score"])
    return res


# Symptom catalog: category -> patterns. Used by the Captain to score and by the Warden to check that a
# hypothesis cites evidence that actually supports it.
SYMPTOMS = {
    "cert_expiry": [r"x509", r"certificate (has )?expired", r"ssl handshake", r"tls (error|handshake)", r"secure channel"],
    "disk_full": [r"no space left", r"enospc", r"errno 28", r"disk (is )?full", r"read only"],
    "memory_leak": [r"oomkilled", r"outofmemory", r"out of memory", r"heap (space|usage)", r"gc overhead", r"exit code 137"],
    "db_pool_exhaustion": [r"acquiring connection", r"connection is not available", r"pool (saturated|exhausted)", r"too many (clients|connections)", r"hikaripool"],
    "dns_failure": [r"no such host", r"enotfound", r"name resolution", r"nxdomain", r"dns resolution"],
    "upstream_rate_limit": [r"\b429\b", r"too many requests", r"rate limit", r"quota exceeded", r"throttl"],
    "cache_stampede": [r"cache miss", r"miss rate", r"hit ratio", r"rebuilding cache", r"recomputing"],
    "clock_skew": [r"clock skew", r"\biat\b", r"\bnbf\b", r"not yet valid", r"time offset", r"clock drift", r"ntp"],
    "config_change": [r"invalid config", r"config (value|reload)", r"feature flag", r"unknown variant", r"safe defaults"],
    "bad_deploy": [r"nullpointer", r"typeerror", r"cannot read propert", r"undefined", r"returned 500", r"\b502\b", r"exception at"],
    "queue_backlog": [r"consumer lag", r"queue depth", r"dead letter", r"dlq", r"broker backlog", r"message backlog", r"lag exceeded"],
    "thread_pool_exhaustion": [r"thread pool", r"worker pool", r"rejected execution", r"no idle (threads|workers)", r"os thread limit", r"executor queue full", r"pthread_create"],
    "feature_flag_rollout": [r"rollout percentage", r"canary flag", r"targeting rule", r"flag rollout", r"experiment bucket"],
    "network_partition": [r"split brain", r"quorum lost", r"peer unreachable", r"network partition", r"replication lag", r"raft leader lost", r"packet loss"],
}
CORROBORATE = {
    "disk_full": [("disk_pct", "up")], "memory_leak": [("mem_pct", "up")],
    "db_pool_exhaustion": [("db_conn_in_use", "up"), ("p95_latency_ms", "up")],
    "cache_stampede": [("cache_hit_pct", "down"), ("cpu_pct", "up")], "upstream_rate_limit": [("upstream_429", "up")],
    "queue_backlog": [("queue_depth", "up"), ("consumer_lag", "up")],
    "thread_pool_exhaustion": [("active_threads", "up"), ("cpu_pct", "up"), ("p95_latency_ms", "up")],
    "feature_flag_rollout": [("error_rate_pct", "up"), ("p95_latency_ms", "up")],
    "network_partition": [("packet_loss_pct", "up"), ("replication_lag_s", "up")],
}
CATEGORY_NAMES = {
    "bad_deploy": "Bad deploy", "config_change": "Bad config change", "db_pool_exhaustion": "Database pool exhaustion",
    "cert_expiry": "Expired TLS certificate", "disk_full": "Disk full", "memory_leak": "Memory leak",
    "dns_failure": "DNS resolution failure", "upstream_rate_limit": "Upstream rate limiting",
    "cache_stampede": "Cache stampede", "clock_skew": "Clock skew",
    "queue_backlog": "Queue backlog", "thread_pool_exhaustion": "Thread pool exhaustion",
    "feature_flag_rollout": "Bad feature flag rollout", "network_partition": "Network partition",
}
# Which change kinds and diff keywords can explain each category.
CHANGE_LINK = {
    "bad_deploy": ({"deploy"}, None, 45),
    "memory_leak": ({"deploy"}, None, 240),
    "config_change": ({"config"}, None, 45),
    "db_pool_exhaustion": ({"config", "infra"}, r"pool|db\.|connection", 180),
    "disk_full": ({"config", "infra"}, r"log|disk|debug|volume|retention", 240),
    "dns_failure": ({"infra", "config"}, r"resolv|dns|nameserver|zone", 120),
    "cache_stampede": ({"infra", "config"}, r"cache|redis|flush|ttl", 60),
    "clock_skew": ({"infra"}, r"ntp|chrony|clock|time", 240),
    "queue_backlog": ({"deploy", "config", "infra"}, r"consumer|batch|prefetch|kafka|queue|worker", 180),
    "thread_pool_exhaustion": ({"deploy", "config", "infra"}, r"thread|worker|pool|concurrency|ulimit|regex|waf", 180),
    "feature_flag_rollout": ({"config", "deploy"}, r"flag|rollout|canary|percent|target", 60),
    "network_partition": ({"infra", "config"}, r"network|bgp|route|firewall|vlan|switch|peering|link", 120),
}


def symptom_hits(text):
    t = text.lower()
    return [cat for cat, pats in SYMPTOMS.items() if any(re.search(p, t) for p in pats)]


def score_categories(log_res, metric_res):
    scores = defaultdict(float)
    support = defaultdict(list)
    for s in log_res["signatures"]:
        if log_res["onset"] and s["new_after_onset"] < 0.6:
            continue
        for cat in symptom_hits(s["sample"] + " " + s["signature"]):
            w = math.log1p(s["count"]) * (1.0 if s["level"] in ("ERROR", "FATAL", "CRITICAL") else 0.7)
            if cat == "bad_deploy":
                w *= 0.6  # generic crash words are weak evidence on their own
            scores[cat] += w
            support[cat] += s["evidence"][:2]
    for a in metric_res:
        for cat, pairs in CORROBORATE.items():
            if (a["metric"], a["direction"]) in pairs and cat in scores:
                scores[cat] += 2.0
                support[cat].append(a["evidence"])
    return dict(scores), dict(support)


def link_change(category, ranked_changes, onset, drift_start=None):
    if category not in CHANGE_LINK:
        return None
    kinds, kw, window = CHANGE_LINK[category]
    anchor = drift_start if (drift_start and onset and drift_start < onset) else onset
    best = None
    for c in ranked_changes:
        t = parse_ts(c["ts"])
        mins = (anchor - t).total_seconds() / 60.0 if (t and anchor) else 999
        if c.get("kind") not in kinds or mins < -2 or mins > window:
            continue
        if kw and not re.search(kw, (c.get("diff", "") + " " + c.get("summary", "")).lower()):
            continue
        if kw is None and not c["same_service"]:
            continue
        if best is None or c["score"] > best["score"]:
            best = c
    return best
