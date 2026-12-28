"""Deterministic tools the agents call. Every result carries evidence ids that point at real input."""
import datetime as dt
import json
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


def _parse_json_log(s, i, raw):
    if not (s.startswith("{") and s.endswith("}")):
        return None
    try:
        obj = json.loads(s)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    ts_raw = obj.get("ts") or obj.get("timestamp") or obj.get("time") or obj.get("@timestamp") or ""
    lvl_raw = str(obj.get("level") or obj.get("severity") or obj.get("lvl") or "INFO").upper()
    if lvl_raw == "WARNING":
        lvl_raw = "WARN"
    if lvl_raw not in ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "CRITICAL"):
        lvl_raw = "ERROR" if re.search(r"err|fail|crit|fatal", lvl_raw, re.I) else "INFO"
    svc = str(obj.get("service") or obj.get("svc") or obj.get("component") or obj.get("logger") or "?").strip() or "?"
    msg = str(obj.get("msg") or obj.get("message") or obj.get("error") or obj.get("text") or s)[:400]
    return {"id": "L%d" % i, "ts": parse_ts(str(ts_raw)), "level": lvl_raw, "service": svc, "format": "jsonl", "msg": msg, "raw": raw}



APACHE_RE = re.compile(r"^\[[A-Za-z]{3}\s+([A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+\d{4})\]\s+\[([a-zA-Z]+)\]\s+(.*)$")
HDFS_RE = re.compile(r"^(\d{6})\s+(\d{6})\s+\d+\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+([^:\s]+):\s*(.*)$")
SYSLOG_RE = re.compile(r"^([A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\s+\S+\s+([A-Za-z0-9_./-]+?)(?:\([^)]*\))?(?:\[\d+\])?:\s*(.*)$")
ZK_RE = re.compile(r"^(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d),\d+\s+-\s+(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+\[([^\]]+)\]\s+-\s*(.*)$")


def _infer_level(msg):
    low = (msg or "").lower()
    if re.search(r"\b(fatal|panic|crit|emergency|segfault|oom|out of memory)\b", low):
        return "FATAL"
    if re.search(r"\b(error|err|fail|failed|failure|denied|refused|exception|corrupt|timeout|timed out|unable)\b", low):
        return "ERROR"
    if re.search(r"\b(warn|warning|invalid|unknown|retry|slow|deprecated)\b", low):
        return "WARN"
    return "INFO"


def _parse_real_log_formats(s, i, raw):
    # 1. Apache error log: [Sun Dec 04 04:47:44 2005] [error] mod_jk ...
    m = APACHE_RE.match(s)
    if m:
        ts = None
        try:
            ts = dt.datetime.strptime(m.group(1), "%b %d %H:%M:%S %Y")
        except ValueError:
            pass
        lvl_map = {"notice": "INFO", "info": "INFO", "debug": "DEBUG", "warn": "WARN", "warning": "WARN", "error": "ERROR", "crit": "CRITICAL", "alert": "CRITICAL", "emerg": "FATAL"}
        lvl = lvl_map.get(m.group(2).lower(), "INFO")
        msg = m.group(3)
        comp = "mod_jk" if "mod_jk" in msg or "jk2_" in msg else "httpd"
        return {"id": "L%d" % i, "ts": ts, "level": lvl, "service": "apache", "component": comp, "format": "apache", "msg": msg, "raw": raw}

    # 2. HDFS log: 081109 203615 148 INFO dfs.DataNode$PacketResponder: ...
    m = HDFS_RE.match(s)
    if m:
        ts = None
        try:
            ts = dt.datetime.strptime(m.group(1) + m.group(2), "%y%m%d%H%M%S")
        except ValueError:
            pass
        lvl = "WARN" if m.group(3) == "WARNING" else m.group(3)
        comp = m.group(4)
        svc = "hdfs-datanode" if "DataNode" in comp else ("hdfs-namenode" if "Name" in comp or "FSNamesystem" in comp else "hdfs")
        return {"id": "L%d" % i, "ts": ts, "level": lvl, "service": svc, "component": comp, "format": "hdfs", "msg": m.group(5), "raw": raw}

    # 3. ZooKeeper / log4j: 2015-07-29 17:41:44,747 - INFO [QuorumPeer...:FastLeaderElection@774] - ...
    m = ZK_RE.match(s)
    if m:
        ts = parse_ts(m.group(1) + "T" + m.group(2))
        lvl = "WARN" if m.group(3) == "WARNING" else m.group(3)
        bracket = m.group(4)
        comp = bracket.split(":")[-1].split("@")[0].strip() or "zookeeper"
        return {"id": "L%d" % i, "ts": ts, "level": lvl, "service": "zookeeper", "component": comp, "format": "zookeeper", "msg": m.group(5), "raw": raw}

    # 4. Linux syslog: Jun 14 15:16:01 combo sshd(pam_unix)[19939]: ...
    m = SYSLOG_RE.match(s)
    if m:
        ts = None
        try:
            ts = dt.datetime.strptime("2005 " + m.group(1), "%Y %b %d %H:%M:%S")
        except ValueError:
            pass
        comp = m.group(2).strip()
        msg = m.group(3)
        return {"id": "L%d" % i, "ts": ts, "level": _infer_level(msg), "service": comp, "component": comp, "format": "syslog", "msg": msg, "raw": raw}

    return None


def log_parse_stats(lines):
    recs = parse_logs(lines)
    total = len(recs)
    parsed_ts = sum(1 for r in recs if r.get("ts") is not None)
    parsed_svc = sum(1 for r in recs if r.get("service") and r["service"] != "?")
    fmts = Counter(r.get("format", "other") for r in recs)
    return {
        "total_lines": total,
        "parsed_ts": parsed_ts,
        "parsed_service": parsed_svc,
        "ts_rate": round(parsed_ts / total, 4) if total else 0.0,
        "service_rate": round(parsed_svc / total, 4) if total else 0.0,
        "formats": dict(fmts),
    }

def parse_logs(lines):
    out = []
    for i, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s:
            continue
        jrec = _parse_json_log(s, i, raw)
        if jrec:
            out.append(jrec)
            continue
        m = LINE_RE.match(s)
        if m:
            out.append({"id": "L%d" % i, "ts": parse_ts(m.group(1)), "level": m.group(2).replace("WARNING", "WARN"), "service": m.group(3), "format": "iso_text", "msg": m.group(4), "raw": raw})
        else:
            rrec = _parse_real_log_formats(s, i, raw)
            if rrec is not None:
                out.append(rrec)
            else:
                lvl = "ERROR" if re.search(r"error|exception|fatal|fail|critical", s, re.I) else ("WARN" if re.search(r"\bwarn", s, re.I) else "INFO")
                out.append({"id": "L%d" % i, "ts": None, "level": lvl, "service": "?", "format": "unstructured", "msg": s[:400], "raw": raw})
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
                            "evidence": "M:%s:%s@%s" % (svc or "unknown", metric, pts[i][0].strftime("%H:%M:%S")),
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
SHARED_METRICS = {("p95_latency_ms", "up"), ("cpu_pct", "up"), ("error_rate_pct", "up")}
SPECIFIC_CORROBORATE = {
    k: [pair for pair in v if pair not in SHARED_METRICS]
    for k, v in CORROBORATE.items()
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


def primary_service(log_res, target_service=None):
    """Return the primary symptom service: target_service (if it has ERROR/symptom lines or no other erroring service exists),
    otherwise the service with the most ERROR/FATAL/CRITICAL lines after onset."""
    err_counts = defaultdict(int)
    for s in log_res["signatures"]:
        if log_res["onset"] and s["new_after_onset"] < 0.6:
            continue
        svc = s.get("service")
        if svc and s["level"] in ("ERROR", "FATAL", "CRITICAL"):
            err_counts[svc] += s["count"]
    if target_service:
        # If target_service has its own error/symptom lines (or no error lines exist anywhere), keep target_service primary
        if err_counts.get(target_service, 0) > 0 or not err_counts:
            return target_service
        # Also keep target_service if it has any symptom-bearing signature
        for s in log_res["signatures"]:
            if s.get("service") == target_service and symptom_hits(s["sample"] + " " + s["signature"]):
                return target_service
    if err_counts:
        return sorted(err_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    if target_service:
        return target_service
    return log_res["erroring_services"][0][0] if log_res.get("erroring_services") else None


def affected_services(log_res, target_service=None):
    """Derive the primary affected service from target_service or ERROR/symptom signatures only."""
    p = primary_service(log_res, target_service=target_service)
    return {p} if p else set()


def score_categories(log_res, metric_res, target_service=None):
    scores = defaultdict(float)
    support = defaultdict(list)
    primary = primary_service(log_res, target_service=target_service)
    cat_services = defaultdict(set)
    for s in log_res["signatures"]:
        if log_res["onset"] and s["new_after_onset"] < 0.6:
            continue
        ssvc = s.get("service") or ""
        if primary and ssvc and ssvc != primary:
            continue  # another service's errors/warnings must not relabel the primary symptom service
        hits = symptom_hits(s["sample"] + " " + s["signature"])
        for cat in hits:
            w = math.log1p(s["count"]) * (1.0 if s["level"] in ("ERROR", "FATAL", "CRITICAL") else 0.7)
            if cat == "bad_deploy":
                w *= 0.6  # generic crash words are weak evidence on their own
            scores[cat] += w
            support[cat] += s["evidence"][:2]
            if ssvc and s["level"] in ("ERROR", "FATAL", "CRITICAL"):
                cat_services[cat].add(ssvc)
    if primary:
        for cat in scores:
            cat_services[cat].add(primary)
    for a in metric_res:
        msvc = a.get("service") or ""
        for cat, pairs in CORROBORATE.items():
            if (a["metric"], a["direction"]) in pairs and cat in scores:
                allowed_svcs = cat_services.get(cat)
                if allowed_svcs and msvc and msvc not in allowed_svcs:
                    continue  # ignore metric anomalies on services not showing this symptom
                scores[cat] += 2.0
                support[cat].append(a["evidence"])
    return dict(scores), dict(support)


OUTCOME_NAMES = {
    **CATEGORY_NAMES,
    "inconclusive": "Inconclusive (insufficient evidence)",
    "no_incident": "No incident detected",
}

DIFF_KEYWORDS = {
    "bad_deploy": r"null|dto|mapping|parser|refactor|handler|exception|timeout|query|schema|auth|serialize|endpoint|api|checkout|order|payment|discount|release|v\d+",
    "memory_leak": r"cache|buffer|stream|heap|leak|session|retain|map|alloc|worker|pool|memory|release|v\d+",
    "config_change": r"config|vcl|flag|timeout|limit|rule|route|override|setting|env|yaml|toml|param|default|ttl|retry|backoff",
    "db_pool_exhaustion": r"pool|db\.|connection|hikari|max_conn|idle",
    "disk_full": r"log|disk|debug|volume|retention|verbose|rotate",
    "dns_failure": r"resolv|dns|nameserver|zone|coredns",
    "cache_stampede": r"cache|redis|flush|ttl|evict|inval",
    "clock_skew": r"ntp|chrony|clock|time|sync",
    "queue_backlog": r"consumer|batch|prefetch|kafka|queue|worker|poll|lag",
    "thread_pool_exhaustion": r"thread|worker|pool|concurrency|ulimit|regex|waf|executor|nproc",
    "feature_flag_rollout": r"flag|rollout|canary|percent|target|experiment|bucket",
    "network_partition": r"network|bgp|route|firewall|vlan|switch|peering|link|quorum",
}
BENIGN_DIFF = re.compile(r"(?i)\b(copy change|readme|docs?\b|typo|css|icon|comment|dependency bump|minor fix|lint|formatting|chore|changelog|test only)\b")


def _sig_tokens(log_signatures):
    toks = set()
    for s in (log_signatures or [])[:5]:
        for w in re.findall(r"[a-z_]{4,}", (s.get("sample", "") + " " + s.get("signature", "")).lower()):
            if w not in ("error", "warn", "info", "failed", "request", "service", "status", "handled"):
                toks.add(w)
    return toks


def link_change(category, ranked_changes, onset, drift_start=None, log_signatures=None):
    """Rank candidate culprit changes by diff-to-symptom match, service match, and timing; abstain when ambiguous."""
    if category not in CHANGE_LINK:
        return None
    kinds, kw, window = CHANGE_LINK[category]
    anchor = drift_start if (drift_start and onset and drift_start < onset) else onset
    sig_toks = _sig_tokens(log_signatures)
    cat_kw = DIFF_KEYWORDS.get(category)
    scored = []
    for c in ranked_changes:
        t = parse_ts(c["ts"])
        mins = (anchor - t).total_seconds() / 60.0 if (t and anchor) else 999
        if c.get("kind") not in kinds or mins < -2 or mins > window:
            continue
        blob = (c.get("diff", "") + " " + c.get("summary", "")).lower()
        if kw and not re.search(kw, blob):
            continue
        if kw is None and not c["same_service"]:
            continue
        has_cat_kw = bool(cat_kw and re.search(cat_kw, blob))
        has_strong_kw = bool(kw and re.search(kw, blob))
        is_benign = bool(BENIGN_DIFF.search(blob)) and not has_strong_kw
        c_toks = set(re.findall(r"[a-z_]{4,}", blob))
        overlap = len(c_toks & sig_toks) / max(1, min(len(sig_toks), 6)) if sig_toks else 0.0
        prox = math.exp(-max(mins, 0) / 45.0)
        # Diff-to-symptom match dominates recency so an unrelated change seconds later cannot steal blame.
        match_score = (1.5 if c["same_service"] else 0.0)
        if has_strong_kw:
            match_score += 2.2
        elif has_cat_kw and not is_benign:
            match_score += 1.6
        match_score += 1.5 * overlap
        if is_benign:
            match_score -= 1.8
        total_score = match_score + 0.65 * prox
        scored.append((total_score, match_score, c))
    if not scored:
        return None
    scored.sort(key=lambda x: -x[0])
    top_total, top_match, top_c = scored[0]
    # Abstain when no change has meaningful diff/service evidence
    if top_match < 0.8:
        return None
    # Abstain when two distinct changes are practically tied in both total and diff match
    if len(scored) >= 2:
        sec_total, sec_match, _ = scored[1]
        if (top_total - sec_total) < 0.15 and abs(top_match - sec_match) < 0.2:
            return None
    return top_c


def focused_log_scan(lines, onset, service=None, window_min=5, target_categories=None):
    """Round 2 narrow-window log scan around onset on the primary service to surface corroborating evidence."""
    recs = parse_logs(lines)
    lo = (onset - dt.timedelta(minutes=2)) if onset else None
    hi = (onset + dt.timedelta(minutes=window_min)) if onset else None
    hits_by_cat = defaultdict(list)
    for r in recs:
        if r["level"] not in LEVELS_BAD:
            continue
        if service and r["service"] not in (service, "?"):
            continue
        if lo and hi and r["ts"] and not (lo <= r["ts"] <= hi):
            continue
        for cat in symptom_hits(r["msg"]):
            if target_categories and cat not in target_categories:
                continue
            hits_by_cat[cat].append({"id": r["id"], "ts": r["ts"], "service": r["service"], "level": r["level"], "msg": r["msg"][:180]})
    return dict(hits_by_cat)


def focused_metric_scan(rows, service, onset, z_thresh=4.0, target_metrics=None):
    """Round 2 higher-sensitivity metric scan (z > 4.0) restricted to the primary service around onset."""
    out = []
    for (svc, metric), pts in _series(rows).items():
        if service and svc and svc != service:
            continue
        if target_metrics and metric not in target_metrics:
            continue
        if len(pts) < 12:
            continue
        nb = max(8, len(pts) * 3 // 10)
        base = sorted(v for _, v in pts[:nb])
        med = base[len(base) // 2]
        mad = sorted(abs(v - med) for v in base)[len(base) // 2]
        scale = max(1.4826 * mad, 0.02 * abs(med), 0.5)
        z = [(v - med) / scale for _, v in pts]
        for i in range(nb, len(pts) - 1):
            if abs(z[i]) > z_thresh and abs(z[i + 1]) > z_thresh and (z[i + 1] > 0) == (z[i] > 0):
                if onset and abs((pts[i][0] - onset).total_seconds()) > 900:
                    continue
                vals = [v for _, v in pts[i:]]
                peak = max(vals) if z[i] > 0 else min(vals)
                out.append({"service": svc, "metric": metric, "direction": "up" if z[i] > 0 else "down",
                            "baseline": round(med, 2), "peak": round(peak, 2), "onset": pts[i][0], "drift_start": pts[i][0],
                            "evidence": "M:%s:%s@%s" % (svc or "unknown", metric, pts[i][0].strftime("%H:%M:%S")),
                            "text": "%s %s from %.4g to %.4g at %s (focused z>%.0f)" % (metric, "rose" if z[i] > 0 else "fell", med, peak, hhmm(pts[i][0]), z_thresh)})
                break
    return out
