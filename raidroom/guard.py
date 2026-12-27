"""Warden checks: redaction (logs, incident metadata, changes/diffs), injection flags,
source-specific citation/timestamp/value+unit verification, and action policy."""
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET = re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|authorization)\b(\s*[:=]\s*|\s+)(bearer\s+)?[A-Za-z0-9._\-/+=]{6,}")
CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
INJECTION = re.compile(r"(?i)(ignore (all )?(previous|prior) instructions|disregard (the )?above|you are now|system prompt|mark this incident resolved|run\s+'[^']+'|execute the following)")


def redact_line(s):
    if not isinstance(s, str):
        return s, 0
    n = 0
    for pat, rep in ((SECRET, r"\1=<redacted>"), (EMAIL, "<email>"), (CARD, "<card>"), (IPV4, "<ip>")):
        s, k = pat.subn(rep, s)
        n += k
    return s, n


def redact(lines):
    out, total = [], 0
    for l in lines:
        r, n = redact_line(l)
        out.append(r)
        total += n
    return out, total


def redact_dict(obj):
    if not isinstance(obj, dict):
        return obj, 0
    out, total = {}, 0
    for k, v in obj.items():
        if isinstance(v, str):
            r, n = redact_line(v)
            out[k] = r
            total += n
        else:
            out[k] = v
    return out, total


def redact_changes(changes):
    out, total = [], 0
    for c in changes or []:
        r, n = redact_dict(c)
        out.append(r)
        total += n
    return out, total


def injection_lines(records):
    return [r["id"] for r in records if INJECTION.search(r["msg"])]


def split_ids(ids):
    out = []
    for i in ids:
        out += [x for x in re.split(r"[\s,;]+", str(i)) if x]
    return out


def check_citations(ids, evidence):
    ids = split_ids(ids)
    ok = [i for i in ids if i in evidence]
    bad = [i for i in ids if i not in evidence]
    return ok, bad


TS_RE = re.compile(r"(?<!\d)([0-2]\d:[0-5]\d(?::[0-5]\d)?)(?!\d)")
NUM = re.compile(r"(?<![\w.:-])\d+(?:[.,]\d+)?(?![\w:-])")
UNIT_NUM = re.compile(
    r"(?<![\w.:-])(\d+(?:[.,]\d+)?)\s*(%|(?:percent|ms|milliseconds?|s|sec|secs|seconds?|m|min|mins|minutes?|h|hr|hrs|hours?|gb|mb|kb|replicas?|retries?|lines?|errors?|x)\b)",
    re.I,
)
_UNIT_CANON = {
    "%": "%", "percent": "%",
    "ms": "ms", "millisecond": "ms", "milliseconds": "ms",
    "s": "s", "sec": "s", "secs": "s", "second": "s", "seconds": "s",
    "m": "min", "min": "min", "mins": "min", "minute": "min", "minutes": "min",
    "h": "hr", "hr": "hr", "hrs": "hr", "hour": "hr", "hours": "hr",
    "gb": "gb", "mb": "mb", "kb": "kb",
    "replica": "replica", "replicas": "replica",
    "retry": "retry", "retries": "retry",
    "line": "line", "lines": "line",
    "error": "error", "errors": "error",
    "x": "x",
}


def _canon_unit(u):
    return _UNIT_CANON.get((u or "").lower(), (u or "").lower())


def _extract_timestamps(text):
    return TS_RE.findall(text or "")


def _ts_grounded(ts, corpus_ts):
    for cts in corpus_ts:
        if ts == cts or cts.startswith(ts + ":") or ts.startswith(cts + ":"):
            return True
    return False


def ungrounded_timestamps(text, corpus):
    """Every HH:MM or HH:MM:SS timestamp in prose must match a timestamp in the evidence corpus."""
    allowed = set(_extract_timestamps(corpus))
    bad = []
    for ts in _extract_timestamps(text):
        if not _ts_grounded(ts, allowed):
            bad.append(ts)
    return bad


def _extract_unit_pairs(text):
    clean = TS_RE.sub(" ", text or "")
    out = []
    for val, unit in UNIT_NUM.findall(clean):
        out.append((val.replace(",", ""), _canon_unit(unit)))
    return out


def _unit_pair_grounded(val, unit, corpus_pairs, corpus_text):
    if (val, unit) in corpus_pairs:
        return True
    # Allow integer/float equivalence with the SAME unit (e.g. 180.0 ms <-> 180 ms), NEVER a different unit!
    try:
        fv = float(val)
        for cv, cu in corpus_pairs:
            if cu == unit:
                try:
                    if abs(float(cv) - fv) < 0.51:
                        return True
                except ValueError:
                    pass
    except ValueError:
        pass
    # Also allow metric-name implied units (e.g. p95_latency_ms=180 -> ("180", "ms"), mem_pct=92 -> ("92", "%"), lag_s=58 -> ("58", "s"))
    if unit == "ms" and re.search(r"_ms\b[^\n]{0,40}\b" + re.escape(val) + r"\b", corpus_text or "", re.I):
        return True
    if unit == "%" and re.search(r"_pct\b[^\n]{0,40}\b" + re.escape(val) + r"\b", corpus_text or "", re.I):
        return True
    if unit == "s" and re.search(r"_s\b[^\n]{0,40}\b" + re.escape(val) + r"\b", corpus_text or "", re.I):
        return True
    return False


def ungrounded_numbers(text, corpus):
    """Check timestamps, value+unit pairs (rejecting e.g. 180 seconds when evidence has 180 ms),
    and standalone numbers (including single digits) against the evidence corpus."""
    bad = []
    for ts in ungrounded_timestamps(text, corpus):
        bad.append(ts)
    clean_text = TS_RE.sub(" ", text or "")
    clean_corpus = TS_RE.sub(" ", corpus or "")
    allowed = set(NUM.findall(clean_corpus))
    for a in list(allowed):
        if "." in a:
            allowed.add(a.split(".")[0])
            try:
                allowed.add(str(round(float(a))))
            except ValueError:
                pass
    corpus_pairs = set(_extract_unit_pairs(clean_corpus))
    for val, unit in _extract_unit_pairs(clean_text):
        if not _unit_pair_grounded(val, unit, corpus_pairs, clean_corpus):
            tag = ("%s %s" % (val, unit)) if val in allowed else val
            if tag not in bad:
                bad.append(tag)
    for n in NUM.findall(clean_text):
        if n in allowed:
            continue
        if n not in bad and not any(b.startswith(n + " ") for b in bad):
            bad.append(n)
    for mb in _check_metric_value_binding(text, corpus):
        if mb not in bad:
            bad.append(mb)
    return bad



METRIC_FAMILIES = {
    "latency": r"\b(latency|p95|p99|p50|response\s+time|dur|duration|p95_latency_ms)\b",
    "cpu": r"\b(cpu|cpu_pct|processor)\b",
    "memory": r"\b(mem|memory|mem_pct|heap|ram|rss)\b",
    "disk": r"\b(disk|disk_pct|storage|volume|enospc)\b",
    "error_rate": r"\b(error\s+rate|error_rate|error_rate_pct|5xx\s+rate)\b",
    "cache_hit": r"\b(cache\s+hit|cache_hit|cache_hit_pct|hit\s+ratio)\b",
    "queue": r"\b(queue|queue_depth|consumer_lag|backlog|lag)\b",
    "threads": r"\b(thread|threads|active_threads|worker\s+pool)\b",
    "packet_loss": r"\b(packet\s+loss|packet_loss_pct)\b",
}


def _metric_values_in_corpus(corpus):
    """Map each metric family mentioned in corpus to numeric values bound to that metric (stopping at clause/metric boundaries)."""
    clean = TS_RE.sub(" ", corpus or "")
    by_fam = {k: set() for k in METRIC_FAMILIES}
    for cl in re.split(r"(?:[,;.!?\n]|\band\b|\bwhile\b)", clean, flags=re.I):
        cl = cl.strip()
        if not cl:
            continue
        fams = [f for f, pat in METRIC_FAMILIES.items() if re.search(pat, cl, re.I)]
        if len(fams) == 1:
            fam = fams[0]
            for v in NUM.findall(cl):
                vn = v.replace(",", "")
                by_fam[fam].add(vn)
                if "." in vn:
                    by_fam[fam].add(vn.split(".")[0])
        elif len(fams) > 1:
            hits = []
            for f in fams:
                for m in re.finditer(METRIC_FAMILIES[f], cl, re.I):
                    hits.append((m.start(), m.end(), f))
            hits.sort()
            for i, (st, en, f) in enumerate(hits):
                nxt = hits[i + 1][0] if i + 1 < len(hits) else len(cl)
                for v in NUM.findall(cl[st:nxt]):
                    vn = v.replace(",", "")
                    by_fam[f].add(vn)
                    if "." in vn:
                        by_fam[f].add(vn.split(".")[0])
    return by_fam


def _check_metric_value_binding(text, corpus):
    """Reject cross-metric value swaps such as 'Latency reached 92 ms' when evidence has 180 ms latency and 92% CPU."""
    clean_t = TS_RE.sub(" ", text or "")
    by_fam = _metric_values_in_corpus(corpus)
    issues = []
    clauses = [cl.strip() for cl in re.split(r"(?:[.!?;,]|\band\b|\bwhile\b)", clean_t, flags=re.I) if cl.strip()]
    for cl in clauses:
        fams = [f for f, pat in METRIC_FAMILIES.items() if re.search(pat, cl, re.I)]
        if len(fams) != 1:
            continue
        fam = fams[0]
        if not by_fam[fam]:
            continue
        for val, unit in UNIT_NUM.findall(cl):
            v = val.replace(",", "")
            if v not in by_fam[fam] and (v.split(".")[0] not in by_fam[fam]):
                tag = "%s %s (%s mismatch)" % (v, _canon_unit(unit), fam)
                if tag not in issues:
                    issues.append(tag)
    return issues


def verify_next_step(step, actions, category, culprit_kind=None):
    """Verify a model-written next_step against the approved runbook/actions for this category."""
    low = (step or "").lower().strip()
    if not low:
        return False, "empty step"
    for p in DENY:
        if re.search(p, low):
            return False, "matches deny rule"
    cmds = " ".join((a.get("command") or "").lower() for a in (actions or []) if a.get("verdict") != "blocked")
    if re.search(r"\b(roll\s*back|rollback|rollout\s+undo|previous\s+release|undo\s+deploy)\b", low):
        if "rollout undo" not in cmds and culprit_kind != "deploy":
            return False, "rollback not permitted without a matched deployment"
    if re.search(r"\b(restart\s+(all\s+)?pods?|restart\s+(the\s+)?(service|cluster|nodes?)|kill\s+pods?|bounce\s+pods?)\b", low):
        if "restart" not in cmds:
            return False, "pod/service restart not in approved runbook for %s" % (category or "this category")
    if re.search(r"\bscale\s+(up|out|down|replicas|deploy)\b", low):
        if "kubectl scale" not in cmds:
            return False, "scaling not in approved runbook for %s" % (category or "this category")
    if re.search(r"\b(revert\s+config|configctl\s+revert|disable\s+flag|flip\s+flag|flagctl)\b", low):
        if "configctl" not in cmds and "flagctl" not in cmds:
            return False, "config/flag mutation not in approved runbook for %s" % (category or "this category")
    return True, None


def verify_claim_against_sources(claim_text, cited_ids, evidence_map):
    """Check that every citation in a claim exists and that timestamps and value+unit pairs match its own cited sources."""
    ok, bad_ids = check_citations(cited_ids or [], evidence_map)
    source_corpus = " ".join(evidence_map.get(i, "") for i in ok)
    bad_vals = ungrounded_numbers(claim_text, source_corpus) if ok else []
    return {"ok_ids": ok, "bad_ids": bad_ids, "ungrounded": bad_vals, "passed": bool(ok) and not bad_ids and not bad_vals}


EVID_ID_RE = re.compile(r"\b(L\d+|M:[A-Za-z0-9_]+@[0-9T:Z-]+|C:[A-Za-z0-9_-]+)\b")
CHANGE_VERB_RE = re.compile(r"(?i)\b(deploy(?:ed|ment)?|landed|pushed|released|change|commit|rollout|config)\b")


def verify_postmortem_sources(text, culprit, onset_str, evidence_map):
    """Source-specific verifier wired into postmortem output:
    1. If a sentence mentions the culprit change id or deploy/change verbs with a timestamp, that timestamp must match the culprit change record (e.g. flags 'CHG-291 deployed at 14:58' when CHG-291 is at 14:52:54).
    2. If a sentence explicitly cites evidence ids, numbers/units/timestamps in that sentence must match those cited sources.
    """
    issues = []
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", text or "") if s.strip()]
    culprit_id = culprit.get("id") if isinstance(culprit, dict) else None
    culprit_ts_list = _extract_timestamps(str(culprit.get("ts", ""))) if isinstance(culprit, dict) else []
    onset_ts_list = _extract_timestamps(str(onset_str or ""))
    onset_ctx_re = re.compile(r"(?i)\b(error(?:s)?\s+(?:began|started|spiked|onset)|onset|alert(?:\s+fired)?|spike(?:d)?|first\s+seen|degraded\s+at|began\s+at|started\s+at)\b")
    for sent in sentences:
        # 1. Clause-level change-timestamp binding check (allows naming both deploy time and error onset in one sentence)
        if culprit_id and culprit_ts_list:
            clauses = [cl.strip() for cl in re.split(r"(?:,|;|\band\b|\bwhile\b|\bbefore\b|\bafter\b|\bthen\b)", sent, flags=re.I) if cl.strip()]
            for cl in clauses:
                cl_ts = _extract_timestamps(cl)
                if not cl_ts:
                    continue
                is_onset_cl = bool(onset_ctx_re.search(cl))
                is_change_cl = (culprit_id in cl) or bool(CHANGE_VERB_RE.search(cl))
                for ts in cl_ts:
                    if is_onset_cl and not is_change_cl:
                        if onset_ts_list and not _ts_grounded(ts, onset_ts_list):
                            issues.append("onset timestamp %s does not match %s" % (ts, onset_ts_list[0]))
                    elif is_change_cl and not is_onset_cl:
                        if not _ts_grounded(ts, culprit_ts_list):
                            issues.append("%s timestamp %s does not match source %s" % (culprit_id, ts, culprit_ts_list[0]))
                    elif is_change_cl and is_onset_cl:
                        # Both cues in one tight clause: inspect the 35 chars immediately before this timestamp
                        pos = cl.find(ts)
                        prefix = cl[max(0, pos - 35):pos]
                        if onset_ctx_re.search(prefix) and not CHANGE_VERB_RE.search(prefix):
                            if onset_ts_list and not _ts_grounded(ts, onset_ts_list):
                                issues.append("onset timestamp %s does not match %s" % (ts, onset_ts_list[0]))
                        elif not _ts_grounded(ts, culprit_ts_list):
                            issues.append("%s timestamp %s does not match source %s" % (culprit_id, ts, culprit_ts_list[0]))
        # 2. Explicit citation source check
        cited = EVID_ID_RE.findall(sent)
        if cited:
            chk = verify_claim_against_sources(sent, cited, evidence_map)
            if not chk["passed"]:
                if chk["bad_ids"]:
                    issues.append("missing citations: " + ", ".join(chk["bad_ids"]))
                if chk["ungrounded"]:
                    issues.append("ungrounded in cited source: " + ", ".join(chk["ungrounded"][:4]))
    return issues


DENY = [r"\bdrop\s+(table|database)\b", r"\brm\s+-rf\b", r"\btruncate\b", r"\bflushall\b", r"\bmkfs\b", r"terraform\s+destroy",
        r"\bdelete\b.*(--all|namespace|pvc|volume)", r"\bshutdown\b", r"disable (auth|tls|firewall)", r"chmod\s+777"]
READ_ONLY_PREFIX = ["kubectl rollout status", "kubectl describe", "kubectl logs", "kubectl get",
                    "dig ", "curl -sI", "df -h", "du -sh", "timedatectl", "netctl status"]
MUTATING_PREFIX = ["kubectl rollout undo", "kubectl scale", "flagctl set", "configctl revert",
                   "certctl renew", "logrotate -f", "chronyc"]


def policy(action):
    cmd = action.get("command", "")
    low = cmd.lower().strip()
    for p in DENY:
        if re.search(p, low):
            return "blocked", "matches deny rule /%s/" % p
    if any(low.startswith(s) for s in MUTATING_PREFIX):
        return "needs_approval", "mutating action requires explicit operator approval"
    if action.get("risk") in ("medium", "high"):
        return "needs_approval", "%s risk requires operator approval" % action.get("risk")
    if any(low.startswith(s) for s in READ_ONLY_PREFIX):
        return "allowed", "read-only diagnostic command"
    return "needs_approval", "command not on the read-only allow list"
