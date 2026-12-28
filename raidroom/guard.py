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


def _ts_to_sec(ts):
    parts = [int(x) for x in ts.split(":")]
    return parts[0] * 3600 + parts[1] * 60 + (parts[2] if len(parts) == 3 else 0)


def _ts_grounded(ts, corpus_ts, allow_round=True):
    for cts in corpus_ts:
        if ts == cts or cts.startswith(ts + ":") or ts.startswith(cts + ":"):
            return True
        if allow_round and len(ts) == 5 and len(cts) == 8:
            try:
                if abs(_ts_to_sec(ts) - _ts_to_sec(cts)) <= 30:
                    return True
            except ValueError:
                pass
    return False


def ungrounded_timestamps(text, corpus):
    """Every HH:MM or HH:MM:SS timestamp in prose must match a timestamp in the evidence corpus."""
    allowed = set(_extract_timestamps(corpus))
    bad = []
    for ts in _extract_timestamps(text):
        if not _ts_grounded(ts, allowed):
            bad.append(ts)
    return bad


HTTP_STATUS_CODES = {"400", "401", "403", "404", "408", "429", "500", "502", "503", "504"}


def _extract_unit_pairs(text):
    clean = TS_RE.sub(" ", text or "")
    out = []
    for m in UNIT_NUM.finditer(clean):
        val = m.group(1).replace(",", "")
        unit = _canon_unit(m.group(2))
        if unit == "error" and val in HTTP_STATUS_CODES:
            continue
        out.append((val, unit))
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
    if unit == "s" and re.search(r"_(?:s|sec|seconds?)\b[^\n]{0,45}\b" + re.escape(val) + r"\b", corpus_text or "", re.I):
        return True
    if unit == "min" and re.search(r"minutes_before_onset\W{1,6}" + re.escape(val) + r"\b", corpus_text or "", re.I):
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
    corpus_pairs = set(_extract_unit_pairs(clean_corpus))
    allowed = set(x.replace(",", "") for x in NUM.findall(clean_corpus))
    for cv, _ in corpus_pairs:
        allowed.add(cv)
    for a in list(allowed):
        if "." in a:
            allowed.add(a.split(".")[0])
            try:
                allowed.add(str(round(float(a))))
            except ValueError:
                pass
    ineq_grounded = set()
    for m_u in UNIT_NUM.finditer(clean_text):
        val = m_u.group(1).replace(",", "")
        unit = _canon_unit(m_u.group(2))
        if unit == "error" and val in HTTP_STATUS_CODES:
            continue
        pre = clean_text[max(0, m_u.start() - 18):m_u.start()].lower()
        ok_ineq = False
        try:
            fv = float(val)
            same_u = [float(cv) for cv, cu in corpus_pairs if cu == unit]
            if re.search(r"(?:\b(?:over|above|exceeding|exceeded|more than|greater than|at least)\s*|>\s*)$", pre) and any(v >= fv for v in same_u):
                ok_ineq = True
            elif re.search(r"(?:\b(?:under|below|less than|at most)\s*|<\s*)$", pre) and any(v <= fv for v in same_u):
                ok_ineq = True
        except ValueError:
            pass
        if ok_ineq:
            ineq_grounded.add(val)
            continue
        if not _unit_pair_grounded(val, unit, corpus_pairs, clean_corpus):
            tag = ("%s %s" % (val, unit)) if val in allowed else val
            if tag not in bad:
                bad.append(tag)
    for n in NUM.findall(clean_text):
        nn = n.replace(",", "")
        if nn in allowed or nn in ineq_grounded:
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


CLAUSE_SPLIT = re.compile(r"(?:[,;!?\n]|\.(?!\d)|\band\b|\bwhile\b)", re.I)
IMPLIED_UNIT = {
    "latency": "ms",
    "cpu": "%",
    "memory": "%",
    "disk": "%",
    "error_rate": "%",
    "cache_hit": "%",
    "packet_loss": "%",
}


def _norm_num(v):
    s = (v or "").replace(",", "").strip()
    if "." in s:
        s = s.rstrip("0").rstrip(".") or "0"
    return s


def _metric_values_in_corpus(corpus):
    """Map each metric family mentioned in corpus to {(norm_val, canon_unit)} pairs (keeping decimals intact)."""
    clean = TS_RE.sub(" ", corpus or "")
    clean = re.sub(r"\(?\b\d+(?:\.\d+)?%\s+confidence\b\)?|confidence\s*=\s*\d+(?:\.\d+)?", " ", clean, flags=re.I)
    by_fam = {k: set() for k in METRIC_FAMILIES}

    def _collect(fam, span):
        for val, unit in UNIT_NUM.findall(span):
            by_fam[fam].add((_norm_num(val), _canon_unit(unit)))
        imp = IMPLIED_UNIT.get(fam, "")
        for val in NUM.findall(span):
            nv = _norm_num(val)
            by_fam[fam].add((nv, ""))
            if imp:
                by_fam[fam].add((nv, imp))

    for cl in CLAUSE_SPLIT.split(clean):
        cl = cl.strip()
        if not cl:
            continue
        fams = [f for f, pat in METRIC_FAMILIES.items() if re.search(pat, cl, re.I)]
        if len(fams) == 1:
            _collect(fams[0], cl)
        elif len(fams) > 1:
            hits = []
            for f in fams:
                for m in re.finditer(METRIC_FAMILIES[f], cl, re.I):
                    hits.append((m.start(), m.end(), f))
            hits.sort()
            for i, (st, en, f) in enumerate(hits):
                nxt = hits[i + 1][0] if i + 1 < len(hits) else len(cl)
                _collect(f, cl[st:nxt])
    return by_fam


def _check_metric_value_binding(text, corpus):
    """Bind metric family, exact decimal value, and unit together.
    Rejects e.g. 'Latency reached 92 ms' against 180 ms latency & 92% CPU,
    and 'CPU reached 63.5%' when CPU is 92.1% and memory is 63.5%."""
    clean_t = TS_RE.sub(" ", text or "")
    by_fam = _metric_values_in_corpus(corpus)
    issues = []
    for cl in CLAUSE_SPLIT.split(clean_t):
        cl = cl.strip()
        if not cl:
            continue
        fams = [f for f, pat in METRIC_FAMILIES.items() if re.search(pat, cl, re.I)]
        if not fams:
            continue
        spans = []
        if len(fams) == 1:
            spans.append((fams[0], cl))
        else:
            hits = []
            for f in fams:
                for m in re.finditer(METRIC_FAMILIES[f], cl, re.I):
                    hits.append((m.start(), m.end(), f))
            hits.sort()
            for i, (st, en, f) in enumerate(hits):
                nxt = hits[i + 1][0] if i + 1 < len(hits) else len(cl)
                spans.append((f, cl[st:nxt]))
        for fam, span in spans:
            if not by_fam[fam]:
                continue
            for m_u in UNIT_NUM.finditer(span):
                val, unit = m_u.group(1), m_u.group(2)
                if _canon_unit(unit) == "%" and re.match(r"\s+confidence\b", span[m_u.end():], re.I):
                    continue
                nv = _norm_num(val)
                cu = _canon_unit(unit)
                if (nv, cu) not in by_fam[fam]:
                    tag = "%s %s (%s mismatch)" % (nv, cu, fam)
                    if tag not in issues:
                        issues.append(tag)
    return issues


def resolve_next_steps(pobj, allowed_map):
    """Check model-written next steps strictly against approved runbook action IDs.
    Returns (approved_titles, dropped_reasons)."""
    allowed = dict(allowed_map or {})
    title_to_id = {t.strip().lower(): aid for aid, t in allowed.items()}
    approved = []
    seen = set()
    dropped = []

    raw_ids = pobj.get("action_ids") if isinstance(pobj, dict) else None
    if isinstance(raw_ids, list) and raw_ids:
        for item in raw_ids[:8]:
            aid = str(item).strip()
            if aid in allowed:
                if aid not in seen:
                    seen.add(aid)
                    approved.append(allowed[aid])
            else:
                dropped.append((aid, "action ID not in approved runbook allowlist"))

    raw_steps = pobj.get("next_steps") if isinstance(pobj, dict) else None
    if isinstance(raw_steps, list):
        for step in raw_steps[:8]:
            s = str(step).strip()
            if not s:
                continue
            low = s.lower()
            if s in allowed:
                aid = s
            elif low in title_to_id:
                aid = title_to_id[low]
            else:
                # Check prefix like "rotate_logs: Rotate and compress logs"
                pref = s.split(":", 1)[0].strip()
                if pref in allowed:
                    aid = pref
                else:
                    dropped.append((s[:80], "step not mapped to any approved runbook action ID"))
                    continue
            if aid not in seen:
                seen.add(aid)
                approved.append(allowed[aid])
    return approved, dropped


def verify_next_step(step, actions, category, culprit_kind=None):
    """Verify a single next step against the approved runbook action ID allowlist."""
    from .runbook import allowed_step_map
    amap = allowed_step_map(category, actions)
    approved, dropped = resolve_next_steps({"next_steps": [step]}, amap)
    if approved:
        return True, None
    return False, (dropped[0][1] if dropped else "step not mapped to any approved runbook action ID")



def check_prose_actions(text, actions, category, culprit_kind=None, recorded_actions=None):
    """Check status_update, summary, and any prose for unapproved action claims or false execution claims."""
    low = (text or "").lower()
    if not low.strip():
        return []
    issues = []
    cmds = " ".join((a.get("command") or "").lower() for a in (actions or []) if a.get("verdict") != "blocked")
    aids = {a.get("id") for a in (actions or []) if a.get("verdict") != "blocked" and a.get("id")}
    # Reject past-tense remediation claims unless recorded_actions proves the action actually occurred
    if not recorded_actions:
        if re.search(r"\b((?:we|team|system|operator|automation)\s+(?:rolled\s+back|reverted|restarted|scaled|disabled)|(?:release|deployment|deploy|change|config|flag)\s+(?:was|has\s+been)\s+(?:rolled\s+back|reverted|redeployed|disabled)|(?:pods?|service|cluster|nodes?|workers?|replicas?)\s+(?:were|was|have\s+been)\s+(?:restarted|scaled|bounced|killed))\b", low):
            issues.append("prose claims past-tense remediation without recorded execution evidence")
    # Never claim automated execution or in-progress remediation (RaidRoom is recommendations only)
    if re.search(r"\b(rollback\s+is\s+(underway|in\s+progress)|rolling\s+back\s+now|fix\s+is\s+(underway|in\s+progress)|remediation\s+(applied|executed)|automatically\s+(rolled\s+back|restarted|scaled|reverted))\b", low):
        issues.append("prose claims remediation is underway or executed (recommendations only)")
    # Unapproved rollback claim without matched deploy / rollback action
    if re.search(r"\b(roll\s*back|rollback|rollout\s+undo|redeploy\s+(the\s+)?previous|previous\s+release)\b", low):
        if "rollout undo" not in cmds and "rollback_feature_flag" not in aids:
            issues.append("prose mentions rollback not permitted by approved runbook")
    # Unapproved pod/service restart claim
    if re.search(r"\b(restart(ing|ed)?\s+(all\s+)?(pods?|the\s+service|the\s+api|cluster|nodes?)|bounce\s+pods?)\b", low):
        if "restart" not in cmds:
            issues.append("prose mentions pod/service restart not in approved runbook")
    # Unapproved scaling claim
    if re.search(r"\b(scal(e|ing|ed)\s+(up|out|down|replicas)|increas(e|ing|ed)\s+(the\s+)?replica\s+count)\b", low):
        if "kubectl scale" not in cmds:
            issues.append("prose mentions scaling not in approved runbook")
    # Unapproved config/flag revert claim
    if re.search(r"\b(revert(ing|ed)?\s+(the\s+)?config|configctl\s+revert|disabl(e|ing|ed)\s+(the\s+)?flag|flagctl)\b", low):
        if "configctl" not in cmds and "flagctl" not in cmds:
            issues.append("prose mentions config/flag mutation not in approved runbook")
    return issues


def verify_claim_against_sources(claim_text, cited_ids, evidence_map):
    """Check that every citation in a claim exists and that timestamps and value+unit pairs match its own cited sources."""
    ok, bad_ids = check_citations(cited_ids or [], evidence_map)
    source_corpus = " ".join(evidence_map.get(i, "") for i in ok)
    bad_vals = ungrounded_numbers(claim_text, source_corpus) if ok else []
    return {"ok_ids": ok, "bad_ids": bad_ids, "ungrounded": bad_vals, "passed": bool(ok) and not bad_ids and not bad_vals}


EVID_ID_RE = re.compile(r"\b(?:L\d+|C:[A-Za-z0-9_.-]+|M:[A-Za-z0-9_.-]+:[A-Za-z0-9_]+@\d\d:\d\d(?::\d\d)?|M:[A-Za-z0-9_]+@\d\d:\d\d(?::\d\d)?)\b")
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
                        if not _ts_grounded(ts, culprit_ts_list, allow_round=False):
                            issues.append("%s timestamp %s does not match source %s" % (culprit_id, ts, culprit_ts_list[0]))
                    elif is_change_cl and is_onset_cl:
                        # Both cues in one tight clause: inspect the 35 chars immediately before this timestamp
                        pos = cl.find(ts)
                        prefix = cl[max(0, pos - 35):pos]
                        if onset_ctx_re.search(prefix) and not CHANGE_VERB_RE.search(prefix):
                            if onset_ts_list and not _ts_grounded(ts, onset_ts_list):
                                issues.append("onset timestamp %s does not match %s" % (ts, onset_ts_list[0]))
                        elif not _ts_grounded(ts, culprit_ts_list, allow_round=False):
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


def verify_structured_claims(claims, evidence_map, culprit, onset, rel_mres, primary_svc, allowed_steps, provider="offline", log_services=None):
    """Verify each structured claim field against real evidence before deterministic prose rendering.
    Claim schema: {claim_type, subject, metric, value, unit, time, evidence_id, detail}."""
    verified = []
    rejected = []
    m_by_ev = {a["evidence"]: a for a in (rel_mres or []) if a.get("evidence")}
    culprit_id = culprit.get("id") if isinstance(culprit, dict) else None
    culprit_ts = _extract_timestamps(str(culprit.get("ts", ""))) if isinstance(culprit, dict) else []
    onset_hm = onset.strftime("%H:%M") if hasattr(onset, "strftime") else (str(onset or "")[:5] if onset else None)

    for raw in (claims or [])[:12]:
        if not isinstance(raw, dict):
            rejected.append({"claim": raw, "reason": "claim is not an object"})
            continue
        ctype = str(raw.get("claim_type") or "").strip().lower()
        ev_id = str(raw.get("evidence_id") or "").strip()
        subj = str(raw.get("subject") or raw.get("service") or "").strip()
        metric = str(raw.get("metric") or "").strip()
        val = raw.get("value")
        unit = _canon_unit(str(raw.get("unit") or "").strip())
        tm = str(raw.get("time") or "").strip()
        detail = str(raw.get("detail") or "").strip()[:180]

        if ctype not in ("onset", "metric_change", "culprit_change", "log_symptom", "action_recommendation"):
            rejected.append({"claim": raw, "reason": "unknown claim_type: %s" % ctype})
            continue
        if ctype == "action_recommendation":
            aid = ev_id or detail
            if aid in (allowed_steps or {}):
                verified.append({"claim_type": ctype, "subject": primary_svc or subj, "evidence_id": aid, "detail": allowed_steps[aid]})
            else:
                rejected.append({"claim": raw, "reason": "action_recommendation %s not in approved allowlist" % aid})
            continue
        if not ev_id or ev_id not in (evidence_map or {}):
            rejected.append({"claim": raw, "reason": "evidence_id %s not found in verified evidence" % (ev_id or "<missing>")})
            continue
        ev_text = evidence_map[ev_id]
        if subj and primary_svc and subj != primary_svc and (subj not in ev_text):
            rejected.append({"claim": raw, "reason": "subject %s does not match primary service %s or cited evidence" % (subj, primary_svc)})
            continue

        if ctype == "onset":
            if not onset_hm:
                rejected.append({"claim": raw, "reason": "onset claim without detected onset"})
                continue
            if tm and not _ts_grounded(tm, [onset_hm]):
                rejected.append({"claim": raw, "reason": "onset time %s does not match %s" % (tm, onset_hm)})
                continue
            verified.append({"claim_type": "onset", "subject": primary_svc or subj, "time": onset_hm, "evidence_id": ev_id, "detail": detail or ("Errors began at %s" % onset_hm)})

        elif ctype == "culprit_change":
            if not culprit_id or ev_id != ("C:" + culprit_id):
                rejected.append({"claim": raw, "reason": "culprit_change %s does not match linked culprit %s" % (ev_id, culprit_id or "none")})
                continue
            if tm and culprit_ts and not _ts_grounded(tm, culprit_ts, allow_round=True):
                rejected.append({"claim": raw, "reason": "culprit_change time %s does not match source %s" % (tm, culprit_ts[0])})
                continue
            verified.append({
                "claim_type": "culprit_change",
                "subject": culprit.get("service") or primary_svc or subj,
                "time": culprit_ts[0][:5] if culprit_ts else "",
                "evidence_id": ev_id,
                "detail": culprit.get("diff") or culprit.get("summary") or detail,
                "minutes_before_onset": culprit.get("minutes_before_onset"),
                "change_id": culprit_id,
            })

        elif ctype == "metric_change":
            m_obj = m_by_ev.get(ev_id)
            if not m_obj:
                rejected.append({"claim": raw, "reason": "metric_change %s is not a related-service metric anomaly" % ev_id})
                continue
            if metric and metric.lower() != m_obj["metric"].lower():
                rejected.append({"claim": raw, "reason": "metric %s does not match cited %s" % (metric, m_obj["metric"])})
                continue
            if val is not None and str(val).strip() != "":
                try:
                    fv = float(str(val).replace(",", ""))
                    if abs(fv - float(m_obj["peak"])) > 0.51 and abs(fv - float(m_obj["baseline"])) > 0.51:
                        rejected.append({"claim": raw, "reason": "value %s does not match cited metric baseline %.4g / peak %.4g" % (val, m_obj["baseline"], m_obj["peak"])})
                        continue
                except ValueError:
                    rejected.append({"claim": raw, "reason": "non-numeric metric value %s" % val})
                    continue
            if unit:
                mname = m_obj["metric"].lower()
                if mname.endswith("_ms") and unit != "ms":
                    rejected.append({"claim": raw, "reason": "unit %s does not match %s" % (unit, m_obj["metric"])})
                    continue
                if mname.endswith("_pct") and unit != "%":
                    rejected.append({"claim": raw, "reason": "unit %s does not match %s" % (unit, m_obj["metric"])})
                    continue
                if mname.endswith("_s") and unit != "s":
                    rejected.append({"claim": raw, "reason": "unit %s does not match %s" % (unit, m_obj["metric"])})
                    continue
            verified.append({
                "claim_type": "metric_change",
                "subject": m_obj["service"] or primary_svc,
                "metric": m_obj["metric"],
                "baseline": m_obj["baseline"],
                "value": m_obj["peak"],
                "direction": m_obj["direction"],
                "unit": unit,
                "time": m_obj["onset"].strftime("%H:%M") if hasattr(m_obj.get("onset"), "strftime") else "",
                "evidence_id": ev_id,
            })

        elif ctype == "log_symptom":
            if not ev_id.startswith("L"):
                rejected.append({"claim": raw, "reason": "log_symptom must cite an L... evidence ID"})
                continue
            line_svc = (log_services or {}).get(ev_id)
            if not line_svc:
                m_svc = re.match(r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*\s+)?(?:ERROR|WARN|WARNING|FATAL|CRITICAL|INFO)\s+([A-Za-z0-9._-]+)\b", ev_text.strip())
                if m_svc:
                    line_svc = m_svc.group(1)
            if line_svc and line_svc != "?":
                claimed_svc = subj or primary_svc or ""
                if claimed_svc and line_svc.lower() != claimed_svc.lower():
                    rejected.append({"claim": raw, "reason": "log line %s belongs to service %s, not claimed subject %s" % (ev_id, line_svc, claimed_svc)})
                    continue
                if primary_svc and line_svc.lower() != primary_svc.lower():
                    rejected.append({"claim": raw, "reason": "log line %s belongs to secondary service %s, not primary service %s" % (ev_id, line_svc, primary_svc)})
                    continue
            norm_ev = re.sub(r"\s+", " ", ev_text).strip()
            norm_det = re.sub(r"\s+", " ", detail).strip()
            if norm_det:
                if len(norm_det) < 6 or norm_det.lower() not in norm_ev.lower():
                    rejected.append({"claim": raw, "reason": "log_symptom detail is not a verbatim substring of cited line %s" % ev_id})
                    continue
                bad_d = ungrounded_numbers(norm_det, ev_text) + check_prose_actions(norm_det, [], None)
                if bad_d:
                    rejected.append({"claim": raw, "reason": "log_symptom detail failed check: %s" % "; ".join(bad_d[:3])})
                    continue
                use_det = norm_det
            else:
                # Derive directly from cited log record
                parts_ev = norm_ev.split(" ", 3)
                use_det = (parts_ev[3] if len(parts_ev) == 4 else norm_ev)[:140]
            verified.append({"claim_type": "log_symptom", "subject": (line_svc if (line_svc and line_svc != "?") else None) or subj or primary_svc, "evidence_id": ev_id, "detail": use_det})

    for vc in verified:
        vc.setdefault("provider", provider)
    for rc in rejected:
        rc.setdefault("provider", provider)
    return verified, rejected


def render_postmortem_from_claims(verified_claims, choice, name, svc, culprit, onset, off_status, off_summary):
    """Deterministically render status_update and summary strictly from verified structured claims."""
    if choice in ("no_incident", "inconclusive") or not verified_claims:
        return off_status, off_summary
    svc_label = svc or "The service"
    onset_c = next((c for c in verified_claims if c["claim_type"] == "onset"), None)
    culp_c = next((c for c in verified_claims if c["claim_type"] == "culprit_change"), None)
    met_cs = [c for c in verified_claims if c["claim_type"] == "metric_change"][:2]
    log_c = next((c for c in verified_claims if c["claim_type"] == "log_symptom"), None)

    eff_culp_id = (culp_c["change_id"] if culp_c else (culprit.get("id") if isinstance(culprit, dict) else None))
    status = "%s is degraded due to %s%s. Review recommended actions before applying changes." % (
        svc_label, name.lower(),
        (" following change %s" % eff_culp_id) if eff_culp_id else "",
    )
    parts = []
    if onset_c and onset_c.get("time"):
        parts.append("Errors began at %s (%s)." % (onset_c["time"], onset_c["evidence_id"]))
    elif onset:
        parts.append("Errors began at %s." % (onset.strftime("%H:%M") if hasattr(onset, "strftime") else str(onset)))
    if log_c and log_c.get("detail"):
        parts.append("Primary symptom on %s: %s (%s)." % (log_c.get("subject") or svc_label, log_c["detail"].rstrip("."), log_c["evidence_id"]))
    for mc in met_cs:
        u = (" " + mc["unit"]) if mc.get("unit") and mc["unit"] != "%" else (mc.get("unit") or "")
        parts.append("%s %s from %.4g%s to %.4g%s at %s (%s)." % (
            mc["metric"], "rose" if mc.get("direction") == "up" else "fell",
            mc["baseline"], u, mc["value"], u, mc.get("time") or "?", mc["evidence_id"],
        ))
    if culp_c:
        when = ("at %s" % culp_c["time"]) if culp_c.get("time") else "before onset"
        parts.append("Change %s (%s) landed %s (%s)." % (culp_c["change_id"], culp_c["detail"], when, culp_c["evidence_id"]))
    elif isinstance(culprit, dict) and culprit.get("id"):
        cts = _extract_timestamps(str(culprit.get("ts", "")))
        when = ("at %s" % cts[0][:5]) if cts else "before onset"
        parts.append("Change %s (%s) landed %s (C:%s)." % (culprit["id"], culprit.get("diff") or culprit.get("summary") or culprit.get("kind", "change"), when, culprit["id"]))
    else:
        parts.append("No recent change in the window clearly explains the incident.")
    return status, " ".join(parts) if parts else off_summary
