"""Warden checks: redaction (logs, incident metadata, changes/diffs), injection flags,
claim-level citation/number/timestamp verification, and action policy."""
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


TS_RE = re.compile(r"\b([0-2]\d:[0-5]\d(?::[0-5]\d)?)\b")
NUM = re.compile(r"(?<![\w.:-])\d+(?:[.,]\d+)?(?![\w:-])")
UNIT_NUM = re.compile(r"(?<![\w.:-])(\d+(?:[.,]\d+)?)\s*(%|ms|s|sec|secs|min|mins|minutes|hours|hr|hrs|gb|mb|kb|replicas|retries|lines|errors|x)\b", re.I)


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


def ungrounded_numbers(text, corpus):
    """Numbers (including single-digit counts/units) and timestamps in prose must appear in the evidence corpus."""
    bad = []
    # 1. Check timestamps explicitly (e.g. 14:58 vs 14:52:54)
    for ts in ungrounded_timestamps(text, corpus):
        bad.append(ts)
    # Strip timestamps before checking standalone numbers so HH/MM parts aren't double-counted
    clean_text = TS_RE.sub(" ", text or "")
    clean_corpus = TS_RE.sub(" ", corpus or "")
    allowed = set(NUM.findall(clean_corpus))
    # Also allow rounded integer forms of floats in corpus (e.g. 58.2 -> 58)
    for a in list(allowed):
        if "." in a:
            allowed.add(a.split(".")[0])
            try:
                allowed.add(str(round(float(a))))
            except ValueError:
                pass
    # 2. Check all numbers with units (including single-digit like 5%, 3 retries, 8 replicas)
    for val, unit in UNIT_NUM.findall(clean_text):
        if val not in allowed:
            bad.append(val + unit)
    # 3. Check all standalone numbers (including single digits)
    for n in NUM.findall(clean_text):
        if n in allowed:
            continue
        if n not in bad:
            bad.append(n)
    return bad


def verify_claim_against_sources(claim_text, cited_ids, evidence_map):
    """Check that every citation in a claim exists and that numbers/timestamps in the claim appear in its own cited sources."""
    ok, bad_ids = check_citations(cited_ids or [], evidence_map)
    source_corpus = " ".join(evidence_map.get(i, "") for i in ok)
    bad_vals = ungrounded_numbers(claim_text, source_corpus) if ok else []
    return {"ok_ids": ok, "bad_ids": bad_ids, "ungrounded": bad_vals, "passed": bool(ok) and not bad_ids and not bad_vals}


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
