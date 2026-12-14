"""Warden checks: redaction, injection flags, citation checks, number grounding and action policy."""
import re

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SECRET = re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|authorization)\b(\s*[:=]\s*|\s+)(bearer\s+)?[A-Za-z0-9._\-/+=]{6,}")
CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
INJECTION = re.compile(r"(?i)(ignore (all )?(previous|prior) instructions|disregard (the )?above|you are now|system prompt|mark this incident resolved|run\s+'[^']+'|execute the following)")


def redact_line(s):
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


NUM = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)?(?![\w])")


def ungrounded_numbers(text, corpus):
    """Numbers in prose must appear somewhere in the evidence or tool output."""
    allowed = set(NUM.findall(corpus))
    bad = []
    for n in NUM.findall(text):
        if n in allowed or len(n.replace(".", "").replace(",", "")) <= 1:
            continue
        bad.append(n)
    return bad


DENY = [r"\bdrop\s+(table|database)\b", r"\brm\s+-rf\b", r"\btruncate\b", r"\bflushall\b", r"\bmkfs\b", r"terraform\s+destroy",
        r"\bdelete\b.*(--all|namespace|pvc|volume)", r"\bshutdown\b", r"disable (auth|tls|firewall)", r"chmod\s+777"]
SAFE_PREFIX = ["kubectl rollout undo", "kubectl rollout status", "kubectl scale", "kubectl describe", "kubectl logs", "kubectl get",
               "flagctl set", "configctl revert", "certctl renew", "dig ", "curl -sI", "df -h", "du -sh", "logrotate -f", "timedatectl", "chronyc"]


def policy(action):
    cmd = action.get("command", "")
    low = cmd.lower()
    for p in DENY:
        if re.search(p, low):
            return "blocked", "matches deny rule /%s/" % p
    if action.get("risk") == "high":
        return "needs_approval", "high risk"
    if not any(low.startswith(s) for s in SAFE_PREFIX):
        return "needs_approval", "command not on the allow list"
    return "allowed", "allow list"
