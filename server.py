"""HTTP server: static UI, run API with SSE, per-session SQLite store with delete & 24h retention,
live GitHub (deployments + commits) and Prometheus connectors, and Challenge Judge presets. Python stdlib only."""
from datetime import datetime, timedelta, timezone
import json
import os
import threading
import time
import urllib.parse
import uuid
from collections import OrderedDict, defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from raidroom.agents import Squad
from raidroom.bundle import BundleError, from_payload, load_dir
from raidroom.connectors import (
    ConnectorError,
    fetch_github_changes,
    fetch_github_deployments,
    fetch_prometheus_metrics,
)
from raidroom.llm import DEFAULT_DEADLINE_S, default_providers

SERVER_RAID_DEADLINE_S = 40.0  # Internal cap so end-to-end HTTP + polling always stays under the 45 s budget
from raidroom.store import DEFAULT_RETENTION_HOURS, SQLiteRunStore

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")
SCEN = os.path.join(ROOT, "scenarios")
MAX_RUNS = 200
LIVE_SLOTS = threading.BoundedSemaphore(int(os.environ.get("LIVE_SLOTS", "3")))
RUNS = OrderedDict()
RUNS_LOCK = threading.Lock()
STORE = SQLiteRunStore(retention_hours=DEFAULT_RETENTION_HOURS)
HITS = defaultdict(deque)
TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css", ".svg": "image/svg+xml",
         ".png": "image/png", ".json": "application/json", ".ico": "image/x-icon", ".webp": "image/webp", ".gif": "image/gif"}


def scenarios():
    out = []
    for s in ("dev", "holdout", "public"):
        d = os.path.join(SCEN, s)
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            p = os.path.join(d, n, "incident.json")
            if not os.path.isfile(p):
                continue
            with open(p, encoding="utf-8") as fh:
                inc = json.load(fh)
            out.append({"id": "%s/%s" % (s, n), "title": inc.get("title"), "service": inc.get("service"), "set": s})
    # Expose hard-07 as a judge preset demonstrating Round 2 DNS -> disk_full flip
    h07_p = os.path.join(SCEN, "hard", "hard-07", "incident.json")
    if os.path.isfile(h07_p):
        with open(h07_p, encoding="utf-8") as fh:
            inc = json.load(fh)
        out.append({"id": "hard/hard-07", "title": (inc.get("title") or "Round 2 DNS to disk full flip") + " [Round 2 flip preset]", "service": inc.get("service"), "set": "hard"})
    h11_p = os.path.join(SCEN, "hard", "hard-11", "incident.json")
    if os.path.isfile(h11_p):
        with open(h11_p, encoding="utf-8") as fh:
            inc = json.load(fh)
        out.append({"id": "hard/hard-11", "title": (inc.get("title") or "Novel-wording DB pool incident") + " [Lead preset - needs Live models]", "service": inc.get("service"), "set": "hard"})
    return out


def live_available():
    return any(p.available for p in default_providers())


def allow(ip, limit=20, per=60.0):
    q = HITS[ip]
    now = time.time()
    while q and now - q[0] > per:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True



def _apply_exclude_evidence(bundle, excluded):
    """Remove judge-unchecked evidence IDs (L#, M:svc:metric@..., C:CHG-...) before rerunning."""
    ex = {str(x).strip() for x in (excluded or []) if str(x).strip()}
    if not ex:
        return bundle
    ex_lines = set()
    ex_metrics = set()
    ex_changes = set()
    for eid in ex:
        if eid.startswith("L") and eid[1:].isdigit():
            ex_lines.add(int(eid[1:]))
        elif eid.startswith("C:"):
            ex_changes.add(eid[2:])
        elif eid.startswith("M:"):
            core = eid[2:].split("@", 1)[0]
            if ":" in core:
                sv, mn = core.split(":", 1)
                ex_metrics.add((sv, mn))
            else:
                ex_metrics.add((None, core))
    if ex_lines:
        bundle.logs = [("" if (i + 1) in ex_lines else l) for i, l in enumerate(bundle.logs)]
    if ex_metrics:
        bundle.metrics = [r for r in bundle.metrics if (r.get("service"), r.get("metric")) not in ex_metrics and (None, r.get("metric")) not in ex_metrics]
    if ex_changes:
        bundle.changes = [c for c in bundle.changes if c.get("id") not in ex_changes]
    return bundle

def _apply_challenge(preset, bundle, chaos):
    """Apply one of the 4 'Challenge the diagnosis' judge presets to test robustness."""
    if preset == "misleading_change":
        svc = bundle.incident.get("service") or "checkout"
        real = None
        # Find the real culprit change (from label.json for built-in scenarios, else closest same-service change)
        for s_set in ("dev", "holdout", "public"):
            lbl_p = os.path.join(SCEN, s_set, bundle.source, "label.json")
            if os.path.isfile(lbl_p):
                with open(lbl_p, encoding="utf-8") as fh:
                    cid = json.load(fh).get("culprit_change")
                if cid:
                    real = next((c for c in bundle.changes if c.get("id") == cid), None)
                break
        if real is None:
            same = [c for c in bundle.changes if c.get("service") == svc]
            real = same[-1] if same else (bundle.changes[-1] if bundle.changes else None)
        base_ts = real["ts"] if real and real.get("ts") else "2026-12-10T14:55:00Z"
        try:
            dt = datetime.strptime(base_ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) + timedelta(seconds=15)
            decoy_ts = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            decoy_ts = base_ts
        bundle.changes = list(bundle.changes) + [{
            "id": "CHG-DECOY-15S",
            "ts": decoy_ts,
            "kind": (real.get("kind") if real else "deploy") or "deploy",
            "service": (real.get("service") if real else svc) or svc,
            "summary": "routine docs and css copy change",
            "diff": "readme typo and lint formatting only",
        }]
        bundle.source = "%s+misleading_change" % bundle.source
    elif preset == "missing_metric":
        bundle.metrics = []
        bundle.source = "%s+missing_metric" % bundle.source
    elif preset == "conflicting_symptoms":
        svc = bundle.incident.get("service") or "api"
        # Pick a competing symptom distinct from the scenario's own logs and match error volume so Round 2 reliably triggers
        import math
        from raidroom import tools as _tools
        joined = "\n".join(bundle.logs[-80:]).lower()
        if "no such host" in joined or "dns" in joined:
            templates = [
                "write /var/log/app.log failed: no space left on device",
                "flush wal segment failed: ENOSPC on volume",
                "checkpoint commit error: errno 28 disk is full",
                "append journal failed: filesystem read only after disk full",
                "spool write aborted: no space left on mount",
                "temp file create error: ENOSPC writing buffer",
            ]
        else:
            templates = [
                "DNS resolution failed: no such host db.internal",
                "upstream lookup error: ENOTFOUND auth.internal",
                "resolver returned NXDOMAIN for cache.internal",
                "name resolution timeout querying primary.internal",
                "dns resolution error contacting queue.internal",
                "lookup failure: no such host metrics.internal",
            ]
        last_ts = "2026-12-10T14:59:00"
        for line in reversed(bundle.logs):
            if len(line) >= 19 and line[4] == "-" and line[10] == "T":
                last_ts = line[:19]
                break
        try:
            t_base = datetime.strptime(last_ts, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            t_base = datetime(2026, 12, 10, 14, 59, 0, tzinfo=timezone.utc)
        _lr = _tools.log_scan(bundle.logs)
        _mr = _tools.metric_scan(bundle.metrics)
        _sc, _ = _tools.score_categories(_lr, _mr)
        top_sc = max(_sc.values()) if _sc else 2.5
        target_sc = top_sc * 0.90
        best_extra = []
        best_ratio = 0.0
        # Anchor competing errors 1 minute after detected log onset (so they count as new_after_onset >= 0.6)
        _t_anchor = (_lr["onset"] + timedelta(minutes=1)) if _lr.get("onset") else t_base
        for n_sigs in (1, 2, 3, 4, 5, 6):
            for per_sig in (6, 12, 20, 35, 60):
                cand = []
                idx_t = 0
                for tmpl in templates[:n_sigs]:
                    for _ in range(per_sig):
                        cand.append("%s.000Z ERROR %s %s" % ((_t_anchor + timedelta(seconds=idx_t)).strftime("%Y-%m-%dT%H:%M:%S"), svc, tmpl))
                        idx_t += 1
                _sc2, _ = _tools.score_categories(_tools.log_scan(list(bundle.logs) + cand), _mr, target_service=svc)
                vals = sorted(_sc2.values(), reverse=True)
                ratio = (vals[1] / vals[0]) if len(vals) >= 2 and vals[0] > 0 else 0.0
                if ratio > best_ratio:
                    best_ratio = ratio
                    best_extra = cand
                if ratio >= 0.82:
                    break
            if best_ratio >= 0.82:
                break
        extra = best_extra
        bundle.logs = list(bundle.logs) + extra
        bundle.source = "%s+conflicting_symptoms" % bundle.source
    elif preset == "model_failure":
        chaos = max(chaos, 0.5)
        bundle.source = "%s+model_failure" % bundle.source
    return bundle, chaos


def _prune_memory_runs():
    cutoff = time.time() - STORE.retention_hours * 3600.0
    with RUNS_LOCK:
        stale = [k for k, r in RUNS.items() if r.created_at < cutoff]
        for k in stale:
            RUNS.pop(k, None)


def _owns_run(run, sid):
    if not run:
        return False
    return run.session_id == str(sid or "")


class Run:
    def __init__(self, bundle, mode, chaos, session_id="", quality_mode=False):
        self.id = uuid.uuid4().hex[:12]
        self.created_at = time.time()
        self.session_id = str(session_id or "")
        self.source = bundle.source
        self.events, self.result, self.error, self.done = [], None, None, False
        self.cv = threading.Condition()
        self.mode = mode
        self.squad = Squad(bundle, mode=mode, chaos=chaos, on_event=self.push, deadline_s=(95.0 if quality_mode else SERVER_RAID_DEADLINE_S), call_timeout=(28.0 if quality_mode else None))

    def push(self, ev):
        with self.cv:
            self.events.append(ev)
            self.cv.notify_all()

    def start(self):
        def go():
            got = False
            try:
                if self.mode == "live":
                    got = LIVE_SLOTS.acquire(timeout=1)
                    if not got:
                        self.squad.router.providers = []
                        self.squad.mode = self.mode = "offline"
                        self.squad.emit("captain", "ratelimit", "All live slots are busy; this raid runs on the offline engine")
                self.result = self.squad.run()
            except Exception as e:
                self.error = "%s: %s" % (type(e).__name__, e)
                self.push({"seq": len(self.events), "t_ms": 0, "agent": "captain", "kind": "error", "text": self.error, "data": None})
            finally:
                if got:
                    LIVE_SLOTS.release()
                try:
                    STORE.save(self.id, self.source, self.mode, self.result, self.events, self.error, session_id=self.session_id)
                except Exception:
                    pass
                with self.cv:
                    self.done = True
                    self.cv.notify_all()
        threading.Thread(target=go, daemon=True).start()


class H(BaseHTTPRequestHandler):
    server_version = "raidroom/0.3"

    def log_message(self, fmt, *a):
        pass

    def _json(self, code, obj):
        b = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def _ip(self):
        xf = self.headers.get("X-Forwarded-For", "")
        return xf.split(",")[0].strip() if xf else self.client_address[0]

    def _session_id(self):
        hdr = (self.headers.get("X-Session-Id") or "").strip()[:64]
        if hdr:
            return hdr
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        return (qs.get("session", [""])[0] or "").strip()[:64]

    def do_HEAD(self):
        p = self.path.split("?")[0]
        if p in ("/api/health", "/"):
            self.send_response(200)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self):
        p = self.path.split("?")[0]
        sid = self._session_id()
        if p == "/api/health":
            _prune_memory_runs()
            return self._json(200, {
                "ok": True,
                "live_available": live_available(),
                "runs": len(RUNS),
                "persisted_runs": STORE.count(),
                "retention_hours": STORE.retention_hours,
                "deadline_s": DEFAULT_DEADLINE_S,
            })
        if p == "/api/scenarios":
            return self._json(200, {"scenarios": scenarios(), "live_available": live_available()})
        if p == "/api/eval":
            f = os.path.join(ROOT, "eval", "results-offline.json")
            lv30 = os.path.join(ROOT, "eval", "results-live-30.json")
            lv = lv30 if os.path.exists(lv30) else os.path.join(ROOT, "eval", "results-live.json")
            out = {}
            for k, fn in (("offline", f), ("live", lv)):
                if os.path.exists(fn):
                    with open(fn, encoding="utf-8") as fh:
                        d = json.load(fh)
                    out[k] = {"sets": {s: {kk: v[kk] for kk in ("n", "category_ok", "change_ok", "both_ok")} for s, v in d["sets"].items()}, "chaos": d.get("chaos"), "paired": d.get("paired"), "summary": d.get("summary"), "date_utc": d.get("date_utc")}
            for extra_k, extra_fn in (("hard", "results-hard.json"), ("hard_zai", "results-hard-zai.json"), ("loghub", "results-loghub.json")):
                ep = os.path.join(ROOT, "eval", extra_fn)
                if os.path.exists(ep):
                    with open(ep, encoding="utf-8") as fh:
                        out[extra_k] = json.load(fh)
            return self._json(200, out)
        if p == "/api/runs":
            return self._json(200, {"runs": STORE.list_recent(25, session_id=sid), "retention_hours": STORE.retention_hours})
        if p.startswith("/api/runs/"):
            _prune_memory_runs()
            parts = p.split("/")
            rid = parts[3] if len(parts) > 3 else None
            run = RUNS.get(rid) if rid else None
            if run and not _owns_run(run, sid):
                return self._json(404, {"error": "unknown run"})
            if not run and rid and not (len(parts) > 4 and parts[4] == "stream"):
                saved = STORE.get(rid, session_id=sid)
                if saved:
                    return self._json(200, saved)
            if not run:
                return self._json(404, {"error": "unknown run"})
            if len(parts) > 4 and parts[4] == "stream":
                return self._stream(run)
            return self._json(200, {"id": run.id, "done": run.done, "error": run.error, "result": run.result, "events": run.events})
        return self._static(p)

    def do_DELETE(self):
        p = self.path.split("?")[0]
        sid = self._session_id()
        if not p.startswith("/api/runs/"):
            return self._json(404, {"error": "not found"})
        parts = p.split("/")
        rid = parts[3] if len(parts) > 3 else None
        if not rid:
            return self._json(400, {"error": "missing run id"})
        removed = False
        _prune_memory_runs()
        with RUNS_LOCK:
            run = RUNS.get(rid)
            if run and _owns_run(run, sid):
                RUNS.pop(rid, None)
                removed = True
        if STORE.delete(rid, session_id=sid):
            removed = True
        if not removed:
            return self._json(404, {"error": "unknown run"})
        return self._json(200, {"deleted": True, "id": rid})

    def _stream(self, run):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        i = 0
        deadline = time.time() + 120
        try:
            while time.time() < deadline:
                with run.cv:
                    while i >= len(run.events) and not run.done:
                        run.cv.wait(timeout=10)
                        if i >= len(run.events) and not run.done:
                            break
                    batch = run.events[i:]
                    finished = run.done and i + len(batch) >= len(run.events)
                for ev in batch:
                    self.wfile.write(("event: step\ndata: %s\n\n" % json.dumps(ev, default=str)).encode())
                i += len(batch)
                if not batch:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                if finished:
                    self.wfile.write(("event: result\ndata: %s\n\n" % json.dumps({"result": run.result, "error": run.error}, default=str)).encode())
                    self.wfile.flush()
                    return
        except (BrokenPipeError, ConnectionResetError):
            return

    def _static(self, p):
        if p == "/":
            p = "/index.html"
        f = os.path.normpath(os.path.join(WEB, p.lstrip("/")))
        if not f.startswith(WEB) or not os.path.isfile(f):
            return self._json(404, {"error": "not found"})
        with open(f, "rb") as fh:
            b = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", TYPES.get(os.path.splitext(f)[1], "application/octet-stream"))
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        if self.path not in ("/api/run", "/api/connectors/github", "/api/connectors/prometheus"):
            return self._json(404, {"error": "not found"})
        if not allow(self._ip()):
            return self._json(429, {"error": "too many requests from this address, try again in a minute"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2_500_000:
            return self._json(413, {"error": "payload too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "body must be JSON"})

        if self.path == "/api/connectors/github":
            try:
                deps = fetch_github_deployments(body.get("repo", ""), service=body.get("service") or "app", limit=body.get("limit", 10))
                commits = fetch_github_changes(body.get("repo", ""), service=body.get("service") or "app", limit=body.get("limit", 10))
                return self._json(200, {"repo": body.get("repo"), "deployments": deps, "commits": commits, "changes": deps + commits})
            except ConnectorError as e:
                return self._json(400, {"error": str(e)})

        if self.path == "/api/connectors/prometheus":
            try:
                rows = fetch_prometheus_metrics(
                    body.get("base_url", ""),
                    body.get("query", ""),
                    body.get("start", ""),
                    body.get("end", ""),
                    step=body.get("step", "60s"),
                    metric_name=body.get("metric_name", "prom_metric"),
                )
                return self._json(200, {"metrics": rows, "count": len(rows)})
            except ConnectorError as e:
                return self._json(400, {"error": str(e)})

        want_live = body.get("mode") == "live" and live_available()
        if want_live and not body.get("provider_consent"):
            return self._json(400, {"error": "Explicit consent (provider_consent: true) is required before sending redacted incident data to external model providers."})
        mode = "live" if want_live else "offline"
        try:
            chaos = max(0.0, min(0.6, float(body.get("chaos", 0) or 0)))
        except (TypeError, ValueError):
            chaos = 0.0
        try:
            if body.get("scenario"):
                ids = {s["id"] for s in scenarios()}
                if body["scenario"] not in ids:
                    return self._json(400, {"error": "unknown scenario"})
                bundle = load_dir(os.path.join(SCEN, body["scenario"]))
            else:
                bundle = from_payload(body)
                svc = bundle.incident.get("service") or "app"
                if body.get("github_repo"):
                    deps = fetch_github_deployments(body["github_repo"], service=svc, limit=10)
                    commits = fetch_github_changes(body["github_repo"], service=svc, limit=10)
                    bundle.changes = list(bundle.changes) + deps + commits
                if isinstance(body.get("prometheus"), dict) and body["prometheus"].get("base_url"):
                    pm = body["prometheus"]
                    rows = fetch_prometheus_metrics(
                        pm.get("base_url", ""),
                        pm.get("query", ""),
                        pm.get("start", ""),
                        pm.get("end", ""),
                        step=pm.get("step", "60s"),
                        metric_name=pm.get("metric_name", "prom_metric"),
                    )
                    bundle.metrics = list(bundle.metrics) + rows
            if body.get("challenge"):
                bundle, chaos = _apply_challenge(body["challenge"], bundle, chaos)
            if body.get("exclude_evidence"):
                bundle = _apply_exclude_evidence(bundle, body["exclude_evidence"])
        except (BundleError, ConnectorError) as e:
            return self._json(400, {"error": str(e)})
        _prune_memory_runs()
        sid = self._session_id() or ("s-" + uuid.uuid4().hex[:12])
        run = Run(bundle, mode, chaos, session_id=sid, quality_mode=bool(body.get("quality_mode")))
        with RUNS_LOCK:
            RUNS[run.id] = run
            while len(RUNS) > MAX_RUNS:
                RUNS.popitem(last=False)
        run.start()
        return self._json(202, {"id": run.id, "session_id": sid, "mode": mode, "stream": "/api/runs/%s/stream?session=%s" % (run.id, urllib.parse.quote(sid))})


def main():
    port = int(os.environ.get("PORT", "8000"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    srv.daemon_threads = True
    print("raidroom listening on :%d (live models %s, retention %dh)" % (port, "on" if live_available() else "off", STORE.retention_hours), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
