"""HTTP server: static UI, run API with server-sent events, health and eval endpoints. Python standard library only."""
import json
import os
import threading
import time
import uuid
from collections import OrderedDict, defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from raidroom.agents import Squad
from raidroom.bundle import BundleError, from_payload, load_dir
from raidroom.llm import default_providers

ROOT = os.path.dirname(os.path.abspath(__file__))
WEB = os.path.join(ROOT, "web")
SCEN = os.path.join(ROOT, "scenarios")
MAX_RUNS = 200
LIVE_SLOTS = threading.BoundedSemaphore(int(os.environ.get("LIVE_SLOTS", "3")))
RUNS = OrderedDict()
RUNS_LOCK = threading.Lock()
HITS = defaultdict(deque)
TYPES = {".html": "text/html; charset=utf-8", ".js": "application/javascript", ".css": "text/css", ".svg": "image/svg+xml",
         ".png": "image/png", ".json": "application/json", ".ico": "image/x-icon", ".webp": "image/webp", ".gif": "image/gif"}


def scenarios():
    out = []
    for s in ("dev", "holdout"):
        d = os.path.join(SCEN, s)
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            inc = json.load(open(os.path.join(d, n, "incident.json")))
            out.append({"id": "%s/%s" % (s, n), "title": inc.get("title"), "service": inc.get("service"), "set": s})
    return out


def live_available():
    return any(p.available for p in default_providers())


def allow(ip, limit=12, per=60.0):
    q = HITS[ip]
    now = time.time()
    while q and now - q[0] > per:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


class Run:
    def __init__(self, bundle, mode, chaos):
        self.id = uuid.uuid4().hex[:12]
        self.events, self.result, self.error, self.done = [], None, None, False
        self.cv = threading.Condition()
        self.mode = mode
        self.squad = Squad(bundle, mode=mode, chaos=chaos, on_event=self.push)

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
            except Exception as e:  # keep the server alive and tell the client
                self.error = "%s: %s" % (type(e).__name__, e)
                self.push({"seq": len(self.events), "t_ms": 0, "agent": "captain", "kind": "error", "text": self.error, "data": None})
            finally:
                if got:
                    LIVE_SLOTS.release()
                with self.cv:
                    self.done = True
                    self.cv.notify_all()
        threading.Thread(target=go, daemon=True).start()


class H(BaseHTTPRequestHandler):
    server_version = "raidroom/0.1"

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
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/api/health":
            return self._json(200, {"ok": True, "live_available": live_available(), "runs": len(RUNS)})
        if p == "/api/scenarios":
            return self._json(200, {"scenarios": scenarios(), "live_available": live_available()})
        if p == "/api/eval":
            f = os.path.join(ROOT, "eval", "results-offline.json")
            lv = os.path.join(ROOT, "eval", "results-live.json")
            out = {}
            for k, fn in (("offline", f), ("live", lv)):
                if os.path.exists(fn):
                    d = json.load(open(fn))
                    out[k] = {"sets": {s: {kk: v[kk] for kk in ("n", "category_ok", "change_ok", "both_ok")} for s, v in d["sets"].items()}, "chaos": d.get("chaos")}
            return self._json(200, out)
        if p.startswith("/api/runs/"):
            parts = p.split("/")
            run = RUNS.get(parts[3]) if len(parts) > 3 else None
            if not run:
                return self._json(404, {"error": "unknown run"})
            if len(parts) > 4 and parts[4] == "stream":
                return self._stream(run)
            return self._json(200, {"id": run.id, "done": run.done, "error": run.error, "result": run.result, "events": run.events})
        return self._static(p)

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
        b = open(f, "rb").read()
        self.send_response(200)
        self.send_header("Content-Type", TYPES.get(os.path.splitext(f)[1], "application/octet-stream"))
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        if self.path != "/api/run":
            return self._json(404, {"error": "not found"})
        if not allow(self._ip()):
            return self._json(429, {"error": "too many raids from this address, try again in a minute"})
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2_500_000:
            return self._json(413, {"error": "payload too large"})
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return self._json(400, {"error": "body must be JSON"})
        mode = "live" if body.get("mode") == "live" and live_available() else "offline"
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
        except BundleError as e:
            return self._json(400, {"error": str(e)})
        run = Run(bundle, mode, chaos)
        with RUNS_LOCK:
            RUNS[run.id] = run
            while len(RUNS) > MAX_RUNS:
                RUNS.popitem(last=False)
        run.start()
        return self._json(202, {"id": run.id, "mode": mode, "stream": "/api/runs/%s/stream" % run.id})


def main():
    port = int(os.environ.get("PORT", "8000"))
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    srv.daemon_threads = True
    print("raidroom listening on :%d (live models %s)" % (port, "on" if live_available() else "off"), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
