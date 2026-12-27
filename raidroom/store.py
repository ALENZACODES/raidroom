"""Persistent run store backed by SQLite in WAL mode (Python standard library only).

Isolates run history per browser session_id, supports explicit deletion, and automatically
enforces a stated retention period (default 24 hours).
"""
import json
import os
import sqlite3
import threading
import time

DEFAULT_RETENTION_HOURS = 24


class SQLiteRunStore:
    def __init__(self, path=None, max_runs=500, retention_hours=DEFAULT_RETENTION_HOURS):
        self.path = path or os.environ.get("RAIDROOM_DB_PATH") or os.path.join("/tmp", "raidroom_runs.db")
        self.max_runs = max(10, int(max_runs))
        self.retention_hours = max(1, int(retention_hours))
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10.0, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self):
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL DEFAULT '',
                        created_at REAL NOT NULL,
                        source TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        category TEXT,
                        culprit_change TEXT,
                        confidence REAL,
                        duration_ms INTEGER,
                        error TEXT,
                        result_json TEXT,
                        events_json TEXT NOT NULL
                    )
                    """
                )
                cols = {r[1] for r in conn.execute("PRAGMA table_info(runs)").fetchall()}
                if "session_id" not in cols:
                    conn.execute("ALTER TABLE runs ADD COLUMN session_id TEXT NOT NULL DEFAULT ''")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id, created_at DESC)")

    def _purge_expired(self, conn):
        cutoff = time.time() - self.retention_hours * 3600.0
        conn.execute("DELETE FROM runs WHERE created_at < ?", (cutoff,))

    def save(self, run_id, source, mode, result, events, error=None, session_id=""):
        now = time.time()
        cat = result.get("category") if isinstance(result, dict) else None
        chg = result.get("culprit_change") if isinstance(result, dict) else None
        conf = float(result.get("confidence") or 0.0) if isinstance(result, dict) else 0.0
        dur = int((result.get("stats") or {}).get("duration_ms") or 0) if isinstance(result, dict) else 0
        res_s = json.dumps(result, default=str) if result is not None else None
        ev_s = json.dumps(events or [], default=str)
        with self._lock:
            with self._connect() as conn:
                self._purge_expired(conn)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO runs
                    (id, session_id, created_at, source, mode, category, culprit_change, confidence, duration_ms, error, result_json, events_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (run_id, str(session_id or ""), now, str(source or "upload"), str(mode or "offline"), cat, chg, conf, dur, error, res_s, ev_s),
                )
                conn.execute(
                    "DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY created_at DESC LIMIT ?)",
                    (self.max_runs,),
                )

    def get(self, run_id, session_id=None):
        with self._lock:
            with self._connect() as conn:
                self._purge_expired(conn)
                row = conn.execute(
                    "SELECT id, session_id, created_at, source, mode, error, result_json, events_json FROM runs WHERE id = ?",
                    (run_id,),
                ).fetchone()
        if not row:
            return None
        if session_id is not None and row[1] and row[1] != session_id:
            return None
        return {
            "id": row[0],
            "session_id": row[1],
            "created_at": row[2],
            "source": row[3],
            "mode": row[4],
            "done": True,
            "error": row[5],
            "result": json.loads(row[6]) if row[6] else None,
            "events": json.loads(row[7]) if row[7] else [],
        }

    def delete(self, run_id, session_id=None):
        with self._lock:
            with self._connect() as conn:
                if session_id:
                    cur = conn.execute("DELETE FROM runs WHERE id = ? AND (session_id = ? OR session_id = '')", (run_id, session_id))
                else:
                    cur = conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))
                return cur.rowcount > 0

    def list_recent(self, limit=25, session_id=None):
        lim = max(1, min(100, int(limit)))
        if session_id is not None and not str(session_id).strip():
            return []
        with self._lock:
            with self._connect() as conn:
                self._purge_expired(conn)
                if session_id is not None:
                    rows = conn.execute(
                        """
                        SELECT id, created_at, source, mode, category, culprit_change, confidence, duration_ms, error
                        FROM runs WHERE session_id = ? ORDER BY created_at DESC LIMIT ?
                        """,
                        (str(session_id), lim),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, created_at, source, mode, category, culprit_change, confidence, duration_ms, error
                        FROM runs ORDER BY created_at DESC LIMIT ?
                        """,
                        (lim,),
                    ).fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "source": r[2],
                "mode": r[3],
                "category": r[4],
                "culprit_change": r[5],
                "confidence": r[6],
                "duration_ms": r[7],
                "error": r[8],
            }
            for r in rows
        ]

    def count(self):
        with self._lock:
            with self._connect() as conn:
                self._purge_expired(conn)
                row = conn.execute("SELECT COUNT(*) FROM runs").fetchone()
        return int(row[0]) if row else 0
