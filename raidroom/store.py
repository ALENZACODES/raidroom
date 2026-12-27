"""Persistent run store backed by SQLite in WAL mode (Python standard library only).

Persists completed raid traces and results across process restarts and allows multiple workers
sharing a filesystem path to read recent runs. Swap this class with a Redis or Postgres adapter
implementing save/get/list_recent when scaling across hosts.
"""
import json
import os
import sqlite3
import threading
import time


class SQLiteRunStore:
    def __init__(self, path=None, max_runs=500):
        self.path = path or os.environ.get("RAIDROOM_DB_PATH") or os.path.join("/tmp", "raidroom_runs.db")
        self.max_runs = max(10, int(max_runs))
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
                conn.execute("CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC)")

    def save(self, run_id, source, mode, result, events, error=None):
        now = time.time()
        cat = result.get("category") if isinstance(result, dict) else None
        chg = result.get("culprit_change") if isinstance(result, dict) else None
        conf = float(result.get("confidence") or 0.0) if isinstance(result, dict) else 0.0
        dur = int((result.get("stats") or {}).get("duration_ms") or 0) if isinstance(result, dict) else 0
        res_s = json.dumps(result, default=str) if result is not None else None
        ev_s = json.dumps(events or [], default=str)
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO runs
                    (id, created_at, source, mode, category, culprit_change, confidence, duration_ms, error, result_json, events_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (run_id, now, str(source or "upload"), str(mode or "offline"), cat, chg, conf, dur, error, res_s, ev_s),
                )
                conn.execute(
                    """
                    DELETE FROM runs WHERE id NOT IN (
                        SELECT id FROM runs ORDER BY created_at DESC LIMIT ?
                    )
                    """,
                    (self.max_runs,),
                )

    def get(self, run_id):
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT id, created_at, source, mode, error, result_json, events_json FROM runs WHERE id = ?",
                    (run_id,),
                ).fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "created_at": row[1],
            "source": row[2],
            "mode": row[3],
            "done": True,
            "error": row[4],
            "result": json.loads(row[5]) if row[5] else None,
            "events": json.loads(row[6]) if row[6] else [],
        }

    def list_recent(self, limit=25):
        lim = max(1, min(100, int(limit)))
        with self._lock:
            with self._connect() as conn:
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
                row = conn.execute("SELECT COUNT(*) FROM runs").fetchone()
        return int(row[0]) if row else 0
