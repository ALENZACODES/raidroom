"""Incident bundles: the only input agents see. label.json is never loaded here."""
import csv
import io
import json
import os
from dataclasses import dataclass, field

MAX_LOG_LINES = 20000
MAX_BYTES = 2_000_000


class BundleError(ValueError):
    pass


@dataclass
class Bundle:
    incident: dict
    logs: list
    metrics: list = field(default_factory=list)
    changes: list = field(default_factory=list)
    source: str = "upload"


def _parse_metrics(text):
    rows = []
    if not text or not text.strip():
        return rows
    reader = csv.DictReader(io.StringIO(text))
    need = {"ts", "metric", "value"}
    if not reader.fieldnames or not need.issubset(set(reader.fieldnames)):
        raise BundleError("metrics.csv needs columns ts,metric,value (service optional)")
    for i, r in enumerate(reader):
        try:
            rows.append({"ts": r["ts"].strip(), "service": (r.get("service") or "").strip(), "metric": r["metric"].strip(), "value": float(r["value"])})
        except (TypeError, ValueError):
            continue  # skip damaged rows instead of failing the whole run
        if i > 50000:
            break
    return rows


def _parse_changes(obj):
    if not obj:
        return []
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except json.JSONDecodeError as e:
            raise BundleError("changes must be a JSON list: %s" % e)
    if not isinstance(obj, list):
        raise BundleError("changes must be a JSON list")
    out = []
    for c in obj[:500]:
        if isinstance(c, dict) and c.get("id") and c.get("ts"):
            out.append({k: str(c.get(k, ""))[:400] for k in ("id", "ts", "kind", "service", "summary", "diff")})
    return out


def load_dir(path):
    def rd(name):
        p = os.path.join(path, name)
        return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""
    incident = json.loads(rd("incident.json") or "{}")
    logs = rd("logs.txt").splitlines()[:MAX_LOG_LINES]
    return Bundle(incident=incident, logs=logs, metrics=_parse_metrics(rd("metrics.csv")),
                  changes=_parse_changes(rd("changes.json") or "[]"), source=os.path.basename(path.rstrip("/")))


def from_payload(p):
    if not isinstance(p, dict):
        raise BundleError("payload must be an object")
    logs = p.get("logs", "")
    if not isinstance(logs, str) or not logs.strip():
        raise BundleError("logs are required")
    size = len(logs) + len(str(p.get("metrics", ""))) + len(str(p.get("changes", "")))
    if size > MAX_BYTES:
        raise BundleError("bundle too large (limit 2 MB)")
    inc = p.get("incident") if isinstance(p.get("incident"), dict) else {}
    inc = {"id": "upload", "title": str(inc.get("title", "Uploaded incident"))[:120], "service": str(inc.get("service", ""))[:60]}
    return Bundle(incident=inc, logs=logs.splitlines()[:MAX_LOG_LINES], metrics=_parse_metrics(p.get("metrics", "")),
                  changes=_parse_changes(p.get("changes", "")), source="upload")
