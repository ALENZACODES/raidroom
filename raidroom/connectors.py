"""Live external data connectors (GitHub commits/releases and Prometheus query_range).

Python standard library only (urllib.request). Strict input validation and SSRF guards are
enforced before any outbound HTTP request is made.
"""
import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}/[A-Za-z0-9_.-]{1,100}$")
UA = "raidroom/0.2 (+https://github.com/ALENZACODES/raidroom)"


class ConnectorError(ValueError):
    pass


def validate_repo(repo):
    r = (repo or "").strip().removesuffix(".git")
    if r.startswith("https://github.com/"):
        r = r[len("https://github.com/"):].strip("/")
    if not REPO_RE.match(r):
        raise ConnectorError("GitHub repo must be in owner/repo format")
    return r


def normalize_github_commits(commits, service="app"):
    out = []
    for c in commits or []:
        if not isinstance(c, dict):
            continue
        sha = str(c.get("sha") or "")[:8]
        commit = c.get("commit") or {}
        author = commit.get("committer") or commit.get("author") or {}
        ts = str(author.get("date") or "")
        msg = str(commit.get("message") or "").splitlines()[0][:240]
        if not sha or not ts:
            continue
        kind = "config" if re.search(r"config|flag|env|yaml|toml|ttl|pool|dns|nginx|vcl", msg, re.I) else "commit"
        out.append({
            "id": "GH-%s" % sha,
            "ts": ts,
            "kind": kind,
            "service": service or "app",
            "summary": msg,
            "change_type": "commit", "diff": "commit %s (%s)" % (sha, author.get("name") or "unknown"),
        })
    return out


def fetch_github_changes(repo, service="app", since_iso=None, limit=15, token=None, timeout_s=8.0):
    slug = validate_repo(repo)
    lim = max(1, min(30, int(limit)))
    params = {"per_page": str(lim)}
    if since_iso:
        params["since"] = str(since_iso)
    url = "https://api.github.com/repos/%s/commits?%s" % (slug, urllib.parse.urlencode(params))
    headers = {"Accept": "application/vnd.github+json", "User-Agent": UA}
    tok = token or os.environ.get("GITHUB_TOKEN")
    if tok:
        headers["Authorization"] = "Bearer " + tok
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        raise ConnectorError("GitHub API returned HTTP %d for %s" % (e.code, slug))
    except Exception as e:
        raise ConnectorError("GitHub API request failed: %s" % e)
    if not isinstance(data, list):
        raise ConnectorError("Unexpected GitHub API response")
    return normalize_github_commits(data, service=service or slug.split("/")[1])




def normalize_github_deployments(items, service="app"):
    out = []
    for d in items or []:
        if not isinstance(d, dict):
            continue
        did = str(d.get("id") or d.get("tag_name") or "")[:16]
        ts = str(d.get("created_at") or d.get("published_at") or "")
        if not did or not ts:
            continue
        env = d.get("environment") or "production"
        ref = d.get("ref") or d.get("tag_name") or ""
        desc = str(d.get("description") or d.get("name") or ("deploy %s to %s" % (ref, env)))[:240]
        out.append({
            "id": "DEP-%s" % did,
            "ts": ts,
            "kind": "deploy",
            "change_type": "deployment",
            "service": service or "app",
            "summary": desc,
            "diff": "deployment ref=%s env=%s" % (ref, env),
        })
    return out


def fetch_github_deployments(repo, service="app", limit=10, token=None, timeout_s=8.0):
    slug = validate_repo(repo)
    lim = max(1, min(30, int(limit)))
    headers = {"Accept": "application/vnd.github+json", "User-Agent": UA}
    tok = token or os.environ.get("GITHUB_TOKEN")
    if tok:
        headers["Authorization"] = "Bearer " + tok
    for endpoint in ("deployments", "releases"):
        url = "https://api.github.com/repos/%s/%s?per_page=%d" % (slug, endpoint, lim)
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(data, list) and data:
                return normalize_github_deployments(data, service=service or slug.split("/")[1])
        except Exception:
            continue
    return []


def _check_public_url(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ConnectorError("Prometheus URL must be http or https with a host")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))
    except socket.gaierror as e:
        raise ConnectorError("Cannot resolve host %s: %s" % (p.hostname, e))
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise ConnectorError("Blocked non-public address for Prometheus connector")
    return p


def normalize_prometheus_matrix(payload, metric_name="custom_metric", default_service="app"):
    rows = []
    data = (payload or {}).get("data") or {}
    for series in data.get("result") or []:
        labels = series.get("metric") or {}
        svc = labels.get("service") or labels.get("job") or labels.get("app") or default_service
        mname = labels.get("__name__") or metric_name
        for pair in series.get("values") or []:
            if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                continue
            try:
                ts = datetime.fromtimestamp(float(pair[0]), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                val = float(pair[1])
            except (TypeError, ValueError):
                continue
            rows.append({"ts": ts, "service": str(svc), "metric": str(mname), "value": val})
    return rows


def fetch_prometheus_metrics(base_url, query, start_iso, end_iso, step="60s", metric_name="prom_metric", timeout_s=8.0):
    _check_public_url(base_url)
    q = (query or "").strip()
    if not q or len(q) > 500:
        raise ConnectorError("PromQL query is required (max 500 chars)")
    qs = urllib.parse.urlencode({"query": q, "start": start_iso, "end": end_iso, "step": step})
    url = base_url.rstrip("/") + "/api/v1/query_range?" + qs
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as e:
        raise ConnectorError("Prometheus query failed: %s" % e)
    if payload.get("status") != "success":
        raise ConnectorError("Prometheus returned status: %s" % payload.get("status"))
    return normalize_prometheus_matrix(payload, metric_name=metric_name)
