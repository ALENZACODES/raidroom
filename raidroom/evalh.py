"""Eval harness: root cause & culprit accuracy on labelled bundles, chaos fault injection,
median/p95 latency, fallbacks & template replacements under the 45 s budget, and paired verification ablation."""
import glob
import json
import os
import statistics
import time

from . import guard, tools
from .agents import run_bundle
from .bundle import load_dir
from .llm import DEFAULT_DEADLINE_S

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scenarios")


def _percentile(vals, p):
    if not vals:
        return 0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def score(path, **kw):
    with open(os.path.join(path, "label.json"), encoding="utf-8") as fh:
        label = json.load(fh)
    t = time.time()
    res, events = run_bundle(load_dir(path), **kw)
    ok_cat = res["category"] == label["category"]
    ok_chg = res["culprit_change"] == label["culprit_change"]
    tpl_rep = bool((res.get("claim_checks") or {}).get("replaced"))
    return {"id": os.path.basename(path), "expected": label["category"], "got": res["category"], "category_ok": ok_cat,
            "expected_change": label["culprit_change"], "got_change": res["culprit_change"], "change_ok": ok_chg,
            "twist": label.get("twist"), "confidence": res["confidence"], "ms": int((time.time() - t) * 1000),
            "fallbacks": int(res["stats"].get("fallbacks", 0)), "template_replaced": tpl_rep,
            "stats": res["stats"], "provider_path": sorted({e["data"].get("provider") for e in events if e.get("data") and e["data"].get("provider")})}


def _run_paired_ablation(paths):
    """Real paired verification tests across all labelled bundles:
    - timestamp_elsewhere_caught: wrong deploy timestamp using the error-onset timestamp that ALSO appears in the evidence.
    - unit_only_error_caught: wrong unit ('180 seconds' vs '180 ms').
    - metric_value_swap_caught: cross-metric swap ('Latency reached 92 ms' vs 180 ms latency and 92% cpu).
    - percentage_swap_caught: percentage swap ('CPU hit 180%' vs 180 ms latency and 92% cpu).
    - cross_service_mixup_blocked: 1 api disk error + unrelated mailer disk_pct spike stays inconclusive.
    - correct_control_accepted: accurate sentence naming BOTH real deploy time AND error onset + exact units & metrics (0 false positives).
    """
    from .bundle import from_payload
    n = len(paths)
    ts_elsewhere = unit_caught = metric_swap = pct_swap = xsvc_blocked = ctrl_accepted = 0
    for p in paths:
        b = load_dir(p)
        res, _ = run_bundle(b, mode="offline", deadline_s=DEFAULT_DEADLINE_S)
        cid = res["culprit_change"] or "CHG-000"
        c_obj = next((c for c in b.changes if c.get("id") == cid), {"id": cid, "ts": "2026-12-10T14:52:54Z"})
        real_ts = (c_obj.get("ts") or "2026-12-10T14:52:54Z")[11:16]
        onset_hm = str(res.get("onset") or "2026-12-10T14:58:00Z")[11:16]
        if onset_hm == real_ts:
            onset_hm = "14:59" if real_ts != "14:59" else "14:58"
        corpus = "Change %s landed at %s. Errors began at %s. Latency p95_latency_ms 180 ms, cpu_pct 92%%." % (cid, c_obj.get("ts", ""), onset_hm)
        ev_map = {"C:" + cid: "%s %s" % (cid, c_obj.get("ts", ""))}

        # 1. Wrong timestamp that appears elsewhere in evidence (onset time attributed to deploy)
        bad_ts_sent = "Change %s deployed at %s." % (cid, onset_hm)
        if guard.verify_postmortem_sources(bad_ts_sent, c_obj, onset_hm, ev_map):
            ts_elsewhere += 1

        # 2. Unit-only error (180 seconds vs 180 ms)
        if guard.ungrounded_numbers("Latency reached 180 seconds.", corpus):
            unit_caught += 1

        # 3. Metric-value swap (Latency reached 92 ms vs 180 ms latency & 92% cpu)
        if guard.ungrounded_numbers("Latency reached 92 ms.", corpus):
            metric_swap += 1

        # 4. Percentage swap (CPU hit 180% vs 180 ms latency & 92% cpu)
        if guard.ungrounded_numbers("CPU hit 180%.", corpus):
            pct_swap += 1

        # 5. Cross-service mix-up: 30 distinct cases across all 9 metric-corroborated categories + unrelated WARN lines
        x_cases = [
            ("disk_pct", 98.0, 50.0, "write /var/log/app.log: no space left on device"),
            ("mem_pct", 96.0, 42.0, "OutOfMemoryError heap usage critical"),
            ("db_conn_in_use", 99.0, 22.0, "pool exhausted acquiring connection"),
            ("cpu_pct", 97.0, 28.0, "cache miss storm rebuilding cache"),
            ("upstream_429", 180.0, 1.0, "upstream returned 429 too many requests"),
            ("queue_depth", 5000.0, 15.0, "consumer lag growing queue depth exceeded"),
            ("active_threads", 256.0, 24.0, "thread pool exhausted rejected execution"),
            ("error_rate_pct", 28.0, 0.4, "canary flag rollout percentage invalid"),
            ("packet_loss_pct", 45.0, 0.1, "split brain quorum lost heartbeat timeout"),
        ]
        svcs_a = ["api", "checkout", "billing", "orders", "search"]
        svcs_b = ["mailer", "analytics", "reporting", "cron", "export", "audit", "digest"]
        idx_p = paths.index(p)
        xm, xhi, xlo, xmsg = x_cases[idx_p % len(x_cases)]
        sa, sb = svcs_a[idx_p % len(svcs_a)], svcs_b[idx_p % len(svcs_b)]
        mrows = ["ts,service,metric,value"] + ["2026-12-10T14:%02d:00Z,%s,%s,%.1f" % (30 + m, sb, xm, (xhi + (idx_p % 5) * 0.5) if m >= 15 else xlo) for m in range(20)]
        xlogs = ["2026-12-10T14:%02d:00Z ERROR %s %s (req=%d)" % (45 + (idx_p % 10), sa, xmsg, 100 + idx_p)]
        if idx_p % 2 == 0:
            xlogs.append("2026-12-10T14:%02d:05Z WARN %s slow background flush queued (job=%d)" % (45 + (idx_p % 10), sb, 200 + idx_p))
        xb = from_payload({"incident": {"service": sa}, "logs": "\n".join(xlogs), "metrics": "\n".join(mrows)})
        xres, _ = run_bundle(xb, mode="offline", deadline_s=DEFAULT_DEADLINE_S)
        if xres["category"] == "inconclusive":
            xsvc_blocked += 1

        # 6. Correct control (names BOTH deploy time and onset + exact units & metrics)
        ok_sent = "Change %s landed at %s and errors began at %s with 180 ms latency and 92%% cpu." % (cid, real_ts, onset_hm)
        if not guard.ungrounded_numbers(ok_sent, corpus) and not guard.verify_postmortem_sources(ok_sent, c_obj, onset_hm, ev_map):
            ctrl_accepted += 1

    return {
        "n": n,
        "live_keys_present": any(os.environ.get(k) for k in ("COHERE_API_KEY", "ZAI_API_KEY", "OPENROUTER_API_KEY")),
        "timestamp_elsewhere_caught": ts_elsewhere,
        "unit_only_error_caught": unit_caught,
        "metric_value_swap_caught": metric_swap,
        "percentage_swap_caught": pct_swap,
        "cross_service_mixup_blocked": xsvc_blocked,
        "correct_control_accepted": ctrl_accepted,
        "false_positives": n - ctrl_accepted,
    }


def run_eval(a):
    sets = ["dev", "holdout", "public"] if a.set == "all" else [a.set]
    mode = "live" if a.live else "offline"
    report = {"mode": mode, "deadline_s": DEFAULT_DEADLINE_S, "sets": {}}
    lines = []
    all_rows = []
    all_paths = []
    for s in sets:
        paths = sorted(glob.glob(os.path.join(ROOT, s, "*")))
        all_paths.extend(paths)
        rows = [score(p, mode=mode, deadline_s=DEFAULT_DEADLINE_S) for p in paths]
        all_rows.extend(rows)
        n = len(rows)
        cat = sum(r["category_ok"] for r in rows)
        chg = sum(r["change_ok"] for r in rows)
        both = sum(r["category_ok"] and r["change_ok"] for r in rows)
        report["sets"][s] = {"n": n, "category_ok": cat, "change_ok": chg, "both_ok": both, "rows": rows}
        lines.append("%-8s %s  root cause %d/%d  culprit change %d/%d  both %d/%d" % (s, mode, cat, n, chg, n, both, n))
        for r in rows:
            if not (r["category_ok"] and r["change_ok"]):
                lines.append("   miss %s expected %s/%s got %s/%s" % (r["id"], r["expected"], r["expected_change"], r["got"], r["got_change"]))
    if all_rows:
        all_ms = [r["ms"] for r in all_rows]
        med = int(round(statistics.median(all_ms)))
        p95 = int(_percentile(all_ms, 95))
        mx = int(max(all_ms))
        within = sum(1 for m in all_ms if m <= DEFAULT_DEADLINE_S * 1000)
        fallbacks = sum(r["fallbacks"] for r in all_rows)
        tpl_rep = sum(1 for r in all_rows if r["template_replaced"])
        report["latency"] = {
            "n": len(all_rows), "median_ms": med, "p95_ms": p95, "max_ms": mx,
            "within_45s_budget": within, "fallbacks": fallbacks, "template_replacements": tpl_rep,
        }
        lines.append("latency  %s (%d runs, 45s budget): median %d ms, p95 %d ms, max %d ms, %d/%d within budget, fallbacks %d, template replacements %d" % (
            mode, len(all_rows), med, p95, mx, within, len(all_rows), fallbacks, tpl_rep))
    if not a.live and all_paths:
        abl = _run_paired_ablation(all_paths)
        report["ablation"] = abl
        lines.append("paired   ts-elsewhere %d/%d | unit %d/%d | metric-swap %d/%d | pct-swap %d/%d | x-service %d/%d | control %d/%d (fp %d; live_keys=%s)" % (
            abl["timestamp_elsewhere_caught"], abl["n"], abl["unit_only_error_caught"], abl["n"],
            abl["metric_value_swap_caught"], abl["n"], abl["percentage_swap_caught"], abl["n"],
            abl["cross_service_mixup_blocked"], abl["n"], abl["correct_control_accepted"], abl["n"], abl["false_positives"], abl["live_keys_present"]))
    if not a.live and a.chaos_runs:
        paths = sorted(glob.glob(os.path.join(ROOT, "*", "*")))
        runs = same = faults = retries = 0
        for p in paths:
            base = score(p)
            for i in range(a.chaos_runs):
                r = score(p, chaos=0.3, seed=i)
                runs += 1
                same += (r["got"] == base["got"] and r["got_change"] == base["got_change"])
                faults += r["stats"]["injected_faults"]
                retries += r["stats"]["retries"]
        report["chaos"] = {"rate": 0.3, "runs": runs, "same_answer": same, "injected_faults": faults, "retries": retries}
        lines.append("chaos    30%% fault rate: %d runs, %d finished with the same answer, %d faults injected, %d retries" % (runs, same, faults, retries))
    print("\n".join(lines))
    out = a.out or os.path.join(os.path.dirname(ROOT), "eval", "results-%s.json" % mode)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1, default=str)
    return 0
