"""Eval harness: root cause and culprit accuracy on labelled bundles, plus a chaos run that injects provider faults."""
import glob
import json
import os
import time

from .agents import run_bundle
from .bundle import load_dir

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scenarios")


def score(path, **kw):
    label = json.load(open(os.path.join(path, "label.json")))
    t = time.time()
    res, events = run_bundle(load_dir(path), **kw)
    ok_cat = res["category"] == label["category"]
    ok_chg = res["culprit_change"] == label["culprit_change"]
    return {"id": os.path.basename(path), "expected": label["category"], "got": res["category"], "category_ok": ok_cat,
            "expected_change": label["culprit_change"], "got_change": res["culprit_change"], "change_ok": ok_chg,
            "twist": label.get("twist"), "confidence": res["confidence"], "ms": int((time.time() - t) * 1000),
            "stats": res["stats"], "provider_path": sorted({e["data"].get("provider") for e in events if e.get("data") and e["data"].get("provider")})}


def run_eval(a):
    sets = ["dev", "holdout", "public"] if a.set == "all" else [a.set]
    mode = "live" if a.live else "offline"
    report = {"mode": mode, "sets": {}}
    lines = []
    for s in sets:
        rows = [score(p, mode=mode, deadline_s=45.0) for p in sorted(glob.glob(os.path.join(ROOT, s, "*")))]
        n = len(rows)
        cat = sum(r["category_ok"] for r in rows)
        chg = sum(r["change_ok"] for r in rows)
        both = sum(r["category_ok"] and r["change_ok"] for r in rows)
        report["sets"][s] = {"n": n, "category_ok": cat, "change_ok": chg, "both_ok": both, "rows": rows}
        lines.append("%-8s %s  root cause %d/%d  culprit change %d/%d  both %d/%d" % (s, mode, cat, n, chg, n, both, n))
        for r in rows:
            if not (r["category_ok"] and r["change_ok"]):
                lines.append("   miss %s expected %s/%s got %s/%s" % (r["id"], r["expected"], r["expected_change"], r["got"], r["got_change"]))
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
    json.dump(report, open(out, "w"), indent=1, default=str)
    return 0
