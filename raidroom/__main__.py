"""Command line: python -m raidroom run scenarios/dev/dev-01 [--live] [--chaos 0.3] | python -m raidroom eval"""
import argparse
import json
import sys

from .bundle import load_dir
from .agents import run_bundle


def main(argv=None):
    ap = argparse.ArgumentParser(prog="raidroom")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("path")
    r.add_argument("--live", action="store_true")
    r.add_argument("--chaos", type=float, default=0.0)
    r.add_argument("--json", action="store_true")
    e = sub.add_parser("eval")
    e.add_argument("--set", default="all")
    e.add_argument("--live", action="store_true")
    e.add_argument("--chaos-runs", type=int, default=5)
    e.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "run":
        res, events = run_bundle(load_dir(a.path), mode="live" if a.live else "offline", chaos=a.chaos)
        if a.json:
            print(json.dumps({"result": res, "events": events}, indent=1, default=str))
        else:
            for ev in events:
                print("%6dms %-8s %-11s %s" % (ev["t_ms"], ev["agent"], ev["kind"], ev["text"]))
        return 0
    from .evalh import run_eval
    return run_eval(a)


if __name__ == "__main__":
    sys.exit(main())
