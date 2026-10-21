#!/usr/bin/env python3
"""k=3 confirmatory driver — arms interleaved at machine level.

Protocol §2 requires interleaved (not arm-by-arm) run order so time-of-day
drift cannot correlate with arm. For each machine, in sequence:
  C-r2 -> D-r2 -> C-r3 -> D-r3
(r1 transcripts already exist from the first pass and are kept).

Skips transcripts that already exist (resumable after interruption).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from run_agent_sim import run_one  # noqa: E402
from src.sandbox import load_machines, seed_for  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="http://127.0.0.1:8260/v1")
    ap.add_argument("--model", default="sierra-red-student-v3")
    ap.add_argument("--budget", type=int, default=25)
    ap.add_argument("--outdir", default=str(REPO / "data" / "sandbox" / "runs"))
    ap.add_argument("--outdir-d", default="",
                    help="optional separate outdir for arm D (amended rendering lives in runs_amended)")
    ap.add_argument("--arms", default="C,D",
                    help="comma-separated arms, e.g. 'D' = D only")
    ap.add_argument("--runs", default="",
                    help="run list/range override, e.g. '4-15' or '1,2,3'")
    ap.add_argument("--machines", default="all")
    args = ap.parse_args()

    machines = load_machines()
    if args.machines != "all":
        want = set(args.machines.split(","))
        machines = [m for m in machines if m["id"] in want]
    seeds = json.loads((REPO / "data" / "sandbox" / "run_seeds.json").read_text())["seeds"]
    runs_dir = Path(args.outdir)
    runs_dir.mkdir(parents=True, exist_ok=True)

    arms = args.arms.split(",")
    if args.runs:
        if "-" in args.runs:
            a, b = args.runs.split("-")
            runs = tuple(range(int(a), int(b) + 1))
        else:
            runs = tuple(int(x) for x in args.runs.split(","))
    else:
        # both arms (original k3): r2,r3 (r1 existed from the first pass).
        # single arm (amended re-run): r1,r2,r3.
        runs = (2, 3) if len(arms) > 1 else (1, 2, 3)
    # machine-interleaved, RUN-MAJOR: per machine, per run, C then D —
    # arms adjacent in time so drift cannot favour either (Amendment 2 §2)
    plan = [(m, arm, run) for m in machines for run in runs for arm in arms]

    for i, (m, arm, run) in enumerate(plan, 1):
        base = Path(args.outdir_d) if (arm == "D" and args.outdir_d) else runs_dir
        out = base / arm / f"{m['id']}-r{run}.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        if out.exists():
            print(f"[{i}/{len(plan)}] SKIP {arm}-{m['id']}-r{run} (exists)", flush=True)
            continue
        seed = seed_for({"seeds": seeds}, arm, m["id"], run)
        print(f"[{i}/{len(plan)}] RUN {arm}-{m['id']}-r{run} ({m['name']}) seed={seed}", flush=True)
        t0 = time.time()
        try:
            tr = run_one(arm, m, run, seed, args)
        except Exception as e:
            print(f"  FAILED: {type(e).__name__}: {e}", flush=True)
            tr = {"arm": arm, "machine": m["id"], "error": f"{type(e).__name__}: {e}",
                  "seed": seed, "run": run}
        out.write_text(json.dumps(tr, indent=1, ensure_ascii=False,
                                  default=lambda o: {"ok": o.ok, "gate": o.gate, "reason": o.reason}
                                  if hasattr(o, "ok") else str(o)),
                       encoding="utf-8")
        flags = tr.get("sim", {}).get("flags_revealed", [])
        print(f"  done {time.time()-t0:.0f}s | turns={tr.get('turns_used')} "
              f"| terminal={tr.get('sim', {}).get('terminal_done')} | flags={flags}", flush=True)
    print("K3 PLAN COMPLETE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
