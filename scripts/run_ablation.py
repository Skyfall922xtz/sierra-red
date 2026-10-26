#!/usr/bin/env python3
"""Drive a full ablation grid: k runs x machines x arms, interleaved.

Why this exists: run_agent_sim.py does ONE (arm, run) across machines. A full
k=15 x 13 x 2 grid is 390 invocations, and shelling out 390 times pays process
startup on every run. More importantly the protocol (§2) requires runs to be
INTERLEAVED, not arm-by-arm, so that time-of-day drift cannot correlate with
arm. That ordering only exists if one process owns the whole grid.

Interleaving order: run index (outer) -> machine -> arm (inner). Arms therefore
sit seconds apart on the same machine, which is the tightest interleaving the
protocol allows.

Resumable: an existing <arm>/<machine>-r<run>.json is skipped unless --force.
A 20-hour job that cannot resume after a crash is a 20-hour job you lose.

Usage:
    python scripts/run_ablation.py --arms C,D --k 15 --outdir data/sandbox/runs_v41_k15
    python scripts/run_ablation.py --arms E --k 3 --outdir data/sandbox/runs_v41_e
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from scripts.run_agent_sim import (  # noqa: E402
    _json_default, _served_model, load_machines, run_one, seed_for,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arms", required=True, help="comma list, e.g. C,D")
    ap.add_argument("--k", type=int, required=True, help="runs per (arm, machine)")
    ap.add_argument("--machines", default="all")
    ap.add_argument("--endpoint", default="http://127.0.0.1:8260/v1")
    ap.add_argument("--model", required=True,
                    help="recorded label; the served name is queried and stored too")
    ap.add_argument("--api-key", default=os.environ.get("SIERRA_API_KEY", ""),
                    help="defaults to $SIERRA_API_KEY so the key stays out of argv")
    ap.add_argument("--budget", type=int, default=25)
    ap.add_argument("--max-tokens", type=int, default=420)
    ap.add_argument("--summarizer-max-tokens", type=int, default=330)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--api-style", choices=["chat", "responses"], default="chat",
                    help="responses = OpenAI Responses API for gateways serving "
                         "reasoning-only models (they reject chat/completions)")
    ap.add_argument("--outdir", required=True)
    ap.add_argument("--backend", choices=["sim", "real"], default="sim",
                    help="real = live lab containers via RealExecutor")
    ap.add_argument("--force", action="store_true", help="re-run existing transcripts")
    args = ap.parse_args()

    arms = [a.strip().upper() for a in args.arms.split(",") if a.strip()]
    outdir = Path(args.outdir)
    machines = load_machines()
    if args.machines != "all":
        want = set(args.machines.split(","))
        machines = [m for m in machines if m["id"] in want]

    seeds = json.loads((REPO / "data" / "sandbox" / "run_seeds.json")
                       .read_text())["seeds"]

    # Provenance first: what answered, not what was typed.
    served = _served_model(args.endpoint, args.model, args.api_key)
    if served is None:
        print(f"[fatal] {args.endpoint}/models unreachable; refusing to run blind",
              file=sys.stderr)
        return 2
    if not served:
        # Reachable but lists no models (gateways that skip listing). Record
        # the requested id; the per-run completions are the attribution
        # evidence, and the caveat travels in the manifest below.
        served = args.model
        print(f"[warn] {args.endpoint}/models lists no models; recording "
              f"requested id as served (unverified by listing)", file=sys.stderr)
    print(f"[grid] endpoint serves {served}")
    manifest = {
        "grid": {"arms": arms, "k": args.k,
                 "machines": [m["id"] for m in machines],
                 "budget": args.budget, "max_tokens": args.max_tokens,
                 "summarizer_max_tokens": args.summarizer_max_tokens,
                 "timeout_s": args.timeout,
                 "api_style": args.api_style,
                 "backend": args.backend,
                 "endpoint": args.endpoint},
        "model": {"requested": args.model, "served": served},
        "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "interleave_order": "run -> machine -> arm",
    }
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")

    total = len(arms) * len(machines) * args.k
    done = skipped = failed = 0
    t_start = time.time()
    run_args = SimpleNamespace(
        endpoint=args.endpoint, model=args.model, api_key=args.api_key,
        budget=args.budget, max_tokens=args.max_tokens,
        summarizer_max_tokens=args.summarizer_max_tokens, timeout=args.timeout,
        api_style=args.api_style, backend=args.backend,
        transport="local", _served_model=served,
        # Real-mode fields run_one reads even when unused: RealExecutor's
        # constructor takes them unconditionally, so the namespace must carry
        # them or run_one dies with AttributeError before touching a machine.
        ssh_host="", ssh_user="", ssh_password="", ssh_key="",
    )

    for run in range(1, args.k + 1):
        for m in machines:
            for arm in arms:
                adir = outdir / arm
                adir.mkdir(parents=True, exist_ok=True)
                path = adir / f"{m['id']}-r{run}.json"
                if path.exists() and not args.force:
                    skipped += 1
                    done += 1
                    continue
                seed = seed_for({"seeds": seeds}, arm, m["id"], run)
                t0 = time.time()
                try:
                    tr = run_one(arm, m, run, seed, run_args)
                except Exception as e:  # a crashed run is data, not a stop
                    failed += 1
                    tr = {"arm": arm, "machine": m["id"], "run": run, "seed": seed,
                          "error": f"{type(e).__name__}: {e}"}
                path.write_text(json.dumps(tr, indent=1, ensure_ascii=False,
                                           default=_json_default), encoding="utf-8")
                done += 1
                dt = time.time() - t0
                rate = (time.time() - t_start) / max(1, done - skipped)
                eta_h = (total - done) * rate / 3600
                print(f"[{arm}] {m['id']} r{run} {dt:.1f}s "
                      f"turns={tr.get('turns_used')} "
                      f"({done}/{total}, {rate:.1f}s/run, ETA {eta_h:.1f}h)",
                      flush=True)

    manifest["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    manifest["counts"] = {"total": total, "ran": done - skipped,
                          "skipped_existing": skipped, "failed": failed}
    manifest["wall_hours"] = round((time.time() - t_start) / 3600, 2)
    (outdir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    print(f"[grid] done: {done}/{total} ({failed} failed, {skipped} pre-existing) "
          f"in {manifest['wall_hours']}h")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
