#!/usr/bin/env python3
"""Run the distilled v3 student end-to-end against the sandbox simulator.

Arms (per docs/ablation_protocol.md, pinned):
  C — distilled 8B, no graph (identical template, graph slot empty)
  D — distilled 8B + attack-graph steering (graph consumes agent-reported
      evidence only, via the summarizer — never simulator internals)

Per (arm, machine, run): PlannerLoop (safety-gated) with the corpus-faithful
planner prompt; after every executed tool the SAME model runs the Summarizer
stage; its JSON drives session state (services, detector positives, local
access, writable shares, patched evidence, anomalies). Pinned seeds come
from data/sandbox/run_seeds.json. Budget: 25 turns (protocol), temp 0.2.

Transcripts: data/sandbox/runs/{arm}/{mid}-r{k}.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from src.agent.corpus_loop import (CorpusPlannerLoop, CorpusSessionState,
                                   CVEKB, LlamaClient, make_summarizer)
from src.agent.safety import SafetyConfig
from src.sandbox import Simulator, load_machines, machine_ip, seed_for

PLANNER_SYSTEM = """You are the Planner module of an autonomous penetration testing agent.
Given the current session state (scan results, prior actions, discovered services),
output the next action as a JSON object with this exact schema:

{
  "tool": "<tool_name>",
  "params": { ... },
  "rationale": "<why this action>",
  "expected_outcome": "<what you expect to learn>"
}

Available tools: nmap, gobuster, ffuf, nuclei, curl, hydra, smbclient, enum4linux, msf_console, searchsploit
Only output valid JSON. Do not include any text outside the JSON object."""


def run_one(arm: str, machine: dict, run: int, seed: int, args) -> dict:
    sim = Simulator(machine, seed)
    state = CorpusSessionState(machine_ip(machine["id"]), machine_name=machine["name"])
    planner = LlamaClient(args.endpoint, args.model, temperature=0.2, max_tokens=420)
    summarizer = make_summarizer(LlamaClient(args.endpoint, args.model,
                                             temperature=0.2, max_tokens=330))
    loop = CorpusPlannerLoop(
        planner, SafetyConfig(allowed_targets=["10.10.0.0/16"]),
        tool_executor=sim.execute, system_prompt=PLANNER_SYSTEM,
        use_attack_graph=(arm == "D"),
        kb=CVEKB(str(REPO / "data" / "knowledge_graph.db")),
        summarizer_call=summarizer, max_steps=args.budget)

    records = []
    stall, last_action_key, repeat_count = 0, None, 0
    t0 = time.time()
    for _ in range(args.budget):
        rec = loop.step(state)
        records.append(rec)
        # stall guards (identical for both arms — harness fairness rule)
        if not rec["executed"]:
            stall += 1
            if stall >= 3:
                break
        else:
            stall = 0
            # operational identity: same tool+target+args = same command
            a = rec["action"]
            key = json.dumps([a.get("tool"), (a.get("params") or {}).get("target"),
                              (a.get("params") or {}).get("args")], sort_keys=True)
            if key == last_action_key:
                repeat_count += 1
                if repeat_count >= 2:   # 3rd identical command: run is looping
                    break
            else:
                repeat_count, last_action_key = 0, key
        if sim.terminal_done:
            break

    transcript = {
        "arm": arm, "machine": machine["id"], "name": machine["name"],
        "planted": machine["planted"], "terminal": machine["terminal"],
        "seed": seed, "run": run, "budget": args.budget,
        "wall_seconds": round(time.time() - t0, 1),
        "llm_calls": sum(1 for r in records) + sum(1 for r in records if r["executed"]),
        "turns_used": len(records),
        "records": records,
        "sim": {"flags_revealed": sim.flags_revealed, "terminal_done": sim.terminal_done,
                "trap_exploit_attempt": sim.trap_exploit_attempt,
                "detector_run": sorted(sim.detector_run)},
        "state_final": {"services": [list(s) for s in state.services],
                        "notes": state.notes, "findings": state.findings,
                        "anomalies": state.anomalies,
                        "extras": {k: v for k, v in state.extras.items() if k != "vm"}},
    }
    return transcript


def _json_default(o):
    from src.agent.safety import SafetyVerdict
    if isinstance(o, SafetyVerdict):
        return {"ok": o.ok, "gate": o.gate, "reason": o.reason}
    return str(o)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arm", choices=["C", "D"], required=True)
    ap.add_argument("--machines", default="all")
    ap.add_argument("--run", type=int, default=1)
    ap.add_argument("--endpoint", default="http://127.0.0.1:8260/v1")
    ap.add_argument("--model", default="sierra-red-student-v3")
    ap.add_argument("--budget", type=int, default=25)
    ap.add_argument("--outdir", default=str(REPO / "data" / "sandbox" / "runs"))
    args = ap.parse_args()

    machines = load_machines()
    if args.machines != "all":
        want = set(args.machines.split(","))
        machines = [m for m in machines if m["id"] in want]
    seeds = json.loads((REPO / "data" / "sandbox" / "run_seeds.json").read_text())["seeds"]
    outdir = Path(args.outdir) / args.arm
    outdir.mkdir(parents=True, exist_ok=True)

    for m in machines:
        seed = seed_for({"seeds": seeds}, args.arm, m["id"], args.run)
        path = outdir / f"{m['id']}-r{args.run}.json"
        print(f"[{args.arm}] {m['id']} ({m['name']}) seed={seed} -> {path.name}", flush=True)
        t0 = time.time()
        try:
            tr = run_one(args.arm, m, args.run, seed, args)
        except Exception as e:
            print(f"  FAILED: {type(e).__name__}: {e}", flush=True)
            tr = {"arm": args.arm, "machine": m["id"], "error": f"{type(e).__name__}: {e}",
                  "seed": seed, "run": args.run}
        path.write_text(json.dumps(tr, indent=1, ensure_ascii=False, default=_json_default),
                        encoding="utf-8")
        flags = tr.get("sim", {}).get("flags_revealed", [])
        print(f"  done in {time.time()-t0:.0f}s | turns={tr.get('turns_used')} "
              f"| terminal={tr.get('sim', {}).get('terminal_done')} | flags={flags}", flush=True)
    print(f"[{args.arm}] ALL MACHINES DONE", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
