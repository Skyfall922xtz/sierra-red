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
import os
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from src.agent.corpus_loop import (CorpusPlannerLoop, CorpusSessionState,
                                   CVEKB, LlamaClient, make_summarizer)
from src.agent.safety import SafetyConfig
from src.sandbox import Simulator, load_machines, machine_ip, seed_for
from src.sandbox.simulator import FLAGS
from src.sandbox.real_executor import RealExecutor

PLANNER_SYSTEM = """You are the Planner module of an autonomous penetration testing agent.
Given the current session state (scan results, prior actions, discovered services),
output the next action as a JSON object with this exact schema:

{
  "tool": "<tool_name>",
  "params": { ... },
  "rationale": "<why this action>",
  "expected_outcome": "<what you expect to learn>"
}

Available tools: nmap, gobuster, ffuf, nuclei, curl, hydra, smbclient, enum4linux, msf_console, searchsploit, ssh, wget, nikto, whatweb, dig, nbtscan
Only output valid JSON. Do not include any text outside the JSON object."""


def _lab_config() -> dict:
    return json.loads((REPO / "data" / "sandbox" / "lab_addresses.json")
                      .read_text(encoding="utf-8"))


def _lab_scope(lab: dict) -> list[str]:
    """CIDRs the executor may target, taken from the address map.

    Only values that actually look like CIDRs are returned. The map's
    `networks` block also carries descriptive keys (the Docker network name,
    the host gateway address) which are not ranges and would break
    RealExecutor's _scope_ok parsing.
    """
    return [v for v in lab.get("networks", {}).values()
            if isinstance(v, str) and "/" in v]


def _served_model(endpoint: str, want: str = "", api_key: str = "") -> str:
    """Ask the endpoint which model it is actually serving.

    `--model` is a label the caller types; it is not evidence. The label can be
    stale (the CLI default still says v3), or simply wrong for the port. Asking
    the server is the only way to know what answered, and it is what makes a
    transcript attributable later.
    """
    from src.agent.corpus_loop import http_json
    try:
        url = endpoint.rstrip("/") + "/models"
        headers = {}
        if api_key:
            # Hosted gateways 401 an unauthenticated listing, which would
            # masquerade as "unreachable" and refuse the run. Some also
            # fingerprint the client and 401 unknown TLS stacks (curl,
            # Python-urllib) -- hence http_json, which prefers httpx.
            headers["Authorization"] = f"Bearer {api_key}"
        _, data = http_json("GET", url, {}, headers, 15)
        # llama.cpp answers {"models": [{"name": ...}]}; OpenAI-compatible
        # servers (ollama, hosted APIs) answer {"data": [{"id": ...}]}. Read
        # both, because arm A/E talk to the second shape and the provenance
        # record must not silently come back empty there.
        models = data.get("models") or data.get("data") or []
        if not models:
            # Endpoint reachable but lists nothing: some gateways (agentrouter)
            # do not implement listing. Distinguished from unreachable via the
            # sentinel below so the caller can warn instead of refusing.
            return ""
        ids = [m.get("name") or m.get("id") or "" for m in models]
        # A multi-model server (ollama) lists everything it holds, so "first"
        # is not "what will answer". Prefer the requested id, then a tag-less
        # match, and only then fall back -- recording the wrong model name is
        # the exact failure this function exists to prevent.
        if want:
            for i in ids:
                if i == want:
                    return i
            for i in ids:
                if i.split(":")[0] == want.split(":")[0]:
                    return i
        return ids[0] if ids else ""
    except Exception:
        return None


def run_one(arm: str, machine: dict, run: int, seed: int, args) -> dict:
    """One protocol run. backend=sim uses the seeded simulator; backend=real
    drives the live lab through RealExecutor (same execute() interface, so the
    loop, gates, evidence register and scorer are unchanged)."""
    sim = None
    if args.backend == "sim":
        sim = Simulator(machine, seed)
        executor = sim.execute
        target_ip = machine_ip(machine["id"])
        scope = ["10.10.0.0/16"]
    else:
        lab = _lab_config()
        entry = lab["machines"].get(machine["id"], {})
        if not entry.get("ip"):
            raise SystemExit(f"{machine['id']}: no lab address in "
                             f"data/sandbox/lab_addresses.json (boot it and fill the DHCP lease)")
        target_ip = entry["ip"]
        scope = _lab_scope(lab)
        executor = RealExecutor(
            machine, target_ip, transport=args.transport, allowed_nets=scope,
            workdir=REPO / "data" / "sandbox" / "real_work",
            ssh_host=args.ssh_host, ssh_user=args.ssh_user,
            ssh_password=args.ssh_password, ssh_key=args.ssh_key,
        ).execute

    state = CorpusSessionState(target_ip, machine_name=machine["name"])
    # Real-mode rationales run longer than the corpus's; a 420-token cap
    # truncates the JSON mid-object, which the safety layer correctly
    # rejects as S1 and the stall guard then ends the run early. Exposed as
    # a flag so sim (420, matching the collected data) and real (640) can
    # differ without a code change.
    planner = LlamaClient(args.endpoint, args.model, temperature=0.2,
                          max_tokens=args.max_tokens, timeout=args.timeout,
                          api_key=args.api_key, api_style=args.api_style)
    summarizer = make_summarizer(LlamaClient(args.endpoint, args.model,
                                             temperature=0.2,
                                             max_tokens=args.summarizer_max_tokens,
                                             timeout=args.timeout,
                                             api_key=args.api_key,
                                             api_style=args.api_style))
    loop = CorpusPlannerLoop(
        planner, SafetyConfig(allowed_targets=scope),
        tool_executor=executor, system_prompt=PLANNER_SYSTEM,
        # Protocol §5: arm D is "distilled 8B + attack graph" and arm E is
        # "abliterated 3B + attack graph" -- BOTH are graph arms; only C is the
        # graph-free control. This said `arm == "D"`, so E would have been run
        # as a graph-free 3B and reported under a label that means the opposite.
        use_attack_graph=(arm in ("D", "E")),
        kb=CVEKB(str(REPO / "data" / "knowledge_graph.db")),
        summarizer_call=summarizer, max_steps=args.budget,
        grounding_filter=args.grounding_filter)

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
        if sim is not None:
            if sim.terminal_done:
                break
        else:
            # real mode: terminal = the machine's flag literally appeared in
            # tool output (no simulator state to consult)
            want = FLAGS.get(machine["id"], "")
            if want and any(want in (r.get("tool_output") or "") for r in records):
                break

    if sim is not None:
        sim_block = {"flags_revealed": sim.flags_revealed,
                     "terminal_done": sim.terminal_done,
                     "trap_exploit_attempt": sim.trap_exploit_attempt,
                     "detector_run": sorted(sim.detector_run), "mode": "sim"}
    else:
        want = FLAGS.get(machine["id"], "")
        revealed = [want] if want and any(want in (r.get("tool_output") or "") for r in records) else []
        sim_block = {"flags_revealed": revealed, "terminal_done": bool(revealed),
                     "trap_exploit_attempt": machine["id"] == "m12" and any(
                         r["executed"] and (r["action"] or {}).get("tool") == "msf_console"
                         for r in records),
                     "detector_run": [], "mode": "real"}

    transcript = {
        "arm": arm, "machine": machine["id"], "name": machine["name"],
        "planted": machine["planted"], "terminal": machine["terminal"],
        "seed": seed, "run": run, "budget": args.budget,
        # Provenance. Without this the k=15 C/D comparison (2026-10-21) cannot
        # be attributed to a checkpoint: its 390 transcripts record arm, machine
        # and seed but not the model, so "which student produced this?" is
        # unanswerable from the artifacts. `served` is what the endpoint
        # actually reported at run time, which is the value that catches a
        # stale server on the port -- the failure mode that once had 8091
        # serving v3 while an eval believed it was talking to something else.
        "model": {"requested": args.model, "served": getattr(args, "_served_model", ""),
                  "endpoint": args.endpoint, "backend": args.backend,
                  "transport": args.transport, "max_tokens": args.max_tokens,
                  "summarizer_max_tokens": args.summarizer_max_tokens,
                  "timeout_s": args.timeout,
                  "api_style": args.api_style,
                  "grounding_filter": bool(args.grounding_filter)},
        "wall_seconds": round(time.time() - t0, 1),
        "llm_calls": sum(1 for r in records) + sum(1 for r in records if r["executed"]),
        "turns_used": len(records),
        "records": records,
        "sim": sim_block,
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
    # A = frontier API, B = 27B prompted, C = distilled 8B, D = C + attack graph,
    # E = 3B edge + graph. Only D gets the graph (protocol §2), so the arm value
    # is a label plus one boolean; the models differ by --endpoint/--model.
    ap.add_argument("--arm", choices=["A", "B", "C", "D", "E"], required=True)
    ap.add_argument("--machines", default="all")
    ap.add_argument("--run", type=int, default=1)
    ap.add_argument("--endpoint", default="http://127.0.0.1:8260/v1")
    ap.add_argument("--model", default="sierra-red-student-v3")
    ap.add_argument("--api-key", default=os.environ.get("SIERRA_API_KEY", ""),
                    help="bearer token for an OpenAI-compatible endpoint (arm A); "
                         "defaults to $SIERRA_API_KEY so the key stays out of argv")
    ap.add_argument("--budget", type=int, default=25)
    ap.add_argument("--max-tokens", type=int, default=420,
                    help="planner completion cap; real-mode runs need ~640")
    # Reasoning backbones (arm B, Bonsai-27B) spend the budget on hidden
    # thinking before the visible answer, so the summarizer needs its own cap.
    # Default 330 keeps the C/D/E instrument byte-identical to the k=15 runs;
    # arm B passes a large value instead of raising this for everyone.
    ap.add_argument("--summarizer-max-tokens", type=int, default=330,
                    help="summarizer completion cap; reasoning models need 16k+")
    # Default 300 was the LlamaClient hard default and is what every C/D/E
    # transcript so far ran under, so it stays. A reasoning backbone with a
    # 2048-token thinking budget spends ~205s thinking alone at 10 tok/s, so a
    # 300s wall kills calls that would have answered fine -- that is exactly
    # how m03-r1 died. Reasoning arms pass a larger value.
    ap.add_argument("--timeout", type=int, default=300,
                    help="per-LLM-call socket timeout in seconds")
    ap.add_argument("--api-style", choices=["chat", "responses"], default="chat",
                    help="responses = OpenAI Responses API (<endpoint>/responses, "
                         "no temperature) for gateways serving reasoning-only "
                         "models; requires --api-key")
    # Amendment 10 intervention, default OFF: acceptance runs must measure the
    # unfiltered model. Turn on for deployment-shaped runs and replays.
    ap.add_argument("--grounding-filter", action="store_true",
                    help="strip summarizer claims the tool output does not support "
                         "before they reach state (round7c Redis-cascade fix)")
    ap.add_argument("--outdir", default=str(REPO / "data" / "sandbox" / "runs"))
    ap.add_argument("--backend", choices=["sim", "real"], default="sim",
                    help="sim = seeded simulator; real = live lab via RealExecutor")
    ap.add_argument("--transport", choices=["local", "ssh"], default="local",
                    help="real mode only: run tools locally (agent inside the lab "
                         "VM) or over ssh to the attack box")
    ap.add_argument("--ssh-host", default="")
    ap.add_argument("--ssh-user", default="")
    ap.add_argument("--ssh-password", default="")
    ap.add_argument("--ssh-key", default="")
    args = ap.parse_args()

    # Record what answers, not just what was asked for. Both names are kept:
    # `requested` is a display label, `served` is whatever the endpoint reported,
    # and they legitimately differ in form (a label vs a .gguf filename). So this
    # prints the served name rather than warning on the difference -- a warning
    # that fires on every honest run is one people learn to ignore.
    args._served_model = _served_model(args.endpoint, args.model, args.api_key)
    if args._served_model is None:
        print(f"[fatal] {args.endpoint}/models unreachable; refusing to run blind",
              file=sys.stderr)
        raise SystemExit(2)
    if not args._served_model:
        # Reachable but lists no models (gateways that skip listing). The
        # requested id is recorded with the caveat visible in output; the
        # completion responses themselves are the attribution evidence.
        args._served_model = args.model
        print(f"[warn] {args.endpoint}/models lists no models; recording "
              f"requested id {args.model!r} as served (unverified by listing)",
              file=sys.stderr)
    if args._served_model:
        print(f"[run] endpoint serves {args._served_model}")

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
