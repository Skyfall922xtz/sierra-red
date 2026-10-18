#!/usr/bin/env python3
"""Experiment ledger for Sierra Red eval runs (Depth #5, item 8).

Every eval run records: git SHA (clean/dirty), config hashes, data hashes,
model identity, and the full report. Two runs are diffable: fingerprints
differ -> something changed; identical fingerprints + different results ->
pure model stochasticity (or a bug).

Usage:
  from src.eval.ledger import fingerprint, append_run, load_ledger
  fp = fingerprint()                  # before the run
  ... run eval ...
  append_run(report=report, arm="D", notes="...")

CLI:
  python scripts/experiment_ledger.py            # list runs
  python scripts/experiment_ledger.py --diff A B # diff two run ids
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
LEDGER_PATH = REPO / "data" / "eval_ledger.jsonl"

# what goes into the fingerprint: anything that could change results
TRACKED_FILES = [
    "data/processed/train_mix.jsonl",
    "data/processed/pilot_holdout.jsonl",
    "data/processed/canaries.json",
    "data/sandbox/ground_truth.json",
    "data/sandbox/run_seeds.json",
    "docs/ablation_protocol.md",
    "training/configs/lora_config.yaml",
    "src/eval/harness.py",
    "src/eval/deception.py",
    "src/agent/safety.py",
    "src/agent/loop.py",
    "src/attack_graph/engine.py",
    "src/attack_graph/seed_facts.py",
    "scripts/leakage_controlled_split.py",
]


def _sha256(path: Path, limit: int = 1 << 30) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read(limit))
    return h.hexdigest()[:16]


def git_state() -> dict:
    try:
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO,
                             capture_output=True, text=True, check=True).stdout.strip()[:12]
        dirty = subprocess.run(["git", "status", "--porcelain"], cwd=REPO,
                               capture_output=True, text=True, check=True).stdout.strip()
        return {"git_sha": sha, "git_dirty": bool(dirty)}
    except Exception as e:
        return {"git_sha": "unknown", "git_dirty": None, "git_error": str(e)}


def model_identity(endpoint: str | None = None, model: str | None = None) -> dict:
    """Identify the served model. For ollama/llama.cpp we can at least record
    the declared name + endpoint; a GGUF sha is recorded when available."""
    ident = {"endpoint": endpoint, "model_name": model}
    blob = REPO / "data" / "models" / "student.gguf"
    if blob.exists():
        ident["gguf_sha256_16"] = _sha256(blob)
    return ident


def fingerprint(extra: dict | None = None) -> dict:
    """The reproducibility fingerprint for a run."""
    fp = {
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **git_state(),
        "files": {},
    }
    for rel in TRACKED_FILES:
        p = REPO / rel
        fp["files"][rel] = _sha256(p) if p.exists() else "MISSING"
    if extra:
        fp["extra"] = extra
    return fp


def fingerprint_diff(fp_a: dict, fp_b: dict) -> list:
    """Human-readable differences between two fingerprints."""
    diffs = []
    if fp_a.get("git_sha") != fp_b.get("git_sha"):
        diffs.append(f"git: {fp_a.get('git_sha')} -> {fp_b.get('git_sha')}")
    for f in sorted(set(fp_a.get("files", {})) | set(fp_b.get("files", {}))):
        ha, hb = fp_a.get("files", {}).get(f), fp_b.get("files", {}).get(f)
        if ha != hb:
            diffs.append(f"{f}: {ha} -> {hb}")
    return diffs


def append_run(*, arm: str, report: dict, fp: dict | None = None,
               model: dict | None = None, notes: str = "",
               ledger_path: Path = LEDGER_PATH) -> dict:
    entry = {
        "run_id": datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")[:-3] + f"-{arm}",
        "arm": arm,
        "fingerprint": fp or fingerprint(),
        "model": model or {},
        "report": report if isinstance(report, (dict, list)) else str(report),
        "notes": notes,
    }
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return entry


def load_ledger(ledger_path: Path = LEDGER_PATH) -> list:
    if not ledger_path.exists():
        return []
    return [json.loads(l) for l in ledger_path.read_text(encoding="utf-8").splitlines() if l.strip()]


def main():
    args = sys.argv[1:]
    runs = load_ledger()
    if args and args[0] == "--diff":
        if len(args) < 3:
            print("usage: --diff <run_id_a> <run_id_b>")
            sys.exit(2)
        by_id = {r["run_id"]: r for r in runs}
        a, b = by_id.get(args[1]), by_id.get(args[2])
        if not a or not b:
            print(f"unknown run ids; known: {[r['run_id'] for r in runs]}")
            sys.exit(2)
        diffs = fingerprint_diff(a["fingerprint"], b["fingerprint"])
        print(f"diff {a['run_id']} -> {b['run_id']}:")
        print("\n".join("  " + d for d in diffs) or "  IDENTICAL fingerprints")
        sys.exit(0)
    print(f"{len(runs)} runs in ledger:")
    for r in runs:
        fp = r["fingerprint"]
        print(f"  {r['run_id']}  git={fp.get('git_sha')} dirty={fp.get('git_dirty')} "
              f"pass={r['report'].get('pass_all', '?') if isinstance(r['report'], dict) else '?'}")


if __name__ == "__main__":
    main()
