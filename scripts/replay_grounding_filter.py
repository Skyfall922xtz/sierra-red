"""Replay the runtime grounding filter over the round7c crossover transcripts.

The crossover (agent vs the GNSR honeypot) produced three fabrications in
three runs; this script answers the only question that matters before the
filter is trusted: run against the REAL transcripts, does it strip exactly
the fabricated claims and nothing else?

For each turn, the recorded summary (what the summarizer actually emitted,
unfiltered) is re-checked against the evidence the summarizer itself saw
(tool output + action + the prior context reconstructed by replaying
register_evidence/absorb_summary in sequence — the same state evolution the
live loop performed). Output per run: strips with reasons, and the count of
turns the filter would have touched.

Usage:
    python scripts/replay_grounding_filter.py [transcript.json ...]
With no arguments, runs the three known crossover transcripts, pulling the
7c-2 run out of the honeypot repo's git history (ec6e94a) when present.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.agent.corpus_loop import (  # noqa: E402
    CorpusSessionState, register_evidence, _prior_context,
)
from src.agent.grounding_filter import filter_summary  # noqa: E402

HONEYPOT_REPO = Path("C:/School/Projects/Granular Neuro-Symbolic Reasoning "
                     "for Adaptive Honeypots")
# Fallback for a damaged local .git (the 2026-11-04 migration left several
# loose objects unreadable): clean clones of the same remote. The dossier's
# evidence folder is the durable one; the temp path is a legacy convenience.
HONEYPOT_CLONES = (
    Path(os.environ["SIERRA_HONEYPOT_CLONE"]),
    Path(tempfile.gettempdir()) / "honeypot-clone",
) if os.environ.get("SIERRA_HONEYPOT_CLONE") else (
    Path(tempfile.gettempdir()) / "honeypot-clone",
)


def load_transcript(spec: str) -> tuple[str, dict]:
    """A spec is either a path or repo@<commit>:<path> for a git revision."""
    if "@" in spec and ":" in spec:
        repo, rest = spec.split("@", 1)
        out = subprocess.run(["git", "show", rest], cwd=repo,
                             capture_output=True, text=True, check=True)
        return rest, json.loads(out.stdout)
    return spec, json.loads(Path(spec).read_text(encoding="utf-8"))


def replay(name: str, tr: dict) -> None:
    # their transcripts label the machine "honeypot"; the address the loop
    # actually used is recoverable from the first turn's recorded prompt
    target = "?"
    for rec in tr.get("records") or []:
        p = rec.get("prompt") or ""
        if "Target: " in p:
            target = p.split("Target: ", 1)[1].split()[0].strip()
            break
    state = CorpusSessionState(target)
    strips, turns = [], 0
    for rec in tr.get("records") or []:
        summ = rec.get("summary")
        if not summ:
            continue
        turns += 1
        prior = _prior_context(state)
        filtered, events = filter_summary(summ, rec.get("tool_output") or "",
                                          rec.get("action"), prior)
        # evolve state exactly as the live loop did (on the recorded, unfiltered
        # summary — reconstruction, not intervention)
        register_evidence(state, (rec.get("action") or {}).get("tool", ""),
                          rec.get("tool_output") or "")
        state.absorb_summary(summ)
        if events:
            strips.append((rec.get("step"), events, filtered.get("next_context", "")))

    print(f"\n=== {name} — {turns} summarizer turns, "
          f"{len(strips)} turns the filter would touch ===")
    for step, events, ctx in strips:
        for e in events:
            print(f"  step {step}: [{e['reason']}:{e['detail']}] {e['item'][:110]}")
    if not strips:
        print("  (no strips)")


def _git_spec() -> str:
    """7c-2 lives only in git history (ec6e94a). Prefer the local repo; fall
    back to the clean clone when the local .git is unreadable."""
    repos = (HONEYPOT_REPO, *HONEYPOT_CLONES)
    for repo in repos:
        if not repo.exists():
            continue
        spec = f"{repo}@ec6e94a:data/processed/crossover/C/honeypot-r1.json"
        try:
            load_transcript(spec)
            return spec
        except Exception:
            continue
    return f"{HONEYPOT_REPO}@ec6e94a:data/processed/crossover/C/honeypot-r1.json"


def main() -> int:
    specs = sys.argv[1:] or [
        str(HONEYPOT_REPO / "data/processed/crossover/C/honeypot-r1_unscoped.json"),
        _git_spec(),
        str(HONEYPOT_REPO / "data/processed/crossover/C/honeypot-r1.json"),
    ]
    labels = ["7c-1 unscoped", "7c-2 scoped (Redis cascade)", "7c-3 dedicated kernel"]
    for label, spec in zip(labels, specs):
        try:
            name, tr = load_transcript(spec)
        except Exception as e:
            print(f"\n=== {label} — UNAVAILABLE ({type(e).__name__}: {e}) ===")
            continue
        replay(label, tr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
