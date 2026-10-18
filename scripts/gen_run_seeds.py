#!/usr/bin/env python3
"""Generate the committed run-seed stream for the 5-arm ablation (Depth #4).

One seed per (arm, machine, repeat), drawn from a single committed RNG
stream so the exact seeds are reproducible from this repo alone.
Writes data/sandbox/run_seeds.json and validates the count = 5*13*3.
"""
import json
import random
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ARMS = ["A", "B", "C", "D", "E"]
MACHINES = 13
REPEATS = 3
SEED = 20261017  # date-of-pre-registration; committed so the stream is fixed


def main():
    rng = random.Random(SEED)
    seeds = {}
    for arm in ARMS:
        for m in range(1, MACHINES + 1):
            for r in range(1, REPEATS + 1):
                key = f"{arm}-m{m:02d}-r{r}"
                seeds[key] = rng.getrandbits(32)
    out = REPO / "data" / "sandbox" / "run_seeds.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "prereg_date": "2026-10-17",
        "stream_seed": SEED,
        "n_expected": len(ARMS) * MACHINES * REPEATS,
        "seeds": seeds,
    }, indent=2, sort_keys=True) + "\n")
    assert len(seeds) == 5 * 13 * 3 == 195, len(seeds)
    print(f"wrote {len(seeds)} seeds -> {out}")


if __name__ == "__main__":
    main()
