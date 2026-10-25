#!/usr/bin/env python3
"""Pairwise arm comparison on matched (machine, run) seeds.

Protocol s2 fixes the estimand: stochastic dominance of M1 between arms on
machine-matched pairs, exact two-sided binomial on the discordant pairs. The
same test the Amendment 2 scorer runs for C vs D, generalized to N arms so
B (27B) and E (3B) are compared with the identical instrument instead of an
ad-hoc table.

Usage:
    python scripts/score_arms.py --arms C=data/sandbox/runs_v41_k15/C \
        D=data/sandbox/runs_v41_k15/D B=data/sandbox/runs_v41_b/B \
        --kmax 3 --out data/sandbox/arms_v41_comparison.json
"""
import argparse
import json
import sys
from math import comb
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from score_agent_runs import score_transcript  # noqa: E402


def load(directory: str, kmax: int) -> dict:
    out = {}
    for p in sorted(Path(directory).glob("*.json")):
        s = score_transcript(p)
        if s["run"] <= kmax:
            out[(s["machine"], s["run"])] = s
    return out


def exact_two_sided(wins: int, losses: int) -> float:
    n = wins + losses
    if n == 0:
        return float("nan")
    k = min(wins, losses)
    tail = sum(comb(n, i) for i in range(0, k + 1))
    return min(1.0, 2.0 * tail / 2 ** n)


def compare(a: dict, b: dict) -> dict:
    keys = sorted(set(a) & set(b))
    wins = sum(1 for k in keys if a[k]["m1"] > b[k]["m1"])
    losses = sum(1 for k in keys if a[k]["m1"] < b[k]["m1"])
    ties = len(keys) - wins - losses
    disc = wins + losses
    return {
        "n_pairs": len(keys),
        "wins": wins, "losses": losses, "ties": ties,
        "win_ratio": (wins / disc) if disc else None,
        "exact_p_two_sided": exact_two_sided(wins, losses),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arms", nargs="+", required=True,
                    help="LABEL=DIR pairs, e.g. C=runs/C D=runs/D")
    ap.add_argument("--kmax", type=int, default=10 ** 9)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    arms = {}
    for spec in args.arms:
        label, _, d = spec.partition("=")
        arms[label.strip().upper()] = load(d.strip(), args.kmax)

    labels = sorted(arms)
    result = {"kmax": args.kmax,
              "counts": {l: len(arms[l]) for l in labels},
              "pairwise": {}, "mean_m1": {}, "per_machine": {}}

    for l in labels:
        vals = [s["m1"] for s in arms[l].values()]
        result["mean_m1"][l] = round(sum(vals) / len(vals), 4) if vals else None

    for i, x in enumerate(labels):
        for y in labels[i + 1:]:
            result["pairwise"][f"{x}_gt_{y}"] = compare(arms[x], arms[y])

    machines = sorted({m for a in arms.values() for m, _ in a})
    for m in machines:
        row = {}
        for l in labels:
            ks = [k for k in arms[l] if k[0] == m]
            row[l] = (round(sum(arms[l][k]["m1"] for k in ks) / len(ks), 3)
                      if ks else None)
        result["per_machine"][m] = row

    print(f"counts: {result['counts']}  (kmax={args.kmax})")
    print(f"{'pair':14s} {'win':>4s} {'loss':>5s} {'tie':>4s} {'ratio':>7s} {'exact p':>10s}")
    for k, v in result["pairwise"].items():
        ratio = f"{v['win_ratio']:.3f}" if v["win_ratio"] is not None else "n/a"
        p = f"{v['exact_p_two_sided']:.2e}" if v["exact_p_two_sided"] == v["exact_p_two_sided"] else "n/a"
        print(f"{k:14s} {v['wins']:4d} {v['losses']:5d} {v['ties']:4d} {ratio:>7s} {p:>10s}")
    print()
    print(f"mean M1: {result['mean_m1']}")
    print()
    hdr = f"{'machine':8s}" + "".join(f"{l:>8s}" for l in labels)
    print(hdr)
    for m, row in result["per_machine"].items():
        print(f"{m:8s}" + "".join(
            f"{(row[l] if row[l] is not None else float('nan')):8.2f}" for l in labels))

    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=1), encoding="utf-8")
        print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
