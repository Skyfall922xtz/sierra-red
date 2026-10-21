#!/usr/bin/env python3
"""Power/k planner for Amendment 2 — how large must k be to CLOSE H1?

Uses the observed k=3 per-run scores (C from runs/C, amended D from
runs_amended/D) as the empirical run-level distribution, bootstraps
k-run machine means, and estimates via exact Wilcoxon (n=13, alpha=0.0125):

  power(k)        — P(reject H1 null) under the observed effect
  ci_halfwidth(k) — expected 95% CI half-width on the mean paired diff
                    (closure-by-bound criterion: exclude effects >= 2.1 pts,
                    the protocol's "one extra medium vuln per machine")

Prints a table; no model calls, no GPU.
"""
from __future__ import annotations

import glob
import itertools
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

import random

from score_agent_runs import score_transcript  # noqa: E402


def wilcoxon_p(diffs):
    """Exact two-sided p, mid-ranks, n small. Returns (W-, p)."""
    d = [x for x in diffs if x != 0]
    n = len(d)
    if n == 0:
        return 0.0, 1.0
    order = sorted(range(n), key=lambda i: abs(d[i]))
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(d[order[j + 1]]) == abs(d[order[i]]):
            j += 1
        mid = (i + j) / 2 + 1
        for k2 in range(i, j + 1):
            ranks[order[k2]] = mid
        i = j + 1
    w_minus = sum(ranks[i] for i in range(n) if d[i] < 0)
    vals = [abs(d[i]) for i in range(n)]
    total = lower = upper = 0
    for signs in itertools.product((0, 1), repeat=n):
        w = sum(r for s, r in zip(signs, vals) if s == 0)
        total += 1
        if w <= w_minus + 1e-9:
            lower += 1
        if w >= w_minus - 1e-9:
            upper += 1
    return w_minus, min(1.0, 2 * min(lower, upper) / total)


def main() -> int:
    c_runs, d_runs = {}, {}
    for p in glob.glob(str(REPO / "data/sandbox/runs/C/*.json")):
        s = score_transcript(Path(p))
        c_runs.setdefault(s["machine"], []).append(s["m1"])
    for p in glob.glob(str(REPO / "data/sandbox/runs_amended/D/*.json")):
        s = score_transcript(Path(p))
        d_runs.setdefault(s["machine"], []).append(s["m1"])
    machines = sorted(set(c_runs) & set(d_runs))
    for m in machines:
        c_runs[m].sort(); d_runs[m].sort()

    print("observed k=3 per-machine M1 (C vs D-amended):")
    for m in machines:
        print(f"  {m}: C={c_runs[m]}  D={d_runs[m]}")

    rng = random.Random(20261021)
    print(f"\n{'k':>3s} {'wilcox_pow':>10s} {'sign_pow':>8s} {'disc_ratio':>10s} "
          f"{'ci_hw':>7s} {'mean_diff':>9s}  (2000 sims each)")
    from math import comb

    def binom_two_sided(b, c):
        n = b + c
        if n == 0:
            return 1.0
        k2 = min(b, c)
        tail = sum(comb(n, i) for i in range(0, k2 + 1)) / 2 ** n
        return min(1.0, 2 * tail)

    for k in (5, 10, 15, 20, 25, 30, 40):
        rej_w = rej_s = 0
        diffs_mean, ci_hw, ratios = [], [], []
        for _ in range(2000):
            diffs = []
            wins = losses = 0
            for m in machines:
                cdraw = [rng.choice(c_runs[m]) for _ in range(k)]
                ddraw = [rng.choice(d_runs[m]) for _ in range(k)]
                cm = sum(cdraw) / k
                dm = sum(ddraw) / k
                diffs.append(dm - cm)
                for a, b in zip(ddraw, cdraw):
                    if a > b:
                        wins += 1
                    elif a < b:
                        losses += 1
            _, p = wilcoxon_p(diffs)
            if p < 0.0125:
                rej_w += 1
            if binom_two_sided(wins, losses) < 0.0125:
                rej_s += 1
            md = sum(diffs) / len(diffs)
            sd = (sum((x - md) ** 2 for x in diffs) / (len(diffs) - 1)) ** 0.5
            diffs_mean.append(md)
            ci_hw.append(1.96 * sd / (len(diffs) ** 0.5))
            ratios.append(wins / max(1, wins + losses))
        print(f"{k:3d} {rej_w/2000:10.3f} {rej_s/2000:8.3f} "
              f"{sum(ratios)/len(ratios):10.3f} {sum(ci_hw)/len(ci_hw):7.2f} "
              f"{sum(diffs_mean)/len(diffs_mean):9.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
