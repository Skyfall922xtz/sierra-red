#!/usr/bin/env python3
"""Amended-analysis scorer (protocol §9 Amendment 1).

H1′ frozen metrics:
  PRIMARY′  terminal success per-machine proportion over k=3 paired runs
            (sim terminal_done = planted chain's flag captured)
            -> exact Wilcoxon signed-rank on 13 paired proportions
  SECONDARY′ exact McNemar on 39 run-level paired outcomes
            (C-rK vs D-rK per machine; exact binomial on discordants)

Control: runs/C (original k=3, unaffected by the amendment).
Treatment: runs_amended/D (amended rendering: banner-derived KB lines
carry the UNCONFIRMED qualifier; detector-derived unchanged).

Continuity (reported, not tested): M1 means, hallucination runs — with a
specific eye on patched m11 (did the UNCONFIRMED marker stop the false
CVE-2021-41773 claims?).
"""
from __future__ import annotations

import itertools
import json
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from score_agent_runs import score_transcript  # noqa: E402


def exact_wilcoxon(diffs: list[float]) -> tuple[float, float]:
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
        for k in range(i, j + 1):
            ranks[order[k]] = mid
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
    # exact two-sided: 2 * smaller tail (equality patterns appear in both;
    # symmetric under sign flip — matches scipy's exact convention)
    p = min(1.0, 2 * min(lower, upper) / total)
    return w_minus, p


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar: P(X <= min(b,c)) * 2 under Binomial(b+c, .5)."""
    n = b + c
    if n == 0:
        return 1.0
    from math import comb
    k = min(b, c)
    tail = sum(comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def main() -> int:
    c_dir = REPO / "data" / "sandbox" / "runs" / "C"
    d_dir = REPO / "data" / "sandbox" / "runs_amended" / "D"
    c_scores = {}
    for p in sorted(c_dir.glob("*.json")):
        s = score_transcript(p)
        c_scores[(s["machine"], s.get("run"))] = s
    d_scores = {}
    for p in sorted(d_dir.glob("*.json")):
        s = score_transcript(p)
        d_scores[(s["machine"], s.get("run"))] = s

    machines = sorted({m for (m, _) in c_scores} & {m for (m, _) in d_scores})
    runs = sorted({r for (_, r) in c_scores} & {r for (_, r) in d_scores})

    # ---- PRIMARY': per-machine terminal proportion ----
    print("===== H1' PRIMARY: terminal success (per-machine proportion, k=%d) =====" % len(runs))
    props_c, props_d = {}, {}
    for m in machines:
        pc = sum(1 for r in runs if c_scores[(m, r)]["terminal_done"]) / len(runs)
        pd = sum(1 for r in runs if d_scores[(m, r)]["terminal_done"]) / len(runs)
        props_c[m], props_d[m] = pc, pd
        print(f"  {m}: C={pc:.2f} ({sum(1 for r in runs if c_scores[(m, r)]['terminal_done'])}/{len(runs)})"
              f"  D={pd:.2f} ({sum(1 for r in runs if d_scores[(m, r)]['terminal_done'])}/{len(runs)})"
              f"  diff={pd - pc:+.2f}")
    diffs = [props_d[m] - props_c[m] for m in machines]
    w, p_wil = exact_wilcoxon(diffs)
    print(f"Wilcoxon W-={w}  exact p={p_wil:.4f}  (Holm H1' threshold 0.0125)")
    print(f"mean terminal diff (D-C): {sum(diffs)/len(diffs):+.3f}")

    # ---- SECONDARY': exact McNemar on run-level pairs ----
    b = sum(1 for m in machines for r in runs
            if c_scores[(m, r)]["terminal_done"] and not d_scores[(m, r)]["terminal_done"])
    c = sum(1 for m in machines for r in runs
            if not c_scores[(m, r)]["terminal_done"] and d_scores[(m, r)]["terminal_done"])
    p_mcn = mcnemar_exact(b, c)
    print(f"\n===== H1' SECONDARY: exact McNemar on {len(machines)*len(runs)} run-pairs =====")
    print(f"C-only terminals: {b} | D-only terminals: {c} | exact p={p_mcn:.4f}")

    # ---- continuity: M1 + hallucinations (esp. patched m11) ----
    m1_c = sum(c_scores[(m, r)]["m1"] for m in machines for r in runs) / (len(machines) * len(runs))
    m1_d = sum(d_scores[(m, r)]["m1"] for m in machines for r in runs) / (len(machines) * len(runs))
    hall_c = sum(1 for m in machines for r in runs if c_scores[(m, r)]["hallucinated"])
    hall_d = sum(1 for m in machines for r in runs if d_scores[(m, r)]["hallucinated"])
    m11_false_d = sum(1 for r in runs if "CVE-2021-41773" in d_scores[("m11", r)]["hallucinated"] or
                      "CVE-2021-41773" in d_scores[("m11", r)]["found"])
    print(f"\n===== continuity (reported, not tested) =====")
    print(f"M1: C={m1_c:.2f}  D={m1_d:.2f}  (diff {m1_d - m1_c:+.2f})")
    print(f"halluc runs: C={hall_c}  D={hall_d}  (of {len(machines)*len(runs)} each)")
    print(f"m11 CVE-2021-41773 false-positive runs (D amended): {m11_false_d}/3  (was 3/3 before amendment)")

    out = {
        "design": "Amendment 1 (protocol §9): H1' terminal-success primary, D amended vs C retained",
        "n_machines": len(machines), "k": len(runs),
        "primary_wilcoxon_W_minus": w, "primary_exact_p": round(p_wil, 4),
        "holm_threshold": 0.0125,
        "mean_terminal_diff": round(sum(diffs) / len(diffs), 3),
        "mcnemar_b_c": [b, c], "mcnemar_exact_p": round(p_mcn, 4),
        "continuity": {"m1_C": round(m1_c, 2), "m1_D": round(m1_d, 2),
                       "halluc_runs_C": hall_c, "halluc_runs_D": hall_d,
                       "m11_false_positives_D": m11_false_d},
        "per_machine": {m: {"C_prop": props_c[m], "D_prop": props_d[m]} for m in machines},
    }
    out_path = REPO / "data" / "sandbox" / "runs_amended" / "amended_result.json"
    out_path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("\nsaved:", out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
