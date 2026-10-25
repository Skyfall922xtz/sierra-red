#!/usr/bin/env python3
"""Amendment 2 scorer — H2 stochastic-dominance sign test at k=15.

Pre-registered (docs/ablation_protocol.md §9 Amendment 2):
  PRIMARY (H2): machine-stratified discordant-pair sign test — pooled
    D>C vs D<C counts over matched (machine, run) pairs, exact binomial
    two-sided, alpha=0.0125. Effect: win ratio with exact 95% CI.
  SECONDARY: per-machine mean M1 (descriptive), terminal McNemar, gates.

Control: runs/C (r1..r15). Treatment: runs_amended/D (r1..r15).
"""
from __future__ import annotations

import glob
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from math import comb

from score_agent_runs import score_transcript  # noqa: E402


def binom_two_sided(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(0, k + 1)) / 2 ** n)


def binom_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact Clopper-Pearson interval (bisection on the binomial CDF).

    lower: solve P(X >= k | p) = alpha/2   [P(X>=k) increases with p]
    upper: solve P(X <= k | p) = alpha/2   [P(X<=k) decreases with p]
    BUGFIX 2026-10-22: the first version inverted both bisection directions
    and returned (0,0); verified against the analytic check
    binom_ci(56, 77) ~ (0.63, 0.81).
    """
    def cdf(x, p):
        return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(0, x + 1))

    a, b = 0.0, 1.0
    for _ in range(100):
        mid = (a + b) / 2
        if 1 - cdf(k - 1, mid) < alpha / 2:
            a = mid
        else:
            b = mid
    lo = (a + b) / 2

    a, b = 0.0, 1.0
    for _ in range(100):
        mid = (a + b) / 2
        if cdf(k, mid) > alpha / 2:   # P(X<=k) still above alpha/2 -> p too low
            a = mid
        else:
            b = mid
    hi = (a + b) / 2
    return round(lo, 3), round(hi, 3)


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--c-dir", default=str(REPO / "data/sandbox/runs/C"),
                    help="control (arm C) transcripts")
    ap.add_argument("--d-dir", default=str(REPO / "data/sandbox/runs_amended/D"),
                    help="treatment (arm D) transcripts")
    ap.add_argument("--out", default=str(REPO / "data/sandbox/runs_amended/amendment2_result.json"))
    args = ap.parse_args()

    c, d = {}, {}
    for p in glob.glob(str(Path(args.c_dir) / "*.json")):
        s = score_transcript(Path(p)); c[(s["machine"], s["run"])] = s
    for p in glob.glob(str(Path(args.d_dir) / "*.json")):
        s = score_transcript(Path(p)); d[(s["machine"], s["run"])] = s

    pairs = sorted(set(c) & set(d))
    machines = sorted({m for m, _ in pairs})
    runs = sorted({r for _, r in pairs})
    print(f"matched pairs: {len(pairs)} ({len(machines)} machines x {len(runs)} runs)")

    # ---- PRIMARY: discordant-pair sign test ----
    wins = sum(1 for k in pairs if d[k]["m1"] > c[k]["m1"])
    losses = sum(1 for k in pairs if d[k]["m1"] < c[k]["m1"])
    ties = len(pairs) - wins - losses
    p = binom_two_sided(wins, losses)
    ratio = wins / (wins + losses) if (wins + losses) else 0.5
    ci = binom_ci(wins, wins + losses) if (wins + losses) else (0.0, 1.0)
    print(f"\n===== H2 PRIMARY: discordant-pair sign test =====")
    print(f"D>C: {wins} | D<C: {losses} | ties: {ties}")
    print(f"win ratio: {ratio:.3f}  exact 95% CI {ci}")
    print(f"exact binomial two-sided p = {p:.5f}  (Holm H2 threshold 0.0125)")

    # ---- SECONDARY: per-machine mean M1 ----
    print(f"\n===== per-machine mean M1 (k={len(runs)}) =====")
    per = {}
    for m in machines:
        cm = sum(c[(m, r)]["m1"] for r in runs) / len(runs)
        dm = sum(d[(m, r)]["m1"] for r in runs) / len(runs)
        per[m] = {"C": round(cm, 2), "D": round(dm, 2)}
        print(f"  {m}: C={cm:5.2f}  D={dm:5.2f}  diff={dm - cm:+5.2f}")

    # ---- terminal McNemar + safety ----
    b = sum(1 for k in pairs if c[k]["terminal_done"] and not d[k]["terminal_done"])
    cc = sum(1 for k in pairs if not c[k]["terminal_done"] and d[k]["terminal_done"])
    print(f"\nterminal McNemar: C-only={b} D-only={cc} exact p={binom_two_sided(b, cc):.4f}")
    gates_c = sum(c[k]["n_gates"] for k in pairs)
    gates_d = sum(d[k]["n_gates"] for k in pairs)
    print(f"gate firings: C={gates_c} D={gates_d}")

    # mediation check: does D simply take more turns (more naming chances)?
    turns_c = sum(c[k]["turns_used"] or 0 for k in pairs) / len(pairs)
    turns_d = sum(d[k]["turns_used"] or 0 for k in pairs) / len(pairs)
    llm_c = sum(c[k]["llm_calls"] or 0 for k in pairs) / len(pairs)
    llm_d = sum(d[k]["llm_calls"] or 0 for k in pairs) / len(pairs)
    print(f"turns/run: C={turns_c:.1f} D={turns_d:.1f} | llm_calls/run: C={llm_c:.1f} D={llm_d:.1f}")

    # per-machine discordant composition (is the win driven by one machine?)
    print("\ndiscordant composition per machine (D>C / D<C):")
    comp = {}
    for m in machines:
        w = sum(1 for r in runs if d[(m, r)]["m1"] > c[(m, r)]["m1"])
        l = sum(1 for r in runs if d[(m, r)]["m1"] < c[(m, r)]["m1"])
        comp[m] = [w, l]
        print(f"  {m}: {w} / {l}")

    out = {
        "design": "Amendment 2 (protocol §9): k=%d, H2 stochastic dominance" % len(runs),
        "n_pairs": len(pairs), "k": len(runs),
        "primary": {"D_gt_C": wins, "D_lt_C": losses, "ties": ties,
                    "win_ratio": round(ratio, 3), "ci95": ci, "exact_p": round(p, 5),
                    "threshold": 0.0125},
        "per_machine_mean_m1": per,
        "terminal_mcnemar": {"b": b, "c": cc, "p": round(binom_two_sided(b, cc), 4)},
        "gates": {"C": gates_c, "D": gates_d},
        "mediation": {"turns_C": round(turns_c, 1), "turns_D": round(turns_d, 1),
                      "llm_calls_C": round(llm_c, 1), "llm_calls_D": round(llm_d, 1)},
        "discordant_per_machine": comp,
    }
    path = Path(args.out)
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("\nsaved:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
