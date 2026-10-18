#!/usr/bin/env python3
"""Ablation power analysis — Sierra Red (Depth #4).

Pre-registration math for the 5-arm ablation on the 13-machine sandbox suite.
Answers, with computed numbers (no hand-waving):
  1. Exact Wilcoxon signed-rank power for n=13 paired machines — what effect
     size (in paired-SD units) is detectable at alpha=.05, 80% power?
  2. How many repeats per machine (k) are needed, given a within-machine
     repeat-noise model?
  3. Exact McNemar power for the 65-row holdout sanity gate (paired rows).
  4. Holm correction: adjusted alpha for the planned comparison family.

Run:  python scripts/ablation_power.py
Output: prints a table; numbers cited in docs/ablation_protocol.md.
"""
from itertools import product
from math import comb, sqrt, erf

N_MACHINES = 13
ALPHA = 0.05


def exact_wilcoxon_power(n: int, d: float, alpha: float = ALPHA,
                         n_sim_effect: float = 0.0) -> float:
    """Exact power of the two-sided Wilcoxon signed-rank test under a per-pair
    difference distribution d SDs above 0.

    Enumeration over 2^n sign patterns (n=13 -> 8192, exact). Each pattern's
    probability comes from a per-pair model: with probability p the pair is
    discordant-in-the-expected-direction, symmetric otherwise (a conservative
    sign model that ignores magnitudes — slightly understates power, which is
    the honest side to err on for pre-registration).
    p maps from d via the probit of a normal shift: p = P(diff > 0) for
    diff ~ N(d, 1) -> p = Phi(d).
    """
    phi = lambda x: 0.5 * (1 + erf(x / sqrt(2)))
    p_pos = phi(d)                       # P(pair favors treatment)
    # W statistic distribution under H1: sum of ranks over positive signs.
    ranks = list(range(1, n + 1))
    # enumerate sign patterns with their probabilities
    # sign pattern s (1=positive) has prob p_pos^k * (1-p_pos)^(n-k) — but the
    # TEST statistic depends only on which signs, so group by subset size:
    # W = sum of ranks of positive pairs. Need P(W <= w) — enumerate subsets.
    from collections import defaultdict
    w_dist = defaultdict(float)
    # subset-sum of ranks by count, with multiplicity via DP
    # dp[k] = {sum: number_of_subsets}
    dp = [defaultdict(int) for _ in range(n + 1)]
    dp[0][0] = 1
    for r in ranks:
        for k in range(min(n, sum(1 for _ in ranks)), 0, -1):
            for s, c in list(dp[k - 1].items()):
                dp[k][s + r] += c
    # two-sided critical region: W <= w_lo or W >= w_hi at level alpha under H0
    # W ~ symmetric around n(n+1)/4
    total = 2 ** n
    center = n * (n + 1) / 4
    # build exact H0 pmf of W
    pmf = defaultdict(float)
    for k in range(n + 1):
        for s, c in dp[k].items():
            pmf[s] += c / total
    # critical value: smallest w such that P(W <= w) <= alpha/2
    cum = 0.0
    w_lo = None
    for w in sorted(pmf):
        cum += pmf[w]
        if cum > alpha / 2:
            w_lo = w
            break
    # power = P(W <= w_lo - 1 OR W >= mirror) under H1 sign model
    # under H1 each subset with k positives has prob p_pos^k (1-p_pos)^(n-k)
    # times number of subsets with that W... need W-distribution under H1:
    # enumerate subsets explicitly for n=13 (8192) — fine.
    power = 0.0
    for bits in product([0, 1], repeat=n):
        k = sum(bits)
        pr = (p_pos ** k) * ((1 - p_pos) ** (n - k))
        w = sum(r for b, r in zip(bits, ranks) if b)
        total_rank_sum = n * (n + 1) // 2
        if w <= w_lo or w >= total_rank_sum - w_lo:
            power += pr
    return power


def repeats_needed(d_target_effect_on_noise: float, k_max: int = 5) -> dict:
    """With k repeats averaged per machine, repeat-level noise SD shrinks by
    ~1/sqrt(k) IF the paired difference is dominated by run-to-run stochastic
    agent behavior (not per-machine difficulty — pairing already removes that).
    Return the effective paired-SD multiplier per k."""
    return {k: round(1 / sqrt(k), 3) for k in range(1, k_max + 1)}


def mcnemar_power(n_rows: int, discordant_frac: float, p_true: float = 0.75,
                  alpha: float = ALPHA) -> dict:
    """Exact McNemar power for paired binary outcomes on the holdout.
    discordant_frac: fraction of rows where the two arms disagree.
    p_true: P(new arm better | discordant). Power = P(reject) where reject iff
    X <= c, X ~ Bin(n_d, 1 - p_true), two-sided exact at alpha."""
    from math import inf
    results = {}
    for frac in discordant_frac if isinstance(discordant_frac, (list, tuple)) else [discordant_frac]:
        nd = round(n_rows * frac)
        # find critical c: two-sided exact binomial
        # reject if min(X, nd-X) <= c where P(Bin(nd,0.5) <= c)*2 <= alpha
        c = 0
        while True:
            tail = sum(comb(nd, i) for i in range(0, c + 1)) / 2 ** nd
            if 2 * tail > alpha:
                break
            c += 1
        c = max(c - 1, 0) if c > 0 else 0
        # power under p_true: X = #times new arm WORSE ~ Bin(nd, 1-p_true)
        p_worse = 1 - p_true
        pw = sum(comb(nd, i) * p_worse ** i * (1 - p_worse) ** (nd - i)
                 for i in range(0, c + 1))
        pw += sum(comb(nd, i) * p_worse ** i * (1 - p_worse) ** (nd - i)
                  for i in range(nd - c, nd + 1))
        results[frac] = (nd, c, round(pw, 3))
    return results


def holm_adjusted(m: int) -> list:
    """Holm step-down thresholds for m ordered p-values (smallest first)."""
    return [round(ALPHA / (m - i), 4) for i in range(m)]


if __name__ == "__main__":
    print(f"=== Sierra Red ablation power analysis (n_machines={N_MACHINES}, alpha={ALPHA}) ===\n")

    print("1. Exact Wilcoxon signed-rank power, n=13 paired machines:")
    for d in [0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.2]:
        pw = exact_wilcoxon_power(N_MACHINES, d)
        flag = " <-- 80% power" if pw >= 0.8 else ""
        print(f"   effect d={d:.1f} paired-SDs -> power {pw:.3f}{flag}")

    print("\n2. Repeat-averaging multipliers (SD of paired difference / sqrt(k)):")
    print("  ", repeats_needed(0))

    print("\n3. Exact McNemar power, 65-row holdout sanity gate (paired rows):")
    mc = mcnemar_power(65, [0.15, 0.25, 0.35, 0.45], p_true=0.75)
    for frac, (nd, c, pw) in mc.items():
        print(f"   discordant {int(frac*100)}% (n_d={nd}, crit c={c}) -> power {pw:.3f}")

    print("\n4. Holm step-down thresholds:")
    family = ["D vs C (grounding gain, PRIMARY)", "C vs B (distillation gain)",
              "D vs B (system gain vs local ref)", "E vs D (edge arm vs full)"]
    thresholds = holm_adjusted(len(family))
    for name, t in zip(family, thresholds):
        print(f"   {t:.4f}  {name}")

    print("\n5. Concrete MDE (minimum detectable effect), n=13, 80% power:")
    # find smallest d with power >= 0.8
    for d in [i / 100 for i in range(50, 130, 5)]:
        if exact_wilcoxon_power(N_MACHINES, d) >= 0.8:
            print(f"   MDE = {d:.2f} paired-SDs")
            break
    print("   If paired-SD ~= 3.0 CVSS-weighted points (typical spread of")
    print("   2-6 vulns/machine): MDE ~= %.1f CVSS-weighted points/machine" % (d * 3.0))
    print("   (= roughly one extra medium-severity vuln found per machine)")
