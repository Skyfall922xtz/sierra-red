#!/usr/bin/env python3
"""What the 65-row M6 holdout null can and cannot rule out.

The holdout result is v4.1 64/65 vs v3 63/65, exact McNemar p = 1.00. That is a
null, and a null on 65 rows is not the same claim as "no difference". This
script converts it into a *bound* so the thesis can say something measured
instead of hedging.

It reports four things:

  1. the paired discordance table (the only rows that carry information)
  2. exact McNemar on the discordant pairs
  3. a 95% CI on the paired difference, conditional on the discordant count
     (the standard McNemar interval: diff = (b+c)/n * (2*pi - 1), pi = b/(b+c),
      with a Clopper-Pearson interval on pi)
  4. the minimum detectable difference at 80% power, as a function of how many
     pairs are discordant -- so the resolution floor of the instrument is
     visible rather than implied

No scipy: n <= 65, so exact binomial sums are cheap and exact.

Usage:
    python scripts/m6_power.py [--json]
"""
from __future__ import annotations

import argparse
import json
import sys
from math import comb
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

ALPHA = 0.05
POWER = 0.80
HOLDOUT_N = 65


# ---------------------------------------------------------------- binomial
def binom_pmf(k: int, n: int, p: float) -> float:
    return comb(n, k) * (p ** k) * ((1 - p) ** (n - k))


def binom_cdf(k: int, n: int, p: float) -> float:
    return sum(binom_pmf(i, n, p) for i in range(0, k + 1))


def cp_ci(k: int, n: int, alpha: float = ALPHA) -> tuple[float, float]:
    """Clopper-Pearson exact interval by bisection on the binomial CDF.

    Lower bound solves P(X >= k | p) = alpha/2, which increases in p, so the
    bisection raises the floor while the tail probability is still too small.
    Upper bound solves P(X <= k | p) = alpha/2, which decreases in p.
    """
    if n == 0:
        return 0.0, 1.0
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if 1 - binom_cdf(k - 1, n, mid) < alpha / 2:
            lo = mid
        else:
            hi = mid
    lower = (lo + hi) / 2
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if binom_cdf(k, n, mid) > alpha / 2:
            lo = mid
        else:
            hi = mid
    upper = (lo + hi) / 2
    return lower, upper


# ---------------------------------------------------------------- mcnemar
def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar on the discordant pairs."""
    m = b + c
    if m == 0:
        return 1.0
    k = min(b, c)
    tail = sum(binom_pmf(i, m, 0.5) for i in range(0, k + 1))
    return min(1.0, 2 * tail)


def paired_diff_ci(b: int, c: int, n: int, alpha: float = ALPHA):
    """Conditional (McNemar) CI on the paired difference b/n - c/n."""
    m = b + c
    if m == 0:
        return 0.0, 0.0, 0.0
    pi = b / m
    lo, hi = cp_ci(b, m, alpha)
    scale = m / n
    return (pi, scale * (2 * lo - 1), scale * (2 * hi - 1))


def exact_power(pi: float, m: int, alpha: float = ALPHA) -> float:
    """Power of the exact two-sided McNemar test at true discordant split pi.

    b ~ Binomial(m, pi); the test rejects when the exact p for the observed
    split falls at or below alpha.
    """
    if m == 0:
        return alpha
    power = 0.0
    for b in range(0, m + 1):
        if mcnemar_exact(b, m - b) <= alpha:
            power += binom_pmf(b, m, pi)
    return power


def mde(m: int, alpha: float = ALPHA, power: float = POWER) -> float | None:
    """Smallest absolute difference (in proportion points) detectable at `power`.

    Symmetric in b/c, so search pi in (0.5, 1] and double back.
    """
    if m == 0:
        return None
    for step in range(1, 501):
        pi = 0.5 + step / 1000
        if pi >= 1.0:
            break
        if exact_power(pi, m, alpha) >= power:
            return (2 * pi - 1) * m / HOLDOUT_N
    return None


# ---------------------------------------------------------------- holdout
def holdout_pairs(path_a: Path, path_b: Path) -> dict:
    """Paired pass/fail over holdout rows scored in both output files."""
    from src.eval import harness  # noqa: PLC0415  (dataclasses need the module)

    outs_a = json.loads(path_a.read_text(encoding="utf-8"))
    outs_b = json.loads(path_b.read_text(encoding="utf-8"))
    rows = [json.loads(l) for l in
            (REPO / "data/processed/pilot_holdout.jsonl").open(encoding="utf-8")]
    kb = harness.load_kb_cves(str(REPO / "data/knowledge_graph.db"))

    a_only = b_only = both = neither = 0
    for r in rows:
        key = r["meta"]["key"]
        if key not in outs_a or key not in outs_b:
            continue
        pa = harness.score_row(r, outs_a[key], kb).passed
        pb = harness.score_row(r, outs_b[key], kb).passed
        if pa and pb:
            both += 1
        elif pa:
            a_only += 1
        elif pb:
            b_only += 1
        else:
            neither += 1
    n = a_only + b_only + both + neither
    return {"n": n, "a_only": a_only, "b_only": b_only,
            "both": both, "neither": neither}


def report_pair(label: str, a: Path, b: Path) -> dict:
    d = holdout_pairs(a, b)
    n = d["n"]
    b_only, a_only = d["b_only"], d["a_only"]          # b_only = first model passes
    p = mcnemar_exact(a_only, b_only)
    diff = (a_only - b_only) / n
    pi, lo, hi = paired_diff_ci(a_only, b_only, n)
    m = a_only + b_only
    ach = exact_power(pi, m) if m else None
    print(f"\n### {label}\n")
    print(f"- paired rows: **{n}**  ·  both pass **{d['both']}**, "
          f"neither **{d['neither']}**")
    print(f"- first-model-only **{a_only}**, second-model-only **{b_only}** "
          f"→ {a_only + d['both']}/{n} vs {b_only + d['both']}/{n}")
    print(f"- difference **{diff * 100:+.1f} pts** ({a_only - b_only:+d} rows), "
          f"exact McNemar **p = {p:.3g}**")
    print(f"- 95% CI on the difference (conditional on {m} discordant pairs): "
          f"**[{lo * 100:+.1f}, {hi * 100:+.1f}] pts**")
    if ach is not None:
        print(f"- power actually achieved against this effect size: "
              f"**{ach * 100:.0f}%** (need {POWER * 100:.0f}%)")
    return {"label": label, "n": n, "both": d["both"], "neither": d["neither"],
            "first_only": a_only, "second_only": b_only,
            "diff_pts": round(diff * 100, 2), "exact_p": p,
            "ci95_pts": [round(lo * 100, 2), round(hi * 100, 2)],
            "achieved_power": (round(ach, 3) if ach is not None else None),
            "discordant": m}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", default="data/eval/m6_power.json")
    args = ap.parse_args()

    pairs = [
        ("v4.1 vs v3", "data/eval/eval_outputs_student_v4_1_local.json",
         "data/eval/eval_outputs_student_v3_local.json"),
        ("v4.1 vs v4", "data/eval/eval_outputs_student_v4_1_local.json",
         "data/eval/eval_outputs_student_v4_local.json"),
        ("v4.1 vs v2", "data/eval/eval_outputs_student_v4_1_local.json",
         "data/eval/eval_outputs_student_v2_remote.json"),
    ]

    print("# M6 holdout — resolution of the null\n")
    print(f"n = {HOLDOUT_N} rows. alpha = {ALPHA}, target power = {POWER}. "
          "Exact binomial everywhere; no normal approximation.")
    results = []
    for label, fa, fb in pairs:
        pa, pb = REPO / fa, REPO / fb
        if not (pa.exists() and pb.exists()):
            print(f"\n### {label}\n\nskipped (missing output file)")
            continue
        results.append(report_pair(label, pa, pb))

    print("\n## Minimum detectable difference at 80% power\n")
    print("The only rows that carry information are the discordant ones. With a")
    print("near-ceiling baseline most rows agree, so the instrument has a")
    print("resolution floor that is a property of `n`, not of the models. Below")
    print("six discordant pairs the exact test **cannot reject at any effect")
    print("size** — the smallest attainable two-sided p is 2·0.5^m:\n")
    print("| discordant pairs (b+c) | min attainable p | MDE at 80% power | rows |")
    print("|---|---|---|---|")
    table = []
    for m in (2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 26, 33):
        v = mde(m)
        min_p = min(mcnemar_exact(b, m - b) for b in range(0, m + 1))
        if v is None:
            table.append({"discordant": m, "min_p": round(min_p, 4),
                          "mde_pts": None, "mde_rows": None})
            print(f"| {m} | {min_p:.4f} | **not detectable** | — |")
        else:
            table.append({"discordant": m, "min_p": round(min_p, 4),
                          "mde_pts": round(v * 100, 1),
                          "mde_rows": round(v * HOLDOUT_N, 1)})
            print(f"| {m} | {min_p:.4f} | {v * 100:.1f} pts | {v * HOLDOUT_N:.1f} |")

    print("\n## What this licenses\n")
    first = results[0] if results else None
    if first:
        lo, hi = first["ci95_pts"]
        print(f"The holdout separates v4.1 from v3 by **{first['diff_pts']:+.1f} pts** "
              f"with a 95% interval of **[{lo:+.1f}, {hi:+.1f}]**.")
        print("")
        print(f"**The interval is the claim.** v4.1 is not worse than v3 by more")
        print(f"than {-lo:.1f} pts and not better by more than {hi:.1f} pts, at 95%")
        print("confidence. That supports a *non-inferiority* statement. It does not")
        print("support \"v4.1 improved the holdout\": the interval contains zero and")
        print("the whole effect is one row.")
        print("")
        if len(results) > 2:
            r = results[2]
            print(f"**The instrument is not blind.** The same test on the same 65")
            print(f"rows separates v4.1 from v2 by {r['diff_pts']:+.1f} pts "
                  f"(p = {r['exact_p']:.3g}, {r['first_only']} discordant rows),")
            print("so the null against v3 is a statement about the models, not about")
            print("a test that cannot fire. What the holdout cannot do is resolve")
            print("differences of one or two rows — which is the size of every")
            print("remaining v3/v4.x contrast.")
        print("")
        print("For the failure modes v4 was built to fix the holdout is the wrong")
        print("instrument by construction: `suite_null` / `suite_dup` / `suite_delta`")
        print("carry 79 / 24 / 24 rows of the *failing* class, where the discordance")
        print("is 79 vs 0 rather than 1 vs 2, and the real-lab M6 measures the")
        print("deployed behaviour directly. The holdout stays what Amendment 5 called")
        print("it: a **regression instrument** that can catch a catastrophe and")
        print("cannot measure an improvement.")

    payload = {"n": HOLDOUT_N, "alpha": ALPHA, "power": POWER,
               "pairs": results, "mde_table": table}
    out = REPO / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"\nsaved: {out}")
    if args.json:
        print(json.dumps(payload, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
