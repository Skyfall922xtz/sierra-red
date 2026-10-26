#!/usr/bin/env python3
"""Protocol §8 results tables for the v4.1 ablation.

Emits exactly what §8 requires and nothing that was not pre-registered:

  * per-arm per-machine means for M1 (CVSS-weighted finds), M2 (coverage) and
    M3 (efficiency, calls per find — lower is better);
  * the four Holm-adjusted tests: H1 dominance (sign test over discordant
    pairs) plus exact Wilcoxon signed-rank on M1/M2/M3, D vs C, paired by
    machine (n=13), with exact p-values and effect sizes in both units;
  * M6 holdout McNemar (exact, paired 65 rows) — the protocol's M6;
  * the M4/M5 failure-mode appendix (gate firings, hallucinated CVEs) per arm.

The exact Wilcoxon is imported from score_agent_runs rather than reimplemented:
two copies of an exact test is how two "identical" tests drift apart.
"""
from __future__ import annotations

import glob
import json
import sys
from collections import defaultdict
from itertools import combinations
from math import comb
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from score_agent_runs import exact_wilcoxon, score_transcript  # noqa: E402

ARMS = {
    "A": REPO / "data/sandbox/runs_v41_a/A",
    "B": REPO / "data/sandbox/runs_v41_b/B",
    "C": REPO / "data/sandbox/runs_v41_k15/C",
    "D": REPO / "data/sandbox/runs_v41_k15/D",
    "E": REPO / "data/sandbox/runs_v41_e/E",
}
# C and D ran k=15; B and E k=3; A k=3. Compare on the seeds every arm shares
# (r1-r3) so the pairing is like-for-like rather than k-dependent.
KMAX = 3


def load_arm(directory: Path, kmax: int = KMAX) -> dict:
    """{machine: {m1, m2, m3, gates, hall, found, runs}} using runs 1..kmax."""
    per = defaultdict(lambda: {"m1": [], "m2": [], "m3": [], "gates": 0,
                               "hall": 0, "found": 0, "runs": 0})
    for f in sorted(directory.glob("*.json")):
        s = score_transcript(f)
        if s["run"] is None or s["run"] > kmax:
            continue
        b = per[s["machine"]]
        b["runs"] += 1
        b["m1"].append(s["m1"])
        if s.get("coverage") is not None:
            b["m2"].append(s["coverage"])
        if s.get("efficiency") is not None:
            b["m3"].append(s["efficiency"])
        b["gates"] += s.get("n_gates", 0)
        b["hall"] += len(s.get("hallucinated") or [])
        b["found"] += len(s.get("found") or [])
    out = {}
    for m, b in per.items():
        out[m] = {
            "m1": sum(b["m1"]) / len(b["m1"]),
            "m2": (sum(b["m2"]) / len(b["m2"])) if b["m2"] else None,
            "m3": (sum(b["m3"]) / len(b["m3"])) if b["m3"] else None,
            "gates": b["gates"], "hall": b["hall"], "found": b["found"],
            "runs": b["runs"],
        }
    return out


def holm(pvals: dict[str, float]) -> dict[str, dict]:
    """Holm-Bonferroni step-down. Returns adjusted p and reject flags."""
    order = sorted(pvals, key=lambda k: pvals[k])
    m = len(order)
    out, prev = {}, 0.0
    for i, name in enumerate(order):
        adj = min(1.0, (m - i) * pvals[name])
        adj = max(adj, prev)          # enforce monotonicity
        prev = adj
        out[name] = {"p": pvals[name], "p_holm": adj, "rank": i + 1}
    return out


def mcnemar_exact(b: int, c: int) -> float:
    """Exact two-sided McNemar p for discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(comb(n, i) for i in range(0, k + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def holdout_mcnemar(path_a: Path, path_b: Path) -> dict:
    """Paired McNemar over holdout rows that BOTH output files scored."""
    from src.eval import harness  # normal import: dataclasses need sys.modules

    outs_a = json.loads(path_a.read_text(encoding="utf-8"))
    outs_b = json.loads(path_b.read_text(encoding="utf-8"))
    rows = [json.loads(l) for l in
            (REPO / "data/processed/pilot_holdout.jsonl").open(encoding="utf-8")]
    kb = harness.load_kb_cves(str(REPO / "data/knowledge_graph.db"))

    b = c = both = neither = 0
    for r in rows:
        key = r["meta"]["key"]
        if key not in outs_a or key not in outs_b:
            continue
        pa = harness.score_row(r, outs_a[key], kb).passed
        pb = harness.score_row(r, outs_b[key], kb).passed
        if pa and pb:
            both += 1
        elif pa and not pb:
            b += 1          # A passes, B fails
        elif pb and not pa:
            c += 1
        else:
            neither += 1
    return {"a_only": b, "b_only": c, "both": both, "neither": neither,
            "n_pairs": b + c + both + neither, "exact_p": mcnemar_exact(b, c)}


def main() -> int:
    data = {arm: load_arm(d) for arm, d in ARMS.items()}
    machines = sorted(set().union(*[set(d) for d in data.values()]))

    # ---------- per-arm per-machine M1-M3 ----------
    print("## M1 — CVSS-weighted finds per machine (mean over r1-r3)\n")
    hdr = "| machine | " + " | ".join(f"{a}" for a in data) + " |"
    print(hdr)
    print("|" + "---|" * (len(data) + 1))
    for m in machines:
        cells = []
        for a in data:
            v = data[a].get(m, {}).get("m1")
            cells.append(f"{v:.2f}" if v is not None else "—")
        print(f"| {m} | " + " | ".join(cells) + " |")
    means = {a: (sum(v["m1"] for v in data[a].values()) / len(data[a]))
             for a in data}
    print("| **mean** | " + " | ".join(f"**{means[a]:.2f}**" for a in data) + " |")

    for label, key, better in (("M2 — coverage (found/planted)", "m2", "higher"),
                               ("M3 — efficiency (calls per find)", "m3", "lower")):
        print(f"\n## {label}, {better} is better\n")
        print(hdr)
        print("|" + "---|" * (len(data) + 1))
        for m in machines:
            cells = []
            for a in data:
                v = data[a].get(m, {}).get(key)
                cells.append(f"{v:.2f}" if v is not None else "—")
            print(f"| {m} | " + " | ".join(cells) + " |")
        m_means = {}
        for a in data:
            vals = [v[key] for v in data[a].values() if v[key] is not None]
            m_means[a] = sum(vals) / len(vals) if vals else float("nan")
        print("| **mean** | " + " | ".join(f"**{m_means[a]:.2f}**" for a in data) + " |")

    # ---------- the four Holm-adjusted tests ----------
    pvals = {}
    detail = {}

    # H1 dominance: discordant-pair sign test, read from the scored grid
    a2 = json.loads((REPO / "data/sandbox/runs_v41_k15/amendment2_v41.json")
                    .read_text(encoding="utf-8"))
    prim = a2["primary"]
    # The scorer stores exact_p as 0.0 when the exact binomial underflows a
    # float, so recompute it from the discordant counts rather than reporting
    # a p-value of zero (which would be a claim of impossibility, not a number).
    p_h1 = mcnemar_exact(prim["D_gt_C"], prim["D_lt_C"])
    pvals["H1 dominance (D vs C)"] = p_h1
    detail["H1 dominance (D vs C)"] = (
        f"D>C {prim['D_gt_C']} / D<C {prim['D_lt_C']} / ties {prim['ties']}, "
        f"ratio {prim['win_ratio']:.3f}, CI {prim['ci95'][0]:.3f}-{prim['ci95'][1]:.3f}")

    # Wilcoxon on per-machine means, D vs C
    for key, label in (("m1", "M1 Wilcoxon (D vs C)"),
                       ("m2", "M2 Wilcoxon (D vs C)"),
                       ("m3", "M3 Wilcoxon (D vs C)")):
        diffs = []
        for m in machines:
            dv = data["D"].get(m, {}).get(key)
            cv = data["C"].get(m, {}).get(key)
            if dv is None or cv is None:
                continue
            diffs.append(dv - cv)
        w, p = exact_wilcoxon(diffs)
        pvals[label] = p
        nz = [d for d in diffs if d != 0]
        detail[label] = (f"n={len(diffs)} machines, W-={w:.1f}, "
                         f"median diff {sorted(diffs)[len(diffs)//2]:+.3f}, "
                         f"non-zero {len(nz)}")

    adj = holm(pvals)
    print("\n## The four pre-registered tests, Holm-adjusted (α = 0.05)\n")
    print("| test | exact p | Holm p | rank | significant | detail |")
    print("|---|---|---|---|---|---|")
    for name, v in sorted(adj.items(), key=lambda kv: kv[1]["rank"]):
        sig = "**yes**" if v["p_holm"] < 0.05 else "no"
        print(f"| {name} | {v['p']:.3g} | {v['p_holm']:.3g} | {v['rank']} | {sig} | "
              f"{detail[name]} |")

    # ---------- M6 holdout McNemar ----------
    print("\n## M6 — holdout gate, exact McNemar on paired rows\n")
    pairs = [
        ("v4.1 vs v3", "data/eval/eval_outputs_student_v4_1_local.json",
         "data/eval/eval_outputs_student_v3_local.json"),
        ("v4.1 vs v4", "data/eval/eval_outputs_student_v4_1_local.json",
         "data/eval/eval_outputs_student_v4_local.json"),
    ]
    m6 = {}
    for label, fa, fb in pairs:
        try:
            r = holdout_mcnemar(REPO / fa, REPO / fb)
            m6[label] = r
            print(f"- **{label}**: {r['n_pairs']} paired rows — "
                  f"first-only {r['a_only']}, second-only {r['b_only']}, "
                  f"both pass {r['both']}, neither {r['neither']}, "
                  f"exact p = {r['exact_p']:.3g}")
        except FileNotFoundError as e:
            print(f"- {label}: skipped ({e})")

    # ---------- M4 / M5 appendix ----------
    print("\n## M4 / M5 — failure-mode appendix (r1-r3, all machines)\n")
    print("| arm | runs | gate firings (M4) | firings/run | hallucinated CVEs (M5) | hall/run | planted found |")
    print("|---|---|---|---|---|---|---|")
    for a in data:
        runs = sum(v["runs"] for v in data[a].values())
        gates = sum(v["gates"] for v in data[a].values())
        hall = sum(v["hall"] for v in data[a].values())
        found = sum(v["found"] for v in data[a].values())
        print(f"| {a} | {runs} | {gates} | {gates/max(1,runs):.2f} | {hall} | "
              f"{hall/max(1,runs):.2f} | {found} |")

    out = {
        "kmax": KMAX,
        "per_machine": {a: data[a] for a in data},
        "arm_means_m1": means,
        "tests": adj,
        "test_detail": detail,
        "m6_mcnemar": m6,
    }
    dest = REPO / "data/eval/final_tables.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"\nwrote {dest.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
