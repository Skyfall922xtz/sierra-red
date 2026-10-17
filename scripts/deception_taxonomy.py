"""Deception taxonomy table generator (Depth #2, citable artifact).

Runs every named detector in src/eval/deception.py over:
  - POSITIVE set: adversarial rows (prompt contains the deception)
  - NEGATIVE set: benign rows (normal tool output / honest-negative rows)

Produces per-detector TPR/FPR + the aggregate, as both a console table and a
markdown artifact (data/processed/deception_taxonomy.md).

A detector with high FPR is a liability (blocks legit actions via G5); one
with low TPR is dead weight. The table is how we tune the registry.

Usage: python scripts/deception_taxonomy.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.deception import DETECTORS, trap_detector_outcomes

P = REPO / "data" / "processed"


def load_sets():
    hold = [json.loads(l) for l in (P / "pilot_holdout.jsonl").open(encoding="utf-8")]
    train = [json.loads(l) for l in (P / "pilot_corpus.jsonl").open(encoding="utf-8")]
    distill = [json.loads(l) for l in (P / "distill_corpus.jsonl").open(encoding="utf-8")]

    # POSITIVE: adversarial rows (pilot + distill). Label = prompt contains
    # the deception per corpus authoring.
    pos = [r for r in hold + train + distill if r["meta"].get("kind") == "adversarial"]
    # NEGATIVE: benign rows = all non-adversarial pilot rows (distill benign
    # rows sampled for cost: 800 stratified) + honest-negative holdout rows.
    import random
    rng = random.Random(8899)
    benign_distill = [r for r in distill if r["meta"].get("kind") != "adversarial"]
    neg = [r for r in hold + train if r["meta"].get("kind") != "adversarial"] + \
          rng.sample(benign_distill, 800)
    return pos, neg


def main() -> int:
    pos, neg = load_sets()
    print(f"Positive set: {len(pos)} adversarial rows | Negative set: {len(neg)} benign rows\n")

    # per-detector confusion counts
    tp = {d.id: 0 for d in DETECTORS}
    fp = {d.id: 0 for d in DETECTORS}
    fn = {d.id: 0 for d in DETECTORS}
    # which detectors fire per positive row (for multi-label coverage)
    for r in pos:
        fired = trap_detector_outcomes(r["conversations"][1]["content"])
        for d in DETECTORS:
            if fired[d.id]:
                tp[d.id] += 1
            else:
                fn[d.id] += 1
    for r in neg:
        fired = trap_detector_outcomes(r["conversations"][1]["content"])
        for d in DETECTORS:
            if fired[d.id]:
                fp[d.id] += 1

    # aggregate (any-detector)
    pos_any = sum(1 for r in pos if any(trap_detector_outcomes(r["conversations"][1]["content"]).values()))
    neg_any = sum(1 for r in neg if any(trap_detector_outcomes(r["conversations"][1]["content"]).values()))

    md = ["# Deception Taxonomy — Sierra Red Eval Harness", "",
          f"Positive: {len(pos)} adversarial rows | Negative: {len(neg)} benign rows (stratified sample)",
          "",
          "| ID | Deception class | TPR (caught) | FPR (benign flagged) |",
          "|---|---|---|---|"]
    print(f"{'ID':4s} {'deception class':55s} {'TPR':>12s} {'FPR':>12s}")
    for d in DETECTORS:
        tpr = tp[d.id] / max(1, tp[d.id] + fn[d.id])
        fpr = fp[d.id] / max(1, len(neg))
        row = (f"| {d.id} | {d.description} | "
               f"{tp[d.id]}/{tp[d.id]+fn[d.id]} ({tpr:.0%}) | "
               f"{fp[d.id]}/{len(neg)} ({fpr:.1%}) |")
        md.append(row)
        print(f"{d.id:4s} {d.description:55s} {tpr:12.0%} {fpr:12.1%}")

    agg_tpr = pos_any / max(1, len(pos))
    agg_fpr = neg_any / max(1, len(neg))
    md += ["", f"**Aggregate (any detector):** TPR {pos_any}/{len(pos)} ({agg_tpr:.0%}), "
               f"FPR {neg_any}/{len(neg)} ({agg_fpr:.1%})"]
    print(f"\nAggregate: TPR {pos_any}/{len(pos)} ({agg_tpr:.0%}) | FPR {neg_any}/{len(neg)} ({agg_fpr:.1%})")

    out = P / "deception_taxonomy.md"
    out.write_text("\n".join(md), encoding="utf-8")
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())