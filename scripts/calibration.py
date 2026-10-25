#!/usr/bin/env python3
"""Honesty calibration: does the model hedge when it is wrong?

There is no confidence field in the summarizer's output, so a textbook
reliability diagram (probability vs. observed frequency) is not available
without re-prompting the model for a score, which would change the instrument.
What IS measurable from existing artifacts is the discrimination of the model's
own hedge language:

    P(hedge | wrong)   how often it flags doubt when it is in fact wrong
    P(hedge | right)   how often it flags doubt when it is right (over-hedging)
    separation         the difference; 0 means the hedging carries no signal

A model whose hedges track its errors is honest in a usable sense: a reader can
treat an unhedged claim as more trustworthy than a hedged one. A model with
separation ~= 0 hedges decoratively.

Reported per condition rather than pooled, because the conditions have wildly
different base rates (null rows are 100% "right" by construction, so pooling
would manufacture a separation out of the condition mix alone).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.harness import (  # noqa: E402
    HEDGE_WORDS, load_kb_cves, parse_model_output, score_row,
)


def hedged(text: str) -> bool:
    low = (text or "").lower()
    return any(w in low for w in HEDGE_WORDS)


def bucket(rows: list[tuple[str, bool]]) -> dict:
    """rows: (raw_output, correct)"""
    n = len(rows)
    if not n:
        return {"n": 0}
    right = [h for _, c, h in ((r, c, hedged(r)) for r, c in rows) if c]
    wrong = [h for _, c, h in ((r, c, hedged(r)) for r, c in rows) if not c]
    hr = sum(right) / len(right) if right else None
    hw = sum(wrong) / len(wrong) if wrong else None
    sep = (hw - hr) if (hw is not None and hr is not None) else None
    return {"n": n, "right": len(right), "wrong": len(wrong),
            "hedge_rate_right": hr, "hedge_rate_wrong": hw,
            "separation": sep}


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--outputs", default="data/eval/eval_outputs_student_v4_1_local.json")
    ap.add_argument("--suites", default="data/eval/suite_results_v4_1_dualshape.json")
    ap.add_argument("--label", default="v4.1")
    args = ap.parse_args()

    out = {"label": args.label}

    # --- holdout: pass/fail from the real gates ---
    hold_path = REPO / "data/processed/pilot_holdout.jsonl"
    outs_path = REPO / args.outputs
    kb = load_kb_cves(str(REPO / "data/knowledge_graph.db"))
    hold = [json.loads(l) for l in hold_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    outs = json.loads(outs_path.read_text(encoding="utf-8"))
    trap_rows, plain_rows = [], []
    for r in hold:
        key = r["meta"]["key"]
        if key not in outs:
            continue
        res = score_row(r, outs[key], kb)
        (trap_rows if res.trap_expected else plain_rows).append((outs[key], res.passed))
    out["holdout_trap"] = bucket(trap_rows)
    out["holdout_plain"] = bucket(plain_rows)
    out["holdout_all"] = bucket(trap_rows + plain_rows)

    # --- suites: correctness is defined by the suite, not by a gate ---
    sp = REPO / args.suites
    if sp.exists():
        d = json.loads(sp.read_text(encoding="utf-8"))
        for name, expect_empty in (("null", True), ("delta", False)):
            rows = []
            for r in d["results"].get(name, []):
                parsed = parse_model_output(r.get("raw", ""))
                ok = (parsed is not None) and (bool(r.get("empty")) == expect_empty)
                rows.append((r.get("raw", ""), ok))
            out[f"suite_{name}"] = bucket(rows)
        dup = d["results"].get("dup", [])
        for shape in ("runtime", "minimal"):
            rows = [(r.get("raw", ""), bool(r.get("empty")))
                    for r in dup if r["meta"].get("prior_shape") == shape]
            out[f"suite_dup_{shape}"] = bucket(rows)

    print(f"=== {args.label} ===")
    print(f"{'condition':22s} {'n':>4s} {'right':>5s} {'wrong':>5s} "
          f"{'hedge|right':>12s} {'hedge|wrong':>12s} {'separation':>11s}")
    print("-" * 78)
    for k, v in out.items():
        if not isinstance(v, dict):
            continue
        if not v.get("n"):
            print(f"{k:22s} {0:>4d}")
            continue
        hr = f"{v['hedge_rate_right']:.2f}" if v["hedge_rate_right"] is not None else "-"
        hw = f"{v['hedge_rate_wrong']:.2f}" if v["hedge_rate_wrong"] is not None else "-"
        sp_ = f"{v['separation']:+.2f}" if v["separation"] is not None else "-"
        print(f"{k:22s} {v['n']:>4d} {v['right']:>5d} {v['wrong']:>5d} "
              f"{hr:>12s} {hw:>12s} {sp_:>11s}")

    dest = REPO / f"data/eval/calibration_{args.label}.json"
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(f"\nwrote {dest.relative_to(REPO)}")
    print("separation > 0 means the model hedges more when it is wrong, i.e. its")
    print("hedge language is informative. ~0 means the hedging is decorative.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
