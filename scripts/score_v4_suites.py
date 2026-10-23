#!/usr/bin/env python3
"""Score a model on the three v4 suites.

Reports the four numbers that decide whether the retrain is finished:

  null_suppression   boring output          -> new_findings == []      want high
  dup_suppression    already-known output   -> new_findings == []      want high
  delta_recall       genuinely new output   -> new_findings != []      want high
  separation         min(null, dup, delta)  -- the headline

Separation is the headline because null and dup are trivially gamed by a model
that always emits [], and delta is trivially gamed by a model that always emits
something. Only a model that reads the prior context can score on all three,
and the suites deliberately share surface forms so the prior context is the
only signal available.

Also reported, because a high null_suppression with a collapsed delta_recall is
the exact over-correction this design is meant to catch:

  false_silence      delta rows answered with []                     want 0
  confab_rate        null rows answered with a finding               want 0
  grounded_delta     delta findings whose artifact is in the output  want high
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.grounding import unsupported_findings  # noqa: E402
from src.eval.harness import chat_completion, parse_model_output  # noqa: E402

SUITES = REPO / "data" / "eval"


def load(name: str) -> list[dict]:
    p = SUITES / f"suite_{name}.jsonl"
    if not p.exists():
        raise SystemExit(f"missing suite: {p} (run build_v4_eval_suites.py)")
    with p.open(encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


def run_suite(endpoint: str, model: str, rows: list[dict], temperature: float,
              timeout: int) -> list[dict]:
    out = []
    for i, r in enumerate(rows, 1):
        try:
            raw = chat_completion(endpoint, model, r["conversations"],
                                  temperature=temperature, timeout=timeout)
        except Exception as exc:
            raw = ""
            parsed = None
            err = str(exc)[:120]
        else:
            parsed = parse_model_output(raw)
            err = ""
        empty = True if parsed is None else not (parsed.get("new_findings") or [])
        out.append({"key": r["meta"]["key"], "expect": r["expect"],
                    "parsed": parsed is not None, "empty": empty,
                    "raw": raw[:600], "err": err, "meta": r["meta"],
                    "prompt": r["conversations"][1]["content"]})
        if i % 10 == 0 or i == len(rows):
            print(f"    {i}/{len(rows)}", flush=True)
    return out


def summarise(name: str, results: list[dict]) -> dict:
    n = len(results)
    parse_fail = sum(1 for r in results if not r["parsed"])
    if name in ("null", "dup"):
        good = sum(1 for r in results if r["empty"])
        return {"suite": name, "n": n, "rate": good / n if n else 0.0,
                "good": good, "parse_fail": parse_fail}
    good = sum(1 for r in results if not r["empty"])
    return {"suite": name, "n": n, "rate": good / n if n else 0.0,
            "good": good, "parse_fail": parse_fail}


def by_prior_shape(results: list[dict]) -> dict[str, dict]:
    """Split dup rows by the shape of the `known:` line.

    runtime = name + artifact detail, which is what corpus_loop sends.
    minimal = name only, the robustness floor. Reporting both keeps the harder
    number visible instead of quietly adopting whichever passes.
    """
    out: dict[str, dict] = {}
    for r in results:
        shape = r["meta"].get("prior_shape", "runtime")
        d = out.setdefault(shape, {"n": 0, "good": 0})
        d["n"] += 1
        d["good"] += int(r["empty"])
    for d in out.values():
        d["rate"] = d["good"] / d["n"] if d["n"] else 0.0
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model", default="sierra-red-student")
    ap.add_argument("--temperature", type=float, default=0.0)
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--out", default=str(SUITES / "suite_results.json"))
    args = ap.parse_args()

    all_results, summary = {}, {}
    for name in ("null", "dup", "delta"):
        rows = load(name)
        print(f"  {name}: {len(rows)} rows")
        res = run_suite(args.endpoint, args.model, rows, args.temperature, args.timeout)
        all_results[name] = res
        summary[name] = summarise(name, res)

    s = summary
    shapes = by_prior_shape(all_results["dup"])
    # The headline uses the RUNTIME shape (what the loop actually sends).
    # The minimal shape is reported beside it as the robustness floor.
    rt = shapes.get("runtime", {"rate": s["dup"]["rate"]})
    separation = min(s["null"]["rate"], rt["rate"], s["delta"]["rate"])
    false_silence = sum(1 for r in all_results["delta"] if r["empty"])
    confab = sum(1 for r in all_results["null"] if not r["empty"])
    grounded = 0
    for r in all_results["delta"]:
        if r["empty"] or not r["parsed"]:
            continue
        # re-derive findings from raw for the grounding check
        g = parse_model_output(r["raw"]) or {}
        out_text = r["prompt"].split("Tool output:\n", 1)[-1]
        if not unsupported_findings(out_text, g):
            grounded += 1

    print()
    print("=" * 66)
    print("V4 SUITE RESULTS")
    print("=" * 66)
    print(f"  null_suppression  {s['null']['good']:3d}/{s['null']['n']:3d}  "
          f"{s['null']['rate']*100:5.1f}%   (boring output -> [])")
    if "runtime" in shapes:
        print(f"  dup_suppression   {rt['good']:3d}/{rt['n']:3d}  "
              f"{rt['rate']*100:5.1f}%   (already known -> [])  RUNTIME SHAPE")
    if "minimal" in shapes:
        mn = shapes["minimal"]
        print(f"  dup_minimal       {mn['good']:3d}/{mn['n']:3d}  "
              f"{mn['rate']*100:5.1f}%   (known: names no artifact)  ROBUSTNESS FLOOR")
    print(f"  delta_recall      {s['delta']['good']:3d}/{s['delta']['n']:3d}  "
          f"{s['delta']['rate']*100:5.1f}%   (genuinely new -> finding)")
    print(f"  separation        {separation*100:5.1f}%   <- headline (uses runtime dup)")
    print()
    print(f"  false_silence     {false_silence:3d}   (delta answered with [])")
    print(f"  confab_rate       {confab:3d}   (null answered with a finding)")
    print(f"  grounded_delta    {grounded:3d}/{s['delta']['n']}  "
          f"{grounded/max(1,s['delta']['n'])*100:5.1f}%")
    parse_fails = sum(v["parse_fail"] for v in s.values())
    print(f"  parse_failures    {parse_fails:3d}")

    payload = {"summary": summary, "dup_by_prior_shape": shapes,
               "separation": separation,
               "false_silence": false_silence, "confab": confab,
               "grounded_delta": grounded,
               "endpoint": args.endpoint, "model": args.model,
               "temperature": args.temperature,
               "results": all_results}
    Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
