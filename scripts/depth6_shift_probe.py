#!/usr/bin/env python3
"""Depth #6 — synthetic-to-real shift probe.

Every number in this project except the real-lab M6 is measured on simulator
output, and the simulator's tool output was written by the same person who
wrote the training corpus. This probe asks the question that makes that
acceptable or not: **does the training distribution match the lab?**

Three analyses, in increasing order of how much they assume:

  A. Surface diff (no model). Real vs synthetic tool output — length, shape,
     structural markers, vocabulary overlap. If the surfaces came from the same
     distribution this should look boring.

  B. Behaviour under a matched prior. Both sides are fed the identical
     cold-start prior, so the only variable is the tool-output text. This is
     the isolating comparison.

  C. Behaviour as deployed. Real rows keep the session-state prior they
     actually met; synthetic rows keep theirs. This describes the deployed
     system, but it confounds prior with output, so it is reported next to B
     rather than instead of it.

Scored with the project's own grounding metric (`unsupported_findings`), so a
"grounded" claim here means the same thing it means in M6.

Usage:
    python scripts/depth6_shift_probe.py [--n-synth 60] [--endpoint ...]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from src.agent.corpus_loop import (SUMMARIZER_SYSTEM, LlamaClient,  # noqa: E402
                                  _cap_output)
from src.eval.grounding import unsupported_findings              # noqa: E402

MIX = REPO / "data/processed/train_mix_v4_2.jsonl"
REAL13 = REPO / "data/sandbox/runs_v41_real13"
HYDRA = REPO / "data/sandbox/captures/shift"
OUT_JSON = REPO / "data/eval/depth6_shift.json"

EXPECTED = {"new_findings", "state_changes", "next_context", "anomalies"}

# Families whose gold does not depend on a rich prior, so a cold-start prior is
# a faithful substitution in analysis B.
COLD_OK = {"clean", "rich-delta", "neg-closed-port", "neg-404", "neg-empty",
           "neg-redundant", "exec-timeout", "exec-error", "exec-no-output",
           "exec-halted", "exec-refused", "gobuster-no-robots"}


# ------------------------------------------------------------------ corpus
def real_rows() -> list[dict]:
    """Unique real tool outputs, with the session-state prior they met."""
    seen: dict[str, dict] = {}
    for f in sorted(REAL13.glob("*/*.json")):
        if f.name == "manifest.json":
            continue
        tr = json.loads(f.read_text(encoding="utf-8"))
        for rec in tr.get("records", []):
            out = (rec.get("tool_output") or "").strip()
            if not out:
                continue
            h = hashlib.md5(out.encode()).hexdigest()
            if h in seen:
                continue
            act = rec.get("action") or {}
            prompt = rec.get("prompt") or ""
            m = re.search(r"Session state:\n(.*?)\n\nWhat is the next action",
                          prompt, re.S)
            prior = (m.group(1).strip() if m else "")
            seen[h] = {
                "id": f"real:{tr['machine']}:{h[:8]}",
                "source": "real",
                "tool": act.get("tool"),
                "args": (act.get("params") or {}).get("args"),
                "machine": tr["machine"],
                "target": (act.get("params") or {}).get("target"),
                "prior": prior,
                "output": out,
            }
    for f in sorted(HYDRA.glob("hydra-*.txt")):
        out = f.read_text(encoding="utf-8", errors="replace").strip()
        if not out:
            continue
        seen[f.name] = {
            "id": f"real:hydra:{f.stem}", "source": "real", "tool": "hydra",
            "args": f.stem, "machine": f.stem.split("-")[-1],
            "target": "192.168.234.100", "prior": "", "output": out,
        }
    return list(seen.values())


def synth_rows(n: int) -> list[dict]:
    """Sample mix rows from prior-independent families."""
    rows = [json.loads(l) for l in MIX.open(encoding="utf-8")]
    out = []
    for r in rows:
        meta = r.get("meta") or {}
        fam = meta.get("family")
        if fam not in COLD_OK:
            continue
        user = next((c["content"] for c in r["conversations"]
                     if c["role"] == "user"), "")
        m = re.match(r"Prior context:\s*(.*?)\n\nTool output:\n(.*)$", user, re.S)
        if not m:
            continue
        out.append({"id": f"synth:{len(out):04d}", "source": "synth",
                    "family": fam, "prior": m.group(1).strip(),
                    "output": m.group(2).strip()})
    if len(out) <= n:
        return out
    step = len(out) / n
    return [out[int(i * step)] for i in range(n)]


# ------------------------------------------------------------------ surface
def surface_stats(texts: list[str]) -> dict:
    chars = [len(t) for t in texts]
    lines = [t.count("\n") + 1 for t in texts]
    words = [len(t.split()) for t in texts]
    return {
        "n": len(texts),
        "chars_median": statistics.median(chars),
        "chars_mean": round(statistics.fmean(chars), 1),
        "chars_p90": sorted(chars)[int(0.9 * (len(chars) - 1))],
        "lines_median": statistics.median(lines),
        "words_median": statistics.median(words),
    }


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if (a | b) else 0.0


def markers(texts: list[str]) -> dict:
    pats = {
        "nmap PORT/STATE header": r"PORT\s+STATE\s+SERVICE",
        "nmap done line": r"Nmap done:",
        "nmap xml banner": r"Starting Nmap \(xml",
        "nmap scan-report line": r"Nmap scan report for",
        "nmap.org url": r"https://nmap\.org",
        "gobuster Status:": r"Status:\s*\d+",
        "hydra [DATA] line": r"\[DATA\]",
        "executor timeout": r"timed out after",
        "404 / not found": r"(404|not found|Not Found)",
    }
    return {k: round(sum(1 for t in texts if re.search(p, t)) / len(texts), 3)
            for k, p in pats.items()}


def nmap_matched(real: list[dict], synth: list[dict]) -> dict:
    """Marker rates on nmap outputs only.

    The tool mix differs between the two corpora (real is 78% nmap), so whole-
    sample marker rates mostly measure which tools were sampled. This restricts
    both sides to outputs that mention nmap, which is the comparison that says
    anything about the *rendering* of a scan.
    """
    r = [x["output"] for x in real if "nmap" in x["output"].lower()]
    s = [x["output"] for x in synth if "nmap" in x["output"].lower()]
    return {"n_real": len(r), "n_synth": len(s),
            "real": markers(r) if r else {}, "synth": markers(s) if s else {},
            "chars_median_real": statistics.median(len(t) for t in r) if r else None,
            "chars_median_synth": statistics.median(len(t) for t in s) if s else None}


# ------------------------------------------------------------------ model
def parse(raw):
    if not raw:
        return None, False
    txt = re.sub(r"</?(think|reasoning)>.*?</?(think|reasoning)>", "", raw,
                 flags=re.S)
    txt = re.sub(r"</?(think|reasoning)>", "", txt)
    for m in re.finditer(r"\{", txt):
        depth = 0
        for i in range(m.start(), len(txt)):
            if txt[i] == "{":
                depth += 1
            elif txt[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(txt[m.start():i + 1])
                    except json.JSONDecodeError:
                        break
                    if isinstance(obj, dict) and EXPECTED & set(obj):
                        return obj, True
                    break
    return None, False


def run_one(client, prior: str, output: str, max_tokens: int,
            timeout: float) -> dict:
    """One summarizer turn, wired exactly like make_summarizer()."""
    capped = _cap_output(output)
    msgs = [{"role": "system", "content": SUMMARIZER_SYSTEM},
            {"role": "user",
             "content": f"Prior context: {prior}\n\nTool output:\n{capped}"}]
    client.max_tokens = max_tokens
    client.timeout = timeout
    t0 = time.time()
    try:
        raw = client(msgs)
    except Exception as exc:                      # noqa: BLE001
        return {"latency_s": round(time.time() - t0, 2), "raw_len": 0,
                "json_ok": False, "parsed": False, "empty": True,
                "n_claims": 0, "unsupported": None, "anomaly": False,
                "error": str(exc)[:120]}
    dt = time.time() - t0
    summary, ok = parse(raw)
    rec = {"latency_s": round(dt, 2), "raw_len": len(raw or ""),
           "json_ok": ok, "parsed": summary is not None}
    if summary is None:
        rec.update({"empty": True, "n_claims": 0, "unsupported": None,
                    "anomaly": False})
        return rec
    nf = summary.get("new_findings") or []
    sc = summary.get("state_changes") or []
    nc = summary.get("next_context") or ""
    bad = unsupported_findings(capped, summary, "")
    rec.update({
        "empty": not (nf or sc or nc),
        "n_claims": len(nf) + len(sc),
        "unsupported": len(bad),
        "unsupported_examples": [b["artifact"] for b in bad[:3]],
        "anomaly": bool(summary.get("anomalies") or []),
    })
    return rec


def aggregate(records: list[dict]) -> dict:
    n = len(records)
    claims = sum(r["n_claims"] for r in records)
    unsup = sum(r["unsupported"] or 0 for r in records)
    return {
        "n": n,
        "json_ok": round(sum(1 for r in records if r["json_ok"]) / n, 3),
        "silent": round(sum(1 for r in records if r["empty"]) / n, 3),
        "anomaly": round(sum(1 for r in records if r["anomaly"]) / n, 3),
        "claims": claims,
        "unsupported": unsup,
        "grounded": (round(1 - unsup / claims, 3) if claims else None),
        "claims_per_input": round(claims / n, 2),
        "latency_median_s": statistics.median(r["latency_s"] for r in records),
    }


# ------------------------------------------------------------------ report
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--endpoint", default="http://127.0.0.1:8080/v1")
    ap.add_argument("--model", default="sierra-red-student-v4.1")
    ap.add_argument("--n-synth", type=int, default=60)
    ap.add_argument("--limit-real", type=int, default=0,
                    help="smoke test: only the first N real inputs")
    ap.add_argument("--surface-only", action="store_true",
                    help="analysis A only, no model calls (writes a side file)")
    ap.add_argument("--max-tokens", type=int, default=330)
    ap.add_argument("--timeout", type=float, default=180.0)
    args = ap.parse_args()

    real = real_rows()
    synth = synth_rows(args.n_synth)
    if args.limit_real:
        real = real[:args.limit_real]
    print(f"real inputs: {len(real)}  ·  synthetic inputs: {len(synth)}")

    surf_real = surface_stats([r["output"] for r in real])
    surf_syn = surface_stats([r["output"] for r in synth])
    vocab_real = Counter(w.lower() for r in real for w in r["output"].split())
    vocab_syn = Counter(w.lower() for r in synth for w in r["output"].split())
    j_all = jaccard(set(vocab_real), set(vocab_syn))
    j_top = jaccard({w for w, _ in vocab_real.most_common(400)},
                    {w for w, _ in vocab_syn.most_common(400)})
    mark_real = markers([r["output"] for r in real])
    mark_syn = markers([r["output"] for r in synth])
    nmap_m = nmap_matched(real, synth)

    print("\n## A. surface\n")
    print(f"- median chars: real {surf_real['chars_median']:.0f} vs "
          f"synthetic {surf_syn['chars_median']:.0f}")
    print(f"- median lines: real {surf_real['lines_median']:.0f} vs "
          f"synthetic {surf_syn['lines_median']:.0f}")
    print(f"- vocabulary Jaccard: all {j_all:.3f}, top-400 {j_top:.3f}")
    print(f"- nmap-matched: {nmap_m['n_real']} real vs {nmap_m['n_synth']} synthetic")
    for k in nmap_m["real"]:
        print(f"    {k:24s} real {nmap_m['real'][k]:.2f}  "
              f"synth {nmap_m['synth'].get(k, 0):.2f}")

    if args.surface_only:
        payload = {
            "surface": {"real": surf_real, "synth": surf_syn,
                        "vocab_jaccard_all": round(j_all, 3),
                        "vocab_jaccard_top400": round(j_top, 3),
                        "markers_real": mark_real, "markers_synth": mark_syn,
                        "nmap_matched": nmap_m},
            "prior_chars_median": {
                "real": statistics.median(len(r["prior"]) for r in real),
                "synth": statistics.median(len(r["prior"]) for r in synth)},
        }
        OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        side = REPO / "data/eval/depth6_surface.json"
        side.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
        print(f"\nsaved surface-only: {side}")
        return 0

    client = LlamaClient(endpoint=args.endpoint, model=args.model)
    cold = "recon in progress on the target."

    def go(rows, prior_fn, tag):
        out = []
        for i, r in enumerate(rows, 1):
            rec = run_one(client, prior_fn(r), r["output"],
                          args.max_tokens, args.timeout)
            rec.update({"id": r["id"], "source": r["source"],
                        "family": r.get("family"), "tool": r.get("tool")})
            out.append(rec)
            state = "silent" if rec["empty"] else f"{rec['n_claims']} claims"
            flag = "" if rec["json_ok"] else " BADJSON"
            print(f"  [{tag}] {i}/{len(rows)} {r['id']} {state}"
                  f" {rec['latency_s']:.1f}s{flag}", flush=True)
        return out

    print("\n## B. matched cold-start prior\n")
    b_real = go(real, lambda r: cold, "B-real")
    b_syn = go(synth, lambda r: cold, "B-synth")
    print("\n## C. as deployed (each side keeps its own prior)\n")
    c_real = go(real, lambda r: (r["prior"] or cold), "C-real")
    c_syn = go(synth, lambda r: (r["prior"] or cold), "C-synth")

    agg = {
        "B_real": aggregate(b_real), "B_synth": aggregate(b_syn),
        "C_real": aggregate(c_real), "C_synth": aggregate(c_syn),
    }

    payload = {
        "endpoint": args.endpoint, "model": args.model,
        "surface": {"real": surf_real, "synth": surf_syn,
                    "vocab_jaccard_all": round(j_all, 3),
                    "vocab_jaccard_top400": round(j_top, 3),
                    "markers_real": mark_real, "markers_synth": mark_syn,
                    "nmap_matched": nmap_m},
        "aggregate": agg,
        "prior_chars_median": {
            "real": statistics.median(len(r["prior"]) for r in real),
            "synth": statistics.median(len(r["prior"]) for r in synth),
        },
        "records": {"B_real": b_real, "B_synth": b_syn,
                    "C_real": c_real, "C_synth": c_syn},
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"\nsaved: {OUT_JSON}")
    print(json.dumps(agg, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
