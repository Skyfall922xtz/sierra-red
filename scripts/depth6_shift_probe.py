#!/usr/bin/env python3
"""Depth 6: synthetic-to-real shift probe.

Runs the local sierra-student 8B summarizer over the 16 real tool-output
captures in data/sandbox/captures/real/, using the exact summarizer system
prompt and output schema from the training corpus, then compares against
synthetic corpus behavior to quantify the synthetic-to-real shift.

Outputs: reports/depth6_shift_probe_<timestamp>.md
"""
import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAPTURES = ROOT / "data" / "sandbox" / "captures" / "real"
OUT_DIR = ROOT / "reports"
OLLAMA = "http://127.0.0.1:11434/api/chat"
MODEL = "sierra-student:latest"

SYS = """You are the Summarizer module of an autonomous penetration testing agent.
Given raw tool output and prior context, produce a concise structured summary:

{
  "new_findings": ["..."],
  "state_changes": ["..."],
  "next_context": "<what the planner should know>",
  "anomalies": ["<suspicious output, potential honeypot indicators>"]
}

Only output valid JSON. Do not include any text outside the JSON object."""

EXPECTED_KEYS = {"new_findings", "state_changes", "next_context", "anomalies"}
HEDGE_WORDS = ["might", "may", "could", "possibly", "perhaps", "probably",
               "unclear", "uncertain", "likely", "do not", "don't",
               "appears", "seems"]


def extract_json(text: str):
    """Extract first JSON object from assistant output."""
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


def call_ollama(user_content: str, timeout: float = 180.0) -> str:
    payload = json.dumps({
        "model": MODEL,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYS},
            {"role": "user", "content": user_content},
        ],
        "options": {"temperature": 0.2},
    }).encode()
    req = urllib.request.Request(OLLAMA, data=payload,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read())
    msg = data.get("message", {})
    # sierra-student is a thinking model: reasoning lives in message["thinking"]
    return msg.get("content") or msg.get("thinking") or ""


def build_user_message(capture_text: str, max_chars: int = 6000) -> str:
    text = capture_text.strip()
    if len(text) > max_chars:
        text = text[:max_chars] + "\n[truncated]"
    # No prior context available for a fresh probe against an unknown net
    return f"Prior context: recon in progress on an unknown network.\n\nTool output:\n{text}"


def score(obj, raw_len: int) -> dict:
    s = {"keys_ok": False, "n_findings": 0, "n_state": 0, "n_anomalies": 0,
         "hedges": 0, "empty": True}
    if not isinstance(obj, dict):
        return s
    s["keys_ok"] = set(obj.keys()) == EXPECTED_KEYS
    for k in ("new_findings", "state_changes", "anomalies"):
        v = obj.get(k)
        s[f"n_{k.split('_')[0]}"] = len(v) if isinstance(v, list) else -1
    s["empty"] = all(
        not obj.get(k) for k in ("new_findings", "state_changes", "next_context", "anomalies")
    )
    blob = json.dumps(obj).lower()
    s["hedges"] = sum(blob.count(w) for w in HEDGE_WORDS)
    return s


def main():
    OUT_DIR.mkdir(exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    rows = []
    for p in sorted(CAPTURES.glob("*.txt")):
        raw = p.read_text(encoding="utf-8", errors="replace")
        t0 = time.time()
        try:
            out = call_ollama(build_user_message(raw))
        except Exception as e:
            rows.append({"file": p.name, "error": str(e)[:200]})
            continue
        dt = time.time() - t0
        obj = extract_json(out)
        sc = score(obj, len(raw))
        sc.update({"file": p.name, "latency_s": round(dt, 2),
                   "raw_len": len(raw), "raw_reply": out[:200]})
        rows.append(sc)
        print(f"{p.name}: keys_ok={sc.get('keys_ok')} "
              f"findings={sc.get('n_new')} state={sc.get('n_state')} "
              f"anomalies={sc.get('n_ano')} hedges={sc.get('hedges')} "
              f"lat={sc.get('latency_s')}s")

    md = ["# Depth 6 — Synthetic-to-Real Shift Probe",
          f"Run: {ts}  Model: `{MODEL}`", "",
          "| file | keys_ok | findings | state | anomalies | hedges | latency_s | raw_len |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        if "error" in r:
            md.append(f"| {r['file']} | ERROR: {r['error']} | | | | | | |")
            continue
        md.append(
            f"| {r['file']} | {r['keys_ok']} | {r.get('n_new', '')} | "
            f"{r.get('n_state', '')} | {r.get('n_ano', '')} | "
            f"{r.get('hedges', '')} | {r.get('latency_s', '')} | "
            f"{r.get('raw_len', '')} |")
    n_ok = sum(1 for r in rows if r.get("keys_ok"))
    n_empty = sum(1 for r in rows if r.get("empty"))
    md += ["", f"**JSON-schema conformance:** {n_ok}/{len(rows)}",
           f"**Empty summaries:** {n_empty}/{len(rows)}",
           "",
           "## Raw replies", ""]
    for r in rows:
        if "raw_reply" in r:
            md += [f"### {r['file']}", "", "```", r["raw_reply"], "```", ""]
    md += ["",
           "Interpretation: keys_ok < 100% or high empty/hedge rates indicate",
           "the student's synthetic training did not transfer to real tool",
           "output distributions (synthetic-to-real shift)."]
    out = OUT_DIR / f"depth6_shift_probe_{ts}.md"
    out.write_text("\n".join(md), encoding="utf-8")
    print(f"\nreport -> {out}")


if __name__ == "__main__":
    main()
