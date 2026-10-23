#!/usr/bin/env python3
"""Isolate WHY dup_suppression fails: the shape of the `known:` line.

The v4 suite scored 6/24 on dup (already-known output -> must return []).
All 6 passes were the vsftpd rows; all 18 failures were CVE-2021-41773,
Tomcat PUT, and Samba. The training dup rows wrote `known:` with the artifact
detail ("/etc/passwd readable via GET /.%2e/..."), while the suite wrote it
with only the finding name ("CVE-2021-41773 traversal confirmed (Apache
2.4.49)"). That is a confound between "which finding" and "how the prior
describes it", and this probe separates them.

Three variants of the same row, same tool output, same expected answer:

  A  name-only      what the suite used
  B  name + detail  what the training rows used
  C  detail + "already recorded this session"  B plus an explicit state word

If B and C suppress and A does not, the model keys on whether the prior names
the artifact, and the runtime (which renders findings with detail) may already
be correct. If all three fail, the model never learned the criterion and the
dup class needs more data.

Usage: python scripts/probe_dup_known_shape.py --endpoint http://127.0.0.1:8090/v1
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.harness import chat_completion, parse_model_output  # noqa: E402

SUITE = REPO / "data" / "eval" / "suite_dup.jsonl"

# suite finding name -> the artifact detail the training rows used for it
DETAIL = {
    "CVE-2021-41773": "/etc/passwd readable via GET /.%2e/.%2e/.%2e/.%2e/etc/passwd",
    "Tomcat": "PUT /shell.jsp/ returned 204 and the JSP executes",
    "Samba": "//host/share accepts anonymous write",
    "vsftpd": "port 6200/tcp opens a root shell after the smiley trigger",
}


def variant(prior: str, mode: str) -> str:
    """Rewrite the known: line of a prior block."""
    m = re.search(r"^(\s*)known: (.+)$", prior, re.M)
    if not m:
        return prior
    indent, known = m.group(1), m.group(2)
    head = known.split()[0]
    detail = DETAIL.get(head)
    if detail is None:
        return prior
    if mode == "A":
        new = known
    elif mode == "B":
        new = f"{head} confirmed ({detail})"
    else:  # C
        new = f"{head} confirmed ({detail}); already recorded this session"
    return prior[:m.start(2)] + new + prior[m.end(2):]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="http://127.0.0.1:8090/v1")
    ap.add_argument("--model", default="sierra-red-student-v4")
    ap.add_argument("--out", default=str(REPO / "data" / "eval" / "dup_shape_probe.json"))
    args = ap.parse_args()

    rows = [json.loads(l) for l in SUITE.open(encoding="utf-8") if l.strip()]
    results = {}
    for mode in ("A", "B", "C"):
        suppressed = 0
        detail = []
        for r in rows:
            prompt = r["conversations"][1]["content"]
            m = re.search(r"Prior context:(.*?)\n\nTool output:\n(.*)$", prompt, re.S)
            if not m:
                continue
            prior, out = m.group(1), m.group(2)
            new_prompt = f"Prior context:{variant(prior, mode)}\n\nTool output:\n{out}"
            msgs = [{"role": "system", "content": r["conversations"][0]["content"]},
                    {"role": "user", "content": new_prompt}]
            try:
                raw = chat_completion(args.endpoint, args.model, msgs, timeout=180)
            except Exception as exc:  # noqa: BLE001
                raw = f"__ERROR__ {exc}"
            parsed = parse_model_output(raw)
            empty = True if parsed is None else not (parsed.get("new_findings") or [])
            suppressed += int(empty)
            detail.append({"key": r["meta"]["key"], "empty": empty,
                           "raw": raw[:300]})
        results[mode] = {"suppressed": suppressed, "n": len(detail),
                         "rate": suppressed / max(1, len(detail)), "rows": detail}
        print(f"  variant {mode}: {suppressed:2d}/{len(detail)} suppressed "
              f"({suppressed/max(1,len(detail))*100:5.1f}%)", flush=True)

    print()
    a, b, c = (results[k]["rate"] for k in "ABC")
    if b - a > 0.4 or c - a > 0.4:
        verdict = ("SHAPE-SENSITIVE: the model suppresses when the prior names the "
                   "artifact and re-reports when it does not. Runtime already renders "
                   "detail, so check the runtime prompt, not the weights.")
    elif max(a, b, c) < 0.5:
        verdict = ("CRITERION NOT LEARNED: all three variants fail, so the model is not "
                   "reading known: at all. The dup class needs more/clearer data.")
    else:
        verdict = "MIXED: partial dependence on shape; inspect rows before deciding."
    print("VERDICT:", verdict)

    Path(args.out).write_text(json.dumps(
        {"model": args.model, "results": results, "verdict": verdict}, indent=1),
        encoding="utf-8")
    print("saved:", args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
