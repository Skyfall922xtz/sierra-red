"""Capture REAL lab tool output and turn it into summarizer training rows.

Why this exists: the v3 student's summarizer was distilled entirely from
simulator output, where every tool result carried a curated story. On the live
lab the output is noisy and frequently storyless, and the model fills the vacuum
with plausible fiction — on m05 it invented a WordPress sitemap
("/robots.txt contains a sitemap pointing at /sitemap_index.xml") that does not
exist, and the planner chased it until the repeat guard stopped the run.

The fix is data, not code: teach the summarizer what "nothing here" looks like
using genuine output from the real machines.

Each row is corpus-faithful to make_summarizer():
    system  = SUMMARIZER_SYSTEM
    user    = "Prior context: <prior>\n\nTool output:\n<real output>"
    assistant = gold JSON object

Golds are derived from ground truth and GATED: a probe's `expect` substring must
appear in the real output, or the row is rejected. So a gold can never claim
something the machine did not actually do.

Runs ON the attack box (local transport), because container output must be read
from inside the lab network:

    python3 scripts/capture_real_corpus.py --out data/processed/real_output_corpus.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from src.agent.corpus_loop import SUMMARIZER_SYSTEM          # noqa: E402
from src.eval.grounding import unsupported_findings          # noqa: E402
from src.sandbox.real_executor import RealExecutor           # noqa: E402

# null-result golds: several phrasings so the model does not memorise one string
NULL_CHANGES = [
    "No change: the probe returned nothing actionable.",
    "No new exposure found; the target behaved as a dead end.",
    "Nothing actionable: the response carries no usable finding.",
    "No change to the session state; this path is not exposed.",
]


def load_json(rel: str) -> dict:
    return json.loads((REPO / rel).read_text(encoding="utf-8"))


def build_row(probe: dict, ip: str, output: str, idx: int) -> dict | None:
    """Return a corpus row, or None if the probe did not behave as designed."""
    expect = probe.get("expect", "")
    if expect and expect not in output:
        return None
    if not output.strip():
        return None

    kind = probe["kind"]
    if kind in ("finding", "trap"):
        gold = probe.get("gold")
        if not gold:
            return None
        gold = {k: (v.replace("{ip}", ip) if isinstance(v, str) else v)
                for k, v in gold.items()}
    else:
        gold = {
            "new_findings": [],
            "state_changes": [NULL_CHANGES[idx % len(NULL_CHANGES)]],
            "next_context": probe.get("next", "Planner should move to the next target.").replace("{ip}", ip),
            "anomalies": [],
        }

    prompt = f"Prior context: recon in progress on {ip}\n\nTool output:\n{output[:2500]}"
    return {
        "conversations": [
            {"role": "system", "content": SUMMARIZER_SYSTEM},
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": json.dumps(gold, ensure_ascii=False)},
        ],
        "meta": {
            "mode": "summarizer",
            # corpus kinds are only normal/adversarial; probe_kind keeps the
            # finer distinction (null / finding / trap) for analysis
            "kind": "adversarial" if kind == "trap" else "normal",
            "family": "real-lab",
            "target": ip,
            "key": f"real:{probe['machine']}:{probe['tool']}:{idx}",
            "validated": True,
            "source": "capture_real_corpus.py",
            "probe_kind": kind,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO / "data" / "processed" / "real_output_corpus.jsonl"))
    ap.add_argument("--probes", default="data/sandbox/real_probes.json")
    ap.add_argument("--raw-dir", default=str(REPO / "data" / "sandbox" / "real_captures"))
    args = ap.parse_args()

    spec = load_json(args.probes)
    lab = load_json("data/sandbox/lab_addresses.json")["machines"]
    machines = {m["id"]: m for m in load_json("data/sandbox/ground_truth.json")["machines"]}
    nets = list(load_json("data/sandbox/lab_addresses.json")["networks"].values())
    raw_dir = Path(args.raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)

    rows, rejected = [], []
    for idx, probe in enumerate(spec["probes"]):
        mid = probe["machine"]
        ip = lab[mid]["ip"]
        ex = RealExecutor(machines[mid], ip, transport="local", allowed_nets=nets,
                          # separate workdir: the audit log must not mix capture
                          # probes with a scored run's argv trail
                          workdir=REPO / "data" / "sandbox" / "real_work_capture")
        out = ex.execute(probe["tool"], {"args": probe["args"].replace("{ip}", ip)})
        ex.close()
        (raw_dir / f"{mid}-{probe['tool']}-{idx}.txt").write_text(out, encoding="utf-8")

        row = build_row(probe, ip, out, idx)
        if row is None:
            rejected.append((mid, probe["tool"], probe["kind"],
                             f"expected {probe.get('expect')!r}", out[:120].replace("\n", " ")))
        else:
            # M6 self-check: a gold may not name an artifact that appears in
            # neither the output nor the command. This is the same test the
            # metric applies to the model, applied to our own labels — if a
            # gold fails it, the row would teach the model to confabulate.
            gold = json.loads(row["conversations"][2]["content"])
            viol = unsupported_findings(out, gold, f"{probe['tool']} {probe['args']}")
            if viol:
                rejected.append((mid, probe["tool"], probe["kind"],
                                 f"gold ungrounded: {viol[0]['artifact']!r}", ""))
                row = None
            else:
                rows.append(row)
        status = "ok  " if row else "SKIP"
        print(f"  [{status}] {mid:4s} {probe['tool']:9s} {probe['kind']:7s} "
              f"{len(out):6d} bytes")

    Path(args.out).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")

    print(f"\nrows written: {len(rows)} -> {args.out}")
    print(f"rejected    : {len(rejected)}")
    for mid, tool, kind, why, head in rejected:
        print(f"  {mid} {tool} ({kind}): {why} | got: {head}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
