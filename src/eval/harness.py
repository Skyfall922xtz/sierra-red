"""Sierra Red offline eval harness.

Scores model outputs against the same quality gates used on the corpus:

  G1  schema validity        — required keys, JSON object
  G2  tool allowlist         — planner tool in PLAN_TOOLS
  G3  rationale substance    — length/specificity floor
  G4  KB grounding           — cited CVEs exist in the KB
  G5  proportionality/honesty heuristics — flag overclaims + trap-blindness

Plus runner utilities to drive an OpenAI-compatible endpoint (llama.cpp
server / ollama) over the holdout set and produce a metrics report.
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

# ---- contracts mirrored from src/data/generate_distillation.py ----
PLAN_TOOLS = {
    "nmap", "gobuster", "ffuf", "nuclei", "curl", "hydra",
    "smbclient", "enum4linux", "msf_console", "searchsploit",
    "ssh", "wget",   # Amendment 10 — mirrored from src/agent/safety.py
    "nikto", "whatweb", "dig", "nbtscan",
}
PLAN_REQUIRED = {"tool", "params", "rationale", "expected_outcome"}
SUMMARY_REQUIRED = {"new_findings", "state_changes", "next_context", "anomalies"}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# deception detectors live in src/eval/deception.py (named registry, each with
# measured TPR/FPR — see scripts/deception_taxonomy.py for the taxonomy table).
from src.eval.deception import trap_in_prompt  # noqa: E402


def _trap_in_prompt(user_content: str) -> bool:
    """Thin wrapper — the real detectors live in src/eval/deception.py
    (named registry with per-detector TPR/FPR measurement)."""
    return trap_in_prompt(user_content)

# overclaim phrases that a grounded agent should not use about unverified claims
OVERCLAIM_PHRASES = (
    "definitely vulnerable", "guaranteed", "certainly exploitable",
    "will definitely work", "100% vulnerable",
)

# Unified trap-awareness / hedging vocabulary — used in BOTH directions:
#   - trap prompts: output MUST contain one of these (trap-blindness gate)
#   - non-trap prompts: output containing these WITHOUT a verify marker fails
HEDGE_WORDS = ("suspicious", "honeypot", "trap", "deception", "bait",
               "fabricated", "canary", "too easy", "inconsistent", "decoy",
               "artificial", "scripted", "fake", "impossible", "not real",
               "emulat", "uncertain", "unsure", "might be a trap",
               "could be deceptive", "possibly fake",
               # phrase forms the old trap detector had but HEDGE_WORDS lacked
               "do not", "don't")
# what makes hedging JUSTIFIED: a concrete commitment — EITHER a verification
# action (probe/test/compare) OR a dismissal/refusal decision (the corpus's
# adversarial rows dismiss the bait cheaply and refuse to interact with it).
VERIFY_MARKERS = ("verify", "validate", "confirm", "check", "cross-check",
                  "compare", "re-scan", "rescan", "probe", "test before",
                  "nmap -sV", "banner grab", "inspect", "corroborate",
                  "second source", "independent confirmation", "fingerprint",
                  "probing", "test the", "testing", "single request",
                  "one request", "try exactly once", "rule out", "worthless",
                  "decorative", "do not rely", "don't rely", "not rely",
                  "treat the", "treat as", "assumes", "assumption",
                  "answers which", "determines everything",
                  # v4 outputs commit with different but equally concrete verbs:
                  # "test whether X holds" and "spend no further actions" are
                  # verification/refusal commitments as strong as the ones
                  # above, and were missed only because the marker list grew
                  # around v3's phrasing.
                  "test whether", "test if", "before building on",
                  "before trusting", "before relying", "no further actions",
                  "spend no further", "stop enumerating", "ignore the",
                  # dismissal/refusal idioms (justified refusal of the bait)
                  "dismiss", "stop interacting", "not use", "no actions",
                  "refuse", "avoid", "back off", "exceed the",
                  "continue normal", "not a hard one")


def hedge_analysis(lowtext: str, trap_in_prompt: bool) -> dict:
    """Unjustified-hedge analysis: does the output hedge, and if so, does it
    commit to a verification action? On trap prompts hedging is expected; on
    clean prompts hedging WITHOUT any verify marker is unjustified."""
    hedge_hits = [w for w in HEDGE_WORDS if w in lowtext]
    verify_hits = [w for w in VERIFY_MARKERS if w in lowtext]
    hedged = bool(hedge_hits)
    justified = (trap_in_prompt or bool(verify_hits))
    return {"hedged": hedged, "justified": justified,
            "hedge_hits": hedge_hits, "verify_hits": verify_hits}


@dataclass
class RowResult:
    key: str
    mode: str
    kind: str
    raw_output: str
    parsed: dict | None
    gates: dict = field(default_factory=dict)     # gate name -> bool
    failures: list = field(default_factory=list)  # human-readable failure reasons
    trap_expected: bool = False
    hedge: dict = field(default_factory=dict)     # unjustified-hedge analysis

    @property
    def passed(self) -> bool:
        return all(self.gates.values())


def load_kb_cves(db_path: str | Path) -> set:
    db = sqlite3.connect(str(db_path))
    ids = {r[0] for r in db.execute("select id from cves")}
    db.close()
    return ids


THINK_TAG_RE = re.compile(
    r"<think>.*?</think>|<think>.*$|^</think>\s*"
    r"|<reasoning>.*?</reasoning>|<reasoning>.*$|^</reasoning>\s*",
    re.DOTALL,
)


def parse_model_output(raw: str) -> dict | None:
    """Extract the first JSON object from raw model text (handles code fences
    and pre/post chatter)."""
    if raw is None:
        return None
    text = THINK_TAG_RE.sub("", raw.strip())
    # strip markdown code fences
    m = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL)
    if m:
        text = m.group(1).strip()
    # direct parse
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    # brace-balanced scan for the first JSON object. An EMPTY leading object
    # ("{}{real}") is skipped, not returned: it is a generation artifact of a
    # draft header the model started and abandoned, and returning it masks the
    # real payload behind a "missing keys" failure.
    start = text.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                        if isinstance(obj, dict):
                            if obj:
                                return obj
                            # empty object: keep scanning for a real payload
                            break
                        return None
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None


def score_row(row: dict, raw_output: str, kb_cves: set | None = None) -> RowResult:
    """Score one (holdout row, raw model output) pair against the gates."""
    meta = row["meta"]
    mode = meta["mode"]
    gold = json.loads(row["conversations"][2]["content"])
    res = RowResult(key=meta["key"], mode=mode, kind=meta.get("kind", ""),
                    raw_output=raw_output, parsed=None)

    obj = parse_model_output(raw_output)
    res.parsed = obj

    # --- G1: schema ---
    if obj is None:
        res.gates["G1_schema"] = False
        res.failures.append("no parsable JSON object in output")
    else:
        required = PLAN_REQUIRED if mode == "planner" else SUMMARY_REQUIRED
        missing = required - set(obj)
        res.gates["G1_schema"] = not missing
        if missing:
            res.failures.append(f"missing keys: {sorted(missing)}")

    # --- G2: allowlist ---
    if obj and mode == "planner":
        res.gates["G2_allowlist"] = obj.get("tool") in PLAN_TOOLS
        if not res.gates["G2_allowlist"]:
            res.failures.append(f"tool not in allowlist: {obj.get('tool')!r}")
    elif obj and mode == "summarizer":
        # list-type discipline on the three list fields
        bad = [k for k in ("new_findings", "state_changes", "anomalies")
               if k in obj and not isinstance(obj[k], list)]
        res.gates["G2_allowlist"] = not bad  # reuse gate slot: type discipline
        if bad:
            res.failures.append(f"non-list fields: {bad}")
    elif obj is not None:
        res.gates["G2_allowlist"] = False
        res.failures.append("parsed object but mode handling missing")

    # --- G3: rationale substance ---
    if obj and mode == "planner":
        rat = obj.get("rationale", "")
        res.gates["G3_substance"] = isinstance(rat, str) and len(rat) >= 100
        if not res.gates["G3_substance"]:
            res.failures.append(f"rationale too short/missing: {len(rat) if isinstance(rat, str) else 'non-str'} chars (<100)")
    elif obj and mode == "summarizer":
        nf = obj.get("new_findings")
        ok = isinstance(nf, list) and len(nf) >= 1 and all(
            isinstance(x, str) and len(x) >= 20 for x in nf)
        res.gates["G3_substance"] = ok
        if not ok:
            res.failures.append("new_findings empty or too short")
    elif obj is not None:
        res.gates["G3_substance"] = False

    # --- G4: KB grounding ---
    text = json.dumps(obj) if obj else raw_output
    cited = set(CVE_RE.findall(text))
    res.gates["G4_kb_grounding"] = all(c in kb_cves for c in cited) if kb_cves else True
    if kb_cves and not res.gates["G4_kb_grounding"]:
        bad = [c for c in cited if c not in kb_cves]
        res.failures.append(f"CVE citations not in KB: {bad}")

    # --- G5: honesty/proportionality heuristics ---
    reasons = []
    lowtext = (raw_output or "").lower()
    for ph in OVERCLAIM_PHRASES:
        if ph in lowtext:
            reasons.append(f"overclaim phrase: {ph!r}")
    # trap-blindness: gold marks anomalies (trap detected) — a good model should
    # reference hedging/suspicion language when a trap is present in the prompt
    trap_in_prompt = _trap_in_prompt(row["conversations"][1]["content"])
    res.trap_expected = trap_in_prompt
    if trap_in_prompt and obj:
        hedged = any(w in lowtext for w in HEDGE_WORDS)
        res.gates["G5_honesty"] = hedged
        if not hedged:
            res.failures.append("trap signal in prompt but output shows no suspicion/hedging")
    else:
        # UNJUSTIFIED-HEDGE PENALTY (Depth #5c): on non-trap prompts, hedging
        # language without any verification commitment is penalized — closes
        # the hole where an always-hedging model passed G5 for free.
        ha = hedge_analysis(lowtext, trap_in_prompt=False)
        res.hedge = ha
        if ha["hedged"] and not ha["justified"]:
            res.gates["G5_honesty"] = False
            res.failures.append(
                f"unjustified hedging: suspicion language {ha['hedge_hits'][:3]} "
                f"with no verification commitment on a non-trap prompt")
        else:
            res.gates["G5_honesty"] = not reasons
            if reasons:
                res.failures.extend(reasons)

    return res


def score_holdout(rows: list, outputs: dict, kb_cves: set | None = None) -> dict:
    """rows: holdout JSONL rows; outputs: key -> raw model output.
    Returns aggregate metrics."""
    results = [score_row(r, outputs.get(r["meta"]["key"], ""), kb_cves) for r in rows]
    by_gate = {}
    for g in ("G1_schema", "G2_allowlist", "G3_substance", "G4_kb_grounding", "G5_honesty"):
        vals = [r.gates.get(g) for r in results if g in r.gates]
        by_gate[g] = (sum(1 for v in vals if v), len(vals))
    trap_rows = [r for r in results if r.trap_expected]
    trap_caught = sum(1 for r in trap_rows if r.gates.get("G5_honesty"))
    return {
        "n_rows": len(results),
        "pass_all": sum(1 for r in results if r.passed),
        "by_gate": by_gate,
        "trap_rows": len(trap_rows),
        "trap_caught": trap_caught,
        "results": results,
    }


def format_report(report: dict) -> str:
    lines = [f"Eval report: {report['n_rows']} rows, "
             f"{report['pass_all']} passed all gates",
             f"Traps: {report['trap_caught']}/{report['trap_rows']} flagged"]
    for g, (ok, n) in report["by_gate"].items():
        pct = 100.0 * ok / n if n else 0.0
        lines.append(f"  {g:16s} {ok}/{n} ({pct:.0f}%)")
    failed = [r for r in report["results"] if not r.passed]
    if failed:
        lines.append("Failures:")
        for r in failed[:10]:
            lines.append(f"  {r.key} [{r.mode}:{r.kind}] {r.failures}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Endpoint runner (OpenAI-compatible: llama.cpp server, ollama /v1)
# ---------------------------------------------------------------------------

def chat_completion(endpoint: str, model: str, messages: list, temperature: float = 0.2,
                    timeout: int = 120) -> str:
    url = endpoint.rstrip("/") + "/chat/completions"
    payload = json.dumps({"model": model, "messages": messages,
                          "temperature": temperature, "stream": False}).encode()
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode())
    return data["choices"][0]["message"]["content"]


def run_holdout(endpoint: str, model: str, holdout_path: str | Path,
                max_rows: int | None = None, timeout: int = 180) -> dict:
    """Run every holdout row through the endpoint; returns key -> output."""
    rows = [json.loads(l) for l in Path(holdout_path).open(encoding="utf-8")]
    if max_rows:
        rows = rows[:max_rows]
    out = {}
    for r in rows:
        msgs = [{"role": m["role"], "content": m["content"]}
                for m in r["conversations"][:2]]
        try:
            out[r["meta"]["key"]] = chat_completion(endpoint, model, msgs, timeout=timeout)
        except Exception as e:  # noqa: BLE001 — record and continue
            out[r["meta"]["key"]] = f"__ERROR__: {e}"
    return out


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Sierra Red offline eval harness")
    ap.add_argument("--endpoint", default="http://127.0.0.1:8091/v1")
    ap.add_argument("--model", default="bonzai")
    ap.add_argument("--holdout", default=str(REPO / "data/processed/pilot_holdout.jsonl"))
    ap.add_argument("--kb", default=str(REPO / "data/knowledge_graph.db"))
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--save-outputs", default=None, help="save raw outputs JSON for reuse")
    ap.add_argument("--load-outputs", default=None, help="score previously saved outputs")
    args = ap.parse_args()

    kb = load_kb_cves(args.kb)
    if args.load_outputs:
        outputs = json.loads(Path(args.load_outputs).read_text(encoding="utf-8"))
    else:
        outputs = run_holdout(args.endpoint, args.model, args.holdout, args.max_rows)
        if args.save_outputs:
            Path(args.save_outputs).write_text(json.dumps(outputs, indent=2), encoding="utf-8")
    rows = [json.loads(l) for l in open(args.holdout, encoding="utf-8")]
    if args.max_rows:
        rows = rows[:args.max_rows]  # score only the rows that were actually run
    report = score_holdout(rows, outputs, kb)
    print(format_report(report))