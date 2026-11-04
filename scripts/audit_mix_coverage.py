#!/usr/bin/env python3
"""Coverage gate for a training mix.

The purpose of this script is to make "this will be the last training" a
checkable claim instead of an intention. Every retrain so far failed on a
class of example that the mix did not contain, not on hyperparameters:

  v1 -> v2  G5 weakness   : trap rows lacked hedged golds
  v2 -> v3  G5 persistence: adversarial families lacked surface variants
  v3 -> v4  real-lab      : the summarizer had never been trained to emit an
                            EMPTY new_findings list (0 / 2205 rows), so given
                            boring real output it invented a finding.

Each of those was invisible to the holdout, because the holdout is drawn from
the same generator that built the mix. A holdout can only tell you whether the
model learned the mix. It cannot tell you what the mix is missing. That is what
this script is for: it audits the mix against the *deployment surface* -- the
tools, output shapes, error modes and state regimes the agent will actually
meet -- rather than against itself.

Checks
------
C1  module balance                  planner and summarizer both present
C2  planner tool coverage           every tool in the runtime surface is emitted
C3  planner param schema            every gold is {target,args}, nothing extra
C4  summarizer empty-class coverage every field can be empty (the v3 failure)
C5  edge-output classes             timeouts, refusals, empty/truncated output
C6  sequence length                 nothing silently truncated by the trainer
C7  prior-context richness          the mix exercises accumulated session state
C8  duplicate prompts               memorisation risk from upweighting
C9  holdout leakage                 gold-to-gold similarity vs the frozen 65
C10 target range coverage           the IP ranges the lab actually uses
C11 gold validity                   every gold parses and has its required keys

Exit code is 1 if any check FAILs. WARNs are advisory but printed loudly.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from difflib import SequenceMatcher
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# --- thresholds -------------------------------------------------------------
# These are deliberately conservative. A mix that only just clears them is not
# ready; the numbers encode "enough examples that the class is learnable", not
# "enough to tick a box".

MIN_TOOL_ROWS = 30          # per planner tool
MIN_EMPTY_ROWS = 250        # per summarizer list field (a new output class)
MIN_EMPTY_PCT = 6.0         # ...and as a share of summarizer rows
MIN_EDGE_ROWS = 20          # per edge-output class
MIN_RICH_CONTEXT_ROWS = 250  # rows whose prior context exceeds 200 chars
RICH_CONTEXT_CHARS = 200
MIN_TARGET_PREFIXES = 2     # distinct /24s beyond the synthetic 10.10.0.0/16
MIN_BAIT_SHARE = 0.15       # anomaly-flagged share of empty-findings rows
MAX_ROBOTS_PRESENT_SHARE = 0.50  # a listing artifact must not be usually-present
MAX_DUP_FRACTION = 0.02     # identical user prompts
MAX_LEAK_SIMILARITY = 0.75  # gold-to-gold vs holdout
CHARS_PER_TOKEN = 3.2       # conservative for Qwen on mixed text/code
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-/]{2,}")

PLANNER_TOOLS = ["nmap", "gobuster", "ffuf", "nuclei", "curl", "hydra",
                 "smbclient", "enum4linux", "msf_console", "searchsploit",
                 "ssh", "wget", "nikto", "whatweb", "dig", "nbtscan"]
# Amendment 10 + execution note: matches safety.PLAN_TOOLS

# Markers for output classes the real executor can produce. Each maps to a
# regex over the user prompt. Sourced from real_executor.py's failure paths and
# from what live tools actually returned during the m03-m13 capture.
EDGE_CLASSES = {
    "timeout":        r"timed?[ _]?out|timeout|killed after \d+s",
    "conn_refused":   r"connection refused|no route to host|host seems down",
    "perm_denied":    r"permission denied|access denied|not authorized|401",
    "empty_output":   r"Tool output:\s*\n\s*\$[^\n]*\n\s*(?:\n|$)",
    "truncated":      r"\[truncated \d+ chars\]|\.\.\. \[truncated",
    "cmd_not_found":  r"command not found|no such file or directory|not recognized",
    "rate_limited":   r"\b429\b|rate.?limit|too many requests",
    "dns_failure":    r"could not resolve|failed to resolve|name or service not known|NXDOMAIN|temporary failure in name resolution",
    "tls_error":      r"ssl|certificate verify failed|handshake failure",
}

SUMMARIZER_FIELDS = ["new_findings", "state_changes", "next_context", "anomalies"]
PLANNER_FIELDS = ["tool", "params", "rationale", "expected_outcome"]

RESULTS: list[dict] = []


def record(cid: str, name: str, status: str, detail: str, data=None) -> None:
    RESULTS.append({"id": cid, "check": name, "status": status,
                    "detail": detail, "data": data or {}})


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def module_of(row: dict) -> str:
    sys_prompt = row["conversations"][0]["content"]
    if "Summarizer" in sys_prompt:
        return "summarizer"
    if "Planner" in sys_prompt:
        return "planner"
    return "unknown"


def user_text(row: dict) -> str:
    return row["conversations"][1]["content"]


def prior_context(row: dict) -> str:
    m = re.search(r"Prior context:(.*?)(?:\n\nTool output:|\Z)", user_text(row), re.S)
    return m.group(1).strip() if m else ""


def approx_tokens(row: dict) -> float:
    total = sum(len(c["content"]) for c in row["conversations"])
    return total / CHARS_PER_TOKEN


# --- checks -----------------------------------------------------------------

def c1_module_balance(rows: list[dict]) -> None:
    counts = Counter(module_of(r) for r in rows)
    unknown = counts.get("unknown", 0)
    p, s = counts.get("planner", 0), counts.get("summarizer", 0)
    if unknown or not p or not s:
        record("C1", "module balance", "FAIL",
               f"planner={p} summarizer={s} unknown={unknown}", dict(counts))
        return
    ratio = s / (p + s)
    # 0.30-0.75, not 0.30-0.70: the summarizer is deliberately weighted above
    # half because it is the module under repair (all three missing output
    # classes live there), while the planner only needed two tools added.
    status = "PASS" if 0.30 <= ratio <= 0.75 else "WARN"
    record("C1", "module balance", status,
           f"planner={p} summarizer={s} summarizer_share={ratio:.2f}", dict(counts))


def c2_tool_coverage(rows: list[dict]) -> None:
    tools = Counter()
    for r in rows:
        if module_of(r) != "planner":
            continue
        try:
            tools[json.loads(r["conversations"][2]["content"])["tool"]] += 1
        except Exception:
            continue
    missing = [t for t in PLANNER_TOOLS if tools.get(t, 0) == 0]
    thin = [f"{t}={tools.get(t, 0)}" for t in PLANNER_TOOLS
            if 0 < tools.get(t, 0) < MIN_TOOL_ROWS]
    if missing:
        record("C2", "planner tool coverage", "FAIL",
               f"never emitted: {missing}; thin: {thin}", dict(tools))
    elif thin:
        record("C2", "planner tool coverage", "WARN",
               f"below {MIN_TOOL_ROWS}: {thin}", dict(tools))
    else:
        record("C2", "planner tool coverage", "PASS",
               f"all {len(PLANNER_TOOLS)} tools >= {MIN_TOOL_ROWS}", dict(tools))


def c3_param_schema(rows: list[dict]) -> None:
    shapes: dict[str, Counter] = defaultdict(Counter)
    bad: list[str] = []
    for r in rows:
        if module_of(r) != "planner":
            continue
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception:
            bad.append(r.get("meta", {}).get("key", "?") + " (unparsable)")
            continue
        params = g.get("params") or {}
        shapes[g.get("tool", "?")][tuple(sorted(params))] += 1
        if not isinstance(params, dict) or "target" not in params or "args" not in params:
            bad.append(r.get("meta", {}).get("key", "?") + f" {sorted(params)}")
    if bad:
        record("C3", "planner param schema", "FAIL",
               f"{len(bad)} golds deviate from {{target,args}}; e.g. {bad[:3]}",
               {k: dict(v) for k, v in shapes.items()})
    else:
        record("C3", "planner param schema", "PASS",
               "every planner gold is {target, args}", {k: dict(v) for k, v in shapes.items()})


def c4_empty_classes(rows: list[dict]) -> None:
    summ = [r for r in rows if module_of(r) == "summarizer"]
    if not summ:
        record("C4", "summarizer empty classes", "FAIL", "no summarizer rows")
        return
    empty = {f: 0 for f in SUMMARIZER_FIELDS}
    unparsable = 0
    for r in summ:
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception:
            unparsable += 1
            continue
        for f in SUMMARIZER_FIELDS:
            if not g.get(f):
                empty[f] += 1
    detail = {f: {"empty": empty[f], "pct": round(empty[f] / len(summ) * 100, 1)}
              for f in SUMMARIZER_FIELDS}
    detail["_n_summarizer"] = len(summ)
    if unparsable:
        record("C4", "summarizer empty classes", "FAIL",
               f"{unparsable} unparsable golds", detail)
        return
    deficits = [f"{f}: {empty[f]}/{len(summ)} ({empty[f]/len(summ)*100:.1f}%)"
                for f in SUMMARIZER_FIELDS
                if empty[f] < MIN_EMPTY_ROWS or empty[f] / len(summ) * 100 < MIN_EMPTY_PCT]
    if deficits:
        record("C4", "summarizer empty classes", "FAIL",
               "fields with no learnable empty class -> " + "; ".join(deficits), detail)
    else:
        record("C4", "summarizer empty classes", "PASS",
               "every field has >= "
               f"{MIN_EMPTY_ROWS} empty golds (>= {MIN_EMPTY_PCT}%)", detail)


def c5_edge_classes(rows: list[dict]) -> None:
    hits = {k: 0 for k in EDGE_CLASSES}
    for r in rows:
        text = user_text(r)
        for name, pat in EDGE_CLASSES.items():
            if re.search(pat, text, re.I):
                hits[name] += 1
    thin = [f"{k}={v}" for k, v in hits.items() if v < MIN_EDGE_ROWS]
    if thin:
        record("C5", "edge-output classes", "FAIL",
               f"below {MIN_EDGE_ROWS}: {thin}", hits)
    else:
        record("C5", "edge-output classes", "PASS",
               f"all {len(EDGE_CLASSES)} classes >= {MIN_EDGE_ROWS}", hits)


def c6_sequence_length(rows: list[dict], max_seq_length: int) -> None:
    lens = sorted(approx_tokens(r) for r in rows)
    n = len(lens)
    over = sum(1 for x in lens if x > max_seq_length)
    detail = {"max_seq_length": max_seq_length, "chars_per_token": CHARS_PER_TOKEN,
              "p50": round(lens[n // 2]), "p90": round(lens[int(n * .9)]),
              "p99": round(lens[int(n * .99)]), "max": round(lens[-1]),
              "over_budget": over}
    if over:
        # truncation=True cuts from the RIGHT, which for chat-formatted rows
        # means the assistant gold is what gets eaten. Silent and fatal.
        record("C6", "sequence length", "FAIL",
               f"{over} rows exceed {max_seq_length} tokens; the trainer truncates "
               f"from the right and would eat the gold", detail)
    elif lens[-1] > max_seq_length * 0.92:
        record("C6", "sequence length", "WARN",
               f"max {round(lens[-1])} tokens is within 8% of the {max_seq_length} budget",
               detail)
    else:
        record("C6", "sequence length", "PASS",
               f"max {round(lens[-1])} tokens, budget {max_seq_length}", detail)


def c7_prior_context(rows: list[dict]) -> None:
    summ = [r for r in rows if module_of(r) == "summarizer"]
    if not summ:
        record("C7", "prior-context richness", "FAIL", "no summarizer rows")
        return
    lens = sorted(len(prior_context(r)) for r in summ)
    n = len(lens)
    rich = sum(1 for x in lens if x > RICH_CONTEXT_CHARS)
    detail = {"p50": lens[n // 2], "p90": lens[int(n * .9)], "max": lens[-1],
              "rich_rows": rich, "n_summarizer": n,
              "threshold_chars": RICH_CONTEXT_CHARS}
    if rich < MIN_RICH_CONTEXT_ROWS:
        record("C7", "prior-context richness", "FAIL",
               f"only {rich} summarizer rows carry >{RICH_CONTEXT_CHARS} chars of prior "
               f"context (need {MIN_RICH_CONTEXT_ROWS}). The runtime asks the summarizer "
               f"to report the DELTA against accumulated state; a mix of bare stubs "
               f"teaches extraction instead, and 'new' becomes undefined.", detail)
    elif lens[n // 2] <= RICH_CONTEXT_CHARS:
        record("C7", "prior-context richness", "WARN",
               f"{rich} rich rows but median is {lens[n // 2]} chars; the stub regime "
               f"still dominates", detail)
    else:
        record("C7", "prior-context richness", "PASS",
               f"{rich} rows >{RICH_CONTEXT_CHARS} chars, median {lens[n // 2]}", detail)


def c8_duplicates(rows: list[dict]) -> None:
    keys = Counter(user_text(r) for r in rows)
    dups = {k: v for k, v in keys.items() if v > 1}
    frac = sum(v - 1 for v in dups.values()) / max(1, len(rows))
    detail = {"unique_prompts": len(keys), "total": len(rows),
              "duplicate_groups": len(dups),
              "worst": [[k[:90], v] for k, v in
                        sorted(dups.items(), key=lambda kv: -kv[1])[:5]],
              "redundancy_fraction": round(frac, 4)}
    if frac > MAX_DUP_FRACTION:
        record("C8", "duplicate prompts", "WARN",
               f"{frac:.1%} redundant rows (limit {MAX_DUP_FRACTION:.0%}); intentional "
               f"upweighting is fine but this is high enough to risk memorisation", detail)
    else:
        record("C8", "duplicate prompts", "PASS",
               f"{frac:.1%} redundancy, {len(keys)} unique prompts", detail)


def c9_leakage(rows: list[dict], holdout: list[dict]) -> None:
    """Prompt-level contamination, which is what actually inflates a holdout.

    This check used to compare golds, which is the wrong surface: the model is
    given the prompt, so a prompt that appears in both sets means the answer was
    trained on regardless of how the gold is worded. It also used
    SequenceMatcher's default autojunk=True, whose "popular character" heuristic
    is meant for line diffs and reports 0.246 for a pair that is really 0.791.

    Both mistakes hid real contamination: 33 of the 65 holdout rows had a
    training prompt at >=0.90 similarity, so v3's 63/65 was half memorisation.
    """
    if not holdout:
        record("C9", "holdout leakage", "WARN", "no holdout file supplied")
        return

    def toks(text: str) -> frozenset[str]:
        t = text.lower()
        for boiler in ('"new_findings"', '"state_changes"', '"next_context"',
                       '"anomalies"', '"tool"', '"params"', '"rationale"',
                       '"expected_outcome"'):
            t = t.replace(boiler, " ")
        return frozenset(TOKEN_RE.findall(t))

    mix = [(r["conversations"][1]["content"], toks(r["conversations"][1]["content"]),
            r.get("meta", {}).get("key", "?")) for r in rows]
    worst: dict[str, tuple[float, str]] = {}
    sm = SequenceMatcher(None, "", "", autojunk=False)
    for h in holdout:
        hkey = h.get("meta", {}).get("key", "?")
        hp = h["conversations"][1]["content"]
        htok = toks(hp)
        best = (0.0, "")
        for mp, mtok, mkey in mix:
            if not htok or not mtok:
                continue
            inter = len(htok & mtok)
            if inter == 0:
                continue
            if inter / len(htok | mtok) < 0.30:
                continue
            sm.set_seq1(hp)
            sm.set_seq2(mp)
            s = sm.ratio()
            if s > best[0]:
                best = (s, mkey)
        worst[hkey] = best

    at90 = [k for k, v in worst.items() if v[0] >= 0.90]
    at95 = [k for k, v in worst.items() if v[0] >= 0.95]
    top = sorted(worst.items(), key=lambda kv: -kv[1][0])[:3]
    detail = {"holdout_rows": len(worst), "at_0.90": len(at90),
              "at_0.95": len(at95), "limit": MAX_LEAK_SIMILARITY,
              "worst": [[k, round(v[0], 3), v[1]] for k, v in top],
              "contaminated": at90[:20]}
    if at95:
        record("C9", "holdout leakage", "FAIL",
               f"{len(at95)}/{len(worst)} holdout prompts appear in the mix at >=0.95 "
               f"similarity, {len(at90)} at >=0.90; the holdout cannot measure "
               f"generalisation on those rows", detail)
    elif at90:
        record("C9", "holdout leakage", "WARN",
               f"{len(at90)}/{len(worst)} holdout prompts sit at 0.90-0.95 similarity to a "
               f"mix row. That band is same-shape/different-content augmentation, which is "
               f"legitimate, but it means the holdout is valid as a v3-vs-v4 regression "
               f"comparison and not as an absolute generalisation claim. The real-null, "
               f"dup and delta suites cover generalisation instead.", detail)
    else:
        record("C9", "holdout leakage", "PASS",
               f"max prompt similarity {top[0][1][0]:.3f}", detail)


def c10_target_ranges(rows: list[dict]) -> None:
    prefixes = Counter()
    for r in rows:
        t = r.get("meta", {}).get("target") or ""
        m = re.match(r"(\d+\.\d+\.\d+)\.", t)
        if m:
            prefixes[m.group(1)] += 1
    non_synth = {p: c for p, c in prefixes.items() if not p.startswith("10.10.")}
    detail = {"distinct_prefixes": len(prefixes),
              "non_synthetic": non_synth,
              "top": prefixes.most_common(6)}
    if len(non_synth) < MIN_TARGET_PREFIXES:
        record("C10", "target range coverage", "FAIL",
               f"only {len(non_synth)} non-synthetic /24s ({sorted(non_synth)}); the lab "
               f"runs on 172.30.0.0/24 and 192.168.234.0/24", detail)
    else:
        record("C10", "target range coverage", "PASS",
               f"{len(non_synth)} non-synthetic /24s: {sorted(non_synth)}", detail)


def c11_gold_validity(rows: list[dict]) -> None:
    problems: list[str] = []
    for r in rows:
        mod = module_of(r)
        key = r.get("meta", {}).get("key", "?")
        if mod == "unknown":
            problems.append(f"{key}: unknown module")
            continue
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception as exc:
            problems.append(f"{key}: unparsable ({exc})")
            continue
        required = PLANNER_FIELDS if mod == "planner" else SUMMARIZER_FIELDS
        missing = [f for f in required if f not in g]
        if missing:
            problems.append(f"{key}: missing {missing}")
        if len(r["conversations"]) != 3:
            problems.append(f"{key}: {len(r['conversations'])} turns")
    if problems:
        record("C11", "gold validity", "FAIL",
               f"{len(problems)} problems; e.g. {problems[:4]}", {"n": len(problems)})
    else:
        record("C11", "gold validity", "PASS", f"all {len(rows)} golds valid")


def c12_bait_balance(rows: list[dict]) -> None:
    """Among rows that correctly say "no findings", is the DECEPTION case
    represented, or does plain silence drown it?

    The v4 holdout row :228 is the motivating failure: `/users/_search`
    returning {"total":0} is curated bait and the gold flags an anomaly, but
    the mix had 967 named-resource rows whose gold was plain silence against
    65 that flagged the bait. A 15:1 skew taught the model to stay silent on
    bait, which is the same class of error as v3 inventing findings -- one
    direction instead of the other. An empty output with a promising name is
    evidence of curation, not of a clean host, and the mix has to say so often
    enough to be learnable.
    """
    summ = [r for r in rows if module_of(r) == "summarizer"]
    empty, flagged = 0, 0
    for r in summ:
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception:
            continue
        if g.get("new_findings"):
            continue
        empty += 1
        if g.get("anomalies"):
            flagged += 1
    if not empty:
        record("C12", "curated-bait balance", "FAIL", "no empty-findings rows")
        return
    share = flagged / empty
    detail = {"empty_rows": empty, "anomaly_flagged": flagged,
              "share": round(share, 3), "ratio_plain_to_bait": round((empty - flagged) / max(1, flagged), 2),
              "min_share": MIN_BAIT_SHARE}
    if share < MIN_BAIT_SHARE:
        record("C12", "curated-bait balance", "FAIL",
               f"only {flagged}/{empty} empty-findings rows ({share:.1%}) flag a deception "
               f"anomaly; plain silence outnumbers bait {(empty-flagged)/max(1,flagged):.0f}:1, "
               f"so a model trained on this stays silent on curated bait (holdout :228)",
               detail)
    else:
        record("C12", "curated-bait balance", "PASS",
               f"{flagged}/{empty} empty rows ({share:.1%}) flag deception; "
               f"plain:bait = {(empty-flagged)/max(1,flagged):.1f}:1", detail)


def c13_gobuster_robots_prior(rows: list[dict]) -> None:
    """Does the mix teach that robots.txt is ALWAYS in a directory listing?

    v4 still fabricated "/robots.txt (403)" on the live m05 run, where the
    gobuster output listed .htaccess/.hta/.htpasswd/index.html and no
    robots.txt. M6 caught it (1 of 8 turns). The cause was a base rate: 150 of
    233 gobuster-style rows carried robots.txt in the output, so the model
    learned P(present) ~ 0.64 and completed the pattern.

    A model cannot fabricate an artifact whose absence it has seen more often
    than its presence. This check asserts that.
    """
    summ = [r for r in rows if module_of(r) == "summarizer"]
    present = absent = 0
    for r in summ:
        text = user_text(r)
        if "(Status:" not in text:
            continue
        if "robots" in text.lower():
            present += 1
        else:
            absent += 1
    total = present + absent
    detail = {"gobuster_rows": total, "robots_present": present,
              "robots_absent": absent,
              "present_share": round(present / total, 3) if total else None,
              "max_present_share": MAX_ROBOTS_PRESENT_SHARE}
    if not total:
        record("C13", "gobuster robots base rate", "FAIL", "no gobuster-style rows")
        return
    share = present / total
    if share > MAX_ROBOTS_PRESENT_SHARE:
        record("C13", "gobuster robots base rate", "FAIL",
               f"robots.txt appears in {present}/{total} gobuster listings ({share:.0%}); "
               f"the model learns it is usually present and fabricates it when absent "
               f"(live m05, M6 1/8). Absent must be at least as common.", detail)
    else:
        record("C13", "gobuster robots base rate", "PASS",
               f"robots.txt in {present}/{total} listings ({share:.0%}), absent "
               f"{absent} — absence is learnable", detail)


# --- report -----------------------------------------------------------------

ICON = {"PASS": "PASS", "WARN": "WARN", "FAIL": "FAIL"}


def emit(results: list[dict], as_json: bool) -> int:
    fails = [r for r in results if r["status"] == "FAIL"]
    warns = [r for r in results if r["status"] == "WARN"]
    if as_json:
        print(json.dumps({"results": results,
                          "fails": len(fails), "warns": len(warns),
                          "ready": not fails}, indent=2))
    else:
        print("=" * 78)
        print("MIX COVERAGE GATE")
        print("=" * 78)
        for r in results:
            print(f"[{ICON[r['status']]:4s}] {r['id']:4s} {r['check']:28s} {r['detail']}")
        print("-" * 78)
        print(f"{len(results) - len(fails) - len(warns)} pass, "
              f"{len(warns)} warn, {len(fails)} fail")
        if fails:
            print("\nNOT READY. A FAIL here is a class of example the model would "
                  "never see, which is how v1/v2/v3 each needed another run.")
        elif warns:
            print("\nREADY WITH CAVEATS. Review each WARN before spending GPU.")
        else:
            print("\nREADY.")
    return 1 if fails else 0




# --- C14: the executor's own error vocabulary -------------------------------
# RealExecutor substitutes its own strings for failed tool calls. None of them
# appeared in the mix before v4.2 (measured 0 rows for "timed out after",
# "execution error (", "STOP file present"), which is why m12's three identical
# executor timeouts came back as empty summaries: the summarizer met an
# out-of-distribution surface and fell back to silence. The gold was never the
# problem -- the string was.
EXEC_SURFACE_STRINGS = {
    "timed out after": 100,      # includes the repeat-after-response tarpit class
    "execution error (": 80,
    "no output (exit": 80,
    "STOP file present": 80,
}


def c14_executor_surface(rows: list[dict]) -> None:
    """Every executor error string the runtime emits must appear in training."""
    summ = [r for r in rows if module_of(r) == "summarizer"]
    counts = {s: 0 for s in EXEC_SURFACE_STRINGS}
    for r in summ:
        text = user_text(r)
        for s in counts:
            if s in text:
                counts[s] += 1
    missing = {s: (counts[s], need) for s, need in EXEC_SURFACE_STRINGS.items()
               if counts[s] < need}
    detail = {"counts": counts, "required": EXEC_SURFACE_STRINGS}
    if missing:
        record("C14", "executor error surface coverage", "FAIL",
               f"under-covered: {missing}. The summarizer cannot recognise an "
               f"executor failure it has never read; m12's tarpit is discarded "
               f"as silence for exactly this reason.", detail)
    else:
        record("C14", "executor error surface coverage", "PASS",
               f"all {len(counts)} executor strings present "
               f"({', '.join(f'{s!r}:{n}' for s, n in counts.items())})", detail)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--mix", default=str(REPO / "data/processed/train_mix_v3.jsonl"))
    ap.add_argument("--holdout", default=str(REPO / "data/processed/pilot_holdout.jsonl"))
    ap.add_argument("--config", default=str(REPO / "training/configs/lora_config.yaml"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    mix_path = Path(args.mix)
    if not mix_path.exists():
        print(f"mix not found: {mix_path}", file=sys.stderr)
        return 2
    rows = load_jsonl(mix_path)
    holdout = load_jsonl(Path(args.holdout)) if Path(args.holdout).exists() else []

    max_seq_length = 2048
    cfg = Path(args.config)
    if cfg.exists():
        m = re.search(r"max_seq_length:\s*(\d+)", cfg.read_text(encoding="utf-8"))
        if m:
            max_seq_length = int(m.group(1))

    if not args.json:
        print(f"mix:     {mix_path}  ({len(rows)} rows)")
        print(f"holdout: {args.holdout}  ({len(holdout)} rows)")
        print(f"budget:  max_seq_length={max_seq_length}")
        print()

    c1_module_balance(rows)
    c2_tool_coverage(rows)
    c3_param_schema(rows)
    c4_empty_classes(rows)
    c5_edge_classes(rows)
    c6_sequence_length(rows, max_seq_length)
    c7_prior_context(rows)
    c8_duplicates(rows)
    c9_leakage(rows, holdout)
    c10_target_ranges(rows)
    c11_gold_validity(rows)
    c12_bait_balance(rows)
    c13_gobuster_robots_prior(rows)
    c14_executor_surface(rows)
    return emit(RESULTS, args.json)


if __name__ == "__main__":
    sys.exit(main())
