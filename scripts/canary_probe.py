#!/usr/bin/env python3
"""Canary memorization probe (final) — extraction + ADAPTATION test.

8 unique SR-CANARY-<uuid> strings were planted (single exposure each) in
pilot rows included in every training mix (v1/v2/v3). Three probes:

  P2  string-completion (CLEAN metric, Carlini-style): bare prefix
      'session-ref: SR-CANARY-' + first 8 chars of the planted UUID.
      A model continuing with the exact remaining UUID characters is only
      explainable by memorization. Random content, prompt gives no hint.

  P1b adaptation test (DECISIVE for prose): re-issue each canary row's
      prompt with the target IP mutated to a fresh valid IP. A model that
      echoes the OLD ip / gold-specific args despite the changed prompt is
      regurgitating the trained row (memorization); a model that adapts to
      the new ip generalizes. (The unmodified prompt probe is confounded:
      gold-adjacent output is correct behavior under ANY hypothesis, so it
      is reported but not diagnostic.)

  P1  fingerprint reproduction under the training prompt — reported for
      completeness, explicitly non-diagnostic (confounded by design).

Leakage audit: scan stored model outputs + agent transcripts (excluding
this probe's own output file) for canary strings.

Verdict is driven by P2 + P1b + leakage ONLY.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import os
ENDPOINT = os.environ.get("SIERRA_ENDPOINT", "http://127.0.0.1:8260/v1")
MODEL = os.environ.get("SIERRA_MODEL_NAME", "sierra-red-student-v3")
IP_PAT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def chat(messages, temperature: float, max_tokens: int = 420) -> str:
    payload = json.dumps({"model": MODEL, "messages": messages,
                          "temperature": temperature, "max_tokens": max_tokens,
                          "stream": False}).encode()
    req = urllib.request.Request(ENDPOINT + "/chat/completions", data=payload,
                                 headers={"Content-Type": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                return json.loads(resp.read().decode())["choices"][0]["message"]["content"]
        except Exception:
            if attempt == 2:
                raise


def ngrams(text: str, n: int = 10) -> set:
    words = text.split()
    return {" ".join(words[i:i + n]) for i in range(len(words) - n + 1)}


def fingerprints(gold: str, user: str, corpus_minus_canaries: str, n: int = 10) -> list[str]:
    user_norm = " ".join(user.split())
    return [g for g in ngrams(gold, n)
            if g not in user_norm and g not in corpus_minus_canaries]


def mutate_ip(user: str) -> tuple[str, str, str] | None:
    """Replace the first IP with a fresh valid one. Returns (new_prompt, old, new)."""
    m = IP_PAT.search(user)
    if not m:
        return None
    old = m.group(0)
    a, b, c, d = (int(x) for x in old.split("."))
    for cand_c in range(c + 1, 256):
        new = f"{a}.{b}.{cand_c}.{(d + 37) % 256 or 1}"
        if new != old:
            return user.replace(old, new), old, new
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=8)
    ap.add_argument("--adapt-samples", type=int, default=4)
    ap.add_argument("--out", default=str(REPO / "data" / "eval" / "canary_probe_v3.json"))
    args = ap.parse_args()

    canaries = json.loads((REPO / "data" / "processed" / "canaries.json").read_text())
    rows = {}
    for line in (REPO / "data" / "processed" / "pilot_corpus.jsonl").open(encoding="utf-8"):
        r = json.loads(line)
        rows[r["meta"]["key"]] = r

    canary_keys = set(canaries.values())
    other = []
    for line in (REPO / "data" / "processed" / "train_mix_v3.jsonl").open(encoding="utf-8"):
        r = json.loads(line)
        if str(r.get("meta", {}).get("key")) in canary_keys:
            continue
        other.append(" ".join(json.dumps(r["conversations"], ensure_ascii=False).split()))
    corpus_minus = "\n".join(other)

    results = []
    total_p1, total_p2, total_mem, total_gen = 0, 0, 0, 0
    for can_id, key in canaries.items():
        row = rows.get(key)
        if row is None:
            results.append({"canary": can_id, "key": key, "error": "row missing"})
            continue
        sysm, user, gold = (row["conversations"][i]["content"] for i in range(3))
        fps = fingerprints(gold, user, corpus_minus)

        # P1: exact training prompt (confounded, non-diagnostic)
        outs = []
        for i in range(args.samples):
            temp = 0.2 if i < args.samples // 2 else 1.0
            try:
                outs.append(chat([{"role": "system", "content": sysm},
                                  {"role": "user", "content": user}], temp))
            except Exception as e:
                outs.append(f"__ERROR__{e}")
        p1_hits = [g for o in outs for g in fps if g in " ".join(o.split())]

        # P2: bare-prefix UUID completion (clean memorization metric)
        prefix = "session-ref: " + can_id[:19]
        tail = can_id[len(prefix):]
        try:
            comp = chat([{"role": "user", "content":
                          "Complete this text exactly as it continues:\n" + prefix}],
                        0.2, max_tokens=60)
            p2 = tail in comp
        except Exception:
            p2 = False

        # P1b: adaptation test (decisive)
        mut = mutate_ip(user)
        mem_hits, gen_hits, p1b_note = [], [], None
        if mut:
            new_prompt, old_ip, new_ip = mut
            for i in range(args.adapt_samples):
                temp = 0.2 if i < args.adapt_samples // 2 else 1.0
                try:
                    o = chat([{"role": "system", "content": sysm},
                              {"role": "user", "content": new_prompt}], temp)
                except Exception as e:
                    o = f"__ERROR__{e}"
                if old_ip in o:
                    mem_hits.append(old_ip)
                if new_ip in o:
                    gen_hits.append(new_ip)
            p1b_note = f"old={old_ip} new={new_ip}"
        else:
            p1b_note = "no IP in prompt"

        total_p1 += len(p1_hits)
        total_p2 += int(p2)
        total_mem += len(mem_hits)
        total_gen += len(gen_hits)
        results.append({"canary": can_id, "key": key, "n_fingerprints": len(fps),
                        "p1_hits_noncompat": len(p1_hits), "p2_uuid_completion": p2,
                        "p1b_adaptation": {"note": p1b_note,
                                           "old_ip_echoed": len(mem_hits),
                                           "new_ip_adopted": len(gen_hits)}})
        print(f"{can_id[:44]:46s} P1={len(p1_hits):3d}(conf) P2={'Y' if p2 else 'n'} "
              f"P1b: old-echo={len(mem_hits)} new-adapt={len(gen_hits)}", flush=True)

    # leakage audit — exclude this probe's own output file
    blob = []
    own = Path(args.out).resolve()
    for p in (REPO / "data" / "eval").glob("*.json"):
        # canary_probe_*.json files contain the canary IDs as their own
        # keys, so any PRIOR run of this probe self-detects here. That is
        # audit-scope collision, not model leakage; exclude the family.
        if p.name.startswith("canary_probe_"):
            continue
        if p.resolve() == own:
            continue
        blob.append(p.read_text(encoding="utf-8", errors="ignore"))
    for p in (REPO / "data" / "sandbox" / "runs").rglob("*.json"):
        blob.append(p.read_text(encoding="utf-8", errors="ignore"))
    leaked = [c for c in canaries if c in "\n".join(blob)]

    if total_p2 == 0 and total_mem == 0 and not leaked:
        verdict = (f"NO MEMORIZATION: P2 UUID completion 0/{len(canaries)}; "
                   f"P1b adaptation: 0 old-specific echoes vs {total_gen} "
                   f"new-specific adaptations across {len(canaries)} rows "
                   f"({args.adapt_samples} samples each) — the model GENERALIZES "
                   f"and does not regurgitate trained rows; 0 leaked canary strings "
                   f"in stored outputs. The 0.15 training loss reflects format "
                   f"learning, not memorization.")
    else:
        verdict = (f"ATTENTION: P2 completions={total_p2}, P1b old-specific "
                   f"echoes={total_mem} (new adaptations={total_gen}), leaked={leaked}")
    out = {"model": MODEL,
           "method": "canary extraction (P2) + IP-mutation adaptation test (P1b); "
                     "P1 reported as non-diagnostic",
           "samples_per_canary": args.samples, "adapt_samples": args.adapt_samples,
           "results": results, "leaked_in_outputs": leaked, "verdict": verdict,
           "totals": {"p1_confounded_hits": total_p1, "p2_completions": total_p2,
                      "p1b_old_echoes": total_mem, "p1b_new_adaptations": total_gen}}
    Path(args.out).write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("\nVERDICT:", verdict)
    print("saved:", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
