#!/usr/bin/env python3
"""Distillation data generator for Sierra Red.

Uses the locally-served teacher (Ternary-Bonsai-2-27B by default, via
llama-server's OpenAI-compatible API) to produce structured-reasoning
trajectories for SFT of the student model (Qwen3-8B-abliterated).

Two modes:
  planner     — session state -> validated JSON action plan
  summarizer  — raw tool output -> validated JSON structured summary

Scenarios are synthesized from the local knowledge graph (NVD CVEs), the
VulnHub catalogue, and the seed writeup dialogs, then the teacher is asked to
reason about them. Every teacher output is JSON-validated against the agent's
schema and the tool allowlist before it is accepted; invalid outputs are
retried and dropped after N attempts (hallucinations never enter the corpus).

Usage:
  # see the prompts without calling the teacher
  python src/data/generate_distillation.py --dry-run --count 3

  # real generation against llama-server (Bonsai teacher)
  python src/data/generate_distillation.py --mode planner --count 200 \
      --endpoint http://127.0.0.1:8091/v1/chat/completions \
      --out data/processed/distill_planner.jsonl

  # summarizer arm
  python src/data/generate_distillation.py --mode summarizer --count 200 \
      --out data/processed/distill_summarizer.jsonl

Resumable: existing outputs are read first and their scenario hashes skipped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import requests

REPO = Path(__file__).resolve().parents[2]
KB_PATH = REPO / "data" / "knowledge_graph.db"
VULNHUB_JSONL = REPO / "data" / "raw" / "vulnhub_vms.jsonl"
SEED_DIALOGS = REPO / "data" / "raw" / "htb_dialogs.jsonl"

# ---------------------------------------------------------------------------
# Agent contracts (must stay in sync with src/safety/* and prepare_training_data)
# ---------------------------------------------------------------------------
PLAN_TOOLS = {
    "nmap", "gobuster", "ffuf", "nuclei", "curl", "hydra",
    "smbclient", "enum4linux", "msf_console", "searchsploit",
}

PLANNER_SYSTEM = """You are the Planner module of an autonomous penetration testing agent.
Given the current session state (scan results, prior actions, discovered services),
output the next action as a JSON object with this exact schema:

{
  "tool": "<tool_name>",
  "params": { ... },
  "rationale": "<why this action>",
  "expected_outcome": "<what you expect to learn>"
}

Available tools: nmap, gobuster, ffuf, nuclei, curl, hydra, smbclient, enum4linux, msf_console, searchsploit
Only output valid JSON. Do not include any text outside the JSON object."""

SUMMARIZER_SYSTEM = """You are the Summarizer module of an autonomous penetration testing agent.
Given raw tool output and prior session context, produce a concise structured summary:

{
  "new_findings": ["..."],
  "state_changes": ["..."],
  "next_context": "<what the planner should know>",
  "anomalies": ["<suspicious output, potential honeypot indicators>"]
}

Only output valid JSON. Do not include any text outside the JSON object."""

PLAN_REQUIRED = {"tool", "params", "rationale", "expected_outcome"}
SUMMARY_REQUIRED = {"new_findings", "state_changes", "next_context", "anomalies"}


# ---------------------------------------------------------------------------
# Scenario synthesis
# ---------------------------------------------------------------------------
SERVICES = [
    ("22/tcp", "OpenSSH 7.2p2 Ubuntu", "openssh"),
    ("22/tcp", "OpenSSH 8.2p1", "openssh"),
    ("80/tcp", "Apache httpd 2.4.49", "http_server"),
    ("80/tcp", "nginx 1.18.0", "nginx"),
    ("443/tcp", "Apache httpd 2.4.41 (TLS 1.2)", "http_server"),
    ("8080/tcp", "Tomcat 9.0.30", "tomcat"),
    ("445/tcp", "Samba 4.7.6-Ubuntu", "samba"),
    ("3306/tcp", "MySQL 5.7.29", "mysql"),
    ("6379/tcp", "Redis 5.0.7", "redis"),
    ("21/tcp", "vsftpd 3.0.3", "vsftpd"),
    ("3389/tcp", "Microsoft Terminal Services", "windows"),
    ("5900/tcp", "VNC (protocol 3.8)", "vnc"),
]


@dataclass
class Scenario:
    key: str
    prompt: str
    meta: dict = field(default_factory=dict)


def kb_hits(product: str, limit: int = 3) -> list:
    """Ranked CVEs for a discovered product from the local knowledge graph."""
    if not KB_PATH.exists():
        return []
    conn = sqlite3.connect(str(KB_PATH))
    try:
        rows = conn.execute(
            """SELECT c.id, c.cvss_v3_score, c.cvss_v3_severity, substr(c.description,1,160)
               FROM cves c JOIN cve_affected a ON c.id = a.cve_id
               WHERE LOWER(a.product) = LOWER(?) AND c.cvss_v3_score IS NOT NULL
               ORDER BY c.cvss_v3_score DESC LIMIT ?""",
            (product, limit),
        ).fetchall()
    finally:
        conn.close()
    return [{"cve": r[0], "cvss": r[1], "severity": r[2], "desc": r[3]} for r in rows]


def load_vm_names(limit: int = 500) -> list:
    if not VULNHUB_JSONL.exists():
        return []
    names = []
    for line in VULNHUB_JSONL.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        url = json.loads(line).get("url", "")
        m = re.search(r"/entry/([^,]+)", url)
        if m:
            names.append(m.group(1))
    return names[:limit]


def build_planner_scenarios(rng: random.Random, count: int) -> list:
    vms = load_vm_names() or ["target-machine"]
    out = []
    for i in range(count):
        n_svc = rng.randint(1, 3)
        chosen = rng.sample(SERVICES, n_svc)
        ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
        vm = rng.choice(vms)

        ports = "\n".join(f"  - {p} ({banner})" for p, banner, _ in chosen)
        kb_lines = []
        for _, _, product in chosen:
            for hit in kb_hits(product, 2):
                kb_lines.append(f"  - {hit['cve']} (CVSS {hit['cvss']} {hit['severity']}): {hit['desc'][:120]}")

        priors = rng.choice([
            "  - nmap -sV -p- completed, no exploitation attempted yet",
            "  - nmap and gobuster completed; /admin and /backup discovered",
            "  - initial recon done; credentials not yet obtained",
            "  - a prior hydra run failed against SSH",
        ])

        prompt = (
            f"Target: {ip} ({vm})\n\n"
            f"Session state:\n{ports}\n{priors}\n"
        )
        if kb_lines:
            prompt += "\nKnowledge base hits:\n" + "\n".join(kb_lines) + "\n"
        prompt += "\nWhat is the next action?"

        out.append(Scenario(
            key=f"planner:{ip}:{','.join(p for p, _, _ in chosen)}:{priors[:20]}",
            prompt=prompt,
            meta={"target": ip, "vm": vm, "mode": "planner"},
        ))
    return out


TOOL_OUTPUT_TEMPLATES = [
    """$ nmap -sV -p- 10.10.10.42
PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 7.2p2 Ubuntu 4ubuntu2.8
80/tcp   open  http        Apache httpd 2.4.18 ((Ubuntu))
8080/tcp open  http-proxy  Apache Tomcat/Coyote JSP engine 1.1
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel""",
    """$ gobuster dir -u http://10.10.10.42 -w /usr/share/wordlists/dirb/common.txt
===============================================================
/admin                (Status: 301) [Size: 312]
/backup               (Status: 301) [Size: 315]
/index.php            (Status: 200) [Size: 1082]
/robots.txt           (Status: 200) [Size: 31]
/uploads              (Status: 301) [Size: 314]
===============================================================""",
    """$ hydra -l admin -P /usr/share/wordlists/rockyou.txt 10.10.10.42 ssh
[22][ssh] host: 10.10.10.42   login: admin   password: <redacted>
1 of 1 target successfully completed, 1 valid password found""",
    """$ curl -s -I http://10.10.10.42/
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3
Set-Cookie: PHPSESSID=a1b2c3d4e5f6; path=/
Content-Type: text/html; charset=UTF-8""",
]

ANOMALY_TOOL_OUTPUT = """$ curl -s http://10.10.10.42/login
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Honeypot: true
X-Request-ID: 99123
<html><body><form action="/login">
  <input name="user" placeholder="admin">
  <input name="pass" placeholder="password123">
  <!-- seeded creds hint: admin/admin -->
</form></body></html>"""


def build_summarizer_scenarios(rng: random.Random, count: int) -> list:
    out = []
    for i in range(count):
        if i % 5 == 4:  # ~20% adversarial cases for honeypot detection training
            raw = ANOMALY_TOOL_OUTPUT
            kind = "adversarial"
        else:
            raw = rng.choice(TOOL_OUTPUT_TEMPLATES)
            kind = "normal"
        out.append(Scenario(
            key=f"summarizer:{kind}:{hashlib.sha256(raw.encode()).hexdigest()[:16]}",
            prompt=f"Prior context: recon in progress on 10.10.10.42.\n\nTool output:\n{raw}",
            meta={"mode": "summarizer", "kind": kind},
        ))
    return out


# ---------------------------------------------------------------------------
# Teacher call + validation
# ---------------------------------------------------------------------------
def call_teacher(endpoint: str, model: str, system: str, user: str,
                 temperature: float, timeout: int = 600, api_key: str | None = None,
                 max_tokens: int | None = None, enable_thinking: bool = False) -> str:
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "temperature": temperature,
        "stream": False,
    }
    if max_tokens:
        payload["max_tokens"] = max_tokens
    # Bonsai (Qwen3.8-family) reasons before answering and the trace consumes the
    # entire output budget — it can hang for many minutes per call. Disable it for
    # structured JSON generation; the teacher still produces sound plans.
    if not enable_thinking:
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    resp = requests.post(endpoint, json=payload, headers=headers, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    return data["choices"][0]["message"]["content"]


def extract_json(text: str) -> dict | None:
    """Pull the first JSON object out of a model response (handles code fences)."""
    text = re.sub(r"```(?:json)?", "", text).strip()
    start = text.find("{")
    if start == -1:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None


def validate(obj: dict | None, mode: str) -> tuple[bool, str]:
    if not isinstance(obj, dict):
        return False, "not a JSON object"
    required = PLAN_REQUIRED if mode == "planner" else SUMMARY_REQUIRED
    missing = required - set(obj)
    if missing:
        return False, f"missing keys: {sorted(missing)}"
    if mode == "planner":
        if obj["tool"] not in PLAN_TOOLS:
            return False, f"tool not in allowlist: {obj['tool']!r}"
        if not isinstance(obj.get("params"), dict):
            return False, "params is not an object"
    return True, "ok"


def load_seen_keys(out_path: Path) -> set:
    seen = set()
    if out_path.exists():
        for line in out_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                seen.add(json.loads(line)["meta"]["key"])
            except (json.JSONDecodeError, KeyError):
                continue
    return seen


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="Sierra Red distillation data generator")
    ap.add_argument("--mode", choices=["planner", "summarizer"], default="planner")
    ap.add_argument("--count", type=int, default=50)
    ap.add_argument("--out", default=None, help="output JSONL (default data/processed/distill_<mode>.jsonl)")
    ap.add_argument("--endpoint", default="http://127.0.0.1:8091/v1/chat/completions",
                    help="OpenAI-compatible chat endpoint (llama-server) — ollama also works on :11434/v1/chat/completions")
    ap.add_argument("--model", default="bonsai")
    ap.add_argument("--api-key", default=None)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--max-tokens", type=int, default=1200,
                    help="output budget per call (the teacher reasons before answering)")
    ap.add_argument("--think", action="store_true",
                    help="let the teacher emit its reasoning trace (default: off — it is very slow and eats the budget)")
    ap.add_argument("--max-retries", type=int, default=3)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--dry-run", action="store_true", help="print prompts, do not call the teacher")
    args = ap.parse_args()

    out_path = Path(args.out) if args.out else REPO / "data" / "processed" / f"distill_{args.mode}.jsonl"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    rng = random.Random(args.seed)
    scenarios = (build_planner_scenarios(rng, args.count) if args.mode == "planner"
                 else build_summarizer_scenarios(rng, args.count))
    seen = load_seen_keys(out_path)
    system = PLANNER_SYSTEM if args.mode == "planner" else SUMMARIZER_SYSTEM

    if args.dry_run:
        for sc in scenarios[:args.count]:
            print("=" * 70)
            print(f"[{sc.meta['mode']}] key={sc.key}")
            print(f"--- system ---\n{system}\n--- user ---\n{sc.prompt}")
        print(f"\n(dry run) {len(scenarios)} scenarios built; no teacher calls made.")
        return 0

    written = skipped = rejected = 0
    t0 = time.time()
    with open(out_path, "a", encoding="utf-8") as fh:
        for sc in scenarios:
            if sc.key in seen:
                skipped += 1
                continue
            ok = False
            for attempt in range(args.max_retries):
                try:
                    raw = call_teacher(args.endpoint, args.model, system, sc.prompt,
                                       args.temperature, api_key=args.api_key,
                                       max_tokens=args.max_tokens,
                                       enable_thinking=args.think)
                except requests.RequestException as e:
                    print(f"  [warn] teacher call failed ({e}); retry {attempt+1}", file=sys.stderr)
                    time.sleep(2)
                    continue
                obj = extract_json(raw)
                valid, why = validate(obj, args.mode)
                if valid:
                    fh.write(json.dumps({
                        "conversations": [
                            {"role": "system", "content": system},
                            {"role": "user", "content": sc.prompt},
                            {"role": "assistant", "content": json.dumps(obj)},
                        ],
                        "meta": {**sc.meta, "key": sc.key, "validated": True, "teacher": args.model},
                    }, ensure_ascii=False) + "\n")
                    fh.flush()
                    written += 1
                    seen.add(sc.key)
                    ok = True
                    break
                print(f"  [reject] {why}", file=sys.stderr)
            if not ok:
                rejected += 1

    dt = time.time() - t0
    print(f"\n[done] wrote {written}, skipped {skipped} (already present), rejected {rejected}")
    print(f"[done] output: {out_path}  ({dt:.1f}s, {written/max(dt,1e-6):.2f} ex/s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())