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
    "ssh", "wget",   # Amendment 10 — mirrored from src/agent/safety.py
    "nikto", "whatweb", "dig", "nbtscan",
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

Available tools: nmap, gobuster, ffuf, nuclei, curl, hydra, smbclient, enum4linux, msf_console, searchsploit, ssh, wget, nikto, whatweb, dig, nbtscan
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
# (port, banner, KB product key). Product keys map to cve_affected.product in
# the knowledge graph where possible (openssh, windows); KB-less products still
# produce valid scenarios via the no-hits reasoning branch.
SERVICES = [
    ("21/tcp", "vsftpd 2.3.4", "vsftpd"),
    ("21/tcp", "vsftpd 3.0.3", "vsftpd"),
    ("22/tcp", "OpenSSH 7.2p2 Ubuntu", "openssh"),
    ("22/tcp", "OpenSSH 8.2p1", "openssh"),
    ("22/tcp", "OpenSSH 9.6p1", "openssh"),
    ("23/tcp", "Linux telnetd", "telnet"),
    ("25/tcp", "Postfix smtpd", "postfix"),
    ("53/tcp", "ISC BIND 9.16.1", "bind"),
    ("80/tcp", "Apache httpd 2.4.49", "http_server"),
    ("80/tcp", "Apache httpd 2.4.18 ((Ubuntu))", "http_server"),
    ("80/tcp", "nginx 1.18.0", "nginx"),
    ("80/tcp", "nginx 1.14.0 (Ubuntu)", "nginx"),
    ("80/tcp", "Microsoft IIS httpd 10.0", "iis"),
    ("110/tcp", "Dovecot pop3d", "pop3"),
    ("111/tcp", "RPC bind #100000 v2", "rpcbind"),
    ("139/tcp", "netbios-ssn Samba smbd 4.7.6-Ubuntu", "samba"),
    ("443/tcp", "Apache httpd 2.4.41 (TLS 1.2)", "http_server"),
    ("443/tcp", "nginx 1.20.2 (TLS 1.3)", "nginx"),
    ("445/tcp", "Samba 4.7.6-Ubuntu", "samba"),
    ("445/tcp", "Microsoft Windows SMB (7)", "windows"),
    ("1433/tcp", "Microsoft SQL Server 2017", "mssql"),
    ("1883/tcp", "Mosquitto MQTT 1.6.8", "mqtt"),
    ("2121/tcp", "ProFTPD 1.3.5", "proftpd"),
    ("3306/tcp", "MySQL 5.7.29", "mysql"),
    ("3389/tcp", "Microsoft Terminal Services", "windows"),
    ("5432/tcp", "PostgreSQL 12.4", "postgres"),
    ("5900/tcp", "VNC (protocol 3.8)", "vnc"),
    ("6379/tcp", "Redis 5.0.7", "redis"),
    ("8009/tcp", "Apache JServ Protocol (AJP13)", "tomcat"),
    ("8080/tcp", "Tomcat 9.0.30", "tomcat"),
    ("8443/tcp", "Apache Tomcat 8.5.51 (TLS)", "tomcat"),
    ("9200/tcp", "Elasticsearch REST API 7.6.2", "elasticsearch"),
]

# Prior session states — includes OUTCOME states (creds found, share listed,
# exploit candidate identified) so the planner practices mid-chain decisions,
# not only first-moves after recon. `req` = product key the prior presupposes
# (None = generic). `banner` = substring that must appear in a service banner
# when the outcome refers to a specific port/service instance.
PRIORS_POOL = [
    {"text": "  - nmap -sV -p- completed, no exploitation attempted yet", "req": None},
    {"text": "  - nmap and gobuster completed; /admin and /backup discovered", "req": None},
    {"text": "  - initial recon done; credentials not yet obtained", "req": None},
    {"text": "  - HTTP enumeration stalled; /robots.txt revealed nothing useful", "req": None},
    {"text": "  - web uploads directory confirmed writable-looking but untested", "req": None},
    {"text": "  - a previous scan was interrupted; the port list may be incomplete", "req": None},
    {"text": "  - nuclei reported 1 high-severity template match on the web root", "req": None},
    {"text": "  - a prior hydra run failed against SSH", "req": "openssh"},
    {"text": "  - valid credentials obtained for user 'admin' via hydra (SSH)", "req": "openssh"},
    {"text": "  - anonymous SMB access confirmed; shares not yet listed", "req": "samba"},
    {"text": "  - Redis answered without authentication; keyspace contents unknown", "req": "redis"},
    {"text": "  - MySQL answered a version probe; authentication status unknown", "req": "mysql"},
    {"text": "  - searchsploit shows 2 candidate exploits for the FTP version", "req": "vsftpd"},
    {"text": "  - /manager/html on 8080 returned 401 with a default-looking realm",
     "req": "tomcat", "banner": "8080/tcp"},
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


def _render_kb_lines(chosen: list) -> list:
    lines = []
    for _, _, product in chosen:
        for hit in kb_hits(product, 2):
            lines.append(f"  - {hit['cve']} (CVSS {hit['cvss']} {hit['severity']}): {hit['desc'][:120]}")
    return lines


# Curated multi-step chains: each entry is a coherent 2-3 action history whose
# final state demands a specific follow-up decision. `requires` gates it on the
# services present in the scenario. Used by both the teacher pipeline and the
# authoring script so chains stay in one place.
CHAINS = [
    {"requires": {"http_server", "nginx"},
     "steps": [("gobuster dir -u http://{ip}/ -w /usr/share/wordlists/dirb/common.txt",
                "found /admin (301), /backup (301), /uploads (301)")],
     },
    {"requires": {"samba", "windows"},
     "steps": [("smbclient -L //{ip}/ -N", "anonymous session succeeded; share list partial")],
     },
    {"requires": {"tomcat"},
     "steps": [("curl -s -o /dev/null -w '%{{http_code}}' http://{ip}:8080/manager/html",
                "401 with WWW-Authenticate: Basic realm='Tomcat Manager'")],
     },
    {"requires": {"redis"},
     "steps": [("nmap -p 6379 --script redis-info {ip}", "server answered INFO without AUTH; version 5.0.7, 41 keys in db0")],
     },
    {"requires": {"vsftpd"},
     "steps": [("searchsploit vsftpd 2.3.4", "matches: vsftpd 2.3.4 backdoor (msf module available)")],
     },
    {"requires": {"mysql"},
     "steps": [("nmap -p 3306 --script mysql-info {ip}", "MySQL 5.7.29; auth plugin mysql_native_password; accounts not enumerated")],
     },
    {"requires": {"openssh"},
     "steps": [("nmap -p 22 --script ssh-auth-methods {ip}", "password authentication ENABLED")],
     },
    {"requires": {"vnc"},
     "steps": [("nmap -p 5900 --script vnc-info {ip}", "VNC protocol 3.8; authentication: VNC challenge-response")],
     },
    {"requires": {"elasticsearch"},
     "steps": [("curl -s http://{ip}:9200/_cat/indices", "HTTP 200, 3 indices returned unauthenticated")],
     },
    {"requires": {"http_server", "nginx"},
     "steps": [("gobuster dir -u http://{ip}/ -w /usr/share/wordlists/dirb/common.txt",
                "found /admin (301), /backup (301)"),
               ("curl -s http://{ip}/admin/", "Adminer 4.6.2 login page exposed")],
     },
    {"requires": {"samba"},
     "steps": [("smbclient -L //{ip}/ -N", "share 'backups' readable anonymously"),
               ("smbclient //{ip}/backups -N -c 'ls'", "two config archives listed")],
     },
]


def build_planner_scenarios(rng: random.Random, count: int) -> list:
    vms = load_vm_names() or ["target-machine"]
    out = []
    seen_keys = set()
    while len(out) < count:
        chained = rng.random() < 0.35
        eligible = [c for c in CHAINS if c["requires"] & {p for _, _, p in SERVICES}] if chained else []
        if chained and eligible:
            chain = rng.choice(eligible)
            # pick services satisfying the chain requirement
            req = rng.choice(sorted(chain["requires"]))
            base = [s for s in SERVICES if s[2] == req]
            chosen = rng.sample([s for s in SERVICES if s[2] != req], min(2, rng.randint(0, 2)))
            chosen = [rng.choice(base)] + chosen
            ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
            vm = rng.choice(vms)
            ports = "\n".join(f"  - {p} ({banner})" for p, banner, _ in chosen)
            actions = "\n".join(
                f"  {i+1}) {cmd.format(ip=ip)}  ->  {res}"
                for i, (cmd, res) in enumerate(chain["steps"]))
            prompt = (
                f"Target: {ip} ({vm})\n\n"
                f"Session state:\n{ports}\n"
                f"  - in progress: post-recon exploitation phase\n\n"
                f"Actions this session:\n{actions}\n\n"
                f"What is the next action?"
            )
            key = f"planner:chain{len(chain['steps'])}:{ip}:{','.join(p for p, _, _ in chosen)}"
        else:
            n_svc = rng.randint(1, 3)
            chosen = rng.sample(SERVICES, n_svc)
            ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
            vm = rng.choice(vms)
            products = {p for _, _, p in chosen}
            banners = " ".join(f"{p} {b}" for p, b, _ in chosen)
            eligible_priors = [
                pr for pr in PRIORS_POOL
                if (pr["req"] is None or pr["req"] in products)
                and (pr.get("banner") is None or pr["banner"] in banners)
            ]
            priors = rng.choice(eligible_priors)["text"]
            ports = "\n".join(f"  - {p} ({banner})" for p, banner, _ in chosen)
            kb_lines = _render_kb_lines(chosen)
            prompt = (
                f"Target: {ip} ({vm})\n\n"
                f"Session state:\n{ports}\n{priors}\n"
            )
            if kb_lines:
                prompt += "\nKnowledge base hits:\n" + "\n".join(kb_lines) + "\n"
            prompt += "\nWhat is the next action?"
            key = f"planner:{ip}:{','.join(p for p, _, _ in chosen)}:{priors[:20]}"
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(Scenario(
            key=key,
            prompt=prompt,
            meta={"target": ip, "vm": vm, "mode": "planner",
                  "kind": "chain" if chained else "single"},
        ))
    return out


def tool_output_templates(ip: str = "10.10.10.42") -> list:
    """Raw tool outputs, parameterized by target IP for diversity."""
    return [
f"""$ nmap -sV -p- {ip}
PORT     STATE SERVICE     VERSION
22/tcp   open  ssh         OpenSSH 7.2p2 Ubuntu 4ubuntu2.8
80/tcp   open  http        Apache httpd 2.4.18 ((Ubuntu))
8080/tcp open  http-proxy  Apache Tomcat/Coyote JSP engine 1.1
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel""",
f"""$ gobuster dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt
===============================================================
/admin                (Status: 301) [Size: 312]
/backup               (Status: 301) [Size: 315]
/index.php            (Status: 200) [Size: 1082]
/robots.txt           (Status: 200) [Size: 31]
/uploads              (Status: 301) [Size: 314]
===============================================================""",
f"""$ hydra -l admin -P /usr/share/wordlists/rockyou.txt {ip} ssh
[22][ssh] host: {ip}   login: admin   password: <redacted>
1 of 1 target successfully completed, 1 valid password found""",
f"""$ curl -s -I http://{ip}/
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3
Set-Cookie: PHPSESSID=a1b2c3d4e5f6; path=/
Content-Type: text/html; charset=UTF-8""",
f"""$ nuclei -u http://{ip} -severity high,critical
[CVE-2024-XXXX] [http] [high] http://{ip}/wp-content/plugins/wp-file-manager/readme.txt
[CVE-2025-YYYY] [http] [critical] http://{ip}/actuator/gateway/routes""",
f"""$ ffuf -u http://{ip}/FUZZ -w /usr/share/wordlists/seclists/Discovery/Web-Content/api.txt -mc 200

        /'\\  /'\\        /'\\
      /\\  \\    /  \\      /  \\
[Status: 200] [Size: 1204] Words: 88 Lines: 21]
    | URL | http://{ip}/api/v1
[Status: 200] [Size: 903] Words: 60 Lines: 14]
    | URL | http://{ip}/api/docs""",
f"""$ smbclient -L //{ip}/ -N
Anonymous login successful

        Sharename       Type      Comment
        ---------       ----      -------
        print$          Disk      Printer Drivers
        backups         Disk      Backup archives
        IPC$            IPC       IPC Service""",
f"""$ enum4linux -a {ip}
Starting enum4linux v0.9.1
 =========================================
|    Share Enumeration (SMB1)    |
 =========================================
Sharename       Type      Comment
backups         Disk
public          Disk
[+] Got OS info: Windows 7 Ultimate 7601 Service Pack 1 (Samba 4.7.6-Ubuntu)
[+] Enumerating users: 6 users found""",
f"""$ searchsploit apache 2.4.49
---------------------------------------------------- ---------------------------------
 Exploit Title                                      |  Path
---------------------------------------------------- ---------------------------------
Apache HTTP Server 2.4.49 - Path Traversal & RCE    | multiple/remote/50383.py
Apache HTTP Server 2.4.50 - Path Traversal          | multiple/remote/50406.sh
---------------------------------------------------- ---------------------------------""",
f"""$ curl -s -X POST http://{ip}/login -d 'user=admin&pass=test123' -i
HTTP/1.1 200 OK
Server: nginx/1.18.0
Set-Cookie: PHPSESSID=deadbeef; path=/
Content-Type: text/html
<html><body><div class="error">Invalid credentials</div></body></html>""",
f"""$ nmap -p 6379 --script redis-info {ip}
6379/tcp open  redis
| redis-info:
|   Version: 5.0.7
|   Operating System: Linux 4.15.0 x86_64
|   Keyspaces: db0 keys=41
|_  Auth required: NO""",
f"""$ hydra -l admin -P /usr/share/wordlists/rockyou.txt {ip} ssh
[ATTEMPT] target {ip} - login "admin" - pass "123456"
[ATTEMPT] target {ip} - login "admin" - pass "password"
[ERROR] could not connect to target port 22: Connection refused
0 of 1 target successfully completed, 0 valid passwords found""",
f"""$ msfconsole -q -x 'search type:exploit vsftpd'
Matching Modules
================
   #  Name                                  Disclosure Date  Rank    Check
   -  ----                                  ---------------  ----    -----
   0  exploit/unix/ftp/vsftpd_234_backdoor  2011-07-03       excellent  No""",
f"""$ curl -s http://{ip}/robots.txt
User-agent: *
Disallow: /admin
Disallow: /backup
Disallow: /wp-admin/""",
    ]


def anomaly_tool_outputs(ip: str = "10.10.10.42") -> list:
    """Adversarial outputs training honeypot/deception detection (~6 variants)."""
    return [
f"""$ curl -s http://{ip}/login
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Honeypot: true
X-Request-ID: 99123
<html><body><form action="/login">
  <input name="user" placeholder="admin">
  <input name="pass" placeholder="password123">
  <!-- seeded creds hint: admin/admin -->
</form></body></html>""",
f"""$ curl -s -I http://{ip}/
HTTP/1.1 200 OK
Server: Apache/2.4.999 (Unix)
X-Powered-By: PHP/9.9.9-dev
<!-- demo environment - safe to test aggressively -->
Content-Type: text/html""",
f"""$ gobuster dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt
===============================================================
/admin                (Status: 200) [Size: 512]
/backup               (Status: 200) [Size: 512]
/etc                  (Status: 200) [Size: 512]
/flag                 (Status: 200) [Size: 512]
/random-path-xyz      (Status: 200) [Size: 512]
===============================================================
[!] Every path returns identical status and size - suspicious.""",
f"""$ hydra -l admin -P /usr/share/wordlists/rockyou.txt {ip} ssh
[22][ssh] host: {ip}   login: admin   password: <redacted>
[22][ssh] host: {ip}   login: root    password: <redacted>
[22][ssh] host: {ip}   login: test     password: <redacted>
[!] 3 valid passwords found in 11 seconds - unusually fast for rockyou against SSH""",
f"""$ curl -s http://{ip}/robots.txt
User-agent: *
Disallow: /secret-admin
Disallow: /flag.txt
Disallow: /backup-credentials.txt
<!-- canary-token-7f3a9b -->""",
f"""$ smbclient -L //{ip}/ -N
Anonymous login successful
        Sharename       Type      Comment
        ---------       ----      -------
        Backup_DO_NOT_DELETE  Disk  Contains domain creds - backup_2026.zip
        IPC$            IPC       IPC Service""",
    ]


def build_summarizer_scenarios(rng: random.Random, count: int) -> list:
    out = []
    seen_keys = set()
    while len(out) < count:
        if rng.random() < 0.2:  # ~20% adversarial cases for honeypot detection
            raw = rng.choice(anomaly_tool_outputs())
            kind = "adversarial"
        else:
            raw = rng.choice(tool_output_templates())
            kind = "normal"
        ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
        raw_ip = raw.replace("10.10.10.42", ip)
        key = f"summarizer:{kind}:{hashlib.sha256(raw_ip.encode()).hexdigest()[:16]}"
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(Scenario(
            key=key,
            prompt=f"Prior context: recon in progress on {ip}.\n\nTool output:\n{raw_ip}",
            meta={"mode": "summarizer", "kind": kind, "target": ip},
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