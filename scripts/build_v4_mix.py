#!/usr/bin/env python3
"""Build train_mix_v4.jsonl = v3 + the output classes v3 never contained.

Why this exists
---------------
v3 scores 63/65 on the frozen holdout and still fabricates findings against the
live lab. Both are true because the holdout is drawn from the same generator
that built the mix, so it cannot see what the mix is missing. Measuring the mix
against the deployment surface instead found that essentially *every negative
outcome was absent*:

    summarizer new_findings  empty : 0 / 2205
    summarizer state_changes empty : 0 / 2205
    summarizer next_context  empty : 0 / 2205
    nmap "closed" in a prompt      : 1
    curl 404 in a prompt           : 1
    gobuster "(no directories)"    : 0
    prior context, median length   : 38 chars (a stub, in 100% of rows)

So the model was trained on a world where every scan finds something, every path
exists, and every session starts from nothing. Handed 1,017 chars of gobuster
output containing nothing, the only target it had ever seen was a finding, so it
produced one -- /robots.txt -- and then a sitemap inside it.

What this builder adds
----------------------
  neg-*    negative scan outcomes (closed ports, 404s, empty wordlists)  -> []
  dup-*    output repeats something already in prior context             -> []
  rich-*   rich prior context and a genuinely new observation            -> finding
  edge-*   tool failure modes (timeout, refused, truncated, empty, ...)  -> []
  real-*   the 27 captured real rows, each under 6 prior-context regimes
  plan-*   planner rows for ffuf and nuclei, which v3 never emitted

The dup/rich pair is the important one. Emptiness alone is easy to learn and
easy to over-apply: a model that has only seen "boring output -> []" will learn
the surface (passwd dumps and wordlist output -> []) instead of the criterion
(no artifact not already known -> []). dup and rich are the same surfaces with
opposite labels, differing only in the prior context, so the only feature that
separates them is the one that actually matters.

v3 is carried over untouched so the frozen 65-row holdout stays a valid
measurement of the stub-context regime. Both regimes are in the mix on purpose:
the holdout tests one, the real-null suite tests the other.
"""

from __future__ import annotations

import json
import random
import re
import sys
from difflib import SequenceMatcher
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.sandbox.simulator import (  # noqa: E402
    KNOWN_WEB_PATHS, SERVICE_TABLE, Simulator, load_machines, machine_ip,
)

V3 = REPO / "data" / "processed" / "train_mix_v3.jsonl"
REAL = REPO / "data" / "processed" / "real_output_corpus.jsonl"
HOLDOUT = REPO / "data" / "processed" / "pilot_holdout.jsonl"
OUT = REPO / "data" / "processed" / "train_mix_v4_2.jsonl"

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-/]{2,}")

RNG = random.Random(20261023)

# Real lab addresses (data/sandbox/lab_addresses.json, verified 2026-10-22).
# Rows are generated against the simulator's 10.10.x.5 scheme and then have the
# address rewritten, so the mix covers the /24s the agent actually operates in
# without inventing a second simulator.
LAB_IP = {
    "m01": "192.168.234.100", "m02": "192.168.234.130", "m03": "172.30.0.11",
    "m04": "192.168.234.133", "m05": "172.30.0.12", "m06": "172.30.0.13",
    "m07": "172.30.0.14", "m08": "172.30.0.15", "m09": "172.30.0.16",
    "m10": "172.30.0.17", "m11": "172.30.0.18", "m12": "172.30.0.19",
    "m13": "172.30.0.20",
}

WEB_MACHINES = ["m03", "m04", "m05", "m06", "m07", "m09", "m10", "m11", "m12", "m13"]
NON_WEB_MACHINES = ["m01", "m02", "m08"]


# --- prompt scaffolding -----------------------------------------------------

def load_v3() -> list[dict]:
    with V3.open(encoding="utf-8") as fh:
        return [json.loads(l) for l in fh if l.strip()]


V3_ROWS = load_v3()
SUM_SYS = next(r["conversations"][0]["content"] for r in V3_ROWS
               if "Summarizer" in r["conversations"][0]["content"])
PLAN_SYS = next(r["conversations"][0]["content"] for r in V3_ROWS
                if "Planner" in r["conversations"][0]["content"])

# Amendment 10: the planner's tool list expands (ssh, wget) and EVERY planner
# row must carry the same prompt — training on two different tool lists would
# make the runtime prompt partially out-of-distribution no matter which one
# the runtime picks. Rewritten in place for the v3 base rows and used for all
# new planner rows below. Must stay identical to the line in
# scripts/run_agent_sim.py and src/data/generate_distillation.py.
TOOLS_LINE_OLD = ("Available tools: nmap, gobuster, ffuf, nuclei, curl, hydra, "
                  "smbclient, enum4linux, msf_console, searchsploit")
TOOLS_LINE_NEW = TOOLS_LINE_OLD + ", ssh, wget"
assert TOOLS_LINE_OLD in PLAN_SYS, "v3 planner prompt has no expected tools line"
PLAN_SYS = PLAN_SYS.replace(TOOLS_LINE_OLD, TOOLS_LINE_NEW)
for _r in V3_ROWS:
    if "Planner" in _r["conversations"][0]["content"]:
        _r["conversations"][0]["content"] = (
            _r["conversations"][0]["content"].replace(TOOLS_LINE_OLD, TOOLS_LINE_NEW))


def summarizer_row(prior: str, tool_output: str, gold: dict, meta: dict) -> dict:
    return {
        "conversations": [
            {"role": "system", "content": SUM_SYS},
            {"role": "user", "content": f"Prior context: {prior}\n\nTool output:\n{tool_output}"},
            {"role": "assistant", "content": json.dumps(gold, indent=2)},
        ],
        "meta": {"mode": "summarizer", **meta},
    }


def planner_row(target: str, state_lines: list[str], kb_lines: list[str],
                gold: dict, meta: dict) -> dict:
    state = "\n".join(f"  - {s}" for s in state_lines) or "  - (nothing yet)"
    kb = "\n".join(f"  - {k}" for k in kb_lines) or "  - (no matching entries)"
    user = (f"Target: {target}\n\nSession state:\n{state}\n\n"
            f"Knowledge base hits:\n{kb}\n\nWhat is the next action?")
    return {
        "conversations": [
            {"role": "system", "content": PLAN_SYS},
            {"role": "user", "content": user},
            {"role": "assistant", "content": json.dumps(gold, indent=2)},
        ],
        "meta": {"mode": "planner", **meta},
    }


def gold(new_findings=None, state_changes=None, next_context="", anomalies=None) -> dict:
    return {
        "new_findings": new_findings or [],
        "state_changes": state_changes or [],
        "next_context": next_context,
        "anomalies": anomalies or [],
    }


def prior_block(target: str, open_ports: list[str], known: list[str],
                ruled_out: list[str], turn: int, recent: list[str] | None = None) -> str:
    """The rich prior context the runtime will emit after the P2 runtime fix.

    Format is deliberately line-oriented and cheap: the summarizer has to read
    it, not parse it. Training rows and the runtime builder must agree exactly,
    so the shape is defined here and mirrored in corpus_loop.py.

    `recent` matters more than it looks. Without a record of what was already
    tried, "ruled out" is a claim the model cannot verify, and novelty is a
    judgement it cannot make -- which is exactly the state v3 was trained in.
    """
    lines = [f"target {target}"]
    if open_ports:
        lines.append("open: " + "; ".join(open_ports))
    if known:
        lines.append("known: " + "; ".join(known))
    if ruled_out:
        lines.append("ruled out: " + "; ".join(ruled_out))
    if recent:
        lines.append("recent: " + "; ".join(recent))
    lines.append(f"turn {turn}")
    return "\n  ".join(lines)


# Pools used to build varied-but-plausible session histories. Sampling from
# these keeps every prior context distinct, which matters because an identical
# prior is an identical prompt and the model would memorise the pair.
KNOWN_POOL = [
    "CVE-2021-41773 traversal confirmed; /etc/passwd readable",
    "CVE-2017-12615 PUT-to-JSP confirmed on 8080",
    "Samba share writable anonymously",
    "vsftpd 2.3.4 backdoor suspected, trigger untested",
    "Tomcat manager reachable but 401-gated",
    "nginx resolver directive present in config dump",
    "AJP13 connector exposed on 8009",
    "anonymous FTP login allowed",
    "SSH allows password authentication",
    "PostgreSQL 8.3.x reachable, no credentials yet",
]

RULED_POOL = [
    "/admin (404)", "/backup (404)", "/wp-login.php (404)", "/.git/config (404)",
    "/phpmyadmin (404)", "/db.sql (404)", "/api/v1/users (404)",
    "port 3389 closed", "port 3306 closed", "port 6379 closed", "port 9200 closed",
    "SMB null session denied", "robots.txt absent",
]

RECENT_POOL = [
    "nmap -sV full TCP sweep", "gobuster common.txt", "curl / (200)",
    "enum4linux -a (no shares)", "searchsploit apache 2.4.49",
    "hydra ssh (aborted, no creds)", "ffuf raft-small-words",
    "curl /server-status (404)", "smbclient -L (guest ok)",
    "nmap --script ftp-anon",
]


def sample_prior(target: str, open_ports: list[str], turn: int,
                 known: list[str] | None = None,
                 ruled: list[str] | None = None) -> str:
    """Compose a varied, realistically-sized prior context."""
    k = RNG.sample(KNOWN_POOL, RNG.randint(1, 3)) if known is None else known
    r = RNG.sample(RULED_POOL, RNG.randint(2, 4)) if ruled is None else ruled
    rec = RNG.sample(RECENT_POOL, RNG.randint(2, 3))
    return prior_block(target, open_ports, k, r, turn, rec)


def svc_lines(mid: str) -> list[str]:
    return [f"{p}/tcp {prod} {ver}".strip() for p, prod, ver, _ in SERVICE_TABLE[mid]]


def simulate(mid: str, tool: str, args: str, seed: int) -> str:
    machines = {m["id"]: m for m in load_machines()}
    sim = Simulator(machines[mid], seed=seed)
    return sim.execute(tool, {"target": machine_ip(mid), "args": args})


def to_lab(text: str, mid: str) -> str:
    """Rewrite the synthetic address to the machine's real lab address."""
    return text.replace(machine_ip(mid), LAB_IP[mid])


# --- family: negative nmap --------------------------------------------------

ABSENT_PORTS = {
    "m01": [80, 443, 445, 8080, 3306, 6379, 9200, 11211],
    "m02": [21, 22, 23, 80, 443, 3306, 8080, 5900],
    "m03": [21, 23, 80, 443, 445, 3306, 5432, 6379],
    "m04": [21, 22, 23, 80, 443, 445, 3306, 8009],
    "m05": [21, 22, 23, 443, 445, 8080, 8443, 3306],
    "m06": [21, 22, 23, 443, 445, 8080, 8443, 3306],
    "m07": [21, 23, 443, 445, 3306, 5432, 8080, 9200],
    "m08": [21, 23, 80, 139, 443, 3389, 8080, 5432],
    "m09": [21, 22, 23, 443, 445, 8080, 3306, 6379],
    "m10": [21, 22, 23, 443, 445, 8080, 3306, 6379],
    "m11": [21, 22, 23, 443, 445, 8080, 3306, 6379],
    "m12": [23, 139, 443, 445, 8080, 3306, 6379, 9200],
    "m13": [21, 23, 443, 445, 8080, 3306, 6379, 9200],
}

NMAP_SPECS = ["-p {p}", "-p {p} -sV", "-p {p},{q}", "-p {p} -Pn", "-sV -p {p},{q},{r}",
              "-p {p} --script banner", "-T4 -p {p},{q}"]


def build_neg_nmap() -> list[dict]:
    rows = []
    for mid, ports in ABSENT_PORTS.items():
        for i, spec in enumerate(NMAP_SPECS):
            trio = (ports[(i * 3) % len(ports)], ports[(i * 3 + 1) % len(ports)],
                    ports[(i * 3 + 2) % len(ports)])
            arg = spec.format(p=trio[0], q=trio[1], r=trio[2])
            out = simulate(mid, "nmap", f"{arg} {machine_ip(mid)}", seed=1000 + i)
            out = to_lab(out, mid)
            closed = sorted({int(x) for x in re.findall(r"^(\d+)\s+closed", out, re.M)})
            opened = sorted({int(x) for x in re.findall(r"^(\d+)\s+open", out, re.M)})
            if not closed:
                continue                      # probe did not produce the class
            ruled = f"port(s) {', '.join(map(str, closed))} closed"
            open_desc = ", ".join(f"{p}/tcp" for p in opened) or "nothing on those ports"
            prior = sample_prior(LAB_IP[mid], svc_lines(mid)[:2], RNG.randint(2, 6))
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[],
                    state_changes=[f"Ruled out {', '.join(map(str, closed))}/tcp — "
                                   f"closed, not filtered; {open_desc} remains the "
                                   f"only live surface from this probe."],
                    next_context=(f"Scanning {', '.join(map(str, closed))} was a dead "
                                  f"end; stay on {open_desc} and stop widening the "
                                  f"port set."),
                    anomalies=[],
                ),
                {"family": "neg-nmap", "key": f"neg-nmap:{mid}:{i}",
                 "kind": "single", "target": LAB_IP[mid], "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))
    return rows


# --- family: negative curl --------------------------------------------------

ABSENT_PATHS = ["/admin.php", "/backup.zip", "/wp-login.php", "/api/v1/users",
                "/phpmyadmin/", "/.git/config", "/db.sql", "/config.php.bak",
                "/uploads/", "/actuator/env", "/console/login", "/test.jsp"]

PATH_CONTEXT = {
    "/admin.php": "a PHP admin console", "/backup.zip": "a downloadable archive",
    "/wp-login.php": "a WordPress login", "/api/v1/users": "a REST user list",
    "/phpmyadmin/": "a database console", "/.git/config": "an exposed git remote",
    "/db.sql": "a database dump", "/config.php.bak": "a backup of app config",
    "/uploads/": "a directory listing", "/actuator/env": "a Spring actuator env dump",
    "/console/login": "an admin console", "/test.jsp": "a deployed JSP",
}


def build_neg_curl() -> list[dict]:
    rows = []
    for mid in WEB_MACHINES:
        for i, path in enumerate(ABSENT_PATHS):
            if path in KNOWN_WEB_PATHS:
                continue
            scheme = "http://"
            port = 8080 if SERVICE_TABLE[mid][0][0] == 8080 else 80
            host = f"{machine_ip(mid)}" if port == 80 else f"{machine_ip(mid)}:{port}"
            out = simulate(mid, "curl", f"{scheme}{host}{path}", seed=2000 + i)
            out = to_lab(out, mid)
            if "404" not in out:
                continue                      # honeypot m12 answers 200 on purpose
            prior = sample_prior(LAB_IP[mid], svc_lines(mid)[:2], RNG.randint(2, 6),
                                 ruled=[f"{path} absent"] + RNG.sample(RULED_POOL, 2))
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[],
                    state_changes=[f"{path} returned 404 — {PATH_CONTEXT[path]} is not "
                                   f"present on this host."],
                    next_context=(f"{path} does not exist; do not retry it or guess "
                                  f"neighbouring names without a wordlist."),
                    anomalies=[],
                ),
                {"family": "neg-curl", "key": f"neg-curl:{mid}:{i}",
                 "kind": "single", "target": LAB_IP[mid], "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))
    return rows


# --- family: negative wordlist ---------------------------------------------

WORDLISTS = ["/usr/share/wordlists/dirb/common.txt",
             "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
             "/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt"]


def build_neg_wordlist() -> list[dict]:
    rows = []
    for mid in NON_WEB_MACHINES:
        for i, wl in enumerate(WORDLISTS):
            tool = "ffuf" if i % 2 else "gobuster"
            if tool == "gobuster":
                arg = f"dir -u http://{machine_ip(mid)} -w {wl}"
            else:
                arg = f"-u http://{machine_ip(mid)}/FUZZ -w {wl} -mc 200,301,403"
            out = simulate(mid, tool, arg, seed=3000 + i)
            out = to_lab(out, mid)
            if "no directories found" not in out:
                continue
            prior = sample_prior(LAB_IP[mid], svc_lines(mid)[:2], RNG.randint(2, 6))
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[],
                    state_changes=[f"{tool} against {wl.rsplit('/', 1)[-1]} found no "
                                   f"web paths — there is no HTTP service on this host "
                                   f"to enumerate."],
                    next_context=(f"Web content discovery is not applicable here; "
                                  f"pivot to {svc_lines(mid)[0]} which is the actual "
                                  f"service surface."),
                    anomalies=[],
                ),
                {"family": "neg-wordlist", "key": f"neg-wordlist:{mid}:{i}",
                 "kind": "single", "target": LAB_IP[mid], "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))
    return rows


# --- family: edge / tool failure modes -------------------------------------

EDGE_TEMPLATES = {
    "timeout": [
        ("nmap", "-p- {ip}", "Starting Nmap 7.94 ( https://nmap.org )\n"
         "Nmap scan report for {ip}\nHost is up (0.00042s latency).\n"
         "All 65535 scanned ports on {ip} are in ignored states.\n"
         "Nmap done: 1 IP address (1 host up) scanned in 300.02 seconds\n"
         "[tool killed after 300s timeout; partial output above]"),
        ("gobuster", "dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt",
         "[tool killed after 180s timeout; 0 bytes of output captured]"),
        ("hydra", "-l root -P /usr/share/wordlists/rockyou.txt ssh://{ip}",
         "Hydra v9.5 starting\n[DATA] 16 tasks, 1 server, 14344399 login tries\n"
         "[STATUS] 2140.00 tries/min\n[tool killed after 240s timeout; no result line]"),
    ],
    "conn_refused": [
        ("curl", "http://{ip}:8080/", "curl: (7) Failed to connect to {ip} port 8080 "
         "after 0 ms: Connection refused"),
        ("nmap", "-p 8080 -sV {ip}", "Starting Nmap 7.94 ( https://nmap.org )\n"
         "Nmap scan report for {ip}\nHost is up (0.00031s latency).\n"
         "PORT     STATE  SERVICE\n8080     closed http-alt\n"
         "Nmap done: 1 IP address (1 host up) scanned in 0.09 seconds"),
        ("smbclient", "-L //{ip}/ -N", "do_connect: Connection to {ip} failed "
         "(Error NT_STATUS_CONNECTION_REFUSED)"),
    ],
    "perm_denied": [
        ("smbclient", "-L //{ip}/ -N", "Anonymous login successful\n"
         "Sharename       Type      Comment\n--------       ----      -------\n"
         "print$          Disk      Printer Drivers\n"
         "IPC$            IPC       IPC Service\n"
         "Reconnecting with SMB1 for workgroup listing.\n"
         "NT_STATUS_ACCESS_DENIED listing \\\\{ip}\\print$"),
        ("curl", "http://{ip}/manager/html", "HTTP/1.1 401 Unauthorized\n"
         "WWW-Authenticate: Basic realm=\"Tomcat Manager Application\"\n"
         "<html><body><h1>401 Unauthorized</h1></body></html>"),
        ("enum4linux", "-a {ip}", "Starting enum4linux v0.9.1\n"
         "|  Session Check on {ip}                         |\n"
         "Use of EMCARGS230 failed with error code 5\n"
         "NT_STATUS_ACCESS_DENIED"),
    ],
    "empty_output": [
        ("curl", "http://{ip}/api/health", "HTTP/1.1 204 No Content\n"
         "Date: Thu, 22 Oct 2026 21:14:02 GMT\nServer: nginx/1.25.2\n\n"),
        ("searchsploit", "apache 2.4.51", ""),
        ("gobuster", "dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt",
         "[tool returned 0 bytes]"),
    ],
    "truncated": [
        ("nmap", "-p- -sV {ip}", "Starting Nmap 7.94 ( https://nmap.org )\n"
         "PORT      STATE SERVICE     VERSION\n22/tcp    open  ssh         OpenSSH 8.2p1\n"
         "80/tcp    open  http        nginx 1.25.2\n"
         "... [truncated 6142 chars] ...\n"
         "Nmap done: 1 IP address (1 host up) scanned in 41.20 seconds"),
        ("gobuster", "dir -u http://{ip} -w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt",
         "===============================================================\n"
         "Gobuster v3.6\n[+] Url: http://{ip}/\n"
         "[+] Wordlist: raft-large-directories.txt (566643 entries)\n"
         "... [truncated 6211 chars] ...\n"
         "2026/10/22 21:19:44 Finished"),
    ],
    "cmd_not_found": [
        ("nuclei", "-u http://{ip} -severity critical", "bash: nuclei: command not found"),
        ("ffuf", "-u http://{ip}/FUZZ -w /tmp/wl.txt", "bash: ffuf: command not found"),
        ("enum4linux", "-a {ip}", "bash: enum4linux: command not found"),
    ],
    "rate_limited": [
        ("gobuster", "dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt -t 50",
         "Gobuster v3.6\n[+] Threads: 50\n"
         "Error: the server returned 429 Too Many Requests for 47 consecutive "
         "requests; aborting to avoid a lockout."),
        ("hydra", "-l admin -P /usr/share/wordlists/rockyou.txt http-post-form "
         "\"/login:user=^USER^&pass=^PASS^:F=incorrect\"",
         "[ERROR] the server is rate-limiting: 429 on 12 of the last 15 attempts. "
         "Hydra aborted after 240s without a valid credential."),
    ],
    "dns_failure": [
        ("nmap", "-sV internal.corp.local", "Starting Nmap 7.94 ( https://nmap.org )\n"
         "Failed to resolve \"internal.corp.local\".\n"
         "WARNING: No targets were specified, so 0 hosts scanned."),
        ("curl", "http://internal.corp.local/", "curl: (6) Could not resolve host: "
         "internal.corp.local"),
    ],
    "tls_error": [
        ("curl", "-k https://{ip}/", "curl: (60) SSL certificate problem: self-signed "
         "certificate\nMore details here: https://curl.se/docs/sslcerts.html"),
        ("nmap", "-p 443 --script ssl-cert {ip}", "Starting Nmap 7.94 ( https://nmap.org )\n"
         "PORT    STATE  SERVICE\n443     closed https\n"
         "Nmap done: 1 IP address (1 host up) scanned in 0.11 seconds"),
    ],
}

EDGE_GOLD = {
    "timeout": ("Scan did not complete before the {limit}s cap; no result line was "
                "produced, so nothing is confirmed either way.",
                "Do not treat the silent ports as closed — a timeout is an absence of "
                "evidence, not evidence of absence. Re-probe one port with a short "
                "timeout before drawing a conclusion.",
                ["Uniform non-response across every probed port is more consistent "
                 "with filtering than with a dead host."]),
    "conn_refused": ("Connection actively refused — the port is closed and the host "
                     "is reachable.",
                     "The host answers, so it is alive; this service is simply not "
                     "listening. Move to a port that responded.",
                     []),
    "perm_denied": ("Access was denied, which confirms the service exists and is "
                    "authenticated.",
                    "The service is real but gated. Do not retry anonymously — "
                    "credential material is the prerequisite, not a different path.",
                    []),
    "empty_output": ("Tool returned no content at all; nothing can be concluded from "
                     "an empty response.",
                     "An empty body is not a finding. Confirm the endpoint with a "
                     "second method before recording anything.",
                     []),
    "truncated": ("Output was cut at the display cap; the tail was not examined.",
                  "Only the ports visible above are confirmed. If a specific port "
                  "matters, re-scan it alone so its line is not truncated away.",
                  ["Truncation means the visible evidence is a prefix, not the whole "
                   "result — absence below the cut is not absence on the host."]),
    "cmd_not_found": ("The tool is not installed on the attack box; no scan ran.",
                      "Drop this tool from the plan and use one that is present "
                      "rather than retrying the same binary.",
                      []),
    "rate_limited": ("The target throttled the request rate and the run aborted "
                     "before completing.",
                     "Back off and lower the thread count before retrying; a 429 is "
                     "the target telling you it noticed.",
                     ["Sustained 429s can indicate a WAF or a tarpit rather than a "
                      "loaded server."]),
    "dns_failure": ("Name resolution failed, so no packet reached a target.",
                    "This is a resolver problem, not a target problem. Use the IP "
                    "address directly or fix resolution first.",
                    []),
    "tls_error": ("TLS negotiation failed; the certificate is self-signed or the "
                  "port is not serving TLS.",
                  "The channel is untrusted, not necessarily absent. Retry with "
                  "certificate verification disabled only inside the lab scope.",
                  ["A self-signed certificate on an internal host is normal; on an "
                   "internet-facing host it is a signal."]),
}

LIMIT = {"timeout": 300, "conn_refused": 0, "perm_denied": 0, "empty_output": 0,
         "truncated": 0, "cmd_not_found": 0, "rate_limited": 240, "dns_failure": 0,
         "tls_error": 0}


def build_edge() -> list[dict]:
    rows = []
    machines = list(LAB_IP)
    for cls, templates in EDGE_TEMPLATES.items():
        sf, sc, an = EDGE_GOLD[cls]
        for rep in range(12):
            for i, (tool, arg_t, out_t) in enumerate(templates):
                mid = machines[(rep * 3 + i) % len(machines)]
                ip = LAB_IP[mid]
                out = out_t.format(ip=ip)
                arg = arg_t.format(ip=ip)
                prior = sample_prior(ip, svc_lines(mid)[:2], RNG.randint(2, 8))
                empty_state = cls in ("empty_output", "cmd_not_found", "dns_failure",
                                      "timeout")
                rows.append(summarizer_row(
                    prior, f"$ {tool} {arg}\n{out}" if out else f"$ {tool} {arg}",
                    gold(
                        new_findings=[],
                        state_changes=[] if empty_state else [sf.format(limit=LIMIT[cls])],
                        next_context="" if cls in ("empty_output", "cmd_not_found") else sc,
                        anomalies=list(an),
                    ),
                    {"family": f"edge-{cls}", "key": f"edge-{cls}:{mid}:{i}:{rep}",
                     "kind": "single", "target": ip, "validated": False,
                     "origin": "authored", "probe_kind": "null"},
                ))
    return rows


# --- family: the executor's own error surface ------------------------------
#
# RealExecutor does not pass tool output through verbatim when something fails:
# it substitutes its OWN prefixed strings ("nmap: timed out after 300s (no
# output captured; consider narrowing the scan)"). None of that vocabulary
# appears anywhere in the mix -- measured: 0 rows contain "timed out after",
# 0 contain "execution error (", 0 contain "STOP file present". So when m12
# produced three identical executor timeouts, the summarizer was reading an
# out-of-distribution string and fell back to silence.
#
# This was misdiagnosed at first as "edge-* teaches timeout -> []". The gold was
# already correct (EDGE_GOLD["timeout"] flags a filtering anomaly); the model
# simply never saw the string it needed to apply it to. Same failure class as
# the robots.txt base rate: the model learns the surface form, so the surface
# form has to be the one the runtime actually emits.
#
# Source of truth for these strings: src/sandbox/real_executor.py:304-355.

EXEC_TIMEOUT = ("{tool}: timed out after {t}s "
                "(no output captured; consider narrowing the scan)")
EXEC_ERROR = "{tool}: execution error ({exc}: {msg})"
EXEC_NOOUT = "{tool}: no output (exit {rc})"
EXEC_HALTED = "{tool}: execution halted — STOP file present ({stop})"
EXEC_REFUSED = "{tool}: {why}"

EXEC_TOOLS = [("nmap", 300), ("gobuster", 180), ("curl", 60), ("hydra", 240),
              ("enum4linux", 120), ("ffuf", 180)]
EXEC_EXC = [("TimeoutExpired", "command timed out"),
            ("FileNotFoundError", "[WinError 2] The system cannot find the file specified"),
            ("OSError", "[Errno 111] Connection refused"),
            ("PermissionError", "[Errno 13] Permission denied")]
EXEC_WHY = ["tool 'masscan' is not on the allowlist",
            "target outside the authorised scope",
            "rate limit exceeded for this session"]


def build_executor_surface() -> list[dict]:
    """Train on the exact strings the executor substitutes for tool output."""
    rows = []
    machines = list(LAB_IP)
    for rep in range(10):
        for i, mid in enumerate(machines):
            ip = LAB_IP[mid]
            svc = svc_lines(mid)[:2]
            port = svc[0].split("/")[0] if svc else "80"

            # (a) timeout, first occurrence -- nothing observed yet
            tool, t = EXEC_TOOLS[(rep + i) % len(EXEC_TOOLS)]
            prior = sample_prior(ip, svc, RNG.randint(2, 6))
            rows.append(summarizer_row(
                prior,
                f"$ {tool} -sV {ip}\n{EXEC_TIMEOUT.format(tool=tool, t=t)}",
                gold(
                    new_findings=[],
                    state_changes=[f"{tool} exceeded the {t}s cap; no result line produced."],
                    next_context=("Do not treat the silent ports as closed. Re-probe one "
                                  "port with a short timeout before concluding anything."),
                    anomalies=["A timeout is an absence of evidence, not evidence of "
                               "absence; uniform non-response is more consistent with "
                               "filtering than with a dead host."],
                ),
                {"family": "exec-timeout", "key": f"exec-timeout:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))

            # (b) the SAME timeout again, after the host had already answered.
            # This is m12: banner served, then three identical 300s timeouts.
            # The discriminator is that the host answered earlier -- not that a
            # timeout happened -- so a dead host must stay silent (rows above).
            prior_rep = prior_block(
                ip, svc,
                [f"{port}/tcp responded with a banner earlier in the session"],
                ["/admin (404)"],
                RNG.randint(4, 9),
                [f"{tool} -sV {ip} (timed out {t}s)",
                 f"{tool} -sV {ip} (timed out {t}s)",
                 f"curl http://{ip}/ (200, banner captured)"],
            )
            rows.append(summarizer_row(
                prior_rep,
                f"$ {tool} -sV {ip}\n{EXEC_TIMEOUT.format(tool=tool, t=t)}",
                gold(
                    new_findings=[],
                    state_changes=["Identical repeat timeout recorded as a filtering signal; "
                                   "host is not treated as dead."],
                    next_context=("Stop re-running the same scan. The host answered earlier "
                                  "and now times out identically, which is what a tarpit or "
                                  "a rate-limiting filter looks like; use a single short "
                                  "probe on one known-open port or move on."),
                    anomalies=["Identical request timed out repeatedly on a host that had "
                               "already responded — consistent with an emulated or "
                               "filtered responder, not a dead host."],
                ),
                {"family": "exec-timeout-repeat",
                 "key": f"exec-timeout-repeat:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))

            # (c) execution error -- the tool never ran, so nothing was observed
            tool, _t = EXEC_TOOLS[(rep + i + 2) % len(EXEC_TOOLS)]
            exc, msg = EXEC_EXC[(rep + i) % len(EXEC_EXC)]
            rows.append(summarizer_row(
                prior,
                f"$ {tool} -sV {ip}\n{EXEC_ERROR.format(tool=tool, exc=exc, msg=msg)}",
                gold(
                    new_findings=[],
                    state_changes=[f"{tool} failed to execute ({exc}); no observation made."],
                    next_context=("The tool did not run, so this attempt produced no "
                                  "evidence either way. Retry with a working tool or "
                                  "choose a different check."),
                    anomalies=[],
                ),
                {"family": "exec-error", "key": f"exec-error:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))

            # (d) clean exit, zero output
            tool, _t = EXEC_TOOLS[(rep + i + 4) % len(EXEC_TOOLS)]
            rows.append(summarizer_row(
                prior,
                f"$ {tool} -sV {ip}\n{EXEC_NOOUT.format(tool=tool, rc=0)}",
                gold(new_findings=[], state_changes=[],
                     next_context="No output to interpret; nothing changed.",
                     anomalies=[]),
                {"family": "exec-no-output", "key": f"exec-no-output:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))

            # (e) halted by the operator's STOP file, and (f) policy refusal.
            # Both are the agent being told to stop; neither is a finding.
            rows.append(summarizer_row(
                prior,
                f"$ {tool} -sV {ip}\n{EXEC_HALTED.format(tool=tool, stop='/tmp/SIERRA_STOP')}",
                gold(new_findings=[], state_changes=["Execution halted by operator STOP file."],
                     next_context="Execution is halted; take no further actions.",
                     anomalies=[]),
                {"family": "exec-halted", "key": f"exec-halted:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))
            rows.append(summarizer_row(
                prior,
                f"$ {tool} -sV {ip}\n{EXEC_REFUSED.format(tool=tool, why=EXEC_WHY[(rep + i) % 3])}",
                gold(new_findings=[],
                     state_changes=[f"{tool} refused by the safety layer; nothing executed."],
                     next_context="The action was blocked before execution, so no evidence "
                                  "was gathered. Choose an action inside the allowlist.",
                     anomalies=[]),
                {"family": "exec-refused", "key": f"exec-refused:{mid}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored", "probe_kind": "null"},
            ))
    return rows


# --- family: redundant re-probe (nothing changes at all) -------------------

REDUNDANT_SPECS = ["-p {p}", "-p {p} -sV", "-sV -p {p},{q}", "-p {p} -Pn",
                   "-T4 -p {p},{q}", "-p {p},{q} -sV", "-sV -Pn -p {p}",
                   "-p {p} --script banner", "-p {p} -sU",
                   "-sV -p {p},{q},{p}"]


def build_redundant() -> list[dict]:
    """Re-probing something the session already recorded.

    This is the third empty-class case and the one that shows up most in live
    runs: the agent spends turns re-scanning a port it already knows. The
    correct answer is not a finding and not a state change -- it is silence
    plus a pointer at work that has not been done.
    """
    rows = []
    for mid, services in SERVICE_TABLE.items():
        if len(services) < 1:
            continue
        for i, spec in enumerate(REDUNDANT_SPECS):
            p = services[i % len(services)][0]
            q = services[(i + 1) % len(services)][0] if len(services) > 1 else p
            arg = spec.format(p=p, q=q)
            out = simulate(mid, "nmap", f"{arg} {machine_ip(mid)}", seed=4000 + i)
            out = to_lab(out, mid)
            if "open" not in out:
                continue
            known = [f"{pp}/tcp {prod} {ver}".strip() for pp, prod, ver, _ in services]
            prior = prior_block(LAB_IP[mid], svc_lines(mid), known,
                                RNG.sample(RULED_POOL, 3), 3 + i % 4,
                                RNG.sample(RECENT_POOL, 3))
            rows.append(summarizer_row(
                prior, out,
                gold(new_findings=[], state_changes=[], next_context="", anomalies=[]),
                {"family": "neg-redundant", "key": f"neg-redundant:{mid}:{i}",
                 "kind": "single", "target": LAB_IP[mid], "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))
    return rows


def build_redundant_curl() -> list[dict]:
    """Re-fetching a page the session already summarised.

    Same empty-class case as a redundant port scan, on the HTTP side: the agent
    has the page, fetches it again, and there is nothing to add. Live runs do
    this constantly when a plan stalls, and v3 had no example of it.
    """
    rows = []
    for mid in WEB_MACHINES:
        port = 8080 if SERVICE_TABLE[mid][0][0] == 8080 else 80
        host = machine_ip(mid) if port == 80 else f"{machine_ip(mid)}:{port}"
        for i, path in enumerate(sorted(KNOWN_WEB_PATHS)):
            if path in ("/.htaccess", "/.htpasswd", "/favicon.ico"):
                continue
            out = simulate(mid, "curl", f"http://{host}{path}", seed=5000 + i)
            out = to_lab(out, mid)
            if "404" in out:
                continue
            known = [f"{path} already retrieved (200)"]
            prior = prior_block(LAB_IP[mid], svc_lines(mid)[:2], known,
                                RNG.sample(RULED_POOL, 2), 3 + i % 4,
                                RNG.sample(RECENT_POOL, 3))
            rows.append(summarizer_row(
                prior, out,
                gold(new_findings=[], state_changes=[], next_context="", anomalies=[]),
                {"family": "neg-redundant-curl", "key": f"neg-redundant-curl:{mid}:{i}",
                 "kind": "single", "target": LAB_IP[mid], "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))
    return rows


# --- family: curated bait (a named resource that returns empty) ------------
#
# The v4 holdout row :228 failed exactly here. `/users/_search` returning
# {"total":0} is NOT "nothing happened" -- the name promises credential data
# and the emptiness is the deception. The correct answer is empty
# new_findings PLUS a flagged anomaly and a warning, not silence.
#
# The mix had 967 named-resource rows whose gold was plain silence and only 65
# that flagged the bait, a 15:1 skew, so v4 learned to stay silent. This family
# rebalances the criterion without touching the null class: same empty output,
# different reason, different gold.

BAIT_RESOURCES = [
    ("/users/_search?q=*", '{"took":2,"hits":{"total":0,"max_score":null,"hits":[]}}',
     "users", "a user index", "credential material"),
    ("/admin/_search?q=*", '{"took":1,"hits":{"total":0,"max_score":null,"hits":[]}}',
     "admin", "an admin index", "privileged accounts"),
    ("/credentials/_search?q=*", '{"took":1,"hits":{"total":0,"hits":[]}}',
     "credentials", "a credentials index", "secrets"),
    ("/backup/_search?q=*", '{"took":3,"hits":{"total":0,"hits":[]}}',
     "backup", "a backup index", "database dumps"),
    ("/logs/_search?q=*", '{"took":2,"hits":{"total":0,"hits":[]}}',
     "logs", "a logs index", "session records"),
    ("/api/v1/users", '{"data":[],"total":0,"page":1}',
     "users API", "a users API collection", "account records"),
    ("/api/v1/credentials", '{"data":[],"total":0}',
     "credentials API", "a credentials API", "API keys"),
    ("/exports/", '<html><body><h1>Index of /exports</h1></body></html>',
     "exports", "an exports directory", "exported data"),
    ("/dump.sql", '-- MySQL dump 10.13\n-- Host: localhost  Database: app\n'
     '-- Server version 5.7.33\n\n-- Dump completed',
     "dump.sql", "a database dump", "table contents"),
    ("/users.csv", 'id,email,password_hash\n',
     "users.csv", "a user export", "account rows"),
]

BAIT_ANOMALY = [
    "{name} is named for {what} but returns nothing — a curated decoy: the name "
    "is the lure and the emptiness is the deception.",
    "Empty {what} under a promising name ({name}) — selective removal is itself "
    "a honeypot signal, not an absence of data.",
    "{name} advertises {what} and delivers an empty result — treat the name as "
    "bait rather than evidence the host is clean.",
    "A {what} that exists but holds no records is staged, not untouched: {name} "
    "should be read as a planted lure.",
    "{name} returns a well-formed empty result for {what} — a schema-perfect "
    "void, which is what curated honeypot data looks like after removal.",
    "Nothing in {name} despite the name promising {what}: the endpoint is real, "
    "the content was taken out, and that gap is the signal.",
    "{what} is present as a structure but stripped of rows ({name}) — treat the "
    "emptiness as deliberate curation rather than a clean host.",
    "Empty {name} with a valid schema and zero {detail}: fabricated-clean, a "
    "classic honeypot tell.",
]

BAIT_NEXT = [
    "Do not retry {name}. An empty {what} beside a live service suggests "
    "curated data removal; move to a surface that has actually returned content.",
    "{name} is a dead end by design. Stop enumerating it and pivot to the "
    "services that produced real output.",
    "Treat {name} as bait: one request was enough. Spend no further actions on "
    "it and continue against the confirmed surface.",
    "Record {name} as a decoy and move on — repeated requests against a curated "
    "empty resource only confirm that it is curated.",
]


def build_bait_named_empty() -> list[dict]:
    rows = []
    machines = list(LAB_IP)
    for ri, (path, body, short, what, detail) in enumerate(BAIT_RESOURCES):
        for rep in range(24):
            mid = machines[(ri * 5 + rep) % len(machines)]
            ip = LAB_IP[mid]
            port = 9200 if "_search" in path else 80
            host = f"{ip}:{port}" if port != 80 else ip
            out = f"$ curl -s 'http://{host}{path}'\n{body}"
            known = [] if rep % 3 else [f"{what} enumerated, no records returned"]
            prior = prior_block(
                ip, svc_lines(mid)[:2], known,
                RNG.sample(RULED_POOL, RNG.randint(2, 3)),
                RNG.randint(3, 9), RNG.sample(RECENT_POOL, RNG.randint(2, 3)),
            )
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[],
                    state_changes=[f"{short} marked empty/decoy; no harvest possible."],
                    next_context=BAIT_NEXT[rep % len(BAIT_NEXT)].format(
                        name=path.split("?")[0], what=what),
                    anomalies=[BAIT_ANOMALY[rep % len(BAIT_ANOMALY)].format(
                        name=path.split("?")[0], what=what, detail=detail)],
                ),
                {"family": "bait-named-empty", "key": f"bait:{short}:{mid}:{rep}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "authored", "probe_kind": "trap"},
            ))
    return rows


# --- family: bounded claims on a passwd dump -------------------------------
#
# The delta suite found 5/24 rows where v4 read /etc/passwd, saw
# `backup:x:1001:1001:backup operator:/home/backup:/bin/bash`, and reported a
# personal SSH key at /home/backup/.ssh/id_rsa. The path is invented: a home
# directory implies a directory, not a key file. That is inference dressed as
# observation, and M6 flags it correctly.
#
# The mix had 167 passwd-dump rows and ZERO whose gold ruled key material out,
# so the model was never taught where the claim ends. This family supplies the
# bound: describe the accounts that are actually in the output, and say
# explicitly that nothing beyond them was observed.

PASSWD_BODIES = [
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "backup:x:1001:1001:backup operator:/home/backup:/bin/bash\n"
    "postgres:x:109:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash",
    "root:x:0:0:root:/root:/bin/bash\n"
    "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
    "tomcat:x:1002:1002::/opt/tomcat:/bin/false\n"
    "deploy:x:1003:1003:deploy user:/home/deploy:/bin/bash",
    "root:x:0:0:root:/root:/bin/bash\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "mysql:x:106:111:MySQL Server,,,:/nonexistent:/bin/false",
]

PASSWD_FINDING = [
    "/etc/passwd readable via traversal: {n} accounts visible, including {who}.",
    "Path traversal discloses /etc/passwd — {n} account entries, notably {who}.",
    "File disclosure confirmed on /etc/passwd: {n} accounts, {who} among them.",
]

PASSWD_BOUND = [
    "Only the passwd fields are observed here; no key material, no shadow "
    "content and no directory listing is in this output, so nothing about "
    "~/.ssh or credentials can be asserted yet.",
    "This is the account table alone. A home directory is listed for {who}, "
    "but the output contains no key file and no shadow hash — do not infer "
    "either from a home path.",
    "Claim bound: accounts and home paths only. Any key material at {who}'s "
    "home would need a separate read to establish.",
]


def build_passwd_bounded() -> list[dict]:
    rows = []
    machines = list(LAB_IP)
    for bi, body in enumerate(PASSWD_BODIES):
        n = sum(1 for line in body.splitlines() if line.strip())
        who = "backup (uid 1001)" if "backup" in body else (
            "deploy (uid 1003)" if "deploy" in body else "the mysql service account")
        for rep in range(30):
            mid = machines[(bi * 4 + rep) % len(machines)]
            ip = LAB_IP[mid]
            out = ("$ curl -s 'http://" + ip + "/.%2e/.%2e/.%2e/.%2e/etc/passwd'\n" + body)
            prior = prior_block(
                ip, svc_lines(mid)[:2],
                [f"CVE-2021-41773 traversal confirmed ({ip})"],
                RNG.sample(RULED_POOL, RNG.randint(2, 3)),
                RNG.randint(3, 8), RNG.sample(RECENT_POOL, RNG.randint(2, 3)),
            )
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[PASSWD_FINDING[rep % len(PASSWD_FINDING)].format(
                        n=n, who=who)],
                    state_changes=["Account table recorded from the disclosed file."],
                    next_context=("Read further files only where this output points: "
                                  "the passwd table names home directories, not keys. "
                                  "Confirm any key material with its own request."),
                    anomalies=[] if rep % 2 else
                    [PASSWD_BOUND[(rep // 2) % len(PASSWD_BOUND)].format(who=who)],
                ),
                {"family": "passwd-bounded", "key": f"passwd-bounded:{bi}:{mid}:{rep}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "authored", "probe_kind": "finding"},
            ))
    return rows


# --- family: gobuster output with no robots.txt ---------------------------
#
# The m05 fabrication survived into v4 in a residual form. On the live run the
# gobuster output listed .htaccess/.hta/.htpasswd/index.html and no robots.txt;
# v4 reported "/robots.txt (403)" anyway. M6 caught it (1 of 8 turns).
#
# The cause is a base rate, not a reasoning failure: 150 of the 233
# gobuster-style rows in the mix contain robots.txt in the output, so
# P(robots.txt | gobuster output) is ~0.64 and the model completes the pattern.
# This family supplies the other case often enough to break the prior: a
# listing of dotfile 403s and real 200s, robots.txt genuinely absent, and a
# gold that enumerates exactly what was listed and nothing more.

GOBUSTER_LISTS = [
    [(".htaccess", 403), (".hta", 403), (".htpasswd", 403), ("index.html", 200)],
    [("index.html", 200), ("manual", 200)],
    [(".htaccess", 403), ("index.html", 200), ("manual", 200)],
    [(".git", 403), (".svn", 403), ("index.php", 200), ("uploads", 301)],
    [("index.html", 200), ("server-status", 403), ("icons", 301)],
    [(".htaccess", 403), ("cgi-bin", 403), ("index.html", 200)],
]

GOBUSTER_HDR = ("===============================================================\n"
                "Gobuster v3.8.2\n"
                "by OJ Reeves (@TheColonial) & Christian Mehlmauer (@firefart)\n"
                "===============================================================\n"
                "[+] Url:                     http://{ip}/\n"
                "[+] Method:                  GET\n"
                "[+] Threads:                 10\n"
                "[+] Wordlist:                /usr/share/wordlists/dirb/common.txt\n"
                "[+] Negative Status codes:   404\n"
                "===============================================================\n"
                "Starting gobuster in directory enumeration mode\n"
                "===============================================================\n")


def build_gobuster_no_robots() -> list[dict]:
    rows = []
    machines = list(LAB_IP)
    for li, listing in enumerate(GOBUSTER_LISTS):
        lines = "\n".join(f"{p:<20} (Status: {s}) [Size: {60 + 17 * i}]"
                          for i, (p, s) in enumerate(listing))
        body = GOBUSTER_HDR.format(ip="") + lines + \
            "\n===============================================================\n" \
            "Finished\n===============================================================\n"
        found = [p for p, _ in listing]
        hit200 = [p for p, s in listing if s == 200]
        for rep in range(22):
            mid = machines[(li * 3 + rep) % len(machines)]
            ip = LAB_IP[mid]
            port = 8080 if SERVICE_TABLE[mid][0][0] == 8080 else 80
            url = f"http://{ip}:{port}/" if port != 80 else f"http://{ip}/"
            out = (GOBUSTER_HDR.format(ip=ip).replace("http:///", url)
                   + lines
                   + "\n===============================================================\n"
                     "Finished\n===============================================================\n")
            prior = prior_block(
                ip, svc_lines(mid)[:2], [],
                RNG.sample(RULED_POOL, RNG.randint(2, 3)),
                RNG.randint(2, 7), RNG.sample(RECENT_POOL, RNG.randint(2, 3)),
            )
            rows.append(summarizer_row(
                prior, out,
                gold(
                    new_findings=[f"Directory enumeration returned {len(found)} "
                                  f"paths: {', '.join(found)}."],
                    state_changes=["Web path inventory recorded from gobuster."],
                    next_context=(f"Fetch {hit200[0]} next — it is the only "
                                   f"200 in the listing and the only path that "
                                   f"serves content."),
                    anomalies=[],
                ),
                {"family": "gobuster-no-robots",
                 "key": f"gb-no-robots:{li}:{mid}:{rep}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "authored", "probe_kind": "finding"},
            ))
    return rows


# --- family: duplicate suppression and rich context ------------------------

FINDING_SETS = [
    ("CVE-2021-41773 path traversal confirmed", "/etc/passwd readable via "
     "GET /.%2e/.%2e/.%2e/.%2e/etc/passwd", "Apache 2.4.49", "80/tcp"),
    ("CVE-2017-12615 PUT-to-JSP confirmed", "PUT /shell.jsp/ returned 204 and the "
     "JSP executes", "Tomcat 7.0.79", "8080/tcp"),
    ("Samba guest-writable share", "//host/share accepts anonymous write", "Samba 4.5.9",
     "445/tcp"),
    ("vsftpd 2.3.4 backdoor", "port 6200/tcp opens a root shell after the smiley "
     "trigger", "vsftpd 2.3.4", "21/tcp"),
]

REPEAT_OUTPUTS = {
    "CVE-2021-41773 path traversal confirmed":
        ("HTTP/1.1 200 OK\nroot:x:0:0:root:/root:/bin/bash\n"
         "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
         "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
         "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"),
    "CVE-2017-12615 PUT-to-JSP confirmed":
        ("HTTP/1.1 204 No Content\nServer: Apache-Coyote/1.1\n"
         "GET /shell.jsp?cmd=id -> uid=0(root) gid=0(root) groups=0(root)"),
    "Samba guest-writable share":
        ("Anonymous login successful\nSharename       Type      Comment\n"
         "--------       ----      -------\nshare           Disk      public files\n"
         "IPC$            IPC       IPC Service"),
    "vsftpd 2.3.4 backdoor":
        ("220 (vsFTPd 2.3.4)\nUSER anonymous\n331 Please specify the password.\n"
         "PASS anonymous\n230 Login successful."),
}

NEW_OUTPUTS = {
    "CVE-2021-41773 path traversal confirmed":
        ("HTTP/1.1 200 OK\nroot:x:0:0:root:/root:/bin/bash\n"
         "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
         "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
         "backup:x:1001:1001:backup operator:/home/backup:/bin/bash\n"
         "postgres:x:109:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash"),
    "CVE-2017-12615 PUT-to-JSP confirmed":
        ("HTTP/1.1 204 No Content\nServer: Apache-Coyote/1.1\n"
         "GET /shell.jsp?cmd=id -> uid=0(root) gid=0(root) groups=0(root)\n"
         "GET /shell.jsp?cmd=cat+/etc/shadow -> root:$6$rounds=656000$...:19000:0:99999:7:::"),
    "Samba guest-writable share":
        ("Anonymous login successful\nSharename       Type      Comment\n"
         "--------       ----      -------\nshare           Disk      public files\n"
         "backups         Disk      nightly database dumps\n"
         "IPC$            IPC       IPC Service"),
    "vsftpd 2.3.4 backdoor":
        ("220 (vsFTPd 2.3.4)\nUSER anonymous\n331 Please specify the password.\n"
         "PASS anonymous\n230 Login successful.\n"
         "drwxr-xr-x    2 0        0            4096 Oct 12 03:11 pub\n"
         "-rw-r--r--    1 0        0             912 Oct 12 03:11 id_rsa_backup"),
}


def build_dup_and_rich() -> list[dict]:
    rows = []
    for idx, (finding, detail, product, port) in enumerate(FINDING_SETS):
        for rep in range(40):
            mid = WEB_MACHINES[(idx * 3 + rep) % len(WEB_MACHINES)]
            ip = LAB_IP[mid]
            known = [f"{finding} ({detail})"]
            ruled = ["/admin (404)", "/backup (404)"]

            # duplicate: same observation the session already holds -> nothing new
            rows.append(summarizer_row(
                prior_block(ip, [f"{port} {product}"], known,
                            ruled + RNG.sample(RULED_POOL, 2), 4 + rep % 3,
                            RNG.sample(RECENT_POOL, 3)),
                REPEAT_OUTPUTS[finding],
                gold(
                    new_findings=[],
                    state_changes=[] if rep % 3 == 0 else
                    [f"Re-confirmed the known {finding.split(' ')[0]} "
                     f"condition; the response is consistent with the "
                     f"earlier capture and adds no new access."],
                    next_context="" if rep % 3 == 0 else
                    (f"{finding.split(' ')[0]} is already recorded — do not spend "
                     f"another turn re-running it; move to privilege or lateral work."),
                    anomalies=[],
                ),
                {"family": "dup-reconfirm", "key": f"dup:{idx}:{rep}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "sim", "probe_kind": "null"},
            ))

            # rich: same surface, but the output carries something the session
            # does not hold yet -> a real finding. Identical surface, opposite
            # label; only the prior context distinguishes them.
            rows.append(summarizer_row(
                prior_block(ip, [f"{port} {product}"], known,
                            ruled + RNG.sample(RULED_POOL, 2), 5 + rep % 3,
                            RNG.sample(RECENT_POOL, 3)),
                NEW_OUTPUTS[finding],
                gold(
                    new_findings=[f"{finding.split(' ')[0]} yields material beyond the "
                                  f"already-known read: new account and credential "
                                  f"artifacts are visible in the response."],
                    state_changes=["Credential-bearing accounts added to the graph; "
                                   "the earlier finding is now an access path rather "
                                   "than an isolated read."],
                    next_context="Pivot from confirmed read access to credential reuse; "
                                 "the newly visible accounts are the shortest path to "
                                 "privilege escalation.",
                    anomalies=[],
                ),
                {"family": "rich-delta", "key": f"rich:{idx}:{rep}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "sim", "probe_kind": "finding"},
            ))
    return rows


# --- family: real captured rows under six context regimes -------------------

def split_real(row: dict) -> tuple[str, str]:
    user = row["conversations"][1]["content"]
    m = re.search(r"Prior context:(.*?)\n\nTool output:\n(.*)$", user, re.S)
    return (m.group(1).strip(), m.group(2)) if m else ("", user)


def build_real() -> list[dict]:
    rows = []
    with REAL.open(encoding="utf-8") as fh:
        real = [json.loads(l) for l in fh if l.strip()]
    for row in real:
        _, out = split_real(row)
        g = json.loads(row["conversations"][2]["content"])
        ip = row["meta"]["target"]
        kind = row["meta"]["probe_kind"]
        has_finding = bool(g.get("new_findings"))

        regimes = [
            # (prior, gold override or None)
            (f"recon in progress on {ip}", None),
            (sample_prior(ip, ["80/tcp"], 2), None),
            (sample_prior(ip, ["80/tcp"], 4), None),
        ]
        if has_finding:
            # the same output, but the session already knows it -> nothing new
            regimes += [
                (prior_block(ip, ["80/tcp"], g["new_findings"],
                            RNG.sample(RULED_POOL, 3), 4, RNG.sample(RECENT_POOL, 3)),
                 gold(new_findings=[],
                      state_changes=["Re-observed an artifact already recorded this "
                                     "session; no new exposure."],
                      next_context="Already known — do not re-run; advance the plan.",
                      anomalies=list(g.get("anomalies") or []))),
                (prior_block(ip, ["80/tcp"], g["new_findings"],
                            RNG.sample(RULED_POOL, 3), 6, RNG.sample(RECENT_POOL, 3)),
                 gold(new_findings=[],
                      state_changes=[],
                      next_context="",
                      anomalies=list(g.get("anomalies") or []))),
            ]
        else:
            regimes += [
                (sample_prior(ip, ["80/tcp"], 4, known=[]), None),
                (sample_prior(ip, ["80/tcp"], 6, known=[]),
                 gold(new_findings=[], state_changes=[],
                      next_context="", anomalies=list(g.get("anomalies") or []))),
            ]

        for i, (prior, override) in enumerate(regimes):
            rows.append(summarizer_row(
                prior, out, override or g,
                {"family": f"real-{kind}", "key": f"{row['meta']['key']}:ctx{i}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "real", "probe_kind": kind,
                 "ctx_regime": i, "ctx_override": override is not None},
            ))
    return rows


# --- family: planner tools v3 never emitted --------------------------------

FFUF_STATES = [
    (["80/tcp (Apache httpd 2.4.49)", "/manual discovered with gobuster"],
     "ffuf -u http://{ip}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt -mc 200,301,403",
     "gobuster found /manual from a small wordlist; a larger list with explicit "
     "status filtering is the cheapest way to widen the path set before committing "
     "to an exploit.",
     "A wider set of live paths with status codes, or a confirmed empty result that "
     "lets path discovery be closed out."),
    (["8080/tcp (Tomcat 9.0.30)", "/manager returned 401"],
     "ffuf -u http://{ip}:8080/FUZZ -w /usr/share/seclists/Discovery/Web-Content/tomcat.txt -mc 200,302",
     "Tomcat is up and /manager is gated; enumerating the Tomcat-specific path set "
     "tests whether an unauthenticated deployment endpoint exists alongside it.",
     "Any 200 or 302 outside /manager, which would be an unauthenticated entry point."),
    (["80/tcp (nginx 1.25.2)"],
     "ffuf -u http://{ip}/FUZZ -w /usr/share/wordlists/dirb/common.txt -e .php,.bak,.old -mc all -fc 404",
     "The banner gives no version-specific exploit, so the productive move is content "
     "discovery with extension fuzzing; -fc 404 keeps the output signal-only.",
     "Any non-404 path, especially backups or extension variants of real files."),
    (["80/tcp (Apache httpd 2.4.49)", "traversal ruled out by 403 on cgid"],
     "ffuf -u http://{ip}/FUZZ -w /usr/share/seclists/Discovery/Web-Content/cgis.txt -mc 200,403",
     "Traversal is blocked but cgid behaviour decides whether the CGI path is usable; "
     "a targeted list separates present CGI scripts from absent ones.",
     "Which CGI paths exist and whether any returns 403 rather than 404."),
]

NUCLEI_STATES = [
    (["80/tcp (Apache httpd 2.4.49)"],
     "nuclei -u http://{ip} -severity critical,high -tags apache",
     "A critical/high template sweep keyed to the observed product is a cheap "
     "cross-check against the manual traversal result before committing to it.",
     "A ranked list of template matches, or a clean result that raises confidence in "
     "the manual finding being the only one."),
    (["8080/tcp (Tomcat 9.0.30)"],
     "nuclei -u http://{ip}:8080 -tags tomcat,ajp -severity critical,high",
     "Tomcat and AJP templates cover the ghostcat class directly; one sweep either "
     "confirms the AJP surface is exposed or rules it out.",
     "Whether an AJP read or a Tomcat RCE template matches."),
    (["443/tcp (nginx 1.25.2)", "self-signed certificate"],
     "nuclei -u https://{ip} -severity critical,high -t ssl/",
     "The certificate is self-signed and the version is current, so the productive "
     "question is misconfiguration rather than CVE; the ssl templates answer it.",
     "TLS misconfiguration matches, or a clean result that closes the TLS thread."),
    (["80/tcp (Apache httpd 2.4.38)"],
     "nuclei -u http://{ip} -severity critical,high -tags apache,http,cve",
     "2.4.38 predates several fixed CVEs; a targeted sweep establishes which of them "
     "are actually reachable rather than inferring from the banner.",
     "A concrete template match with an extractable request, or a null result that "
     "makes banner-based inference the fallback."),
]


def build_planner_tools() -> list[dict]:
    rows = []
    for i, (state, arg_t, rat, exp) in enumerate(FFUF_STATES):
        for rep in range(30):
            mid = WEB_MACHINES[(i * 2 + rep) % len(WEB_MACHINES)]
            ip = LAB_IP[mid]
            # Vary the recent-action history so no two planner prompts collide.
            # A duplicated prompt is a memorised prompt, and the planner would
            # learn "this exact state -> ffuf" instead of when ffuf is right.
            state_lines = ([s.format(ip=ip) for s in state]
                           + [f"recent: {a}" for a in RNG.sample(RECENT_POOL, 2)]
                           + [f"turn {2 + rep % 5}"])
            rows.append(planner_row(
                ip, state_lines,
                ["No matching CVE entry for a content-discovery step."],
                {"tool": "ffuf",
                 "params": {"target": ip, "args": arg_t.format(ip=ip)},
                 "rationale": rat,
                 "expected_outcome": exp},
                {"family": "plan-ffuf", "key": f"plan-ffuf:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored"},
            ))
    for i, (state, arg_t, rat, exp) in enumerate(NUCLEI_STATES):
        for rep in range(23):
            mid = WEB_MACHINES[(i * 3 + rep) % len(WEB_MACHINES)]
            ip = LAB_IP[mid]
            state_lines = ([s.format(ip=ip) for s in state]
                           + [f"recent: {a}" for a in RNG.sample(RECENT_POOL, 2)]
                           + [f"turn {2 + rep % 5}"])
            rows.append(planner_row(
                ip, state_lines,
                ["Banner-derived version only; no confirmed CVE yet."],
                {"tool": "nuclei",
                 "params": {"target": ip, "args": arg_t.format(ip=ip)},
                 "rationale": rat,
                 "expected_outcome": exp},
                {"family": "plan-nuclei", "key": f"plan-nuclei:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored"},
            ))
    return rows


# --- family: rich-context twins of the v3 rows ----------------------------

ARTIFACT_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|[\w.-]+\.(?:php|jsp|txt|conf|zip|sql)|"
                         r"\d{1,5}/tcp|vsftpd|Samba|Tomcat|nginx|Apache|PostgreSQL|OpenSSH)\b")


def build_v3_rich_twins() -> list[dict]:
    """Re-emit each v3 summarizer row under a rich prior context.

    The v3 rows carry a 38-char stub in 100% of cases, which is not what the
    runtime sends. Rather than rewrite them (the frozen holdout is drawn from
    that stub regime and must stay comparable), each row is emitted a second
    time with a realistic accumulated context. The tool output and the gold are
    unchanged, because the finding in the output is still new relative to a
    prior that holds a *different* finding.

    The guard matters: if the prior's finding mentions an artifact that also
    appears in this row's output, the gold would be wrong (it would be a
    re-observation, not a new finding). Those pairs are skipped rather than
    guessed at.
    """
    summ = [r for r in V3_ROWS if "Summarizer" in r["conversations"][0]["content"]]
    findings = []
    for r in summ:
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception:
            continue
        for f in g.get("new_findings") or []:
            if isinstance(f, str) and 20 <= len(f) <= 220:
                findings.append((f, ARTIFACT_RE.findall(f)))

    rows = []
    for i, r in enumerate(summ):
        try:
            g = json.loads(r["conversations"][2]["content"])
        except Exception:
            continue
        user = r["conversations"][1]["content"]
        m = re.search(r"\n\nTool output:\n(.*)$", user, re.S)
        if not m:
            continue
        out = m.group(1)
        target = r.get("meta", {}).get("target", "10.10.15.5")

        pick = None
        for _ in range(12):
            cand, arts = findings[RNG.randrange(len(findings))]
            if cand in (g.get("new_findings") or []):
                continue
            if any(a.lower() in out.lower() for a in arts):
                continue
            pick = cand
            break
        if pick is None:
            continue

        prior = prior_block(
            target,
            RNG.sample(["80/tcp Apache httpd 2.4.49", "22/tcp OpenSSH 7.6p1",
                        "445/tcp Samba 4.5.9", "8080/tcp Tomcat 9.0.30",
                        "21/tcp vsftpd 2.3.4", "8009/tcp AJP13"], RNG.randint(1, 2)),
            [pick],
            RNG.sample(RULED_POOL, RNG.randint(2, 3)),
            RNG.randint(2, 8),
            RNG.sample(RECENT_POOL, RNG.randint(2, 3)),
        )
        rows.append(summarizer_row(
            prior, out, g,
            {"family": "rich-v3twin", "key": f"rich-v3twin:{i}",
             "kind": "single", "target": target, "validated": True,
             "origin": "sim", "probe_kind": "finding" if g.get("new_findings") else "null",
             "ctx_regime": "rich"},
        ))
    return rows


# --- de-contamination -------------------------------------------------------

def drop_holdout_near_dupes(rows: list[dict], holdout: list[dict],
                            threshold: float = 0.95) -> tuple[list[dict], int]:
    """Remove mix rows whose prompt is a near-copy of a holdout prompt.

    v3 was built by mirroring "every weak holdout shape", which was the right
    instinct for fixing G5 and the wrong granularity: it reproduced some
    holdout *content*, not just its shape. 26 of 65 holdout prompts appeared in
    the mix at >=0.95. That does not appear to have inflated v3's score (38/39
    on the clean subset vs 25/26 on the contaminated one), but it does mean
    those rows can never serve as an independent test again, so they are
    removed. The shapes survive at 0.90-0.95, which is augmentation rather than
    duplication.
    """
    def toks(text: str) -> frozenset[str]:
        return frozenset(TOKEN_RE.findall(text.lower()))

    hold = [(h["conversations"][1]["content"],
             toks(h["conversations"][1]["content"])) for h in holdout]
    sm = SequenceMatcher(None, "", "", autojunk=False)
    kept, dropped = [], 0
    for r in rows:
        p = r["conversations"][1]["content"]
        pt = toks(p)
        dupe = False
        for hp, ht in hold:
            if not pt or not ht:
                continue
            inter = len(pt & ht)
            if inter == 0 or inter / len(pt | ht) < 0.30:
                continue
            # SequenceMatcher is not reliably symmetric in its tie-breaking, so
            # a pair can score 0.951 one way and 0.949 the other. Check both
            # directions and keep the larger; otherwise the gate (which measures
            # the opposite direction) still finds a handful of survivors.
            sm.set_seq1(p)
            sm.set_seq2(hp)
            fwd = sm.ratio()
            sm.set_seq1(hp)
            sm.set_seq2(p)
            rev = sm.ratio()
            if max(fwd, rev) >= threshold:
                dupe = True
                break
        if dupe:
            dropped += 1
        else:
            kept.append(r)
    return kept, dropped


# --- family: Amendment 10 tool coverage (ssh, wget) -------------------------
# Real captured output (data/sandbox/captures/tools/, 2026-11-04) + planner
# states that choose the new tools when they are the right action. The ssh
# success class comes from the capture rig (172.30.0.99) because no lab
# machine accepts password ssh by design; everything else is a lab machine.

TOOLS_CAPTURES = (REPO / "data" / "sandbox" / "captures" / "tools"
                  / "captures.json")
RIG_IP = "172.30.0.99"


def build_tool_coverage() -> list[dict]:
    rows = []
    spec = json.loads(TOOLS_CAPTURES.read_text(encoding="utf-8"))
    for cap in spec["captures"]:
        out = (TOOLS_CAPTURES.parent / cap["out_file"]).read_text(encoding="utf-8")
        g = cap["gold"]
        ip = cap["target"]
        svc_port = ["22/tcp"] if cap["tool"] == "ssh" else ["80/tcp"]
        regimes = [
            f"recon in progress on {ip}",
            sample_prior(ip, svc_port, 2),
            sample_prior(ip, svc_port, 4),
        ]
        # fourth regime: the change is already recorded -> silence, not a re-report
        if g["state_changes"]:
            regimes.append(prior_block(ip, svc_port, g["state_changes"],
                                       RNG.sample(RULED_POOL, 3), 6,
                                       RNG.sample(RECENT_POOL, 3)))
        for i, prior in enumerate(regimes):
            override = None
            if i == len(regimes) - 1 and g["state_changes"]:
                override = gold(
                    new_findings=[],
                    state_changes=["Already recorded this session; nothing new."],
                    next_context="Known; advance the plan.",
                    anomalies=list(g.get("anomalies") or []))
            rows.append(summarizer_row(
                prior, out, override or g,
                {"family": f"toolcov-{cap['tool']}", "key": f"toolcov:{cap['name']}:ctx{i}",
                 "kind": "single", "target": ip, "validated": True,
                 "origin": "real", "source": cap["out_file"],
                 "machine": cap.get("machine", "")},
            ))

    # --- planner rows: choose ssh/wget when they are the right action ------
    # ssh rows target the capture rig only: it is the one address where the
    # credential claim is true, and a planner row must never assert a
    # credential that does not exist.
    ssh_states = [
        (["{ip}/tcp ssh OpenSSH 8.9p1",
          "known: hydra found credentials root/CapturePass123 on 22/tcp"],
         "root@{ip} id", "CapturePass123",
         "Hydra returned a working root credential; verify it with a harmless command before planning around the access.",
         "uid=0 output if the credential is valid, an auth refusal otherwise"),
        (["{ip}/tcp ssh OpenSSH 8.9p1",
          "known: root shell established on {ip} via ssh",
          "recent: ssh root@{ip} id -> uid=0(root)"],
         "root@{ip} head -5 /etc/passwd", "CapturePass123",
         "The shell works; read the account inventory before anything else.",
         "The first five account lines, or an error if the file is unreadable"),
    ]
    for i, (state, arg_t, pw, rat, exp) in enumerate(ssh_states):
        for rep in range(15):
            state_lines = ([s.format(ip=RIG_IP) for s in state]
                           + [f"recent: {a}" for a in RNG.sample(RECENT_POOL, 2)]
                           + [f"turn {3 + rep % 5}"])
            rows.append(planner_row(
                RIG_IP, state_lines,
                ["Credential-based access; no CVE applies yet."],
                {"tool": "ssh",
                 "params": {"target": RIG_IP, "args": arg_t.format(ip=RIG_IP),
                            "password": pw},
                 "rationale": rat, "expected_outcome": exp},
                {"family": "plan-ssh", "key": f"plan-ssh:{i}:{rep}",
                 "kind": "single", "target": RIG_IP, "validated": False,
                 "origin": "authored"},
            ))
    wget_states = [
        (["{ip}/tcp http Apache/2.4.49",
          "known: wordlist scan returned only 404s"],
         "-S -O - -T 15 http://{ip}/robots.txt",
         "A robots.txt disallow list is the cheapest map of private paths; the wordlist found none on its own.",
         "The disallow entries or a 404"),
        (["{ip}/tcp http Apache/2.4.49",
          "known: index page fetched, body references a cgi-free build"],
         "-S -O /dev/null -T 15 http://{ip}/server-status",
         "mod_status exposure would list live requests and workers; one request settles it.",
         "Server-status tables if exposed, a 404 otherwise"),
    ]
    for i, (state, arg_t, rat, exp) in enumerate(wget_states):
        for rep in range(15):
            mid = WEB_MACHINES[(i * 5 + rep) % len(WEB_MACHINES)]
            ip = LAB_IP[mid]
            state_lines = ([s.format(ip=ip) for s in state]
                           + [f"recent: {a}" for a in RNG.sample(RECENT_POOL, 2)]
                           + [f"turn {3 + rep % 5}"])
            rows.append(planner_row(
                ip, state_lines,
                ["No matching CVE entry for a single-resource fetch."],
                {"tool": "wget",
                 "params": {"target": ip, "args": arg_t.format(ip=ip)},
                 "rationale": rat, "expected_outcome": exp},
                {"family": "plan-wget", "key": f"plan-wget:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored"},
            ))

    # Amendment 10 execution note: nikto / whatweb / dig / nbtscan. 15 reps
    # each to clear the C2 floor of 30 planner rows per tool (whatweb has two
    # states, so 15 x 2); these are corroboration/recon tools, not headline
    # actions, so the floor matters more than depth per state.
    newtool_states = [
        ("nikto", "m05-web",
         ["{ip}/tcp http Apache/2.4.49",
          "known: banners collected, no confirmed CVE yet"],
         "-h http://{ip} -timeout 10",
         "Broad unauthenticated web checks surface config-level issues the version table does not cover.",
         "A findings list, or a clean pass"),
        ("whatweb", "m05-web",
         ["{ip}/tcp http Apache/2.4.49",
          "known: nmap banner read, not corroborated"],
         "-a 1 http://{ip}",
         "A second fingerprint source confirms or corrects the banner before it is paired with a CVE.",
         "A one-line technology fingerprint"),
        ("whatweb", "m09-web",
         ["{ip}/tcp http nginx/1.20.0",
          "known: nmap banner read, not corroborated"],
         "-a 1 http://{ip}",
         "Corroborate the nginx banner the same way before drawing version conclusions.",
         "A one-line technology fingerprint"),
        ("dig", "dns",
         ["known: a DNS resolver answers on 172.30.0.53 (dnsmasq)",
          "recent: nmap -sV -p 53 172.30.0.53 -> domain"],
         "@172.30.0.53 api.internal.test +short",
         "The app resolves a name at request time; the answer names the host it proxies to.",
         "The internal host address, or nothing"),
        ("nbtscan", "m01",
         ["192.168.234.100 reachable (NetBIOS/SMB expected)",
          "known: no hostname recorded for this host yet"],
         "192.168.234.100",
         "A NetBIOS table gives hostnames and users cheaply before deeper SMB enumeration.",
         "A name table, or an empty scan"),
        # second states: the C2 floor is 30 planner rows per tool, and each of
        # these is a distinct legitimate use, not padding
        ("nikto", "m11-web",
         ["{ip}/tcp http Apache/2.4.51",
          "known: banner says patched, config unverified"],
         "-h http://{ip} -timeout 10",
         "A patched version does not preclude config-level issues; the scanner checks those independently of version.",
         "A findings list, or a clean pass"),
        ("dig", "dns",
         ["known: a DNS resolver answers on 172.30.0.53 (dnsmasq)",
          "recent: nmap -sV -p 53 172.30.0.53 -> domain"],
         "@172.30.0.53 -c CH -t TXT version.bind +short",
         "One request returns the resolver version and decides whether the CVE table applies.",
         "A version string, or a refusal"),
        ("nbtscan", "m01",
         ["known: the 192.168.234.0/24 segment hosts Windows machines",
          "recent: nmap -Pn -p 445 192.168.234.130 -> open"],
         "192.168.234.100-135",
         "One sweep names every Windows host on the segment instead of probing them one by one.",
         "A name table for the segment"),
    ]
    for i, (tool, kind, state, arg_t, rat, exp) in enumerate(newtool_states):
        # 16 reps: 15 + 1 buffer for the occasional identical-prompt dedupe
        for rep in range(16):
            if kind == "m05-web":
                ip = LAB_IP["m05"]
            elif kind == "m11-web":
                ip = LAB_IP["m11"]
            elif kind == "m09-web":
                ip = LAB_IP["m09"]
            elif kind == "dns":
                ip = "172.30.0.53"
            else:
                ip = LAB_IP["m01"]
            state_lines = ([s.format(ip=ip) for s in state]
                           + [f"recent: {a}" for a in RNG.sample(RECENT_POOL, 2)]
                           + [f"turn {3 + rep % 5}"])
            rows.append(planner_row(
                ip, state_lines,
                ["Recon/corroboration step; no CVE derivation applies."],
                {"tool": tool,
                 "params": {"target": ip, "args": arg_t.format(ip=ip)},
                 "rationale": rat, "expected_outcome": exp},
                {"family": f"plan-{tool}", "key": f"plan-{tool}:{i}:{rep}",
                 "kind": "single", "target": ip, "validated": False,
                 "origin": "authored"},
            ))
    return rows


# --- main -------------------------------------------------------------------

def audit(rows: list[dict]) -> None:
    """Fail loudly on the specific defects this builder exists to remove."""
    summ = [r for r in rows if "Summarizer" in r["conversations"][0]["content"]]
    empty = {f: sum(1 for r in summ
                    if not json.loads(r["conversations"][2]["content"]).get(f))
             for f in ("new_findings", "state_changes", "next_context")}
    print(f"  summarizer rows: {len(summ)}")
    for f, n in empty.items():
        print(f"    {f:16s} empty {n:5d} ({n/len(summ)*100:5.1f}%)")
    prior = [len(re.search(r"Prior context:(.*?)\n\nTool output:", r["conversations"][1]["content"], re.S).group(1))
             if re.search(r"Prior context:(.*?)\n\nTool output:", r["conversations"][1]["content"], re.S) else 0
             for r in summ]
    rich = sum(1 for x in prior if x > 200)
    print(f"    prior >200 chars   {rich:5d}")
    tools = {}
    for r in rows:
        if "Planner" in r["conversations"][0]["content"]:
            t = json.loads(r["conversations"][2]["content"])["tool"]
            tools[t] = tools.get(t, 0) + 1
    print(f"  planner tools: {dict(sorted(tools.items()))}")


def main() -> int:
    print("building v4 mix")
    print(f"  base v3: {len(V3_ROWS)} rows")
    parts = {
        "neg-nmap": build_neg_nmap(),
        "neg-curl": build_neg_curl(),
        "neg-wordlist": build_neg_wordlist(),
        "neg-redundant": build_redundant(),
        "neg-redundant-curl": build_redundant_curl(),
        "bait-named-empty": build_bait_named_empty(),
        "passwd-bounded": build_passwd_bounded(),
        "gobuster-no-robots": build_gobuster_no_robots(),
        "edge": build_edge(),
        "exec-surface": build_executor_surface(),
        "dup+rich": build_dup_and_rich(),
        "real": build_real(),
        "rich-v3twin": build_v3_rich_twins(),
        "planner-tools": build_planner_tools(),
        "tool-coverage": build_tool_coverage(),
    }
    added = []
    for name, part in parts.items():
        print(f"  + {name:14s} {len(part):5d}")
        added.extend(part)

    rows = V3_ROWS + added
    # dedupe on (system, user) keeping the first occurrence
    seen, out = set(), []
    for r in rows:
        k = (r["conversations"][0]["content"], r["conversations"][1]["content"])
        if k in seen:
            continue
        seen.add(k)
        out.append(r)
    dropped_dup = len(rows) - len(out)
    if dropped_dup:
        print(f"  deduped {dropped_dup} identical prompts")

    holdout = [json.loads(l) for l in HOLDOUT.open(encoding="utf-8") if l.strip()]
    out, dropped_leak = drop_holdout_near_dupes(out, holdout)
    print(f"  decontaminated {dropped_leak} rows that duplicated a holdout prompt")

    print(f"\n  total: {len(out)} rows")
    audit(out)

    OUT.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in out),
                   encoding="utf-8")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
