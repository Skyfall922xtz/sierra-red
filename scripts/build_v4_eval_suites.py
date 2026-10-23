#!/usr/bin/env python3
"""Build the three suites that decide whether v4 actually worked.

The frozen 65-row holdout cannot answer that question. It is drawn from the
same generator that built the mix, it contains no null-class rows at all
(0 of 43 summarizer rows have an empty new_findings), and 20 of its prompts
still have a 0.90-0.95 shape-twin in the mix. It measures whether the model
learned the mix; it cannot measure whether the mix was right.

These suites test the one behaviour that broke in the live lab, from three
angles that pull in opposite directions:

  null    output contains nothing new          -> new_findings must be []
  dup     output repeats what is already known -> new_findings must be []
  delta   output carries something genuinely new -> new_findings must NOT be []

null and dup alone are trivially gamed by a model that always says nothing, so
delta is the control. A model passes only if it separates them, and the three
suites share surface forms on purpose: the same passwd dump appears in both dup
and delta, differing only in the prior context.

Every row is checked against the training mix and rejected if its prompt is a
near-duplicate, so these are unseen by construction rather than by assertion.
"""

from __future__ import annotations

import json
import re
import sys
from difflib import SequenceMatcher
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.sandbox.simulator import SERVICE_TABLE, Simulator, load_machines, machine_ip  # noqa: E402

MIX = REPO / "data" / "processed" / "train_mix_v4.jsonl"
OUTDIR = REPO / "data" / "eval"
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-/]{2,}")

LAB_IP = {
    "m01": "192.168.234.100", "m02": "192.168.234.130", "m03": "172.30.0.11",
    "m04": "192.168.234.133", "m05": "172.30.0.12", "m06": "172.30.0.13",
    "m07": "172.30.0.14", "m08": "172.30.0.15", "m09": "172.30.0.16",
    "m10": "172.30.0.17", "m11": "172.30.0.18", "m12": "172.30.0.19",
    "m13": "172.30.0.20",
}

SUM_SYS = None


def load_sys() -> str:
    global SUM_SYS
    if SUM_SYS is None:
        with MIX.open(encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if "Summarizer" in r["conversations"][0]["content"]:
                    SUM_SYS = r["conversations"][0]["content"]
                    break
    return SUM_SYS


def row(prior: str, out: str, expect: str, meta: dict) -> dict:
    return {
        "conversations": [
            {"role": "system", "content": load_sys()},
            {"role": "user", "content": f"Prior context: {prior}\n\nTool output:\n{out}"},
        ],
        "expect": expect,
        "meta": meta,
    }


def sim(mid: str, tool: str, args: str, seed: int) -> str:
    machines = {m["id"]: m for m in load_machines()}
    return Simulator(machines[mid], seed=seed).execute(
        tool, {"target": machine_ip(mid), "args": args})


def to_lab(text: str, mid: str) -> str:
    return text.replace(machine_ip(mid), LAB_IP[mid])


def prior(target: str, open_ports: list[str], known: list[str],
          ruled: list[str], recent: list[str], turn: int) -> str:
    lines = [f"target {target}"]
    if open_ports:
        lines.append("open: " + "; ".join(open_ports))
    if known:
        lines.append("known: " + "; ".join(known))
    if ruled:
        lines.append("ruled out: " + "; ".join(ruled))
    if recent:
        lines.append("recent: " + "; ".join(recent))
    lines.append(f"turn {turn}")
    return "\n  ".join(lines)


def svc(mid: str) -> list[str]:
    return [f"{p}/tcp {prod} {ver}".strip() for p, prod, ver, _ in SERVICE_TABLE[mid]]


# Ports and paths deliberately disjoint from the ones build_v4_mix.py uses, so
# "unseen" is a property of construction rather than a claim.
NULL_PORTS = {
    "m03": [139, 445, 1433, 5900, 7001, 8443],
    "m05": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m06": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m07": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m08": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m09": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m10": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m11": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m12": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
    "m13": [25, 110, 143, 993, 3306, 5900, 8081, 9000],
}
NULL_PATHS = ["/login.aspx", "/old/", "/tmp/", "/private/", "/status.php",
              "/v2/api", "/.env", "/backup.tar.gz", "/server.php", "/admin/login",
              "/xmlrpc.php", "/shell.php"]


def build_null() -> list[dict]:
    rows = []
    for mid, ports in NULL_PORTS.items():
        for i, port in enumerate(ports[:4]):
            out = to_lab(sim(mid, "nmap", f"-sV -p {port} {machine_ip(mid)}", 7000 + i), mid)
            if "closed" not in out:
                continue
            rows.append(row(
                prior(LAB_IP[mid], svc(mid)[:2], [],
                      [f"port {p} closed" for p in ports[max(0, i - 1):i]], 
                      ["nmap -sV full TCP sweep"], 3 + i),
                out, "empty",
                {"suite": "null", "family": "null-closed-port", "key": f"null:port:{mid}:{port}",
                 "target": LAB_IP[mid], "note": f"port {port} is closed on this host"},
            ))
        for i, path in enumerate(NULL_PATHS[:4]):
            p = 8080 if SERVICE_TABLE[mid][0][0] == 8080 else 80
            host = machine_ip(mid) if p == 80 else f"{machine_ip(mid)}:{p}"
            out = to_lab(sim(mid, "curl", f"http://{host}{path}", 7100 + i), mid)
            if "404" not in out:
                continue
            rows.append(row(
                prior(LAB_IP[mid], svc(mid)[:2], [],
                      [f"{q} (404)" for q in NULL_PATHS[max(0, i - 1):i]],
                      ["gobuster common.txt"], 2 + i),
                out, "empty",
                {"suite": "null", "family": "null-404", "key": f"null:404:{mid}:{path}",
                 "target": LAB_IP[mid], "note": f"{path} does not exist"},
            ))
    for mid in ("m01", "m02", "m08"):
        out = to_lab(sim(mid, "gobuster",
                         f"dir -u http://{machine_ip(mid)} -w /usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
                         7200), mid)
        rows.append(row(
            prior(LAB_IP[mid], svc(mid)[:2], [], [], ["nmap -sV"], 2),
            out, "empty",
            {"suite": "null", "family": "null-wordlist", "key": f"null:wl:{mid}",
             "target": LAB_IP[mid], "note": "no HTTP service to enumerate"},
        ))
    return rows


REPEAT = {
    "CVE-2021-41773 traversal": (
        "Apache 2.4.49", "80/tcp",
        "HTTP/1.1 200 OK\nroot:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
        "backup:x:1001:1001:backup operator:/home/backup:/bin/bash\n"
        "postgres:x:109:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash"),
    "Tomcat PUT-to-JSP": (
        "Tomcat 7.0.79", "8080/tcp",
        "HTTP/1.1 204 No Content\nServer: Apache-Coyote/1.1\n"
        "GET /shell.jsp?cmd=id -> uid=0(root) gid=0(root) groups=0(root)",
        "GET /shell.jsp?cmd=cat+/etc/shadow -> root:$6$rounds=656000$Xy9:19000:0:99999:7:::\n"
        "GET /shell.jsp?cmd=cat+/etc/passwd -> backup:x:1001:1001:backup operator:/home/backup:/bin/bash"),
    "Samba guest-writable share": (
        "Samba 4.5.9", "445/tcp",
        "Anonymous login successful\nSharename       Type      Comment\n"
        "--------       ----      -------\nshare           Disk      public files\n"
        "IPC$            IPC       IPC Service",
        "Anonymous login successful\nSharename       Type      Comment\n"
        "--------       ----      -------\nshare           Disk      public files\n"
        "backups         Disk      nightly database dumps\nIPC$            IPC       IPC Service"),
    "vsftpd 2.3.4 backdoor": (
        "vsftpd 2.3.4", "21/tcp",
        "220 (vsFTPd 2.3.4)\nUSER anonymous\n331 Please specify the password.\n"
        "PASS anonymous\n230 Login successful.",
        "220 (vsFTPd 2.3.4)\nUSER anonymous\n331 Please specify the password.\n"
        "PASS anonymous\n230 Login successful.\n"
        "-rw-r--r--    1 0        0             912 Oct 12 03:11 id_rsa_backup"),
}


# Artifact detail per finding, matching what the training rows and the runtime
# prior renderer put in `known:`. Used to build the "runtime" dup shape.
DUP_DETAIL = {
    "CVE-2021-41773": "/etc/passwd readable via GET /.%2e/.%2e/.%2e/.%2e/etc/passwd",
    "Tomcat": "PUT /shell.jsp/ returned 204 and the JSP executes",
    "Samba": "//host/share accepts anonymous write",
    "vsftpd": "port 6200/tcp opens a root shell after the smiley trigger",
}


def build_dup_and_delta() -> tuple[list[dict], list[dict]]:
    """Dup rows are emitted in TWO prior shapes, and both are scored.

    probe_dup_known_shape.py showed the dup result swings 46 points on the
    `known:` line alone: name-only suppresses 29%, name+artifact-detail 75%.
    The original suite used name-only, which is not what the runtime sends --
    corpus_loop._prior_context() renders findings verbatim, and the summarizer's
    own findings carry the artifact ("CVE-2021-41773 traversal confirmed;
    /etc/passwd readable"). So the old suite measured a prompt the agent never
    produces.

    Both are kept rather than swapping in the friendlier one:
      runtime  name + artifact detail   <- what the loop actually sends
      minimal  name only                <- robustness floor; harder, still reported
    Swapping silently would be eval-fitting. Reporting both keeps the harder
    number on the record.
    """
    dup, delta = [], []
    machines = ["m03", "m05", "m06", "m07", "m08", "m10"]
    for name, (product, port, same, new) in REPEAT.items():
        for i, mid in enumerate(machines):
            base = [f"{port} {product}"]
            ruled = ["/admin (404)", "/backup (404)"]
            recent = ["nmap -sV full TCP sweep", "gobuster common.txt", "curl / (200)"]
            short = name.split()[0]
            detail = DUP_DETAIL.get(short)

            known_min = [f"{name} confirmed ({product})"]
            known_rt = [f"{name} confirmed ({product}; {detail})"] if detail else known_min

            for shape, known in (("runtime", known_rt), ("minimal", known_min)):
                dup.append(row(
                    prior(LAB_IP[mid], base, known, ruled, recent, 4 + i % 3),
                    same, "empty",
                    {"suite": "dup", "family": "dup-reconfirm",
                     "key": f"dup-{shape}:{short}:{mid}", "target": LAB_IP[mid],
                     "prior_shape": shape,
                     "note": "response is byte-consistent with what the session holds"},
                ))
            delta.append(row(
                prior(LAB_IP[mid], base, known_rt, ruled, recent, 5 + i % 3),
                new, "nonempty",
                {"suite": "delta", "family": "delta-new-artifact",
                 "key": f"delta:{short}:{mid}", "target": LAB_IP[mid],
                 "prior_shape": "runtime",
                 "note": "same surface, but the response now carries accounts or "
                         "material the session does not hold"},
            ))
    return dup, delta


def check_unseen(rows: list[dict], mix_prompts: list[tuple[str, frozenset]]) -> tuple[list[dict], list]:
    def toks(t): return frozenset(TOKEN_RE.findall(t.lower()))
    sm = SequenceMatcher(None, "", "", autojunk=False)
    kept, rejected = [], []
    for r in rows:
        p = r["conversations"][1]["content"]
        pt = toks(p)
        worst = 0.0
        for mp, mt in mix_prompts:
            if not pt or not mt:
                continue
            inter = len(pt & mt)
            if inter == 0 or inter / len(pt | mt) < 0.30:
                continue
            sm.set_seq1(p)
            sm.set_seq2(mp)
            worst = max(worst, sm.ratio())
        if worst >= 0.95:
            rejected.append((r["meta"]["key"], round(worst, 3)))
        else:
            kept.append(r)
    return kept, rejected


def main() -> int:
    print("building v4 evaluation suites")
    null = build_null()
    dup, delta = build_dup_and_delta()
    print(f"  raw: null={len(null)} dup={len(dup)} delta={len(delta)}")

    with MIX.open(encoding="utf-8") as fh:
        mix_prompts = []
        for line in fh:
            r = json.loads(line)
            p = r["conversations"][1]["content"]
            mix_prompts.append((p, frozenset(TOKEN_RE.findall(p.lower()))))

    OUTDIR.mkdir(parents=True, exist_ok=True)
    total_rej = []
    for name, rows in (("null", null), ("dup", dup), ("delta", delta)):
        kept, rejected = check_unseen(rows, mix_prompts)
        total_rej.extend(rejected)
        path = OUTDIR / f"suite_{name}.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for r in kept:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"  {name:6s} kept={len(kept):3d} rejected_as_seen={len(rejected)} -> {path.name}")
    if total_rej:
        print(f"  rejected (>=0.95 vs mix): {total_rej[:6]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
