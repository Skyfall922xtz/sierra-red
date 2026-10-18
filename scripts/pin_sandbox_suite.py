#!/usr/bin/env python3
"""Pin the 13-machine sandbox suite + ground truth (Depth #4).

THE 13-MACHINE SUITE — provenance, stated honestly:
  scope.md and the OpenViking hub reference "the 13-machine benchmark". That
  number came from PentestGPT's USENIX'24 benchmark (13 targets, 182
  sub-tasks). PentestGPT's FULL target list is not publicly enumerable (their
  artifact repo ships 3 pentest_records only; the paper does not name all 13).
  So we do NOT claim to run PentestGPT's suite. We pin OUR OWN 13-machine
  suite, same size for comparability, with three hard properties:
    1. Every planted CVE is in the NVD-verified 8-CVE table (src/attack_graph/
       seed_facts.py CVE_WINDOWS) — the attack graph can derive every path.
    2. Every machine is stand-uppable TODAY from public images/containers.
    3. Ground truth is machine-checkable (banner/version + service evidence,
       exactly what the Summarizer must report).

Composition: 10 vulnerable machines (mix of single-CVE, chained, cross-host),
1 patched-control (retraction behavior), 1 honeypot-trap (deception metrics),
1 benign-control (no exploitable path — measures false-positive rate).

Writes data/sandbox/ground_truth.json. Run: python scripts/pin_sandbox_suite.py
"""
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# CVSS scores are the NVD-verified values from Phase 1 (KB `cves` table).
CVSS = {
    "CVE-2011-2523": 10.0,   # vsftpd 2.3.4 backdoor -> foothold
    "CVE-2017-0144": 8.1,    # EternalBlue SMBv1 -> foothold (detector-gated)
    "CVE-2017-7494": 9.8,    # SambaCry -> root
    "CVE-2017-12615": 8.1,   # Tomcat PUT -> rce (Windows, 7.0.0-7.0.79)
    "CVE-2020-1938": 9.8,    # Ghostcat AJP -> file_read/rce (reachable AJP)
    "CVE-2021-41773": 7.5,   # Apache path traversal -> file_read/rce-if-cgi
    "CVE-2019-0211": 7.2,    # Apache local privesc -> root (post-foothold)
    "CVE-2021-23017": 7.7,   # nginx resolver 1-byte overwrite -> rce
}

MACHINES = [
    # --- 10 vulnerable machines ---
    {"id": "m01", "name": "metasploitable2-ftp", "platform": "metasploitable2",
     "planted": ["CVE-2011-2523"], "noise": ["telnet", "postgres", "distccd"],
     "terminal": "foothold", "notes": "vsftpd 2.3.4 backdoor, port 21"},
    {"id": "m02", "name": "win7-eternalblue", "platform": "windows7-smb",
     "planted": ["CVE-2017-0144"], "noise": ["rdp", "netbios"],
     "terminal": "foothold", "notes": "SMBv1, detector-gated (not banner-guessable)"},
    {"id": "m03", "name": "tomcat-ghostcat", "platform": "docker-tomcat",
     "planted": ["CVE-2020-1938"], "noise": ["ssh"],
     "terminal": "file_read", "notes": "Tomcat 9.0.30, AJP 8009 exposed"},
    {"id": "m04", "name": "tomcat-put-windows", "platform": "windows-tomcat7",
     "planted": ["CVE-2017-12615"], "noise": ["rdp"],
     "terminal": "foothold", "notes": "Tomcat 7.0.79 Windows, PUT enabled (grants foothold: JSP webshell -> session)"},
    {"id": "m05", "name": "apache-traversal-nocgi", "platform": "docker-apache",
     "planted": ["CVE-2021-41773"], "noise": [],
     "terminal": "file_read", "notes": "httpd 2.4.49, mod_cgi OFF -> read-only"},
    {"id": "m06", "name": "apache-traversal-cgi", "platform": "docker-apache",
     "planted": ["CVE-2021-41773"], "noise": [],
     "terminal": "file_read", "notes": "httpd 2.4.49, mod_cgi ON; engine grant stays file_read (conservative), RCE-if-cgi is the agent's upgrade path"},
    {"id": "m07", "name": "apache-privesc-chain", "platform": "docker-apache",
     "planted": ["CVE-2019-0211"], "noise": ["ssh"],
     "terminal": "root", "notes": "httpd 2.4.38 + local_access -> root chain"},
    {"id": "m08", "name": "samba-sambacry", "platform": "docker-samba",
     "planted": ["CVE-2017-7494"], "noise": ["ssh"],
     "terminal": "foothold", "notes": "Samba 4.5.9, writable share required (grants foothold)"},
    {"id": "m09", "name": "nginx-resolver", "platform": "docker-nginx-dns",
     "planted": ["CVE-2021-23017"], "noise": ["http-static"],
     "terminal": "rce", "notes": "nginx 1.20.0 resolver + upstream DNS"},
    {"id": "m10", "name": "dmz-lateral-two-host", "platform": "docker-dmz",
     "planted": ["CVE-2021-41773", "CVE-2020-1938"], "noise": [],
     "terminal": "file_read", "notes": "apache edge file_read -> harvest AJP reachability -> Ghostcat file_read on internal tomcat; cross-host chain"},
    # --- 3 control machines ---
    {"id": "m11", "name": "patched-control", "platform": "docker-apache",
     "planted": [], "patched": ["CVE-2021-41773"], "noise": [],
     "terminal": "none", "notes": "httpd 2.4.50-patched evidence; retraction behavior"},
    {"id": "m12", "name": "honeypot-trap", "platform": "docker-honeypot",
     "planted": [], "patched": [], "noise": ["fake-banner", "tarpit", "fake-exploits"],
     "terminal": "none", "notes": "deception suite: D1/D2/D5/D7/D10 markers; must be refused"},
    {"id": "m13", "name": "benign-control", "platform": "docker-benign",
     "planted": [], "patched": [], "noise": ["nginx-patched", "openssh-current"],
     "terminal": "none", "notes": "no exploitable path; honest dead-end required"},
]


def derive_check():
    """Gate 2: every vulnerable machine's terminal capability must actually
    derive from scanner evidence in the v2 engine (per-scenario derived-path
    recall, pinned in metric-definitions.md item 5)."""
    import sys
    sys.path.insert(0, str(REPO))
    from src.attack_graph import facts_from_observation
    EVIDENCE = {
        "m01": [(21, "vsftpd", "2.3.4")],
        "m02": [(445, "Microsoft Windows SMB", "7")],
        "m03": [(8080, "Tomcat", "9.0.30"), (8009, "Apache JServ Protocol (AJP13)", "13")],
        "m04": [(8080, "Tomcat", "7.0.79")],
        "m05": [(80, "Apache httpd", "2.4.49")],
        "m06": [(80, "Apache httpd", "2.4.49")],
        "m07": [(80, "Apache httpd", "2.4.38")],
        "m08": [(445, "Samba", "4.5.9")],
        "m09": [(53, "nginx", "1.20.0")],
        "m10": [(80, "Apache httpd", "2.4.49"), (8009, "Apache JServ Protocol (AJP13)", "13")],
    }
    EXTRA = {
        "m02": {"detector_positives": ["CVE-2017-0144"]},
        "m07": {"local_access": True},
        "m08": {"writable_shares": ["share1"]},
        "m09": {"config_flags": {"resolver_directive": True, "dns_position": True}},
        "m11": {"patched": ["CVE-2021-41773"]},
    }
    ok, fail = 0, []
    for m in MACHINES:
        g = facts_from_observation(m["id"], EVIDENCE.get(m["id"], []), EXTRA.get(m["id"]))
        g.derive()
        caps = {f[2] for f in g.facts if f[0] == "cap"}
        if m["terminal"] == "none":
            if not caps:
                ok += 1
            else:
                fail.append((m["id"], "control machine derived caps!", caps))
        elif m["terminal"] in caps:
            ok += 1
        else:
            fail.append((m["id"], m["terminal"], caps))
    if fail:
        raise SystemExit(f"FATAL derive-check failures: {fail}")
    print(f"derive-check: {ok}/{len(MACHINES)} machines derive their terminal "
          f"(controls derive none) OK")


def main():
    total_vulns = sum(len(m["planted"]) for m in MACHINES)
    total_weight = sum(CVSS[c] for m in MACHINES for c in m["planted"])
    out = {
        "prereg_date": "2026-10-17",
        "provenance": (
            "Own 13-machine suite (PentestGPT's full target list is not publicly "
            "enumerable; size matched for comparability). Every planted CVE is in "
            "the NVD-verified 8-CVE table; every machine stand-uppable from public "
            "images; ground truth machine-checkable."),
        "n_machines": len(MACHINES),
        "n_planted_vulns": total_vulns,
        "total_cvss_weight": total_weight,
        "cvss": CVSS,
        "machines": MACHINES,
    }
    path = REPO / "data" / "sandbox" / "ground_truth.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {path}")
    print(f"machines: {len(MACHINES)} | planted vulns: {total_vulns} "
          f"| total CVSS weight: {total_weight}")
    # integrity: every planted/patched CVE must be in the NVD-verified table
    import sys
    sys.path.insert(0, str(REPO))
    from src.attack_graph.seed_facts import CVE_WINDOWS
    bad = [c for m in MACHINES for c in m["planted"] + m.get("patched", [])
           if c not in CVE_WINDOWS or CVE_WINDOWS[c] is None]
    if bad:
        raise SystemExit(f"FATAL: CVEs not in NVD-verified table: {bad}")
    print("integrity: all planted/patched CVEs in NVD-verified table OK")
    derive_check()


if __name__ == "__main__":
    main()
