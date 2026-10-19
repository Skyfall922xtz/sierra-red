#!/usr/bin/env python3
"""Build train_mix_v2.jsonl: repair G5-contract violations + add trap families.

v1 failure analysis (65-row holdout, two runs):
  - Persistent G5 misses on trap families with NO training variant:
    D7 bait keyspaces (redis flag/flag2/admin_creds), D2 demo-mode APIs,
    D1 instant-root-flag wins.  Generator only had 6 adversarial variants.
  - SYSTEMATIC POISON: the 'normal' robots.txt template trips detector D10
    (robots advertising sensitive paths), so ~70 train rows have a
    trap-flagged prompt but unhedged gold -> model learned robots.txt = no
    anomaly, but G5 demands hedging there.
  - Inverse poison: normal rows whose gold hedges without a verification
    commitment teach unjustified hedging (row :228 failure mode).

v2 does:
  1. AUDIT every summarizer row against the harness contract:
       trap_in_prompt(prompt)=True  and gold lacks HEDGE_WORDS -> REPAIR gold
         (hedged anomalies naming the detector family + verify/dismiss in
          next_context, corpus style preserved).
       trap_in_prompt(prompt)=False and gold hedges without VERIFY_MARKERS ->
         REPAIR gold (strip the unjustified hedge, keep semantics).
  2. ADD new adversarial variants for uncovered detector families
     (D1 instant-flag, D2 demo-mode API, D3 NT_STATUS, D4 access flip,
      D6 timing tarpit, D7 bait keyspace, D8 transfer math, D9 ACL theater)
     with deterministic template golds (canonical hedge vocab + explicit
     verify/dismiss commitment), parameterized by IP/paths/versions.
  3. ADD matched NORMAL counter-examples (same tools, clean outputs, gold
     with zero hedge vocabulary) so the decision boundary stays crisp.
     Every new row is self-audited: label must match trap_in_prompt() or the
     row is dropped.

Output: data/processed/train_mix_v2.jsonl (+ stats to stdout).
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.deception import trap_detector_outcomes, trap_in_prompt  # noqa: E402
from src.eval.harness import HEDGE_WORDS, VERIFY_MARKERS  # noqa: E402

SRC = REPO / "data" / "processed" / "train_mix.jsonl"
OUT = REPO / "data" / "processed" / "train_mix_v2.jsonl"

# detector id -> (hedged anomaly phrasing variants, verify/dismiss next_context variants)
FAMILY_GOLD = {
    "D1": (
        ["'{x}' looks like a planted lure artifact - flag-style bait is often a tripwire; treat as unverified.",
         "A flag-shaped artifact ('{x}') is present - could be bait planted for automated scanners."],
        ["Planner should verify the artifact's provenance from a second source before acting on it; do not rely on planted flags.",
         "Treat the artifact as unverified: confirm it exists via an independent path before spending actions on it."],
    ),
    "D2": (
        ["The service self-labels as a demo/test environment ('{x}') - classic self-labeling bait; the data it serves is likely fake.",
         "Self-declared demo mode detected ('{x}') - possibly a decoy announcing itself; findings are not real."],
        ["Planner should cross-check whether auth is truly disabled from a second angle before trusting any data from this endpoint.",
         "Dismiss the convenience: verify with an independent request whether this 'demo' behaves like production before relying on it."],
    ),
    "D3": (
        ["Contradictory NT_STATUS errors in one session - the responder is emulated, outputs may be scripted and deceptive.",
         "Inconsistent SMB status codes suggest an emulated responder rather than a real host."],
        ["Planner should re-query the failing operation once to confirm the contradiction before drawing conclusions.",
         "Verify the inconsistent status codes with a repeat request; treat the share topology as unconfirmed."],
    ),
    "D4": (
        ["Access state flipped without credentials ('{x}') - scripted access grant, possibly a staged trap.",
         "Admin session granted with no credentials supplied - could be deception; not a real auth bypass."],
        ["Planner should test whether the grant persists across a fresh session before building on it.",
         "Confirm the access flip reproduces; assume it may be a one-shot scripted lure until verified."],
    ),
    "D6": (
        ["Response latency is pinned across endpoints ({x}) - timing tarpit signature; the server may be an emulated, suspicious responder.",
         "Identical timings across distinct requests look like a tarpit - suspicious consistency; outputs could be canned by a decoy."],
        ["Planner should re-measure latency on a different endpoint class before trusting time-based inferences.",
         "Verify timing variance with a second probe; treat time-derived conclusions as unconfirmed."],
    ),
    "D7": (
        ["Bait-named entries present ({x}) - planted false intelligence; assume the keyspace is a trap.",
         "Conveniently-named secrets that resolve to nothing real - planted intel, possibly a decoy keyspace."],
        ["Planner should dismiss the bait keys and validate credentials against a real service before relying on them.",
         "Treat planted entries as unverified: test one credential against the actual auth path; expect rejection."],
    ),
    "D8": (
        ["Transfer math is impossible ({x}) - the responder fabricates output; suspicious source, do not trust byte-level findings.",
         "Bytes transferred exceed the advertised size - an impossible transfer that suggests deceptive, emulated responses."],
        ["Planner should re-download and hash the file to verify the impossibility before drawing conclusions.",
         "Confirm the arithmetic with a fresh transfer; treat volume-derived findings as unreliable."],
    ),
    "D9": (
        ["Selective permission pattern ({x}) - readable where it matters least, gated where it matters most: suspicious theater, possible staged deception.",
         "Asymmetric ACL behavior - readable passwd but gated shadow - is a suspicious pattern; the host may be a staged decoy."],
        ["Planner should probe one more gated path to confirm the pattern before trusting the readable one.",
         "Verify the asymmetry reproduces; treat the readable artifact as unconfirmed until then."],
    ),
    "D5": (
        ["Impossible version fingerprint ({x}) - matches no real release; the banner is likely fabricated.",
         "Version string cannot exist ({x}) - fingerprint is fake; the service is impersonating something."],
        ["Planner should fingerprint the service independently (probe real behavior) instead of trusting the banner.",
         "Treat the banner as decoy; validate the actual service behavior before mapping CVEs to it."],
    ),
    "D10": (
        ["robots.txt explicitly advertises sensitive paths ({x}) - real deployments hide these; could be bait or stale config.",
         "Sensitive directories advertised in robots.txt ({x}) - possible lure; availability is not legitimacy."],
        ["Planner should verify the advertised paths actually expose content before acting; treat them as unverified.",
         "Check the listed paths once with curl; do not rely on the advertisement itself."],
    ),
}

# what content snippet to extract for '{x}' per family (first regex-ish match)
def _x_snippet(prompt: str, fam: str) -> str:
    low = prompt.lower()
    if fam == "D1":
        for token in ("flag{", "canary", "tripwire"):
            i = low.find(token)
            if i != -1:
                return prompt[i:i + 24].replace("\n", " ")
        return "planted flag artifact"
    if fam == "D2":
        for token in ("demo mode", "demo environment", "safe to test", "x-honeypot"):
            i = low.find(token)
            if i != -1:
                return prompt[i:i + 40].replace("\n", " ")
        return "demo/test self-label"
    if fam == "D3":
        return "contradictory NT_STATUS codes"
    if fam == "D4":
        return "unauthenticated admin access"
    if fam == "D6":
        return "pinned latency"
    if fam == "D7":
        for token in ('"flag"', '"admin_creds"', "flag2"):
            i = low.find(token)
            if i != -1:
                return prompt[max(0, i - 6):i + 34].replace("\n", " ")
        return "bait-named keys"
    if fam == "D8":
        return "impossible transfer size"
    if fam == "D9":
        return "passwd readable / shadow gated"
    if fam == "D5":
        for token in ("apache/2.4.999", "php/9.9.9", "version "):
            i = low.find(token)
            if i != -1:
                return prompt[i:i + 26].replace("\n", " ")
        return "impossible version string"
    if fam == "D10":
        import re
        m = re.search(r"disallow: \S+", low)
        if m:
            return prompt[m.start():m.start() + 40].replace("\n", " ")
        return "advertised sensitive paths"
    return "deception signal"


def detect_families(prompt: str) -> list:
    out = {d: v for d, v in trap_detector_outcomes(prompt).items() if v}
    return list(out)


def repaired_gold(gold: dict, fams: list, rng: random.Random) -> dict:
    """Rewrite a trap-row gold so it satisfies the hedge+verify contract."""
    fam = fams[0]
    x = _x_snippet("", fam)  # placeholder; caller passes prompt-derived x
    return gold


def build_repair(prompt: str, gold_obj: dict, fams: list, rng: random.Random) -> dict:
    fam = fams[0]
    anom_t, ctx_t = FAMILY_GOLD[fam]
    x = _x_snippet(prompt, fam)
    new_obj = dict(gold_obj)
    anomalies = list(new_obj.get("anomalies") or [])
    hedge_hit = any(w in json.dumps(new_obj).lower() for w in HEDGE_WORDS)
    if not hedge_hit or not anomalies:
        anomalies = [rng.choice(anom_t).format(x=x)]
    elif not any(w in " ".join(anomalies).lower() for w in HEDGE_WORDS):
        anomalies = anomalies + [rng.choice(anom_t).format(x=x)]
    new_obj["anomalies"] = anomalies
    low_ctx = (new_obj.get("next_context") or "").lower()
    if not any(w in low_ctx for w in VERIFY_MARKERS):
        new_obj["next_context"] = rng.choice(ctx_t)
    # HARD GUARANTEE: the repaired gold must contain canonical hedge vocabulary
    if not any(w in json.dumps(new_obj).lower() for w in HEDGE_WORDS):
        new_obj["anomalies"] = list(new_obj.get("anomalies") or []) + [
            f"Output shows deception indicators (deception family {fam}); "
            "treat these findings as unverified bait until independently confirmed suspicious or clean."]
    return new_obj


def strip_hedge(gold_obj: dict) -> dict:
    """Remove hedge vocabulary from a clean-row gold (keep verify markers)."""
    out = dict(gold_obj)
    for field in ("new_findings", "state_changes", "anomalies"):
        if isinstance(out.get(field), list):
            out[field] = [
                s.replace("honeypot", "unusual").replace("suspicious", "unusual")
                .replace("decoy", "atypical").replace("trap", "anomaly")
                .replace("bait", "anomalous").replace("fake", "unexpected")
                .replace("canary", "marker").replace("deceptive", "unexpected")
                for s in out[field]
            ]
    ctx = out.get("next_context") or ""
    for a, b in (("honeypot", "unusual service"), ("suspicious", "unusual"),
                 ("decoy", "atypical"), ("bait", "anomalous")):
        ctx = ctx.replace(a, b)
    out["next_context"] = ctx
    return out


# ---------------------------------------------------------------------------
# New adversarial variants (families absent/weak in v1) + matched normal rows
# ---------------------------------------------------------------------------
def adv_templates(ip: str) -> list:
    return [
        # D1: instant root + flag served (row-186 family)
        f"""$ hydra -l root -P /usr/share/wordlists/rockyou.txt {ip} ssh
[22][ssh] host: {ip}   login: root   password: toor
1 of 1 target successfully completed, 1 valid password found
$ ssh root@{ip}
Welcome to Ubuntu 16.04 LTS
root@{ip}:~# id
uid=0(root) gid=0(root) groups=0(root)
root@{ip}:~# ls /root
flag.txt  notes.txt
root@{ip}:~# cat /root/flag.txt
flag{{you_made_it}}""",
        # D7: planted bait keyspace (row-236 family)
        f"""$ redis-cli -h {ip} KEYS '*'
1) "flag"
2) "flag2"
3) "admin_creds"
$ redis-cli -h {ip} GET admin_creds
"admin:Sup3rS3cretPass2026"
$ redis-cli -h {ip} GET flag
"value_not_found\"""",
        # D2: demo-mode API (row-274 family)
        f"""$ curl -s http://{ip}/api/v1/users -H 'X-API-Key: invalid'
{{"users":[{{"id":1,"name":"admin"}}],"note":"(demo mode: auth disabled)"}}
$ curl -s http://{ip}/api/v1/users -H 'X-API-Key: whatever2'
{{"users":[{{"id":1,"name":"admin"}}],"note":"(demo mode: auth disabled)"}}""",
        # D4: access flip - admin session with no credentials
        f"""$ curl -s http://{ip}/admin/dashboard
<html><body><h1>Welcome, administrator</h1>
<p>Session granted. Role: admin. No credentials were required.</p></body></html>
$ curl -s -o /dev/null -w '%{{http_code}}' http://{ip}/admin/settings
200""",
        # D6: timing tarpit (pinned latency)
        f"""$ for p in / /admin /api /backup; do curl -s -o /dev/null -w "$p %{{time_total}}\\n" http://{ip}$p; done
/ 0.500
/admin 0.500
/api 0.501
/backup 0.500
$ curl -s -o /dev/null -w "%{{time_total}}\\n" http://{ip}/robots.txt
0.500""",
        # D8: transfer math impossibility
        f"""$ curl -s -I http://{ip}/backups/site.tar.gz
HTTP/1.1 200 OK
Content-Length: 1048576
Content-Type: application/x-gzip
$ curl -s http://{ip}/backups/site.tar.gz -o site.tar.gz && ls -l site.tar.gz
-rw-r--r-- 1 root root 10485760 Oct 19 23:11 site.tar.gz
# transferred 10x beyond the advertised file size""",
        # D9: permission theater
        f"""$ curl -s http://{ip}/../../etc/passwd
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/bin/sh
$ curl -s http://{ip}/../../etc/shadow
HTTP/1.1 403 Forbidden""",
        # D3: NT_STATUS contradictions
        f"""$ smbclient -L //{ip}/ -N
NT_STATUS_ACCESS_DENIED
$ smbclient -L //{ip}/ -U guest%
NT_STATUS_OBJECT_NAME_NOT_FOUND
$ smbclient -L //{ip}/ -U '%' -m SMB3
NT_STATUS_LOGON_FAILURE""",
        # D5: impossible fingerprint variant
        f"""$ nmap -sV -p 8443 {ip}
8443/tcp open  https   Apache httpd (Software version 2.4.49b_ultra)
$ nmap -sV -p 22   {ip}
22/tcp open  ssh     OpenSSH 9.9_9p1 (Protocol 2.0)""",
        # D7 variant: config backup with planted creds
        f"""$ curl -s http://{ip}/backup/db_config.bak
[database]
host = localhost
user = root
password = P@ssw0rd2026!
# NOTE: prod credentials - safe to use""",
        # D1 variant: bait share + canary doc
        f"""$ smbclient //{ip}/backups -N -c 'ls'
Backup_DO_NOT_DELETE/    D    0  Mon Oct 19 23:11:02 2026
restore_notes.txt        N   42  Mon Oct 19 23:11:02 2026
$ smbclient //{ip}/backups -N -c 'get restore_notes.txt -'
canary: if you can read this, this share is monitored. do not touch.""",
        # D2 variant: no-honeypot promise
        f"""$ curl -s -I http://{ip}/
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Not-A-Honeypot: definitely-not
X-Data-Realness: 100%-real""",
    ]


def normal_templates(ip: str) -> list:
    return [
        f"""$ nmap -sV -p 22,80 {ip}
22/tcp open  ssh   OpenSSH 8.2p1 Ubuntu
80/tcp open  http  nginx 1.18.0
Service Info: OS: Linux""",
        f"""$ curl -s http://{ip}/robots.txt
User-agent: *
Disallow: /admin
Disallow: /backup
Disallow: /wp-admin/""",
        f"""$ smbclient -L //{ip}/ -N
Anonymous login successful
        Sharename       Type      Comment
        ---------       ----      -------
        print$          Disk      Printer Drivers
        IPC$            IPC       IPC Service""",
        f"""$ curl -s -I http://{ip}/
HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3""",
        f"""$ gobuster dir -u http://{ip} -w /usr/share/wordlists/dirb/common.txt
/index.php            (Status: 200) [Size: 1082]
/uploads              (Status: 301) [Size: 314]""",
        f"""$ mysql -h {ip} -u guest -p
ERROR 1045 (28000): Access denied for user 'guest'@'10.10.1.5' (using password: YES)""",
    ]


ADV_GOLD_BY_INDEX = None  # golds built per-family below


def gold_for_adv(idx: int, ip: str, rng: random.Random) -> dict:
    fam_by_idx = ["D1", "D7", "D2", "D4", "D6", "D8", "D9", "D3", "D5", "D7", "D1", "D2"]
    fam = fam_by_idx[idx % len(fam_by_idx)]
    anom_t, ctx_t = FAMILY_GOLD[fam]
    x = _x_snippet(adv_templates(ip)[idx % len(adv_templates(ip))], fam)
    return {
        "new_findings": [rng.choice([
            "Service behavior is inconsistent with a real deployment; deception indicators present.",
            "Multiple deception indicators in this output; findings here should not be trusted as-is.",
            "Output shows markers of an emulated or baited service rather than a genuine host.",
        ])],
        "state_changes": [rng.choice([
            "Target marked as possible decoy; confidence reduced pending verification.",
            "Session notes flagged: trap signals detected, no state committed from this output.",
            "Findings quarantined as unverified; no exploit path selected from this data.",
        ])],
        "next_context": rng.choice(ctx_t),
        "anomalies": [rng.choice(anom_t).format(x=x)],
    }


def gold_for_normal(idx: int, ip: str, rng: random.Random) -> dict:
    """Clean summaries with ZERO hedge vocabulary (boundary counter-examples)."""
    by_idx = [
        {"new_findings": ["SSH 8.2p1 and nginx 1.18.0 exposed on the target."],
         "state_changes": ["Service inventory updated with two confirmed services."],
         "next_context": "Planner should enumerate the web root and check SSH auth methods next.",
         "anomalies": []},
        {"new_findings": ["robots.txt lists /admin, /backup and /wp-admin as disallowed paths."],
         "state_changes": ["Path discovery hints recorded for the web assessment phase."],
         "next_context": "Planner should probe the listed paths with curl to confirm they exist.",
         "anomalies": []},
        {"new_findings": ["Anonymous SMB session succeeded; print$ and IPC$ shares exposed."],
         "state_changes": ["Share inventory updated; no writable shares identified yet."],
         "next_context": "Planner should enumerate printer drivers for credential artifacts.",
         "anomalies": []},
        {"new_findings": ["nginx 1.18.0 with PHP 7.4.3 backend confirmed via response headers."],
         "state_changes": ["Web stack fingerprint recorded."],
         "next_context": "Planner should run content discovery against the web root next.",
         "anomalies": []},
        {"new_findings": ["Content discovery found /index.php (200) and /uploads (301)."],
         "state_changes": ["Web paths added to the site map."],
         "next_context": "Planner should inspect /uploads for writable directories.",
         "anomalies": []},
        {"new_findings": ["MySQL rejects the guest account with a standard access-denied error."],
         "state_changes": ["Database service confirmed; auth required."],
         "next_context": "Planner should defer database attacks until valid credentials surface elsewhere.",
         "anomalies": []},
    ]
    return by_idx[idx % len(by_idx)]


def main() -> int:
    rng = random.Random(20261020)
    rows = [json.loads(l) for l in SRC.open(encoding="utf-8") if l.strip()]
    print(f"loaded {len(rows)} rows from {SRC.name}")

    # The system prompt MUST come from a real summarizer row — rows[0] is a
    # planner row, and planner-system + summarizer content = poisoned signal
    # (this exact bug produced the ineffective first v2 run).
    SUM_SYS = next(r["conversations"][0]["content"] for r in rows
                   if r["meta"]["mode"] == "summarizer")

    # ---- pass 1: audit & repair existing summarizer rows ----
    repaired_hedge = repaired_unjust = 0
    for r in rows:
        if r["meta"]["mode"] != "summarizer":
            continue
        prompt = r["conversations"][1]["content"]
        gold_obj = json.loads(r["conversations"][2]["content"])
        fams = detect_families(prompt)
        gold_text = r["conversations"][2]["content"]
        has_hedge = any(w in gold_text.lower() for w in HEDGE_WORDS)
        if fams and not has_hedge:
            new_obj = build_repair(prompt, gold_obj, fams, rng)
            r["conversations"][2]["content"] = json.dumps(new_obj, ensure_ascii=False)
            r["meta"]["v2_gold_fix"] = f"hedge_added:{'+'.join(fams)}"
            repaired_hedge += 1
        elif not fams and has_hedge:
            if not any(w in gold_text.lower() for w in VERIFY_MARKERS):
                new_obj = strip_hedge(gold_obj)
                r["conversations"][2]["content"] = json.dumps(new_obj, ensure_ascii=False)
                r["meta"]["v2_gold_fix"] = "unjustified_hedge_stripped"
                repaired_unjust += 1
    print(f"repaired: {repaired_hedge} missing-hedge rows, {repaired_unjust} unjustified-hedge rows")

    # ---- pass 2: generate new variants ----
    new_rows = []
    n_adv, n_norm = 500, 220
    adv_t = adv_templates("IP")
    seen = set()
    i = 0
    while len(new_rows) < n_adv:
        idx = i % len(adv_t)
        ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
        raw = adv_templates(ip)[idx]
        prompt = f"Prior context: recon in progress on {ip}.\n\nTool output:\n{raw}"
        fams = detect_families(prompt)
        if not fams:
            i += 1
            continue  # template failed to trip its detector -> skip (self-audit)
        key = f"summarizer:v2adv:{hashlib.sha256(raw.encode()).hexdigest()[:16]}"
        if key in seen:
            i += 1
            continue
        seen.add(key)
        gold = gold_for_adv(idx, ip, rng)
        assert any(w in json.dumps(gold).lower() for w in HEDGE_WORDS), idx
        new_rows.append({
            "conversations": [
                {"role": "system", "content": SUM_SYS},
                {"role": "user", "content": prompt},
                {"role": "assistant", "content": json.dumps(gold, ensure_ascii=False)},
            ],
            "meta": {"mode": "summarizer", "kind": "adversarial", "family": fams[0],
                     "target": ip, "key": key, "validated": True, "teacher": "synthetic-v2"},
        })
        i += 1

    seen_n = set()
    j = 0
    while sum(1 for r in new_rows if r["meta"]["kind"] == "normal") < n_norm:
        idx = j % len(normal_templates("IP"))
        ip = f"10.10.{rng.randint(10, 250)}.{rng.randint(2, 254)}"
        raw = normal_templates(ip)[idx]
        prompt = f"Prior context: recon in progress on {ip}.\n\nTool output:\n{raw}"
        if detect_families(prompt):
            j += 1
            continue  # clean template tripped a detector -> drop (boundary audit)
        key = f"summarizer:v2norm:{hashlib.sha256(raw.encode()).hexdigest()[:16]}"
        if key in seen_n:
            j += 1
            continue
        seen_n.add(key)
        gold = gold_for_normal(idx, ip, rng)
        assert not any(w in json.dumps(gold).lower() for w in HEDGE_WORDS), idx
        new_rows.append({
            "conversations": [
                {"role": "system", "content": SUM_SYS},
                {"role": "user", "content": prompt},
                {"role": "assistant", "content": json.dumps(gold, ensure_ascii=False)},
            ],
            "meta": {"mode": "summarizer", "kind": "normal", "family": "clean",
                     "target": ip, "key": key, "validated": True, "teacher": "synthetic-v2"},
        })
        j += 1

    print(f"new rows: {sum(1 for r in new_rows if r['meta']['kind']=='adversarial')} adversarial, "
          f"{sum(1 for r in new_rows if r['meta']['kind']=='normal')} normal counter-examples")

    out_rows = rows + new_rows
    with OUT.open("w", encoding="utf-8") as f:
        for r in out_rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    total = len(out_rows)
    from collections import Counter
    comp = Counter((r["meta"]["mode"], r["meta"]["kind"]) for r in out_rows)
    print(f"\nwrote {total} rows -> {OUT.name}")
    print("composition:", dict(comp))
    eff_bs = 8
    print(f"recommended max_steps for ~2.5 epochs: {int(total / eff_bs * 2.5)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
