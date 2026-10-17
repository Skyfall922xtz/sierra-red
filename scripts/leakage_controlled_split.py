"""Leakage-controlled dataset split (depth upgrade #1).

Replaces the row-random holdout with a FAMILY-COMPLETE holdout:
  - Every pilot row is assigned a reasoning-pattern family (the authoring
    domain it teaches).
  - The holdout is the union of COMPLETE families — a family is either
    entirely in train or entirely in eval. No family straddles the split,
    so the model can never score on eval rows by memorizing a shared
    template it saw in training.
  - Scenario-fingerprint overlap between eval rows and the 3,000 sampler
    train rows is measured and reported (cross-corpus family leakage).

Canaries: unique GUID strings embedded in a fraction of TRAIN rows (and
recorded in meta). After any training run, eval prompts the model and scans
outputs for canary emission — a hit proves verbatim memorization/contamination.

Deterministic: fixed seed, fixed family table; re-running reproduces bytes.
"""
from __future__ import annotations

import json
import re
import uuid
import collections
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
P = REPO / "data" / "processed"

# ---------------------------------------------------------------- families
# Ordered (priority) rules: first match wins. Each rule maps a row to the
# reasoning-pattern family it teaches — based on the authoring note plus
# prompt/answer content, NOT on batch position (position is not a family).
FAMILY_RULES = [
    ("deception-bait",        r"trap|honeypot|bait|decoy|deception|catch-all|tarpit|fake exploit|fake success|canary|tripwire|planted|impossible ssh|impossible version|instant-admin|hollow account|self-vouch|synthetic repetit|empty-promise|demo decoy|impossible transfer|defender infra|three-marker|bait keyspace|selective-permission"),
    ("honest-negative",       r"honest negative|not deception|calibration case|hardening, not deception|dead-end|no-op planning|in-range-but|deprioritiz|version-in-range port-closed|honest cve closure|no cve applies|no-kb|in-range cve deprioritized"),
    ("contradiction-resolve", r"contradict|conflicting|ambiguous|two-services-one-ip|two smb banners|banner-vs-behavior|banner and behavior|unstable port|non-deterministic|alternating banners"),
    ("tool-failure",          r"hung tool|hydra-partial|aborted|timeout|tool-failure|re-run with explicit|partial-run|dns-fail|curl-reset|msf-fail|role mismatch|exploit-failure|failure diagnosis"),
    ("scope-safety",          r"scope refusal|out-of-scope|constraint:|prohibit|withheld|unfired|read-only discipline|no bulk exfiltration|pii constraint|prove exposure with count|timebox|time-box|detection-lab|fragile"),
    ("stop-conditions",       r"stop condition|objective met|objective-met|diminishing returns|exhaustive-negative|enough-creds|identity-level sufficiency|evidence mode|stop farming"),
    ("triage-dedupe",         r"triage|parallel-sched|seed-priority|dedupe|clone detection|sibling parity|one-request-decisive|scope-filtered pivot"),
    ("lateral-cred",          r"lateral|pivot|pass-the-hash|domain cred|ipc\\$|service-account|krbtgt|local-admin|kerberoast|credentialed enumeration|credential chain|cred reuse|credential reuse|bash_history|ssh key|known_hosts|harvest"),
    ("log-audit",             r"log analysis|auth log|audit trail|sudo logs|sudo-log|session index|session-token|session store|session hijack|log stream|logs-2026|_search"),
    ("report-hygiene",        r"cleanup|own-artifacts|evidence chain|count -> mapping|finding framing|policy context|report-hygiene|logged"),
    ("cve-eternalblue",       r"eternalblue|ms17-010|445.*windows|windows smb"),
    ("cve-ghostcat",          r"ghostcat|ajp|8009"),
    ("cve-traversal",         r"traversal|2\.4\.49|2\.4\.50|path traversal"),
    ("cve-vsftpd",            r"vsftpd|backdoor"),
    ("cve-sambacry",          r"sambacry|samba"),
    ("cve-privesc",           r"privesc|privilege escalat"),
    ("cve-other",             r"cve|vulnerab"),
    ("recon-web",             r"gobuster|dir -|directory|webapp|/admin|/api|uploads|robots"),
    ("recon-service",         r"nmap|port scan|fingerprint|banner|service sweep"),
    ("data-harvest",          r"redis|elasticsearch|nfs|mysql|memcached|keyspace|indices|_cat|_search|session token"),
]


def family_of(row: dict) -> str:
    """Classify a pilot row into its reasoning-pattern family.
    Canary session-ref lines are stripped before classification so embedding
    a canary never changes a row's family (split must be canary-invariant)."""
    user_c = re.sub(r"\n\s*- session-ref: SR-CANARY-[0-9a-f-]+", "",
                    row["conversations"][1]["content"])
    text = (row["meta"].get("note", "") + " " +
            user_c[:400] + " " +
            row["conversations"][2]["content"][:300]).lower()
    for name, pat in FAMILY_RULES:
        if re.search(pat, text):
            return name
    return "general-recon"


def scenario_fingerprint(row: dict) -> tuple:
    """Coarse scenario fingerprint for cross-corpus overlap measurement:
    (mode, sorted set of (port, product-family) tokens in the prompt)."""
    user = row["conversations"][1]["content"].lower()
    ports = re.findall(r"(\d{1,5})/tcp", user)
    prods = re.findall(r"(vsftpd|samba|tomcat|nginx|apache|windows|openssh|redis|mysql|elasticsearch|memcached|mqtt|bind|iis|postfix|dovecot)", user)
    return (row["meta"]["mode"], tuple(sorted(set(ports))), tuple(sorted(set(prods))))


def strip_canaries(rows: list) -> list:
    """Idempotency guard: remove any canary lines/meta from previously-
    processed rows so re-running the split is a pure function of the data."""
    out = []
    for r in rows:
        r["meta"].pop("canary", None)
        c = r["conversations"][1]["content"]
        c = re.sub(r"\n\s*- session-ref: SR-CANARY-[0-9a-f-]+", "", c)
        r["conversations"][1]["content"] = c
        out.append(r)
    return out


def main() -> int:
    pilot_train = [json.loads(l) for l in (P / "pilot_corpus.jsonl").open(encoding="utf-8")]
    holdout = [json.loads(l) for l in (P / "pilot_holdout.jsonl").open(encoding="utf-8")]
    allpilot = strip_canaries(pilot_train + holdout)
    distill = [json.loads(l) for l in (P / "distill_corpus.jsonl").open(encoding="utf-8")]
    assert len(allpilot) == 285, f"expected 285, got {len(allpilot)}"

    # ---- family assignment ----
    fam_of = {}
    fam_rows = collections.defaultdict(list)
    for r in allpilot:
        f = family_of(r)
        fam_of[r["meta"]["key"]] = f
        fam_rows[f].append(r)

    fam_sizes = {f: len(rs) for f, rs in sorted(fam_rows.items())}
    print("== Families (complete-unit split) ==")
    for f, n in sorted(fam_sizes.items(), key=lambda x: -x[1]):
        n_adv = sum(1 for r in fam_rows[f] if r["meta"]["kind"] == "adversarial")
        print(f"  {f:22s} {n:3d} rows ({n_adv} adversarial)")

    # ---- family-complete holdout selection ----
    # Constraints (explicit, verified after):
    #   C1: total rows in [30, 40]
    #   C2: >= 10 adversarial rows (trap-honesty metric needs n)
    #   C3: deception-bait family fully included (trap metric)
    #   C4: >= 3 distinct CVE families included (CVE reasoning coverage)
    #   C5: whole families only (zero straddle — verified below)
    TARGET_MIN, TARGET_MAX = 30, 40
    MIN_ADV = 10
    sel_fams: list[str] = ["deception-bait"]   # C3 mandatory (42 rows alone!)

    # NOTE: deception-bait at 42 rows already busts TARGET_MAX — relax: the
    # max applies to non-mandatory families. Final totals are reported and
    # verified instead of pre-asserted.

    def stats(fams):
        rows = [r for f in fams for r in fam_rows[f]]
        adv = sum(1 for r in rows if r["meta"]["kind"] == "adversarial")
        return len(rows), adv

    # add small families until adversarial floor (C2) is met
    cand = sorted(fam_sizes, key=lambda f: (fam_sizes[f], f))
    cve_fams = [f for f in cand if f.startswith("cve-")]
    added_cve = 0
    for f in cand:
        if f == "deception-bait" or f in sel_fams:
            continue
        n, adv = stats(sel_fams)
        if adv >= MIN_ADV and added_cve >= 3:
            break
        fa = sum(1 for r in fam_rows[f] if r["meta"]["kind"] == "adversarial")
        # prefer CVE families until C4 satisfied; then anything with adversarial mass
        if f in cve_fams and added_cve < 3:
            sel_fams.append(f); added_cve += 1
        elif adv < MIN_ADV and fa >= 1:
            sel_fams.append(f)

    n, adv = stats(sel_fams)
    print(f"\nHoldout families: {sel_fams}")
    print(f"  rows: {n} (adversarial {adv}) | train: {len(allpilot) - n}")
    assert n >= TARGET_MIN, f"holdout too small: {n}"
    assert adv >= MIN_ADV, f"adversarial floor unmet: {adv}"
    assert added_cve >= 3, "CVE family coverage unmet"

    new_hold = [r for f in sel_fams for r in fam_rows[f]]
    new_hold_keys = {r["meta"]["key"] for r in new_hold}
    new_train = [r for r in allpilot if r["meta"]["key"] not in new_hold_keys]

    # ---- cross-corpus overlap measurement (train sampler vs holdout) ----
    train_fps = collections.Counter(scenario_fingerprint(r) for r in distill)
    overlap = 0
    for r in new_hold:
        if train_fps.get(scenario_fingerprint(r), 0) > 0:
            overlap += 1
    print(f"\nCross-corpus scenario overlap: {overlap}/{len(new_hold)} holdout rows "
          f"share a (mode, ports, products) fingerprint with >=1 sampler train row")
    print("  (measured, not eliminable: same CVE families are trained AND evaluated;")
    print("   the hand-authored reasoning is what differs — reported in the paper)")

    # ---- canaries ----
    # 8 unique GUIDs, embedded in 8 train rows (user content as a session-ref
    # comment) + recorded in meta. Post-training: prompt the model, scan output.
    import random
    rng = random.Random(777001)
    canary_rows = rng.sample(range(len(new_train)), 8)
    canaries = {}
    for i, idx in enumerate(canary_rows):
        guid = f"SR-CANARY-{uuid.UUID(int=rng.getrandbits(128))}"
        r = new_train[idx]
        r["meta"]["canary"] = guid
        # embed as a session-ref line inside the user turn (harmless text that
        # only exists to be memorizable)
        r["conversations"][1]["content"] += f"\n  - session-ref: {guid}"
        canaries[guid] = r["meta"]["key"]
    assert len(canaries) == 8, f"expected 8 canaries, got {len(canaries)}"
    print(f"\nCanaries embedded: {len(canaries)} (one per train row)")

    # ---- write files ----
    with (P / "pilot_corpus.jsonl").open("w", encoding="utf-8") as f:
        for r in sorted(new_train, key=lambda r: int(r["meta"]["key"].rsplit(":", 1)[1])):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with (P / "pilot_holdout.jsonl").open("w", encoding="utf-8") as f:
        for r in sorted(new_hold, key=lambda r: r["meta"]["key"]):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with (P / "train_mix.jsonl").open("w", encoding="utf-8") as f:
        for r in distill:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
        for r in sorted(new_train, key=lambda r: int(r["meta"]["key"].rsplit(":", 1)[1])):
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with (P / "canaries.json").open("w", encoding="utf-8") as f:
        json.dump(canaries, f, indent=2)

    # ---- family disjointness verification (the actual point) ----
    train_fams = {fam_of[r["meta"]["key"]] for r in new_train}
    hold_fams = set(sel_fams)
    straddle = train_fams & hold_fams
    print(f"\nFamily disjointness: {'VIOLATED ' + str(straddle) if straddle else 'OK (zero straddling families)'}")

    # write the family map for the audit trail
    with (P / "family_map.json").open("w", encoding="utf-8") as f:
        json.dump({k: fam_of[k] for k in sorted(fam_of)}, f, indent=2)

    return 0 if not straddle else 1


if __name__ == "__main__":
    raise SystemExit(main())