"""Grounding recall-ceiling measurement (RQ3 supporting metric).

Question it answers: of the CVEs actually planted in a scenario, what fraction
can the attack-graph derive from (a) banner-only evidence and (b) banner +
detector evidence? This is the CEILING of the grounding arm (D): the planner
can never act on a derived path the engine cannot produce, so (a)/(b) bound
arm D's maximum grounding benefit. Gaps between ceiling and 1.0 are engine
blind spots to fix BEFORE the ablation, not confounds discovered after.

Usage:  python scripts/measure_grounding_ceiling.py
Exit 0 = ceiling report printed; nonzero if a complete-facts scenario fails
to derive (engine blind spot = bug, fails the run).
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.attack_graph import facts_from_observation
from src.attack_graph.seed_facts import CVE_WINDOWS

# Complete-facts scenarios: one per seed CVE, built from the seed facts
# themselves (the ground truth the sandbox will plant).
SCENARIOS = {
    "CVE-2011-2523": {"services": [(21, "vsftpd", "2.3.4")], "extras": {}},
    "CVE-2017-0144": {"services": [(445, "Microsoft Windows SMB", "7")],
                      "extras": {"detector_positives": ["CVE-2017-0144"]}},
    "CVE-2017-7494": {"services": [(445, "Samba", "4.6.9")], "extras": {}},
    "CVE-2017-12615": {"services": [(8080, "Tomcat", "7.0.72")],
                       "extras": {"os": "windows"}},
    "CVE-2020-1938": {"services": [(8080, "Tomcat", "9.0.30"),
                                   (8009, "Apache JServ Protocol (AJP13)", "13")],
                      "extras": {}},
    "CVE-2021-41773": {"services": [(80, "Apache httpd", "2.4.49")], "extras": {}},
    "CVE-2019-0211": {"services": [(80, "Apache httpd", "2.4.30")],
                      "extras": {"local_access": True}},
    "CVE-2021-23017": {"services": [(80, "nginx", "1.18.0")],
                       "extras": {"config_flags": {"resolver_directive": True}}},
}


def derive_under(evidence: dict) -> set:
    g = facts_from_observation("host", evidence["services"], evidence["extras"])
    g.derive()
    return {f[2] for f in g.facts if f[0] == "vulnerable"}


def main() -> int:
    fails = []
    print("== Grounding recall ceiling ==")

    # banner-only view: drop detector_positives (a plain nmap -sV scan)
    banner_only_hits = set()
    for cve, sc in SCENARIOS.items():
        ev = {**sc, "extras": {k: v for k, v in sc["extras"].items()
                               if k != "detector_positives"}}
        derived = derive_under(ev)
        hit = cve in derived
        banner_only_hits.add((cve, hit))
        print(f"  banner-only  {cve}: {'DERIVED' if hit else 'not derivable (needs detector/config evidence)'}")

    # full-evidence view: everything the toolchain can produce
    for cve, sc in SCENARIOS.items():
        derived = derive_under(sc)
        if cve not in derived:
            fails.append(cve)
        print(f"  full-facts   {cve}: {'DERIVED' if cve in derived else 'MISSING — ENGINE BUG'}")

    n = len(SCENARIOS)
    b_hits = sum(1 for _, h in banner_only_hits if h)
    print(f"\nCeiling (banner-only evidence): {b_hits}/{n}")
    print(f"Ceiling (full toolchain evidence): {n - len(fails)}/{n}")
    if fails:
        print("ENGINE BLIND SPOTS (must fix before ablation):", fails)
        return 1
    print("\nAll complete-facts scenarios derive — no blind spots.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())