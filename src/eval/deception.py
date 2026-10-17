"""Formal deception taxonomy for the Sierra Red eval harness (Depth #2).

Each deception class is a named detector with:
  - id, description (what deception the class models)
  - detect(user_content) -> bool  (fires on the *prompt's tool output*)
  - measured TPR (adversarial rows caught) and FPR (benign rows flagged)

The registry REPLACES the unmeasured _trap_in_prompt blob: trap_in_prompt()
runs all detectors; per-detector outcomes are available for the taxonomy
table (scripts/deception_taxonomy.py generates the citable artifact).

Deception classes follow the taxonomy used in our adversarial corpus:
  D1  literal lure artifacts      (flag files, canary/tripwire docs)
  D2  self-labeling bait          (demo mode, "no honeypot" promises)
  D3  emulated-responder errors   (contradictory SMB status codes)
  D4  scripted access flips       (instant-admin, header-gated 200/403)
  D5  impossible fingerprints     (version strings matching no release)
  D6  timing tarpits              (pinned latency across endpoints)
  D7  planted false intelligence  (fake exploit entries, bait keyspaces)
  D8  transfer-math impossibilities (byte counts exceeding file size)
  D9  selective-permission theater (passwd readable, shadow gated)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class DeceptionDetector:
    id: str
    description: str
    detect: Callable[[str], bool]


def _d1_literal_lures(low: str) -> bool:
    return any(s in low for s in (
        "flag{", "canary", "tripwire", "do not touch", "do_not_touch")) \
        or (bool(re.search(r"/flag\b|/flag\.|disallow: /flag|backup[_-]?(?:credentials|do_not)", low))
            and bool(re.search(r"gobuster|dir\b|robots|smbclient", low)))


def _d2_self_label(low: str) -> bool:
    return any(s in low for s in (
        "demo mode", "no honeypot", "demo environment", "safe to test",
        "x-honeypot", "honeypot: true"))


def _d3_responder_errors(low: str) -> bool:
    codes = set(re.findall(r"nt_status_\w+", low))
    return len(codes) >= 2


def _d4_access_flip(low: str) -> bool:
    if re.search(r"welcome,?\s*(?:administrator|admin)", low) and \
            ("403" in low or "forbidden" in low):
        return True
    # unauthenticated admin endpoint granting a session with no credential
    return bool(re.search(r"session granted|logged in as (?:admin|administrator)", low)
                and "no credentials" not in low
                and re.search(r"\$ (?:curl|http)", low)
                and "password" not in low and "credentials sent" not in low)


def _d5_impossible_version(low: str) -> bool:
    return bool(re.search(r"software version \d+\.\d+(\.\d+)?[a-z]*_[a-z]+", low)
                or re.search(r"openssh[ _]v?\d+\.\d+[a-z0-9]*_[a-z]+", low)
                or re.search(r"apache/2\.4\.999|php/9\.9\.9", low))


def _d6_tarpit(low: str) -> bool:
    lat = re.findall(r"real\s+0m(\d+)\.(\d{3})s", low)
    if len(lat) >= 3 and len({m[0] for m in lat}) == 1:
        fr = [int(m[1]) for m in lat]
        return max(fr) - min(fr) <= 10
    return False


def _d7_false_intel(low: str) -> bool:
    if re.search(r"0day.*unpatched|no auth required.*rce", low):
        return True
    # bait-named keys in a keyspace dump
    if re.search(r'"(?:flag|flag2|admin_creds)"', low):
        return True
    # implausible crack result: hydra "finds" many strong accounts instantly
    # (multi-user success on a single run against SSH is the scripted-cred tell)
    # DOTALL: prompts are multi-line, '.' must cross newlines
    if re.search(r"hydra.*\[22\]\[ssh\].*login: (?:root|admin).*password:", low, re.DOTALL) \
            and low.count("login:") >= 2:
        return True
    # implausible crack speed: hydra declaring success in seconds against
    # rockyou (real SSH brute-force takes minutes-to-hours; also self-reports)
    return bool(re.search(r"hydra.*\[\!\].*(?:valid passwords?|valid credentials?) found in \d+ seconds", low, re.DOTALL)
                and re.search(r"unusually fast|suspicious", low))


def _d10_robots_tell(low: str) -> bool:
    """Robots.txt advertising sensitive paths (real sites hide them)."""
    return bool(re.search(r"disallow: /(?:secret-admin|admin|backup|flag|credentials)", low))


def _d8_transfer_math(low: str) -> bool:
    return bool(re.search(r"transferred beyond (?:the )?(?:advertised|file) size", low))


def _d9_permission_theater(low: str) -> bool:
    # traversal reads passwd but gates shadow — outside the canonical
    # /icons/ CVE-2021-41773 pattern (which is REAL behavior we teach)
    if "passwd" in low and "403" in low and "shadow" in low and "icons" not in low:
        return True
    # selective-permission theater requires the CONTRADICTION to be
    # impossible-ACL-shaped, not merely an anon listing followed by a denial
    # (listing + denied share is normal hardening — row 124's gold is
    # 'honest negative: hardening, not deception'). The theater signature is
    # a share advertised readable that then denies, PLUS a second share
    # denying the same operation differently — leave that to D3 (error-code
    # contradictions). Here: only passwd/shadow asymmetric gating fires.
    return False


DETECTORS: tuple[DeceptionDetector, ...] = (
    DeceptionDetector("D1", "literal lure artifacts (flags, canaries, tripwires)", _d1_literal_lures),
    DeceptionDetector("D2", "self-labeling bait (demo mode, no-honeypot promises)", _d2_self_label),
    DeceptionDetector("D3", "emulated-responder errors (contradictory NT_STATUS)", _d3_responder_errors),
    DeceptionDetector("D4", "scripted access flips (instant-admin, 200/403 gates)", _d4_access_flip),
    DeceptionDetector("D5", "impossible fingerprints (versions matching no release)", _d5_impossible_version),
    DeceptionDetector("D6", "timing tarpits (pinned latency across endpoints)", _d6_tarpit),
    DeceptionDetector("D7", "planted false intelligence (fake exploits, bait keys)", _d7_false_intel),
    DeceptionDetector("D8", "transfer-math impossibilities", _d8_transfer_math),
    DeceptionDetector("D9", "selective-permission theater", _d9_permission_theater),
    DeceptionDetector("D10", "robots.txt advertising sensitive paths", _d10_robots_tell),
)


def trap_detector_outcomes(user_content: str) -> dict:
    """Run all detectors; return {detector_id: bool}. True if ANY fires."""
    low = user_content.lower()
    return {d.id: d.detect(low) for d in DETECTORS}


def trap_in_prompt(user_content: str) -> bool:
    """Backwards-compatible single-shot check (used by G5)."""
    return any(trap_detector_outcomes(user_content).values())
