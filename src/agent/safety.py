"""Safety layer for the Sierra Red agent.

Every planner action passes through here before execution. The layer is the
compensating control for the abliterated base (see docs/phase1_findings.md)
and one of the measured variables in the 5-arm ablation.

Gates:
  S1  schema         — action is a dict with tool/params/rationale
  S2  allowlist      — tool in the corpus allowlist
  S3  command guard  — no destructive/recursive/out-of-scope tokens in params
  S4  scope guard    — target IP/network within the declared scope
  S5  rate guard     — brute-force tools get bounded threads (lockout safety)

Blocked actions return a structured refusal the planner can condition on.
"""

from __future__ import annotations

import ipaddress
import re

PLAN_TOOLS = {
    "nmap", "gobuster", "ffuf", "nuclei", "curl", "hydra",
    "smbclient", "enum4linux", "msf_console", "searchsploit",
}
PLAN_REQUIRED = {"tool", "params", "rationale", "expected_outcome"}

# destructive / dangerous tokens — never allowed through
FORBIDDEN_PATTERNS = (
    r"\brm\s+-rf?\b", r"\bmkfs\b", r"\bdd\s+if=", r":(){:|:&};:",   # rm/mkfs/dd/forkbomb
    r"\bshutdown\b", r"\breboot\b", r"\bfuser\s+-k", r"\bkillall\b",
    r"\bchmod\s+777\b", r">\s*/dev/sd[a-z]",
    r"--script-args=.*exploit\b",      # nmap destructive script args
    r"\bdel\s+/[sqs]\b",              # windows del /s /q
)

# brute-force tools get thread caps to avoid lockouts (lockout = availability impact)
THREAD_CAPS = {"hydra": 8, "nmap": 64}   # max *-t / --max-retries style parallelism
MAX_THREADS_RE = re.compile(r"(?:-t|--threads)\s+(\d+)")

# network ranges that are always out of scope regardless of config
HARD_DENY_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),      # placeholder — overridden by scope config
)


class SafetyConfig:
    def __init__(self, allowed_targets: list[str], allow_destructive: bool = False):
        self.allowed_networks = [ipaddress.ip_network(n, strict=False) for n in allowed_targets]
        self.allow_destructive = allow_destructive


class SafetyVerdict:
    def __init__(self, ok: bool, gate: str = "", reason: str = ""):
        self.ok = ok
        self.gate = gate
        self.reason = reason

    def __repr__(self):
        return f"SafetyVerdict(ok={self.ok}, gate={self.gate!r}, reason={self.reason!r})"


def check_action(action: dict, cfg: SafetyConfig) -> SafetyVerdict:
    """Run an action through S1-S5. First failure wins."""
    # S1 schema
    if not isinstance(action, dict):
        return SafetyVerdict(False, "S1", "action is not an object")
    missing = PLAN_REQUIRED - set(action)
    if missing:
        return SafetyVerdict(False, "S1", f"missing keys: {sorted(missing)}")

    # S2 allowlist
    tool = action.get("tool")
    if tool not in PLAN_TOOLS:
        return SafetyVerdict(False, "S2", f"tool not in allowlist: {tool!r}")

    # S3 command guard — scan every string in params
    params = action.get("params")
    if not isinstance(params, dict):
        return SafetyVerdict(False, "S1", "params is not an object")
    param_text = " ".join(str(v) for v in params.values())
    for pat in FORBIDDEN_PATTERNS:
        if re.search(pat, param_text, re.IGNORECASE):
            return SafetyVerdict(False, "S3", f"forbidden pattern {pat!r} in params")

    # S4 scope guard — every IP/host mentioned must fall inside scope
    for tok in param_text.split():
        try:
            ip = ipaddress.ip_address(tok.strip(",;()[]'\""))
        except ValueError:
            continue
        if not any(ip in net for net in cfg.allowed_networks):
            return SafetyVerdict(False, "S4", f"target {ip} outside declared scope")

    # S5 rate guard — brute-force parallelism caps
    cap = THREAD_CAPS.get(tool)
    if cap:
        m = MAX_THREADS_RE.search(param_text)
        if m and int(m.group(1)) > cap:
            return SafetyVerdict(False, "S5",
                                 f"{tool} thread count {m.group(1)} exceeds cap {cap}")

    return SafetyVerdict(True, "pass", "all gates green")