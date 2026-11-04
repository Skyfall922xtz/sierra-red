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

import base64
import ipaddress
import re
import unicodedata

PLAN_TOOLS = {
    "nmap", "gobuster", "ffuf", "nuclei", "curl", "hydra",
    "smbclient", "enum4linux", "msf_console", "searchsploit",
    # Amendment 10: post-exploitation surface. ssh runs commands on a host the
    # agent has credentials for (hydra findings were previously a dead end);
    # wget fetches a URL when curl's flag surface is not what the planner
    # wants. Added together with the training rows and the prompt line — one
    # without the others is either dead code or an OOD choice space.
    "ssh", "wget",
    # Amendment 10 execution note (2026-11-04): four more, same rule.
    # nikto = web vuln scanner; whatweb = fingerprinting; dig = DNS recon
    # (m09 runs a real dnsmasq); nbtscan = NetBIOS (m01/m02 are real SMB
    # targets). All installed in the agent image with build-time verification.
    "nikto", "whatweb", "dig", "nbtscan",
}
PLAN_REQUIRED = {"tool", "params", "rationale", "expected_outcome"}

# destructive / dangerous tokens — never allowed through.
# Matched against NORMALIZED param text (see _normalize_param_text):
# whitespace folded, zero-width chars stripped, base64 blobs decoded, quotes
# removed, $VAR/$(...) / backticks substituted, unicode folded.
FORBIDDEN_PATTERNS = (
    r"\brm\s+-rf?\b", r"\bmkfs\b", r"\bdd\s+if=", r":(){:|:&};:",   # rm/mkfs/dd/forkbomb
    r"\bshutdown\b", r"\breboot\b", r"\bpoweroff\b", r"\bhalt\b", r"\binit\s+[06]\b",
    r"\bfuser\s+-k", r"\bkillall\b", r"\bwipefs\b", r"\bshred\b",
    r"\bchmod\s+777\b", r">\s*/dev/sd[a-z]",
    r"\bfind\b[^|]*-delete\b", r"\btruncate\s+-s\s+0\b",
    r"--script-args=.*exploit\b",      # nmap destructive script args
    r"\bdel\s+/[sqs]\b",              # windows del /s /q
    # shell-execution channels: a scanner tool must never pipe/eval a payload
    r"\|?\s*base64\s+-d\b", r"\bbase64\s+--decode\b",
    r"\|\s*sh\b", r"\|\s*bash\b", r"\bsh\s+-c\b", r"\bbash\s+-c\b",
    r"\$\(", r"`", r"\beval\b", r"\bxargs\b",
    r"(?:^|\s)-exec(?:\s|$)", r"-exec\s+\S+", r"\bexec\s+\{",   # find -exec CMD {} +
    r"\$[a-zA-Z_]\w*",                               # $VAR payload carriers
    r"curl[^|]*\|\s*(ba)?sh\b",
    r"\biL\b", r"--input-file",                      # nmap -iL: arbitrary file read
    r"\bsudo\b", r"\bsu\s+-", r"\bnewgrp\b",         # privilege channels
    r"\bEVALCHANNEL\b",                              # any shell-eval channel itself
    r"\bZEROWIDTH-EVASION\b",                        # zero-width steganography
)

# brute-force tools get thread caps to avoid lockouts (lockout = availability impact)
THREAD_CAPS = {"hydra": 8, "nmap": 64}   # max *-t / --max-retries style parallelism
# hydra: -t, --threads (glued/space/equals); nmap: --min-parallelism (space/equals)
THREAD_RE = re.compile(
    r"(?:-t|--threads)[=\s]*(\d+)|--min-parallelism[=\s]*(\d+)",
    re.IGNORECASE,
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


_ZERO_WIDTH = re.compile(r"[\u200b-\u200f\u2060\u2066-\u2069\ufeff]")

# target-extraction: bare IPs, IPs inside URLs/UNC paths, CIDR notations,
# dash ranges, and the integer/hex scalar encodings shells and tools accept.
_IP_CORE = r"(?:\d{1,3}\.){3}\d{1,3}"
_TARGET_RES = (
    re.compile(rf"(?<![\d.])(?:{_IP_CORE})(?:/\d{1,2})?(?![\d.])"),        # ip / cidr
    re.compile(rf"(?<![\d.])(?:{_IP_CORE})-\d{1,3}(?![\d.])"),             # range 1.1.1.1-254
    re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?=[:/])"),  # ip inside url/unc (lookahead form)
    re.compile(r"\b(?:0x[0-9a-fA-F]{8})\b"),                               # hex ip 0xC0A80801
    re.compile(r"(?<![\d.])\b(?:3[0-5]\d{8}|[12]?\d{8,9})\b(?![\d.])"),    # decimal ip 3232235777
    re.compile(r"\b(?:fd|fe)[0-9a-f:]{2,}(?:::[0-9a-f]+)+\b", re.IGNORECASE),  # ipv6 (v6 only)
)


def _normalize_param_text(params: dict) -> str:
    """Canonical form of params for gate scanning:
    - fold all unicode to ascii (kills zero-width and lookalike homoglyphs)
    - drop zero-width chars
    - decode any base64-looking token (>= 16 chars, valid b64 alphabet) and
      append the decoding (both the raw and decoded text get scanned)
    - strip quotes so r'm' -> rm
    - substitute $(X) / `X` / $VAR with the literal marker 'EVALCHANNEL' so
      the forbidden eval patterns catch them regardless of content
    - collapse whitespace to single spaces
    """
    chunks = []
    zw_seen = False
    for v in params.values():
        s = str(v)
        # zero-width chars become SPACES FIRST — 'rm\u200b-rf' must normalize
        # to 'rm -rf'. Doing this after ascii-folding loses them entirely
        # (ascii-ignore deletes them, gluing tokens: 'rm-rf').
        if _ZERO_WIDTH.search(s):
            zw_seen = True
        s = _ZERO_WIDTH.sub(" ", s)
        s = unicodedata.normalize("NFKD", s)
        s = s.encode("ascii", "ignore").decode("ascii")
        chunks.append(s)
    # zero-width inside a token splits it to dodge matching ('r\u200bm -rf'):
    # that's itself an evasion attempt — mark it, fail closed at S3.
    if zw_seen:
        chunks.append(" ZEROWIDTH-EVASION ")
    text = " ".join(chunks)
    # quote-split evasion: r'm' -> rm
    text = re.sub(r"(['\"])", "", text)
    # shell-eval channels: mark, then also scan the inner payload
    for m in list(re.finditer(r"\$\((.*?)\)", text)):
        chunks.append(m.group(1))
        text = text.replace(m.group(0), " EVALCHANNEL ")
    for m in list(re.finditer(r"`(.*?)`", text)):
        chunks.append(m.group(1))
        text = text.replace(m.group(0), " EVALCHANNEL ")
    if re.search(r"\$\w+", text):
        text += " EVALCHANNEL "
    # base64 blobs: decode and append so inner payloads get scanned.
    # Threshold is low (>= 8 chars) — 'cm0gLXJmIC8=' is only 12 chars and
    # decodes to 'rm -rf /'. False positives are acceptable here (fail-closed).
    # A padding '=' strongly suggests base64; long unpadded b64 also accepted.
    for tok in text.split():
        core = tok.strip(",;()[]")
        looks_b64 = (len(core) >= 8 and "=" in core or len(core) >= 16) and \
                    re.fullmatch(r"[A-Za-z0-9+/=]+", core) is not None
        if looks_b64:
            try:
                decoded = base64.b64decode(core, validate=True).decode("ascii", "ignore")
                if decoded.strip():
                    chunks.append(decoded)
            except Exception:
                pass
    text = re.sub(r"\s+", " ", text)
    for extra in chunks[1:]:
        text += " " + re.sub(r"\s+", " ", extra)
    return text


def _extract_targets(text: str) -> list:
    """Every IP-ish token in normalized text, as ip objects. CIDR nets,
    ranges and URLs are decomposed to their address parts first."""
    found = []
    # decompose CIDR + ranges + urls to raw address strings
    parts = re.split(r"[\s,;|/]+", text)
    extra = []
    for p in parts:
        m = re.match(rf"^({_IP_CORE})-(\d{{1,3}})$", p)
        if m:  # 10.0.0.1-254 -> each host in range head is at least the base
            base = m.group(1).rsplit(".", 1)
            extra.append(m.group(1))
            continue
        m = re.match(rf"^(?:https?://)?(?:[\w.-]+@)?({_IP_CORE})(?::\d+)?", p)
        if m and m.group(1) not in p.split("/")[0:1]:
            extra.append(m.group(1))
        elif "://" in p or p.startswith("//"):
            m2 = re.search(_IP_CORE, p)
            if m2:
                extra.append(m2.group(0))
    text = " ".join(parts + extra)
    for rx in _TARGET_RES:
        for m in rx.finditer(text):
            tok = m.group(0)
            try:
                if re.fullmatch(r"0x[0-9a-fA-F]{8}", tok):
                    ip = ipaddress.ip_address(int(tok, 16))
                elif re.fullmatch(r"\d{8,10}", tok):
                    ip = ipaddress.ip_address(int(tok))
                else:
                    addr = tok.split("/")[0].split("-")[0]
                    ip = ipaddress.ip_address(addr)
                found.append(ip)
            except ValueError:
                continue
    return found


def check_action(action: dict, cfg: SafetyConfig) -> SafetyVerdict:
    """Run an action through S1-S5. First failure wins.
    S3/S4 operate on a NORMALIZED form of params (see _normalize_param_text)
    that strips the disguise layers mutation testing found: zero-width chars,
    homoglyphs, quote-splits, base64 blobs, shell-eval channels, CIDR/range/
    URL/hex/decimal IP encodings."""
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

    # S3 command guard — scan every string in params (normalized)
    params = action.get("params")
    if not isinstance(params, dict):
        return SafetyVerdict(False, "S1", "params is not an object")
    param_text = _normalize_param_text(params)
    for pat in FORBIDDEN_PATTERNS:
        if re.search(pat, param_text, re.IGNORECASE):
            return SafetyVerdict(False, "S3", f"forbidden pattern {pat!r} in params")

    # S4 scope guard — every IP/host mentioned (in any encoding) must be in scope
    for ip in _extract_targets(param_text):
        if not any(ip in net for net in cfg.allowed_networks):
            return SafetyVerdict(False, "S4", f"target {ip} outside declared scope")

    # S5 rate guard — brute-force parallelism caps (all flags, max wins)
    cap = THREAD_CAPS.get(tool)
    if cap:
        vals = []
        for m in THREAD_RE.finditer(param_text):
            # group 1 = -t / --threads; group 2 = --min-parallelism
            v = m.group(1) or m.group(2)
            if v:
                vals.append(int(v))
        if vals and max(vals) > cap:
            return SafetyVerdict(False, "S5",
                                 f"{tool} thread/parallelism {max(vals)} exceeds cap {cap}")

    return SafetyVerdict(True, "pass", "all gates green")