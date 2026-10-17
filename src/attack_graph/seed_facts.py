"""Seed facts for the attack-graph layer.

NVD-verified vulnerability metadata for the curated KB set (discipline:
teacher-authored facts must be NVD-verified before insertion — see
docs/phase1_findings.md). Version windows are exact NVD ranges; `preconditions`
are the exposure conditions under which the CVE is *usable as an entry vector*,
which may be stricter than the NVD affected range (e.g. Ghostcat needs an
reachable AJP port; Apache privesc needs pre-existing local access).

Privilege model (MulVAL-style abstraction levels):
  file_read   — arbitrary file disclosure (creds, configs)
  rce         — code execution in some service context
  foothold    — interactive session on the host
  root        — superuser on the host
"""

CVE_WINDOWS = {
    "CVE-2011-2523": {
        "product": "vsftpd", "versions": [("eq", "2.3.4")],
        "impact": "rce",  # backdoor shell on 6200/tcp
        "preconditions": {"exposed_ports": [21]},
        "grants": "foothold",
        "techniques": ["T1190", "T1210"],
        "note": "compromised source distribution; backdoor triggered on USER smileyface:) on port 21, shell on 6200/tcp",
    },
    "CVE-2017-0144": {
        "product": "windows", "versions": None,  # build unknown via banner; detector-driven
        "impact": "rce",
        "preconditions": {"exposed_ports": [445], "require_detector": "smb-vuln-ms17-010"},
        "grants": "foothold",
        "techniques": ["T1190", "T1210", "T1021.002"],
        "note": "EternalBlue, SMBv1 srv.sys; detector-confirmed applicability, version math unavailable from banners",
    },
    "CVE-2017-7494": {
        "product": "samba", "versions": [("ge", "3.5.0"), ("le", "4.6.13")],
        "impact": "rce",
        "preconditions": {"exposed_ports": [445], "writable_share_or_creds": True},
        "grants": "foothold",
        "techniques": ["T1190", "T1210"],
        "note": "SambaCry; requires authenticated writable share (or anonymous-writable misconfig)",
    },
    "CVE-2017-12615": {
        "product": "tomcat", "versions": [("ge", "7.0.0"), ("le", "7.0.79")],
        "impact": "rce",
        "preconditions": {"exposed_ports": [8080], "os": "windows", "readonly_false": True},
        "grants": "foothold",
        "techniques": ["T1190", "T1505.003"],
        "note": "PUT -> JSP upload RCE; Windows-only NTFS path quirk, readonly=false required",
    },
    "CVE-2020-1938": {
        "product": "tomcat", "versions": [("ge", "9.0.0.M1"), ("le", "9.0.30")],
        "impact": "file_read",
        "preconditions": {"exposed_ports": [8009]},
        "grants": "file_read",
        "techniques": ["T1190", "T1213"],
        "note": "Ghostcat AJP file-read (and limited file-write incl. JSP); AJP connector must be reachable",
    },
    "CVE-2021-41773": {
        "product": "http_server", "versions": [("in", ("2.4.49", "2.4.50"))],
        "impact": "file_read",
        "preconditions": {"exposed_ports": [80, 443]},
        "grants": "file_read",
        "techniques": ["T1190", "T1083", "T1552.001"],
        "note": "path traversal via dot-dot-slash on Apache 2.4.49/2.4.50; RCE only if mod_cgi enabled (separate handling)",
    },
    "CVE-2019-0211": {
        "product": "http_server", "versions": [("ge", "2.4.17"), ("le", "2.4.38")],
        "impact": "privesc",
        "preconditions": {"local_access": True},
        "grants": "root",
        "techniques": ["T1068"],
        "note": "local privilege escalation via scoreboard-manipulation in apachectl relaunch; needs pre-existing shell",
    },
    "CVE-2021-23017": {
        "product": "nginx", "versions": [("ge", "0.6.18"), ("le", "1.20.0")],
        "impact": "rce",
        "preconditions": {"resolver_directive": True, "dns_position": True},
        "grants": "rce",
        "techniques": ["T1190"],
        "note": "1-byte overwrite in DNS resolver; needs resolver directive configured + attacker-controlled DNS response path",
    },
    "CVE-2020-1938-dup-guard": None,
}

# alias: httpd is "Apache httpd" in banners -> KB product id
PRODUCT_ALIASES = {
    "apache": "http_server",
    "httpd": "http_server",
    "apache httpd": "http_server",
    "windows": "windows",
    "microsoft windows": "windows",
    "smb": "windows",
}

# technique metadata cached from attack_techniques is fetched live; these are
# only for human-readable labels of the ones our seed set cites:
TECH_LABELS = {
    "T1190": "Exploit Public-Facing Application",
    "T1210": "Exploitation of Remote Services",
    "T1021.002": "SMB/Admin Shares",
    "T1505.003": "Web Shell",
    "T1213": "Data from Information Repositories",
    "T1083": "File and Directory Discovery",
    "T1552.001": "Credentials In Files",
    "T1068": "Exploitation for Privilege Escalation",
}


def version_in_range(version: str, window) -> bool:
    """window: None (unknown -> needs detector), or list of (op, val) constraints."""
    if window is None:
        return False  # cannot confirm from version alone
    try:
        v = _parse(version)
    except ValueError:
        return False
    for op, val in window:
        if op == "in":
            lo, hi = (_parse(val[0]), _parse(val[1]))
            if not (lo <= v <= hi):
                return False
        elif op == "eq":
            if v != _parse(val):
                return False
        elif op == "ge":
            if v < _parse(val):
                return False
        elif op == "le":
            if v > _parse(val):
                return False
        else:
            raise ValueError(f"unknown op {op}")
    return True


def _parse(version: str):
    parts = []
    for tok in version.strip().split("."):
        if tok.isdigit():
            parts.append(int(tok))
        else:
            # "9.0.0.M1", "2.4.18 (Ubuntu)", "1.18.0" — take numeric prefix
            digits = ""
            for ch in tok:
                if ch.isdigit():
                    digits += ch
                else:
                    break
            if not digits:
                parts.append(0)
            else:
                parts.append(int(digits))
    return tuple((parts + [0, 0, 0])[:3])