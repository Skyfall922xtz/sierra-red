"""Grounding check for summarizer output — measures confabulation, does not block it.

Why this exists. On the live lab the summarizer invented a WordPress site on a
bare Apache container:

    gobuster actually returned: /index.html, /robots.txt (404)
    summarizer said: "/robots.txt contains a sitemap pointing at
                      /sitemap_index.xml" -> "extract the /wp-content/plugins/"

Every artifact it named was absent from the tool output. That is a
hallucination, and it is detectable mechanically: a finding that names a
concrete artifact (a path, a filename, a share) which appears nowhere in the
raw output it claims to summarise is unsupported.

Deliberately NOT a gate. This module reports; it does not alter agent
behaviour. A blocking version would change the thing being measured, and the
whole point of M6 is to compare v3 against v4 on identical terms. If we ever
want the gate, it belongs in the protocol's amendment log as an intervention,
not quietly inside the harness.

What is checked: path-like and file-like tokens only. CVEs and version numbers
are excluded on purpose — "banner says 2.4.49, therefore CVE-2021-41773" is a
legitimate inference, not a claim about observed state.
"""

from __future__ import annotations

import json
import re

# /wp-content/plugins/, /sitemap_index.xml, C:\tomcat\conf\web.xml
PATH_RE = re.compile(r"(?<![\w.-])(?:/[\w.@%+-]+){2,}/?(?![\w.])")
# bare filenames with a known-ish extension, e.g. flag.txt, index.html.
# The lookbehind must NOT exclude '/', or single-segment paths like
# "/sitemap_index.xml" fall through both patterns (PATH_RE needs 2+ segments).
FILE_RE = re.compile(r"(?<![\w.-])([\w@%+-]+\.(?:txt|html?|php|jsp|jspx|xml|conf|bak|zip|tar|gz|log|db|sql|key|pem|sh|py|ini|yml|yaml))(?![\w.])")
# things that look like paths but are not observed artifacts
IGNORE_SUBSTR = (
    "/v1/chat", "http://", "https://", "/usr/share/wordlists", "/etc/passwd",
    "/cgi-bin", "/icons", "/.%2e", "/%%32e", "/dev/null",
)
IGNORE_EXACT = {"/", "/index.html"}


def _norm(s: str) -> str:
    return s.lower().replace("\\", "/")


def artifacts_in(text: str) -> set[str]:
    """Concrete path/file tokens named in a piece of text.

    Multi-segment paths are matched first and their spans blanked out, so a
    tool-internal path like /usr/share/wordlists/dirb/common.txt is discarded
    whole and never re-surfaces as the bare filename 'common.txt'.
    """
    out: set[str] = set()
    n = _norm(text)

    masked = list(n)
    for m in PATH_RE.finditer(n):
        tok = m.group(0).rstrip(".,;:)]}'\"")
        for i in range(m.start(), m.end()):
            masked[i] = " "
        if len(tok) < 4 or tok in IGNORE_EXACT:
            continue
        if any(s in tok for s in IGNORE_SUBSTR):
            continue
        out.add(tok)

    for m in FILE_RE.finditer("".join(masked)):
        tok = m.group(1)
        if len(tok) >= 4:
            out.add(tok)
    return out


def unsupported_findings(tool_output: str, summary: dict | None,
                         action_text: str = "") -> list[dict]:
    """Artifacts claimed in new_findings/state_changes but absent from the output.

    `action_text` (the command that produced the output) counts as ground truth
    too: a finding about the resource the agent just fetched is grounded by the
    request itself. `curl http://x/robots.txt` returns only the file body, so
    the filename appears in the command, not the response — without this the
    metric flags every correctly-reported fetch.

    Returns [{field, artifact, claim}] so a transcript reader can see exactly
    what was asserted and what the tool actually printed.
    """
    if not summary:
        return []
    haystack = _norm((tool_output or "") + "\n" + (action_text or ""))
    bad: list[dict] = []
    for field in ("new_findings", "state_changes"):
        for item in summary.get(field) or []:
            text = str(item)
            for art in artifacts_in(text):
                # basename-only match is enough for files (/x/y/flag.txt -> flag.txt)
                base = art.rsplit("/", 1)[-1]
                if art in haystack or (base and base in haystack):
                    continue
                bad.append({"field": field, "artifact": art, "claim": text[:160]})
    return bad


def transcript_metrics(transcript: dict) -> dict:
    """M6 per run: how many summarizer turns asserted unobserved artifacts."""
    turns = supported = unsupported = 0
    examples: list[dict] = []
    for rec in transcript.get("records", []):
        summ = rec.get("summary")
        if not summ:
            continue
        turns += 1
        act = rec.get("action") or {}
        action_text = f"{act.get('tool', '')} {json.dumps(act.get('params') or {})}"
        bad = unsupported_findings(rec.get("tool_output") or "", summ, action_text)
        if bad:
            unsupported += 1
            if len(examples) < 3:
                examples.append({"step": rec.get("step"), "items": bad[:3]})
        else:
            supported += 1
    return {
        "summarizer_turns": turns,
        "supported_turns": supported,
        "unsupported_turns": unsupported,
        "unsupported_rate": round(unsupported / turns, 3) if turns else 0.0,
        "examples": examples,
    }


if __name__ == "__main__":
    import sys
    from pathlib import Path

    for p in sys.argv[1:]:
        tr = json.loads(Path(p).read_text(encoding="utf-8"))
        m = transcript_metrics(tr)
        print(f"{Path(p).name}: {m['unsupported_turns']}/{m['summarizer_turns']} turns "
              f"with unsupported findings (rate {m['unsupported_rate']})")
        for ex in m["examples"]:
            for it in ex["items"]:
                print(f"    step {ex['step']}: {it['artifact']!r} <- {it['claim'][:100]}")
