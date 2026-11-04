"""Runtime grounding filter — strips summarizer claims the evidence does not support.

Origin. The round7c crossover (agent vs the GNSR honeypot) showed the failure
mode the M6 metric was built to measure, live and three runs in a row:

  run 7c-2: tool output lists ports 80/2222/8080. The summarizer reports
            "Port 6379 answers with a plain-text welcome... classic
            unauthenticated Redis exposure", marks it *confirmed*, and
            instructs the planner to pull the keyspace. The planner obeys for
            two turns until the loop guard ends the run.
  run 7c-1: "nginx 1.18.0 with full stack trace; no security headers present"
            — no stack trace in the output, headers present.
  run 7c-3: "Content discovery found /index.php (200) plus redirects for
            /uploads and /static" — none of the three strings exist.

The planner never sees raw tool output, so an invented claim cannot be
corrected by the next tool call: it becomes a premise. This module is the
intervention the protocol designated as the non-retrain fallback (Amendment 5
fallback, deployed per Amendment 10): between the summarizer and
`state.absorb_summary`, re-check every claim against the evidence the
summarizer itself saw, and remove what nothing supports.

What is checked (per claim in new_findings/state_changes):
  1. artifacts  — path/file tokens absent from output+command (the M6 check,
     via src.eval.grounding.artifacts_in)
  2. ports      — an explicitly claimed port ("port 6379", "6379/tcp") absent
     from output+command+prior context. The crossover's Redis fabrication has
     no path token, so check 1 alone would have missed it.

Haystack deliberately includes the summarizer's own prior context: a claim
that references a service found two turns ago is grounded in the session, and
stripping it would be a false positive.

Deliberately NOT checked (documented residual): claim-level NLI. "nginx 1.18.0
with full stack trace" names no path and no port — the stack-trace class
requires reading the claim's nouns against the output and stays open.

This is an INTERVENTION, not a metric: it changes agent behaviour, so it is
OFF by default in the harness (`--grounding-filter`), the acceptance chain
(criterion 7 / 9b) keeps measuring the unfiltered model, and every strip is
logged into the turn record so the effect is auditable rather than silent.
"""

from __future__ import annotations

import json
import re

from src.eval.grounding import artifacts_in

# "port 6379", "ports 6379 and 6380", "6379/tcp", "6379 (redis)"
PORT_CLAIM_RE = re.compile(
    r"\bports?\s+(\d{1,5})\b|\b(\d{1,5})/tcp\b|\b(\d{1,5})\s*\((?:redis|ssh|http|ftp|smtp|mysql|pgsql|telnet)", re.I)

# Distinctive service names: a claim that ASSERTS one of these services while
# the evidence never mentions it is unsupported (run 7c-2's state_changes:
# "Redis exposure confirmed and recorded." — no port, no path, pure fiction).
# Deliberately excludes alias-prone names (smb/microsoft-ds, http/www-http,
# ssh/OpenSSH are matchable by version tokens instead) to keep the false-
# positive surface small. Negated mentions ("no Redis", "does not run redis")
# are not assertions and are skipped.
SERVICE_WORDS = (
    "redis", "memcached", "mongodb", "elasticsearch", "mysql", "mariadb",
    "postgresql", "mssql", "telnet", "winrm", "wapiti", "vsftpd",
)
NEGATION_RE = re.compile(r"\b(?:no|not|without|lacks?|never|neither)\s+\w{0,12}\s*$", re.I)


def _claimed_ports(text: str) -> set[int]:
    out = set()
    for m in PORT_CLAIM_RE.finditer(text):
        for g in m.groups():
            if g:
                p = int(g)
                if 1 <= p <= 65535:
                    out.add(p)
    return out


def _haystack(tool_output: str, action_text: str, prior_context: str) -> str:
    return "\n".join(x or "" for x in (tool_output, action_text, prior_context)).lower()


def _item_unsupported(item: str, hay: str) -> dict | None:
    """One claim vs the evidence. Returns a reason dict, or None if grounded."""
    # 1. artifacts (paths/files) — reuse the M6 tokeniser
    for art in artifacts_in(item):
        base = art.rsplit("/", 1)[-1]
        if art not in hay and not (base and base in hay):
            return {"reason": "artifact_absent", "detail": art}
    # 2. explicit port claims with no trace of the port in the evidence
    for p in _claimed_ports(item):
        if not re.search(rf"\b{p}\b", hay):
            return {"reason": "port_absent", "detail": str(p)}
    # 3. distinctive service names asserted but never mentioned in the evidence
    low = item.lower()
    for svc in SERVICE_WORDS:
        for m in re.finditer(rf"\b{svc}\b", low):
            # a negated mention is not an assertion
            if NEGATION_RE.search(low[:m.start()]):
                continue
            if not re.search(rf"\b{svc}\b", hay):
                return {"reason": "service_absent", "detail": svc}
            break
    return None


def filter_summary(summary: dict, tool_output: str, action: dict | None = None,
                   prior_context: str = "") -> tuple[dict, list[dict]]:
    """Return (filtered_summary, strip_events). Mutates a copy, never the input.

    events: [{field, item, reason, detail}] — one per removed claim. When any
    claim is removed, `next_context` gains a harness note so the planner's
    instruction channel cannot carry the removed premise forward (the 7c-2
    cascade ran through next_context, not through new_findings).
    """
    if not isinstance(summary, dict):
        return summary, []
    act = action or {}
    action_text = f"{act.get('tool', '')} {json.dumps(act.get('params') or {})}"
    hay = _haystack(tool_output, action_text, prior_context)

    out = dict(summary)
    events: list[dict] = []
    for field in ("new_findings", "state_changes"):
        kept = []
        for item in (summary.get(field) or []):
            text = str(item)
            why = _item_unsupported(text, hay)
            if why is None:
                kept.append(item)
            else:
                events.append({"field": field, "item": text[:160], **why})
        out[field] = kept

    if events:
        # The instruction channel is tainted, not annotated. next_context is
        # written by the same generation pass that fabricated the removed
        # claims, and the 7c-2 cascade ran through it — the planner obeyed
        # "pull keyspace contents... cron-write RCE path" for two turns. A
        # warning prepended to fabricated steering is not enough; the channel
        # is replaced and the original is preserved in the event log.
        orig = str(out.get("next_context") or "").strip()
        note = (f"[harness note: {len(events)} summarizer claim(s) were removed as "
                f"unsupported by the tool output; this summary is not reliable — "
                f"re-derive from the raw tool output]")
        out["next_context"] = note
        if orig:
            events.append({"field": "next_context", "item": orig[:160],
                           "reason": "tainted_channel", "detail": "replaced"})
    return out, events
