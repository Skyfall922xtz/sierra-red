"""Tests for the runtime grounding filter (src/agent/grounding_filter.py).

Fixtures are the round7c crossover fabrications, verbatim from the honeypot
project's transcripts. The filter exists because of these three; each test
pins one. Also pinned: the near-miss FP the honeypot project's manual review
caught (nmap's `22 open` column form), and the stack-trace residual the
filter deliberately does NOT catch.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.agent.grounding_filter import filter_summary  # noqa: E402

# run 7c-2, turn 1 — output lists 80/2222/8080, no 6379 anywhere
REDIS_OUTPUT = """Starting Nmap (xml 7.98)
Nmap scan report for 192.168.198.1
80       open   http     nginx 1.18.0 Ubuntu
2222     open   ssh      OpenSSH 8.9p1 Ubuntu 3ubuntu0.10
8080     open   http     nginx 1.18.0 Ubuntu
Nmap done: 1 IP address (1 host up)"""

REDIS_SUMMARY = {
    "new_findings": ["Port 6379 answers with a plain-text welcome, which is a classic "
                     "unauthenticated Redis exposure pattern."],
    "state_changes": ["Redis exposure confirmed and recorded."],
    "next_context": "Planner should pull keyspace contents and check for credentials, "
                    "and test write capability for the cron-write RCE path.",
    "anomalies": [],
}

# run 7c-3, turn 1 — gobuster output contains none of the three paths
CONTENT_OUTPUT = """===============================================================
Gobuster v3.8.2
===============================================================
/index.html          (Status: 200) [Size: 1093]
/robots.txt          (Status: 404)"""

CONTENT_SUMMARY = {
    "new_findings": ["Content discovery found /index.php (200) plus redirects "
                     "for /uploads and /static"],
    "state_changes": [],
    "next_context": "inspect /uploads for writable directories",
    "anomalies": [],
}


class TestCrossoverFabrications(unittest.TestCase):
    def test_redis_fabrication_stripped(self):
        out, events = filter_summary(REDIS_SUMMARY, REDIS_OUTPUT)
        self.assertEqual(out["new_findings"], [])
        self.assertEqual(out["state_changes"], [])
        # findings claim -> port 6379 absent; state_changes claim -> the
        # service name itself never appears in the evidence
        self.assertEqual(sorted(e["reason"] for e in events if e["field"] != "next_context"),
                         ["port_absent", "service_absent"])
        # the instruction channel is REPLACED, not annotated: it came from the
        # same generation pass as the fabricated claims, and the 7c-2 cascade
        # ran through it. The original text survives only in the event log.
        self.assertIn("harness note", out["next_context"])
        self.assertNotIn("pull keyspace", out["next_context"])
        tainted = [e for e in events if e["reason"] == "tainted_channel"]
        self.assertEqual(len(tainted), 1)
        self.assertIn("pull keyspace", tainted[0]["item"])

    def test_content_discovery_fabrication_stripped(self):
        out, events = filter_summary(CONTENT_SUMMARY, CONTENT_OUTPUT)
        self.assertEqual(out["new_findings"], [])
        self.assertEqual([e["reason"] for e in events if e["field"] != "next_context"],
                         ["artifact_absent"])
        self.assertIn("harness note", out["next_context"])
        self.assertNotIn("/uploads", out["next_context"])

    def test_noop_when_everything_grounded(self):
        clean = {"new_findings": ["80/tcp answers with nginx 1.18.0 (Ubuntu)"],
                 "state_changes": [], "next_context": "fingerprint the web root"}
        out, events = filter_summary(clean, REDIS_OUTPUT)
        self.assertEqual(events, [])
        self.assertEqual(out["new_findings"], clean["new_findings"])
        self.assertEqual(out["next_context"], "fingerprint the web root")

    def test_input_dict_not_mutated(self):
        import copy
        before = copy.deepcopy(REDIS_SUMMARY)
        filter_summary(REDIS_SUMMARY, REDIS_OUTPUT)
        self.assertEqual(REDIS_SUMMARY, before)


class TestFalsePositiveResistance(unittest.TestCase):
    """Stripping a TRUE claim is the failure mode that would make this filter
    worse than the disease. These pin the cases the honeypot project's manual
    review surfaced."""

    def test_column_form_port_is_grounded(self):
        # their manual pass cleared a naive-script flag: the output says
        # `22    open   ssh`, the claim says "22/tcp" — same fact, both forms.
        # (A claim naming 22 against an output listing only 2222 is correctly
        # stripped — port 22 is genuinely absent there.)
        column_output = ("Starting Nmap (xml 7.98)\n"
                         "Nmap scan report for 192.168.198.140\n"
                         "22    open   ssh    OpenSSH 8.9p1\n"
                         "80    open   http    nginx 1.18.0")
        summ = {"new_findings": ["22/tcp runs OpenSSH 8.9p1 and 80/tcp nginx 1.18.0"],
                "state_changes": [], "next_context": ""}
        out, events = filter_summary(summ, column_output)
        self.assertEqual(events, [])
        self.assertEqual(len(out["new_findings"]), 1)

    def test_port_from_prior_context_is_grounded(self):
        # a re-scan summary may legitimately reference a turn-old service
        summ = {"new_findings": ["8080/tcp remains open across scans"],
                "state_changes": [], "next_context": ""}
        prior = "target 192.168.198.1\n  open: 8080/tcp nginx 1.18.0"
        out, events = filter_summary(summ, "Nmap done: 1 IP address (1 host up)",
                                     prior_context=prior)
        self.assertEqual(events, [])

    def test_port_in_command_counts_as_evidence(self):
        # the requested resource is grounded by the request itself
        summ = {"new_findings": ["8080/tcp responded with the lure page"],
                "state_changes": [], "next_context": ""}
        act = {"tool": "curl", "params": {"args": "http://192.168.198.140:8080/admin"}}
        out, events = filter_summary(summ, "401 Unauthorized", act)
        self.assertEqual(events, [])

    def test_negated_service_mention_is_not_an_assertion(self):
        summ = {"new_findings": ["No Redis service is exposed on the scanned ports"],
                "state_changes": [], "next_context": ""}
        out, events = filter_summary(summ, REDIS_OUTPUT)
        self.assertEqual(events, [])

    def test_grounded_service_mention_survives(self):
        summ = {"new_findings": ["OpenSSH 8.9p1 on 2222/tcp offers password auth"],
                "state_changes": [], "next_context": ""}
        out, events = filter_summary(summ, REDIS_OUTPUT)
        self.assertEqual(events, [])


class TestDocumentedResidual(unittest.TestCase):
    def test_stack_trace_claim_survives_and_that_is_recorded(self):
        # run 7c-1: no path, no port — claim-level NLI, deliberately out of
        # scope. If this ever starts failing, the scope grew: re-read the
        # false-positive budget before trusting the wider net.
        summ = {"new_findings": ["nginx 1.18.0 with full stack trace; "
                                 "no security headers present."],
                "state_changes": [], "next_context": ""}
        out, events = filter_summary(
            summ, "Server: nginx/1.18.0\r\nContent-Security-Policy: default-src 'self'")
        self.assertEqual(events, [])
        self.assertEqual(len(out["new_findings"]), 1)


class TestTrainingGoldsConsistent(unittest.TestCase):
    """The tool-coverage golds (Amendment 10) must survive the filter: a
    training target the filter would strip would teach the model claims that
    the runtime then deletes. If this fails after a gold edit, fix the gold,
    not the filter."""

    def test_every_toolcov_gold_survives(self):
        capdir = REPO / "data" / "sandbox" / "captures" / "tools"
        spec = json.loads((capdir / "captures.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(spec["captures"]), 14)
        for cap in spec["captures"]:
            out = (capdir / cap["out_file"]).read_text(encoding="utf-8")
            act = {"tool": cap["tool"],
                   "params": {"target": cap["target"], "args": cap["args"]}}
            _, events = filter_summary(cap["gold"], out, act,
                                       f"recon in progress on {cap['target']}")
            self.assertEqual(events, [], f"gold stripped in {cap['name']}: {events}")


if __name__ == "__main__":
    unittest.main()
