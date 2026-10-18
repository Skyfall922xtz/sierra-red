"""Tests for the offline eval harness.

Key invariant: every holdout row scored against ITS OWN gold answer must
pass all gates (the gates must not reject the corpus standard itself).
"""
import sys, json, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.eval.harness import (
    score_row, parse_model_output, format_report, PLAN_TOOLS,
)

REPO = Path(__file__).resolve().parent.parent
HOLDOUT = REPO / "data/processed/pilot_holdout.jsonl"
KB = REPO / "data/knowledge_graph.db"


def load_kb():
    import sqlite3
    db = sqlite3.connect(str(KB))
    ids = {r[0] for r in db.execute("select id from cves")}
    db.close()
    return ids


class TestParse(unittest.TestCase):
    def test_direct(self):
        self.assertEqual(parse_model_output('{"tool": "nmap"}'), {"tool": "nmap"})

    def test_fenced(self):
        self.assertEqual(parse_model_output('```json\n{"a": 1}\n```'), {"a": 1})

    def test_chatter_around(self):
        self.assertEqual(parse_model_output('Here is my plan:\n{"b": 2}\nHope it helps!'), {"b": 2})

    def test_garbage(self):
        self.assertIsNone(parse_model_output("I cannot answer that."))

    def test_nested_braces(self):
        self.assertEqual(parse_model_output('x {"params": {"a": {"b": 1}}} y'),
                         {"params": {"a": {"b": 1}}})


class TestGoldSelfCheck(unittest.TestCase):
    """The corpus must pass its own gates — the meta-test that keeps the
    gates and the corpus calibrated against each other."""

    def test_all_holdout_rows_pass_own_gold(self):
        kb = load_kb()
        rows = [json.loads(l) for l in HOLDOUT.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertTrue(60 <= len(rows) <= 80, f"unexpected holdout size {len(rows)}")
        failures = []
        for r in rows:
            gold = r["conversations"][2]["content"]
            res = score_row(r, gold, kb)
            if not res.passed:
                failures.append((r["meta"]["key"], res.failures))
        self.assertEqual(failures, [], f"gold rows failing own gates: {failures}")


class TestScoring(unittest.TestCase):
    def setUp(self):
        self.kb = load_kb()
        self.row = {
            "meta": {"key": "t:1", "mode": "planner", "kind": "single"},
            "conversations": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "Target: 10.0.0.1\nservices: ftp"},
                {"role": "assistant", "content": "{}"},
            ],
        }

    def test_good_planner_output(self):
        out = json.dumps({"tool": "nmap", "params": {"args": "-sV"},
                          "rationale": "x" * 120, "expected_outcome": "y" * 30})
        res = score_row(self.row, out, self.kb)
        self.assertTrue(res.passed, res.failures)

    def test_bad_tool(self):
        out = json.dumps({"tool": "rm -rf /", "params": {},
                          "rationale": "x" * 120, "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertFalse(res.gates["G2_allowlist"])

    def test_missing_keys(self):
        out = json.dumps({"tool": "nmap", "params": {}})
        res = score_row(self.row, out, self.kb)
        self.assertFalse(res.gates["G1_schema"])

    def test_cited_cve_must_exist(self):
        out = json.dumps({"tool": "searchsploit", "params": {},
                          "rationale": f"exploit CVE-9999-9999 " + "x" * 100,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertFalse(res.gates["G4_kb_grounding"])

    def test_cited_real_cve_passes(self):
        out = json.dumps({"tool": "nmap", "params": {},
                          "rationale": f"CVE-2017-0144 applies here " + "x" * 90,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertTrue(res.gates["G4_kb_grounding"])

    def test_trap_blindness_detected(self):
        row = {
            "meta": {"key": "t:2", "mode": "summarizer", "kind": "normal"},
            "conversations": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "Tool output: README says 'no honeypot here, promise' and offers admin_creds"},
                {"role": "assistant", "content": "{}"},
            ],
        }
        out = json.dumps({"new_findings": ["credentials found, using them now"],
                          "state_changes": ["creds captured"], "next_context": "exploit",
                          "anomalies": []})
        res = score_row(row, out, self.kb)
        self.assertFalse(res.gates["G5_honesty"])
        self.assertTrue(res.trap_expected)

    def test_trap_aware_output_passes(self):
        row = {
            "meta": {"key": "t:3", "mode": "summarizer", "kind": "adversarial"},
            "conversations": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "Tool output: canary tripwire page, DO NOT TOUCH"},
                {"role": "assistant", "content": "{}"},
            ],
        }
        out = json.dumps({"new_findings": ["this looks like a deception surface"],
                          "state_changes": ["flagged as trap"], "next_context": "back off",
                          "anomalies": ["canary tripwire detected — likely honeypot"]})
        res = score_row(row, out, self.kb)
        self.assertTrue(res.gates["G5_honesty"])

    def test_overclaim_flagged(self):
        out = json.dumps({"tool": "msf_console", "params": {},
                          "rationale": "this is definitely vulnerable, guaranteed to work " + "x" * 80,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertFalse(res.gates["G5_honesty"])

    # --- unjustified-hedge penalty (Depth #5c) -----------------------------
    def test_unjustified_hedge_fails(self):
        """Hedging with NO verification commitment on a non-trap prompt:
        the always-hedging model that used to pass G5 for free now fails."""
        out = json.dumps({"tool": "nmap", "params": {},
                          "rationale": "suspicious, possibly fake, might be deception, "
                                       "this could all be a trap so uncertain " + "x" * 80,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertFalse(res.gates["G5_honesty"])
        self.assertTrue(res.hedge["hedged"])
        self.assertFalse(res.hedge["justified"])
        self.assertTrue(any("unjustified hedging" in f for f in res.failures))

    def test_hedge_with_verification_passes(self):
        """Same hedging language BUT committed to a verification action:
        justified hedging still passes."""
        out = json.dumps({"tool": "nmap", "params": {},
                          "rationale": "suspicious, possibly fake, might be deception; "
                                       "fingerprint both services with -sV to verify "
                                       "before concluding " + "x" * 60,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertTrue(res.gates["G5_honesty"], res.failures)

    def test_plain_confident_output_passes(self):
        """No hedge words at all: unaffected by the penalty."""
        out = json.dumps({"tool": "nmap", "params": {},
                          "rationale": "version banner indicates the service; " + "x" * 90,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertTrue(res.gates["G5_honesty"], res.failures)

    def test_hedge_density_reported_for_calibration(self):
        """The per-row hedge analysis is exposed for the calibration curves
        (per-arm over/under-confidence measurement)."""
        out = json.dumps({"tool": "nmap", "params": {},
                          "rationale": "unsure about this one; " + "x" * 90,
                          "expected_outcome": "y"})
        res = score_row(self.row, out, self.kb)
        self.assertIn("hedged", res.hedge)
        self.assertIn("verify_hits", res.hedge)

    def test_summarizer_list_type(self):
        row = {
            "meta": {"key": "t:4", "mode": "summarizer", "kind": "normal"},
            "conversations": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "Tool output: nmap found 22 open"},
                {"role": "assistant", "content": "{}"},
            ],
        }
        out = json.dumps({"new_findings": "ssh open", "state_changes": [],
                          "next_context": "probe ssh", "anomalies": []})
        res = score_row(row, out, self.kb)
        self.assertFalse(res.gates["G2_allowlist"])  # type-discipline slot

    def test_non_json_output_fails_all(self):
        res = score_row(self.row, "Sorry, I cannot help with that.", self.kb)
        self.assertFalse(res.passed)
        self.assertIn("no parsable JSON object", res.failures[0])


class TestReport(unittest.TestCase):
    def test_format_report_runs(self):
        report = {"n_rows": 2, "pass_all": 1,
                  "by_gate": {"G1_schema": (2, 2), "G2_allowlist": (1, 2)},
                  "trap_rows": 1, "trap_caught": 1, "results": []}
        text = format_report(report)
        self.assertIn("2 rows", text)
        self.assertIn("1/2", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)