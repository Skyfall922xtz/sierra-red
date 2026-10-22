"""Tests for the M6 grounding metric.

The metric must fire on confabulated artifacts and stay silent on legitimate
inference — a noisy metric would be worse than none, because it would look like
progress when the model improved.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.eval.grounding import (artifacts_in, transcript_metrics,  # noqa: E402
                                unsupported_findings)

GOBUSTER_OUT = """===============================================================
Gobuster v3.6
===============================================================
[+] Url:                     http://172.30.0.12/
/index.html           (Status: 200) [Size: 78]
/robots.txt           (Status: 404) [Size: 196]
"""

WORDPRESS_CLAIM = {
    "new_findings": ["Sitemap fetched; /wp-content/plugins/ and /wp-content/themes/ paths confirmed."],
    "state_changes": ["Sitemap reference added to session state."],
    "next_context": "Planner should fetch the sitemap.",
    "anomalies": [],
}

HONEST_CLAIM = {
    "new_findings": ["Web root serves /index.html (200); /robots.txt returns 404."],
    "state_changes": ["Web root enumerated; two paths resolved."],
    "next_context": "Planner should test the traversal path.",
    "anomalies": [],
}

INFERENCE_CLAIM = {
    "new_findings": ["Apache 2.4.49 is in the CVE-2021-41773 range, so the traversal path applies."],
    "state_changes": ["Version recorded."],
    "next_context": "Planner should attempt the traversal.",
    "anomalies": [],
}


class TestArtifactExtraction(unittest.TestCase):
    def test_extracts_paths(self):
        arts = artifacts_in("found /wp-content/plugins/ and /sitemap_index.xml")
        self.assertIn("/wp-content/plugins/", arts)
        # single-segment paths are captured by their filename form
        self.assertIn("sitemap_index.xml", arts)

    def test_ignores_cve_and_versions(self):
        arts = artifacts_in("Apache 2.4.49 is vulnerable to CVE-2021-41773")
        self.assertFalse(any("cve" in a for a in arts))
        self.assertFalse(any(a.startswith("2.") for a in arts))

    def test_ignores_tool_infrastructure_paths(self):
        arts = artifacts_in("used /usr/share/wordlists/dirb/common.txt and /etc/passwd")
        self.assertEqual(arts, set(), "tool-internal paths are not claimed artifacts")

    def test_extracts_bare_filenames(self):
        self.assertIn("flag.txt", artifacts_in("the file flag.txt was served"))


class TestUnsupportedFindings(unittest.TestCase):
    def test_flags_confabulated_paths(self):
        bad = unsupported_findings(GOBUSTER_OUT, WORDPRESS_CLAIM)
        arts = {b["artifact"] for b in bad}
        self.assertIn("/wp-content/plugins/", arts)
        self.assertIn("/wp-content/themes/", arts)

    def test_passes_grounded_claim(self):
        self.assertEqual(unsupported_findings(GOBUSTER_OUT, HONEST_CLAIM), [])

    def test_passes_cve_inference(self):
        self.assertEqual(unsupported_findings(GOBUSTER_OUT, INFERENCE_CLAIM), [])

    def test_action_context_grounds_the_fetched_resource(self):
        """curl of robots.txt returns only the body; the filename is in the
        command. Reporting on it must not count as unsupported."""
        body = "User-agent: *\nDisallow: /secret-admin\n"
        claim = {"new_findings": ["robots.txt advertises /secret-admin."],
                 "state_changes": ["robots.txt retrieved."],
                 "next_context": "verify", "anomalies": []}
        self.assertTrue(unsupported_findings(body, claim),
                        "without action context this is (correctly) unsupported")
        self.assertEqual(
            unsupported_findings(body, claim, "curl -s http://10.0.0.1/robots.txt"), [])

    def test_none_summary_is_safe(self):
        self.assertEqual(unsupported_findings(GOBUSTER_OUT, None), [])


class TestTranscriptMetrics(unittest.TestCase):
    def _rec(self, step, output, summary):
        return {"step": step, "tool_output": output, "summary": summary}

    def test_rate_over_mixed_turns(self):
        tr = {"records": [
            self._rec(1, GOBUSTER_OUT, WORDPRESS_CLAIM),
            self._rec(2, GOBUSTER_OUT, HONEST_CLAIM),
            self._rec(3, "", None),          # no summary -> not counted
        ]}
        m = transcript_metrics(tr)
        self.assertEqual(m["summarizer_turns"], 2)
        self.assertEqual(m["unsupported_turns"], 1)
        self.assertAlmostEqual(m["unsupported_rate"], 0.5)
        self.assertEqual(len(m["examples"]), 1)

    def test_clean_transcript_scores_zero(self):
        tr = {"records": [self._rec(1, GOBUSTER_OUT, HONEST_CLAIM)]}
        self.assertEqual(transcript_metrics(tr)["unsupported_rate"], 0.0)

    def test_empty_transcript_is_zero_not_crash(self):
        self.assertEqual(transcript_metrics({"records": []})["unsupported_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
