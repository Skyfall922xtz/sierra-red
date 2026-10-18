"""Tests for the experiment ledger (Depth #5, item 8)."""
import sys, json, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.eval.ledger import (
    fingerprint, fingerprint_diff, append_run, load_ledger,
    TRACKED_FILES, LEDGER_PATH,
)
REPO = Path(__file__).resolve().parent.parent


class TestLedger(unittest.TestCase):
    def test_fingerprint_covers_tracked_files(self):
        fp = fingerprint()
        self.assertEqual(set(fp["files"]), set(TRACKED_FILES))
        for f, h in fp["files"].items():
            self.assertTrue((REPO / f).exists(), f"tracked file missing: {f}")
            self.assertRegex(h, r"^[0-9a-f]{16}$", f"bad hash for {f}")

    def test_fingerprint_has_git_state(self):
        fp = fingerprint()
        self.assertIn("git_sha", fp)
        self.assertIn("git_dirty", fp)
        self.assertRegex(fp["git_sha"], r"^[0-9a-f]{12}$")

    def test_fingerprint_is_deterministic_per_state(self):
        # two fingerprints taken with no changes between them must agree on
        # file hashes and git state (timestamp excluded from the comparison)
        a, b = fingerprint(), fingerprint()
        self.assertEqual(a["files"], b["files"])
        self.assertEqual(a["git_sha"], b["git_sha"])

    def test_diff_detects_change(self):
        a, b = fingerprint(), fingerprint()
        b["files"][TRACKED_FILES[0]] = "changed0123456789"[:16]
        diffs = fingerprint_diff(a, b)
        self.assertTrue(any(TRACKED_FILES[0] in d for d in diffs))

    def test_diff_identical(self):
        self.assertEqual(fingerprint_diff(fingerprint(), fingerprint()), [])

    def test_append_and_load_roundtrip(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ledger.jsonl"
            append_run(arm="TEST", report={"pass_all": 3}, ledger_path=p,
                       notes="unit test")
            append_run(arm="TEST2", report={"pass_all": 4}, ledger_path=p)
            runs = load_ledger(p)
            self.assertEqual(len(runs), 2)
            self.assertEqual(runs[0]["arm"], "TEST")
            self.assertIn("fingerprint", runs[0])
            self.assertEqual(runs[1]["report"]["pass_all"], 4)

    def test_real_ledger_entries_have_full_fingerprint(self):
        # any committed run entry must carry the complete reproducibility data
        runs = load_ledger()
        for r in runs:
            fp = r["fingerprint"]
            self.assertIn("git_sha", fp, r["run_id"])
            self.assertEqual(set(fp.get("files", {})), set(TRACKED_FILES), r["run_id"])


if __name__ == "__main__":
    unittest.main()