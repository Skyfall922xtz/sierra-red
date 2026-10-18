#!/usr/bin/env python3
"""CLI for the experiment ledger (Depth #5, item 8)."""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from src.eval.ledger import (  # noqa: E402
    load_ledger, append_run, fingerprint, fingerprint_diff, LEDGER_PATH,
)


def main():
    args = sys.argv[1:]
    if args and args[0] == "--diff":
        if len(args) < 3:
            print("usage: --diff <run_id_a> <run_id_b>")
            sys.exit(2)
        by_id = {r["run_id"]: r for r in load_ledger()}
        a, b = by_id.get(args[1]), by_id.get(args[2])
        if not a or not b:
            print(f"unknown run ids; known: {list(by_id)}")
            sys.exit(2)
        diffs = fingerprint_diff(a["fingerprint"], b["fingerprint"])
        print(f"diff {a['run_id']} -> {b['run_id']}:")
        print("\n".join("  " + d for d in diffs) or "  IDENTICAL fingerprints")
        return
    runs = load_ledger()
    print(f"{len(runs)} runs in {LEDGER_PATH}:")
    for r in runs:
        fp = r["fingerprint"]
        pass_n = r["report"].get("pass_all", "?") if isinstance(r["report"], dict) else "?"
        print(f"  {r['run_id']}  git={fp.get('git_sha')} dirty={fp.get('git_dirty')} "
              f"pass_all={pass_n}")


if __name__ == "__main__":
    main()
