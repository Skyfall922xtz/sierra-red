#!/usr/bin/env python3
"""Generic remote-run waiter.

Polls a log file on the AutoDL box until a done-marker or fail-marker
appears, or the watched process dies. Prints periodic status.

Usage:
  python scripts/wait_remote.py --log /root/autodl-tmp/full_v3.log \
      --done "adapter saved" --fail "Traceback" \
      --proc "python3 training/train[.]py" \
      --tail-cmd 'tail -c 3000 /root/autodl-tmp/full_v3.log | tr "\\r" "\\n" | tail -18' \
      [--poll 150] [--max 75]
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from autodl_ops import connect, run  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--done", required=True)
    ap.add_argument("--fail", default="Traceback")
    ap.add_argument("--proc", required=True, help="pgrep -f pattern (use [x] bracket trick)")
    ap.add_argument("--tail-cmd", default=None, help="command to dump context on completion")
    ap.add_argument("--step-grep", default=None, help="regex for progress lines in status prints")
    ap.add_argument("--poll", type=int, default=150)
    ap.add_argument("--max", type=int, default=75, help="max minutes")
    args = ap.parse_args()

    print(f"[waiter] watching {args.log} (poll {args.poll}s, max {args.max} min)", flush=True)
    deadline = time.time() + args.max * 60
    while time.time() < deadline:
        time.sleep(args.poll)
        try:
            cli = connect()
            log = run(cli, f"tail -8 {args.log} 2>/dev/null", show=False)
            if args.done in log:
                print("[waiter] COMPLETION MARKER FOUND", flush=True)
                if args.tail_cmd:
                    run(cli, args.tail_cmd)
                cli.close()
                print("[waiter] DONE", flush=True)
                return 0
            if args.fail and args.fail in log:
                print("[waiter] FAILURE MARKER FOUND -- log tail:", flush=True)
                run(cli, f"tail -30 {args.log}")
                cli.close()
                print("[waiter] FAILED", flush=True)
                return 1
            alive = run(cli, f'pgrep -f "{args.proc}" >/dev/null && echo YES || echo NO', show=False)
            state = "alive" if "YES" in alive else "GONE"
            last = log.strip().splitlines()[-1][:70] if log.strip() else "(no log yet)"
            prog = ""
            if args.step_grep:
                prog = run(cli, f'tail -c 600 {args.log} | tr "\\r" "\\n" | grep -oE "{args.step_grep}" | tail -1', show=False)
            print(f"[waiter] {time.strftime('%H:%M:%S')} chain={state} step={prog.strip() or '?'} | {last}", flush=True)
            if state == "GONE":
                print("[waiter] process gone without completion marker", flush=True)
                run(cli, f"tail -30 {args.log}")
                cli.close()
                print("[waiter] UNCLEAR-EXIT", flush=True)
                return 1
            cli.close()
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter] transient error (will retry): {exc}", flush=True)
    print("[waiter] timed out", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
