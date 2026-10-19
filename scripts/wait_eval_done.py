"""Poll the AutoDL instance until the holdout eval chain finishes.

Watchers for: EVAL-DONE, SERVER-FAILED, Traceback, or chain-process death.
"""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402

POLL_SECONDS = 90
MAX_MINUTES = 60


def main() -> None:
    print(f"[waiter] watching eval chain (poll every {POLL_SECONDS}s, max {MAX_MINUTES} min)", flush=True)
    deadline = time.time() + MAX_MINUTES * 60
    while time.time() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            cli = connect()
            log = run(cli, "tail -8 /root/autodl-tmp/eval.log 2>/dev/null", show=False)
            if "EVAL-DONE" in log:
                print("[waiter] EVAL COMPLETE -- report:", flush=True)
                run(cli, "grep -A 40 'Eval report' /root/autodl-tmp/eval.log | head -45")
                run(cli, "nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader")
                cli.close()
                print("[waiter] DONE", flush=True)
                return
            if "SERVER-FAILED" in log or "Traceback" in log:
                print("[waiter] EVAL FAILED -- log tail:", flush=True)
                run(cli, "tail -30 /root/autodl-tmp/eval.log")
                cli.close()
                print("[waiter] FAILED", flush=True)
                return
            alive = run(cli, 'pgrep -f "eval_chai[n].sh" >/dev/null && echo YES || echo NO', show=False)
            state = "alive" if "YES" in alive else "GONE"
            print(f"[waiter] {time.strftime('%H:%M:%S')} chain={state} | last: {log.strip().splitlines()[-1][:80] if log.strip() else '(no log yet)'}", flush=True)
            if state == "GONE":
                print("[waiter] chain process gone without completion marker", flush=True)
                run(cli, "tail -30 /root/autodl-tmp/eval.log")
                cli.close()
                print("[waiter] UNCLEAR-EXIT", flush=True)
                return
            cli.close()
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter] transient error (will retry): {exc}", flush=True)
    print("[waiter] timed out -- eval still running?", flush=True)


if __name__ == "__main__":
    main()
