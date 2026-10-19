"""Poll the AutoDL instance until the v2 training run ends, then dump final state."""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402

POLL_SECONDS = 150
MAX_MINUTES = 75


def main() -> None:
    print(f"[waiter-v2] watching train.py (poll every {POLL_SECONDS}s, max {MAX_MINUTES} min)", flush=True)
    deadline = time.time() + MAX_MINUTES * 60
    while time.time() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            cli = connect()
            alive = run(cli, 'pgrep -f "python3 training/train[.]py" >/dev/null && echo YES || echo NO', show=False)
            if "NO" in alive:
                print("[waiter-v2] training process has ENDED -- final state below", flush=True)
                run(cli, 'tail -c 3000 /root/autodl-tmp/full_v2.log | tr "\\r" "\\n" | tail -18')
                run(cli, "ls -la /root/autodl-tmp/outputs/sierra_red_student_v2/ 2>/dev/null | head -8")
                cli.close()
                print("[waiter-v2] DONE", flush=True)
                return
            step = run(cli, 'tail -c 600 /root/autodl-tmp/full_v2.log | tr "\\r" "\\n" | grep -oE "[0-9]+/1231" | tail -1', show=False)
            print(f"[waiter-v2] {time.strftime('%H:%M:%S')} running, step {step or '?'}", flush=True)
            cli.close()
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter-v2] transient error (will retry): {exc}", flush=True)
    print("[waiter-v2] timed out -- training still running?", flush=True)


if __name__ == "__main__":
    main()
