"""Poll the AutoDL instance until the full training run ends, then dump final state.

Usage (background): python scripts/wait_training_done.py
"""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402

POLL_SECONDS = 120
MAX_MINUTES = 50


def main() -> None:
    print(f"[waiter] watching train.py (poll every {POLL_SECONDS}s, max {MAX_MINUTES} min)", flush=True)

    # Snapshot the opening losses once, for the trajectory record
    try:
        cli = connect()
        out = run(
            cli,
            "tr '\\r' '\\n' < /root/autodl-tmp/full.log | grep -oE \"'loss': [0-9.]+\" | head -3",
            show=False,
        )
        print("[waiter] first losses:", out.strip() or "(none yet)", flush=True)
        cli.close()
    except Exception as exc:  # noqa: BLE001
        print(f"[waiter] snapshot failed (non-fatal): {exc}", flush=True)

    deadline = time.time() + MAX_MINUTES * 60
    while time.time() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            cli = connect()
            alive = run(
                cli,
                'pgrep -f "python3 training/train.py" >/dev/null && echo YES || echo NO',
                show=False,
            )
            if "NO" in alive:
                print("[waiter] training process has ENDED -- final state below", flush=True)
                run(cli, 'tail -c 4000 /root/autodl-tmp/full.log | tr "\\r" "\\n" | tail -25')
                run(cli, "ls -la /root/autodl-tmp/outputs/sierra_red_student/ 2>/dev/null")
                run(cli, "nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader")
                cli.close()
                print("[waiter] DONE", flush=True)
                return
            cli.close()
            print(f"[waiter] still running at {time.strftime('%H:%M:%S')}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter] transient error (will retry): {exc}", flush=True)

    print("[waiter] timed out after max window -- training still running?", flush=True)


if __name__ == "__main__":
    main()
