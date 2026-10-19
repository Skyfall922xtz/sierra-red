"""Poll the AutoDL instance until the v2 GGUF export chain finishes."""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402

POLL_SECONDS = 90
MAX_MINUTES = 40


def main() -> None:
    print(f"[waiter] watching v2 export (poll every {POLL_SECONDS}s, max {MAX_MINUTES} min)", flush=True)
    deadline = time.time() + MAX_MINUTES * 60
    while time.time() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            cli = connect()
            log = run(cli, "tail -6 /root/autodl-tmp/export_v2.log 2>/dev/null", show=False)
            if "ALL-DONE" in log:
                print("[waiter] V2 EXPORT COMPLETE", flush=True)
                run(cli, "ls -la /root/autodl-tmp/outputs/sierra_red_merged_v2/*.gguf 2>/dev/null")
                run(cli, "df -h /root/autodl-tmp | tail -1")
                cli.close()
                print("[waiter] DONE", flush=True)
                return
            if "ERROR" in log or "error:" in log.lower():
                print("[waiter] V2 EXPORT FAILED -- log tail:", flush=True)
                run(cli, "tail -25 /root/autodl-tmp/export_v2.log")
                cli.close()
                print("[waiter] FAILED", flush=True)
                return
            alive = run(cli, 'pgrep -f "export_chain_v[2].sh" >/dev/null && echo YES || echo NO', show=False)
            print(f"[waiter] {time.strftime('%H:%M:%S')} chain={'alive' if 'YES' in alive else 'gone'} | last: {log.strip().splitlines()[-1][:70] if log.strip() else '(no log yet)'}", flush=True)
            if "NO" in alive:
                print("[waiter] chain gone without completion marker", flush=True)
                run(cli, "tail -25 /root/autodl-tmp/export_v2.log")
                cli.close()
                print("[waiter] UNCLEAR-EXIT", flush=True)
                return
            cli.close()
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter] transient error (will retry): {exc}", flush=True)
    print("[waiter] timed out -- export still running?", flush=True)


if __name__ == "__main__":
    main()
