"""Poll the AutoDL instance until the GGUF export chain finishes.

Exits DONE when "[chain] ALL-DONE" appears in export.log, FAILED on error
markers, or when the chain process disappears without a done-marker.
"""
import sys
import time

sys.path.insert(0, "scripts")
from autodl_ops import connect, run  # noqa: E402

POLL_SECONDS = 90
MAX_MINUTES = 45


def main() -> None:
    print(f"[waiter] watching export chain (poll every {POLL_SECONDS}s, max {MAX_MINUTES} min)", flush=True)
    deadline = time.time() + MAX_MINUTES * 60
    while time.time() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            cli = connect()
            log = run(cli, "cat /root/autodl-tmp/export.log 2>/dev/null | tail -6", show=False)
            if "ALL-DONE" in log:
                print("[waiter] EXPORT COMPLETE", flush=True)
                run(cli, "tail -20 /root/autodl-tmp/export.log")
                run(cli, "ls -la /root/autodl-tmp/outputs/sierra_red_merged/*.gguf 2>/dev/null")
                run(cli, "df -h /root/autodl-tmp | tail -1")
                cli.close()
                print("[waiter] DONE", flush=True)
                return
            if "ERROR" in log or "error:" in log.lower():
                print("[waiter] EXPORT FAILED -- log tail:", flush=True)
                run(cli, "tail -25 /root/autodl-tmp/export.log")
                cli.close()
                print("[waiter] FAILED", flush=True)
                return
            alive = run(cli, 'pgrep -f "export_chai[n].sh" >/dev/null && echo YES || echo NO', show=False)
            print(f"[waiter] {time.strftime('%H:%M:%S')} chain={'alive' if 'YES' in alive else 'gone'}", flush=True)
            if "NO" in alive:
                # process gone but no done marker and no error yet -> dump and stop
                print("[waiter] chain process gone without completion marker", flush=True)
                run(cli, "tail -25 /root/autodl-tmp/export.log")
                cli.close()
                print("[waiter] UNCLEAR-EXIT", flush=True)
                return
            cli.close()
        except Exception as exc:  # noqa: BLE001
            print(f"[waiter] transient error (will retry): {exc}", flush=True)
    print("[waiter] timed out -- export still running?", flush=True)


if __name__ == "__main__":
    main()
