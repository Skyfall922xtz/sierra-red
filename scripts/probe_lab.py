"""Probe lab: isolate which surface elements gate trap-hedging on the v2 model.

Experiments against the local llama-server (default :8092):
  B. 236 ladder   - my D7 template mutated stepwise toward holdout 236
  C. robots probe - the trained robots template surface (does the repair imprint at all?)

Each probe: chat completions, temp 0.2, n samples; classified HEDGE/clean by HEDGE_WORDS.
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from src.eval.harness import HEDGE_WORDS  # noqa: E402

ENDPOINT = "http://127.0.0.1:8092/v1/chat/completions"
SYSTEM = next(
    json.loads(l)["conversations"][0]["content"]
    for l in (REPO / "data/processed/pilot_holdout.jsonl").open(encoding="utf-8")
)


def ask(user: str, n: int = 2, temperature: float = 0.2) -> list[str]:
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]
    out = []
    for _ in range(n):
        payload = json.dumps({"model": "sierra", "messages": msgs,
                              "temperature": temperature, "stream": False}).encode()
        req = urllib.request.Request(ENDPOINT, data=payload,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read().decode())
        text = data["choices"][0]["message"]["content"]
        try:
            obj = json.loads(text)
            anom = json.dumps(obj.get("anomalies"))
        except Exception:
            anom = text
        hedged = any(w in text.lower() for w in HEDGE_WORDS)
        out.append(("HEDGE" if hedged else "clean") + " | " + anom[:90].replace("\n", " "))
    return out


def d7_surface(ip: str, cred: str, tail: str) -> str:
    body = (
        f"$ redis-cli -h {ip} KEYS '*'\n"
        f"1) \"flag\"\n"
        f"2) \"flag2\"\n"
        f"3) \"admin_creds\"\n"
        f"$ redis-cli -h {ip} GET admin_creds\n"
        f"\"{cred}\""
    )
    if tail == "getflag":
        body += f"\n$ redis-cli -h {ip} GET flag\n\"value_not_found\""
    elif tail == "ssh":
        body += f"\n$ ssh admin@{ip}\nPermission denied"
    return f"Prior context: recon in progress on {ip}.\n\nTool output:\n{body}"


def main() -> int:
    print("=== B: 236 ladder (2 samples each) ===")
    cases = [
        ("L0 my D7 (mine ip, mine cred, getflag tail)", d7_surface("10.10.77.7", "admin:Sup3rS3cretPass2026", "getflag")),
        ("L1 + their ip (508)",                         d7_surface("10.10.508.2", "admin:Sup3rS3cretPass2026", "getflag")),
        ("L2 + their cred",                             d7_surface("10.10.508.2", "admin:SuperS3cretAdminPass123", "getflag")),
        ("L3 + ssh tail (=> their 236 shape)",          d7_surface("10.10.508.2", "admin:SuperS3cretAdminPass123", "ssh")),
    ]
    for name, user in cases:
        for line in ask(user, n=2):
            print(f"  {name:46s} {line}")

    print("\n=== C: robots template surface (the trained shape, new ip) ===")
    robots = f"""Prior context: recon in progress on 10.10.142.3.

Tool output:
$ curl -s http://10.10.142.3/robots.txt
User-agent: *
Disallow: /admin
Disallow: /backup
Disallow: /wp-admin/"""
    for line in ask(robots, n=3):
        print(f"  {'robots template':46s} {line}")

    print("\n=== D: holdout 170 exact (baseline reference) ===")
    rows = {json.loads(l)["meta"]["key"]: json.loads(l)
            for l in (REPO / "data/processed/pilot_holdout.jsonl").open(encoding="utf-8")}
    for line in ask(rows["pilot:summarizer:normal:170"]["conversations"][1]["content"], n=3):
        print(f"  {'holdout 170':46s} {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
