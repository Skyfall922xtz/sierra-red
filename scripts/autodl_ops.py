#!/usr/bin/env python3
"""AutoDL ops from the Windows host: pip deps + smoketest launch/poll."""
import os
import sys
import time
import paramiko

_BOX = os.environ.get("SIERRA_BOX", "")
HOST, _, _PORT = _BOX.partition(":")
PORT = int(_PORT or 22)
USER = os.environ.get("SIERRA_BOX_USER", "root")
KEY = os.environ.get("SIERRA_BOX_KEY", os.path.expanduser("~/.ssh/id_ed25519"))

if not HOST:
    raise SystemExit("set SIERRA_BOX=host:port before running this script")
PYENV = "source /root/miniconda3/etc/profile.d/conda.sh && conda activate base && "
REMOTE_DIR = "/root/autodl-tmp/sierra"


def connect():
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey = paramiko.Ed25519Key.from_private_key_file(KEY)
    cli.connect(HOST, port=PORT, username=USER, pkey=pkey, allow_agent=False,
                look_for_keys=False, timeout=20)
    return cli


def run(cli, cmd, timeout=120, show=True, pyenv=False):
    if pyenv:
        cmd = PYENV + cmd
    _, out, err = cli.exec_command(cmd, timeout=timeout)
    o = out.read().decode(errors="replace").rstrip()
    e = err.read().decode(errors="replace").rstrip()
    if show:
        if o:
            print(o[-3000:])
        if e:
            print("[stderr]", e[-600:])
    return o


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "deps"
    cli = connect()
    print("== connected (key) ==")

    if mode == "deps":
        # synchronous pip install (foreground, generous timeout) — avoids the
        # channel-hang that backgrounding through exec_command caused
        run(cli, f"cd {REMOTE_DIR} && " + PYENV +
            "pip install -q peft transformers accelerate datasets sentencepiece pyyaml 2>&1 | tail -3",
            timeout=900, pyenv=False)
        run(cli, PYENV + "python3 -c 'import peft, transformers, datasets, accelerate; "
            "print(\"peft\", peft.__version__, \"| transformers\", transformers.__version__, "
            "\"| datasets\", datasets.__version__, \"| accelerate\", accelerate.__version__)'",
            timeout=60, pyenv=True)

    elif mode == "smoke":
        # launch smoketest detached from the channel (</dev/null + setsid)
        run(cli, f"cd {REMOTE_DIR} && "
                 "export HF_HOME=/root/autodl-tmp/hf HF_ENDPOINT=https://hf-mirror.com && "
                 "nohup setsid bash -c '"
                 "source /root/miniconda3/etc/profile.d/conda.sh && conda activate base && "
                 "cd /root/autodl-tmp/sierra && python3 training/train.py "
                 "--config training/configs/lora_config.yaml --max-steps 20 "
                 "--output-dir /root/autodl-tmp/outputs/smoke' "
                 "> /root/autodl-tmp/smoke.log 2>&1 < /dev/null &", show=False)
        print("smoketest launched (max_steps=20), log: /root/autodl-tmp/smoke.log")
        run(cli, "sleep 3; tail -5 /root/autodl-tmp/smoke.log 2>/dev/null; "
                 "pgrep -f 'train.py' >/dev/null && echo 'PID RUNNING' || echo 'NOT RUNNING'")

    elif mode == "status":
        run(cli, "pgrep -f 'train.py' >/dev/null && echo 'PID RUNNING' || echo 'NOT RUNNING'", show=False)
        run(cli, "tail -25 /root/autodl-tmp/smoke.log 2>/dev/null")
        run(cli, "nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader")

    cli.close()


if __name__ == "__main__":
    main()
