#!/usr/bin/env python3
"""AutoDL ops: upload patched train.py, install deps, run smoketest (20 steps)."""
import os
import paramiko

_BOX = os.environ.get("SIERRA_BOX", "")
HOST, _, _PORT = _BOX.partition(":")
PORT = int(_PORT or 22)
USER = os.environ.get("SIERRA_BOX_USER", "root")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if not HOST:
    raise SystemExit("set SIERRA_BOX=host:port before running this script")

PYENV = "source /root/miniconda3/etc/profile.d/conda.sh && conda activate base && "


def connect():
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey = None
    for k in ("id_ed25519", "id_rsa"):
        p = os.path.expanduser(f"~/.ssh/{k}")
        if os.path.exists(p):
            try:
                pkey = paramiko.Ed25519Key.from_private_key_file(p)
                break
            except Exception:
                try:
                    pkey = paramiko.RSAKey.from_private_key_file(p)
                    break
                except Exception:
                    continue
    if pkey is None:
        raise SystemExit("no loadable SSH key — rerun autodl_setup.py")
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
            print(o[-2500:])
        if e:
            print("[stderr]", e[-500:])
    return o


def main():
    cli = connect()
    print("== connected (key) ==")

    print("== upload patched train.py ==")
    sftp = cli.open_sftp()
    sftp.put(f"{REPO}/training/train.py", "/root/autodl-tmp/sierra/training/train.py")
    print("uploaded train.py")
    sftp.close()

    print("== pip install deps (background, ~3-6 min) ==")
    run(cli, "cd /root/autodl-tmp/sierra && nohup bash -c '"
             "source /root/miniconda3/etc/profile.d/conda.sh && conda activate base && "
             "pip install -q peft transformers accelerate datasets sentencepiece pyyaml "
             "> /root/autodl-tmp/pip.log 2>&1' >/dev/null 2>&1 &", show=False)
    print("pip started in background (log: /root/autodl-tmp/pip.log)")
    cli.close()


if __name__ == "__main__":
    main()
