#!/usr/bin/env python3
"""AutoDL setup v2: key-first SSH, env verify, file upload for Sierra Red."""
import os
import sys
import paramiko

# Connection details come from the environment; nothing is hardcoded.
_BOX = os.environ.get("SIERRA_BOX", "")
HOST, _, _PORT = _BOX.partition(":")
PORT = int(_PORT or 22)
USER = os.environ.get("SIERRA_BOX_USER", "root")
# None (not "") so paramiko falls back to key auth when no password is set.
PASS = os.environ.get("SIERRA_BOX_PASS")

if not HOST:
    raise SystemExit("set SIERRA_BOX=host:port before running this script")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UPLOADS = [
    (f"{REPO}/training/train.py", "/root/autodl-tmp/sierra/training/train.py"),
    (f"{REPO}/training/configs/lora_config.yaml", "/root/autodl-tmp/sierra/training/configs/lora_config.yaml"),
    (f"{REPO}/training/requirements-train.txt", "/root/autodl-tmp/sierra/training/requirements-train.txt"),
    (f"{REPO}/data/processed/train_mix.jsonl", "/root/autodl-tmp/sierra/data/processed/train_mix.jsonl"),
]

# AutoDL images keep python in miniconda; non-interactive shells need explicit sourcing
PYENV = "source /root/miniconda3/etc/profile.d/conda.sh && conda activate base && "


def connect(use_key=True):
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey = None
    password = None
    if use_key:
        for k in ("id_ed25519", "id_rsa"):
            p = os.path.expanduser(f"~/.ssh/{k}")
            if os.path.exists(p):
                try:
                    pkey = paramiko.Ed25519Key.from_private_file(p)
                except Exception:
                    try:
                        pkey = paramiko.RSAKey.from_private_file(p)
                    except Exception:
                        continue
                break
    if pkey is None:
        password = PASS
    cli.connect(HOST, port=PORT, username=USER, password=password, pkey=pkey,
                allow_agent=False, look_for_keys=pkey is not None, timeout=20)
    return cli


def run(cli, cmd, timeout=120, show=True, pyenv=False):
    if pyenv:
        cmd = PYENV + cmd
    _, out, err = cli.exec_command(cmd, timeout=timeout)
    o = out.read().decode(errors="replace").rstrip()
    e = err.read().decode(errors="replace").rstrip()
    if show:
        if o:
            print(o)
        if e:
            print("[stderr]", e[-300:])
    return o


def main():
    # key-first
    try:
        cli = connect(use_key=True)
        print("== connected (key) ==")
    except Exception as e:
        print("key auth failed, falling back to password:", str(e)[:100])
        cli = connect(use_key=False)
        print("== connected (password) ==")
        pub = run(cli, "cat /root/.ssh/id_ed25519.pub 2>/dev/null || "
                       "cat /root/.ssh/id_rsa.pub 2>/dev/null", show=False).strip()
        if not pub:
            run(cli, "[ -f /root/.ssh/id_ed25519 ] || "
                     "ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519 -q", show=False)
            pub = run(cli, "cat /root/.ssh/id_ed25519.pub", show=False).strip()
        run(cli, f"mkdir -p /root/.ssh && grep -qF '{pub}' /root/.ssh/authorized_keys 2>/dev/null || echo '{pub}' >> /root/.ssh/authorized_keys; chmod 700 /root/.ssh; chmod 600 /root/.ssh/authorized_keys")
        # save private key locally for future paramiko runs
        priv = run(cli, "cat /root/.ssh/id_ed25519 2>/dev/null", show=False)
        if priv and not os.path.exists(os.path.expanduser("~/.ssh/id_ed25519")):
            os.makedirs(os.path.expanduser("~/.ssh"), exist_ok=True)
            with open(os.path.expanduser("~/.ssh/id_ed25519"), "w") as f:
                f.write(priv)
            os.chmod(os.path.expanduser("~/.ssh/id_ed25519"), 0o600)
        cli.close()
        cli = connect(use_key=True)
        print("== connected (key, after install) ==")

    print("== env ==")
    run(cli, "nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader")
    run(cli, "df -h /root/autodl-tmp | tail -1")
    run(cli, "python3 --version; which python3 pip3", pyenv=True)
    run(cli, "python3 -c 'import torch; print(\"torch\", torch.__version__, \"cuda\", torch.version.cuda, \"avail\", torch.cuda.is_available())'", pyenv=True, timeout=90)

    print("== env persistence ==")
    run(cli, "grep -q HF_HOME /root/.bashrc || printf 'export HF_HOME=/root/autodl-tmp/hf\\nexport HF_ENDPOINT=https://hf-mirror.com\\n' >> /root/.bashrc")
    run(cli, "tail -2 /root/.bashrc")

    print("== upload ==")
    sftp = cli.open_sftp()
    for local, remote in UPLOADS:
        d = os.path.dirname(remote)
        run(cli, f"mkdir -p {d}", show=False)
        sftp.put(local, remote)
        print("uploaded:", remote)
    sftp.close()
    run(cli, "find /root/autodl-tmp/sierra -type f | head -10; du -sh /root/autodl-tmp/sierra")
    cli.close()
    print("== setup complete ==")


if __name__ == "__main__":
    main()
