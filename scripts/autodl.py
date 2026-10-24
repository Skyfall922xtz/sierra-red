#!/usr/bin/env python3
"""Paramiko SSH/SFTP helper for the AutoDL training box.

Password auth is used once, to install a public key; after that the key is used.
Credentials live in /tmp/.autodl_pass, outside the repo, and are never written
into any tracked file.

Usage:
    python autodl.py run "nvidia-smi"
    python autodl.py put <local> <remote>
    python autodl.py get <remote> <local>
    python autodl.py install-key
"""

from __future__ import annotations

import os
import re
import sys

import paramiko

# A new AutoDL instance gets a new host/port (and usually a new root password),
# so these read from the environment first. Pointing the helper at a fresh box
# should be `SIERRA_BOX=host:port python autodl.py run ...`, never a code edit.
_BOX = os.environ.get("SIERRA_BOX", "connect.cqa1.seetacloud.com:18617")
HOST, _, _PORT = _BOX.partition(":")
PORT = int(_PORT or 22)
USER = os.environ.get("SIERRA_BOX_USER", "root")
KEY_PATH = os.environ.get("SIERRA_BOX_KEY", r"C:\Users\asus\.ssh\id_autodl")
# Windows path, not /tmp: this runs under the Windows interpreter, where /tmp
# resolves to C:\tmp and not to the Git Bash temp directory.
CREDS = os.path.join(os.environ.get("TEMP", r"C:\Users\asus\AppData\Local\Temp"),
                     ".autodl_pass")


def _password() -> str:
    with open(CREDS, encoding="utf-8") as fh:
        return fh.read().strip()


def client(use_key: bool = True) -> paramiko.SSHClient:
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kw = {}
    if use_key and os.path.exists(KEY_PATH):
        kw["key_filename"] = KEY_PATH
        kw["look_for_keys"] = False
        kw["allow_agent"] = False
    else:
        kw["password"] = _password()
        kw["look_for_keys"] = False
        kw["allow_agent"] = False
    c.connect(HOST, port=PORT, username=USER, timeout=30, **kw)
    return c


def run(cmd: str, timeout: int = 900, use_key: bool = True):
    c = client(use_key=use_key)
    try:
        _in, out, err = c.exec_command(cmd, timeout=timeout)
        rc = out.channel.recv_exit_status()
        return rc, out.read().decode("utf-8", "replace"), err.read().decode("utf-8", "replace")
    finally:
        c.close()


def _local(path: str) -> str:
    """Resolve a path that may be MSYS-style (/c/..., /tmp/...) for the Windows
    interpreter. Without this, a Git Bash `put /tmp/x.tar ...` fails on
    os.stat() with ENOENT and the traceback points at the remote, which is
    where it is not."""
    if os.path.exists(path):
        return path
    cands = [path]
    if path.startswith("/tmp/"):
        cands.append(os.path.join(os.environ.get("TEMP", ""), path[5:]))
    if path.startswith("/") and len(path) > 2 and path[2] == "/":
        cands.append(path[1].upper() + ":" + path[2:])
    for c in cands:
        if c and os.path.exists(c):
            return c
    return path


def _remote(path: str) -> str:
    """Undo MSYS argument mangling.

    Git Bash rewrites arguments that look like POSIX paths before a native
    Windows executable sees them, so `autodl.py put x /root/autodl-tmp/y.tar`
    arrives in argv as `C:/.../PortableGit/root/autodl-tmp/y.tar`. The remote
    open then fails with ENOENT on a path that exists. Callers should also set
    MSYS_NO_PATHCONV=1; this is the belt to that braces.
    """
    if re.match(r"^[A-Za-z]:/", path) or path.startswith("\\\\"):
        for marker in ("/root/", "/tmp/", "/home/", "/var/"):
            i = path.find(marker)
            if i > 0:
                return path[i:]
    return path


def put(local: str, remote: str, chunk: int = 1 << 20) -> int:
    remote = _remote(remote)
    """Manual chunked upload.

    paramiko 5.1.0's SFTPClient.put() -> putfo() -> file(remotepath, "wb")
    fails with ENOENT on this server even though open(remotepath, "wb")
    succeeds for the same path, so the transfer is done here instead of
    debugging a vendored dependency mid-run. Returns bytes written.
    """
    local = _local(local)
    total = os.path.getsize(local)
    c = client()
    try:
        sftp = c.open_sftp()
        written = 0
        with open(local, "rb") as src, sftp.open(remote, "wb") as dst:
            while True:
                buf = src.read(chunk)
                if not buf:
                    break
                dst.write(buf)
                written += len(buf)
        sftp.close()
        if written != total:
            raise IOError(f"short write: {written} of {total} bytes")
        return written
    finally:
        c.close()


def get(remote: str, local: str) -> None:
    remote = _remote(remote)
    local = _local(local)
    c = client()
    try:
        sftp = c.open_sftp()
        sftp.get(remote, local)
        sftp.close()
    finally:
        c.close()


def install_key() -> None:
    """Append our public key to authorized_keys on the box."""
    with open(KEY_PATH + ".pub", encoding="utf-8") as fh:
        pub = fh.read().strip()
    marker = "autodl-sierra-red"
    rc, out, err = run(f"grep -qF '{marker}' ~/.ssh/authorized_keys 2>/dev/null && echo present || echo absent",
                       use_key=False)
    if "present" in out:
        print("key already installed")
    else:
        # single-quoted heredoc: the key must not be expanded
        cmd = ("mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
               f"printf '%s\\n' '{pub}' >> ~/.ssh/authorized_keys && "
               "chmod 600 ~/.ssh/authorized_keys && echo installed")
        rc, out, err = run(cmd, use_key=False)
        print(out.strip() or err.strip())
    print("--- verifying key login ---")
    rc, out, err = run("hostname && whoami")
    print(f"rc={rc} {out.strip()}")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    op = sys.argv[1]
    if op == "run":
        rc, out, err = run(" ".join(sys.argv[2:]))
        sys.stdout.write(out)
        if err.strip():
            sys.stderr.write(err)
        return rc
    if op == "put":
        put(sys.argv[2], sys.argv[3])
        return 0
    if op == "get":
        get(sys.argv[2], sys.argv[3])
        return 0
    if op == "install-key":
        install_key()
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
