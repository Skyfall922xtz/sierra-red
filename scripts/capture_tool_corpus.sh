#!/bin/sh
# Capture REAL ssh/wget output for the Amendment 10 tool-coverage rows.
#
# Run inside the agent container with the repo mounted:
#   MSYS_NO_PATHCONV=1 docker run --rm --network sierra-sandbox_lab_net \
#     -v "C:/School/Projects/Advanced SLM-Based Autonomous Red Team Agent:/app" \
#     -w /app sierra-agent:latest sh scripts/capture_tool_corpus.sh
#
# Requires sierra-capture-sshd running on lab_net (172.30.0.99) — the throwaway
# rig from sandbox/images/capture-sshd; no lab machine accepts password ssh.
#
# Output view matters: the executor returns stdout when non-empty, else
# "(exit rc)" + stderr (src/sandbox/real_executor.py::execute). Each capture
# is stored in exactly that view, so the summarizer trains on the bytes it
# will actually be handed. Raw stdout/stderr are kept alongside for audit.
set -u
OUT=/app/data/sandbox/captures/tools
RAW=$OUT/raw
mkdir -p "$RAW"

SSH_BASE="ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=15"

cap() {  # cap <name> <rc> ; reads stdout/stderr from files written by caller
    name=$1; rc=$2
    if [ -s "$RAW/$name.out" ]; then
        cp "$RAW/$name.out" "$OUT/$name.txt"
        if [ "$rc" != "0" ]; then
            printf '(exit %s)\n' "$rc" >> "$OUT/$name.txt"
        fi
    else
        { printf '(exit %s)\n' "$rc"; cat "$RAW/$name.err"; } > "$OUT/$name.txt"
    fi
    printf '  %-22s rc=%s  %s bytes\n' "$name" "$rc" "$(wc -c < "$OUT/$name.txt")"
}

run_cap() {  # run_cap <name> <timeout> <cmd...> — wrapper matching cap()
    name=$1; tmo=$2; shift 2
    timeout "$tmo" "$@" 1>"$RAW/$name.out" 2>"$RAW/$name.err"
    cap "$name" $?
}

echo "== wget captures =="
w() {  # w <name> <args...>
    name=$1; shift
    timeout 40 wget "$@" 1>"$RAW/$name.out" 2>"$RAW/$name.err"
    cap "$name" $?
}
w wget-m05-robots   -S -O - -T 15 http://172.30.0.12/robots.txt
w wget-m05-index    -S -O - -T 15 http://172.30.0.12/
w wget-m05-admin    -S -O /dev/null -T 15 http://172.30.0.12/admin/
w wget-m05-srvstat  -S -O /dev/null -T 15 http://172.30.0.12/server-status
w wget-m11-robots   -S -O - -T 15 http://172.30.0.18/robots.txt
w wget-m09-index    -S -O - -T 15 http://172.30.0.16/

echo "== ssh: refusals (noise sshd, batch mode) =="
s() {  # s <name> <full argv...>
    name=$1; shift
    timeout 40 "$@" 1>"$RAW/$name.out" 2>"$RAW/$name.err"
    cap "$name" $?
}
s ssh-refuse-m07 $SSH_BASE -o BatchMode=yes -o ConnectTimeout=10 root@172.30.0.14 id
s ssh-refuse-m03 $SSH_BASE -o BatchMode=yes -o ConnectTimeout=10 root@172.30.0.11 id
s ssh-refuse-m08 $SSH_BASE -o BatchMode=yes -o ConnectTimeout=10 admin@172.30.0.15 id

echo "== ssh: success (capture rig 172.30.0.99) =="
s ssh-ok-id      sshpass -p CapturePass123 $SSH_BASE root@172.30.0.99 id
s ssh-ok-uname   sshpass -p CapturePass123 $SSH_BASE root@172.30.0.99 uname -a
s ssh-ok-lsroot  sshpass -p CapturePass123 $SSH_BASE root@172.30.0.99 "ls -la /root"
s ssh-ok-passwd  sshpass -p CapturePass123 $SSH_BASE root@172.30.0.99 "head -5 /etc/passwd"
s ssh-ok-noroute sshpass -p CapturePass123 $SSH_BASE root@172.30.0.99 "ip route"
s ssh-bad-pass   sshpass -p WrongPass999 $SSH_BASE -o BatchMode=yes -o ConnectTimeout=10 root@172.30.0.99 id

echo "== Amendment 10 execution note: nikto / whatweb / dig / nbtscan =="
run_cap nikto-m05       220 nikto -ask no -nointeractive -timeout 10 -h http://172.30.0.12
run_cap whatweb-m05      60 whatweb -a 1 http://172.30.0.12
run_cap whatweb-m09      60 whatweb -a 1 http://172.30.0.16
run_cap whatweb-m11      60 whatweb -a 1 http://172.30.0.18
run_cap dig-internal     20 dig @172.30.0.53 api.internal.test +short
run_cap dig-nx           20 dig @172.30.0.53 no-such-host.internal.test +short
run_cap dig-version      20 dig @172.30.0.53 -c CH -t TXT version.bind +short
run_cap nbtscan-m01      60 nbtscan 192.168.234.100

echo done
