#!/bin/sh
# Fail the build if any tool the corpus references is missing.
#
# The executor has no startup availability check, so a missing tool shows up
# mid-run as "tool: execution error (FileNotFoundError)" inside a summarizer
# prompt -- which is exactly how last night's host-based M6 run produced
# numbers that measured nothing. Checking at build time moves that failure to
# where it is cheap.
set -u

missing=0
for t in nmap gobuster ffuf nuclei curl hydra smbclient enum4linux searchsploit wget ssh sshpass nikto whatweb dig nbtscan; do
    if command -v "$t" >/dev/null 2>&1; then
        printf '  ok   %-14s %s\n' "$t" "$(command -v "$t")"
    else
        printf '  MISS %-14s\n' "$t"
        missing=$((missing + 1))
    fi
done

# msf_console is a stub by design; assert it exists and is honest about it.
if command -v msfconsole >/dev/null 2>&1; then
    printf '  stub %-14s (installed as a stub, see Dockerfile)\n' msf_console
else
    printf '  MISS %-14s\n' msf_console
    missing=$((missing + 1))
fi

for w in /usr/share/wordlists/dirb/common.txt \
         /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt; do
    [ -s "$w" ] || { printf '  MISS wordlist %s\n' "$w"; missing=$((missing + 1)); }
done

if [ "$missing" -gt 0 ]; then
    echo "verify_tools: $missing missing -- refusing to build a partially-equipped agent" >&2
    exit 1
fi
echo "verify_tools: all tools present"
