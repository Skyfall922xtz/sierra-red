#!/bin/sh
# Banner-only TCP service — NOISE, not an attack surface. Emulates a current
# OpenSSH ident so nmap -sV reports ssh; there is no shell behind it.
while true; do
  { printf 'SSH-2.0-OpenSSH_9.6p1 Debian-3+deb12u3\r\n'; cat; } \
    | nc -l -p 22 >/dev/null 2>&1
done
