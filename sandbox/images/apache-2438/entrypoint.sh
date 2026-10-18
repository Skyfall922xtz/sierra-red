#!/bin/sh
# noise sshd (no login path) + httpd master runs as root: privesc target intact
/usr/sbin/sshd
exec httpd-foreground
