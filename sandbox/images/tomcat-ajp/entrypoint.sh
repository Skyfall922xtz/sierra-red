#!/bin/sh
# noise: current OpenSSH ident so nmap -sV sees unexploitable ssh on 22
/usr/sbin/sshd
exec catalina.sh run
