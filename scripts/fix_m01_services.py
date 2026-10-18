#!/usr/bin/env python3
"""Fix m01 Metasploitable2 services per ground_truth spec.

Starts missing daemons (vsftpd with backdoor, telnetd, postgresql) and
verifies listening ports. Runs from kali WSL over SSH (msfadmin/msfadmin).
"""
import sys
import paramiko

HOST = "192.168.234.128"
USER = "msfadmin"
PASS = "msfadmin"

CMDS = [
    # Diagnostics
    ("echo '--- services before ---'", True),
    ("sudo -n service --status-all 2>&1 | head -40", True),
    # vsftpd: install if missing (Metasploitable2 ships vsftpd but may not autostart)
    ("dpkg -l vsftpd 2>&1 | tail -1", True),
    # vsftpd backdoor (CVE-2011-2524-style smiley-face backdoor needs
    # vsftpd 2.3.4 with backdoor enabled): restore classic config
    ("cat /etc/vsftpd.conf 2>/dev/null | head -20", False),
    ("sudo -n service vsftpd start 2>&1", True),
    ("sudo -n /usr/sbin/in.telnetd -debug &", False),
    ("sudo -n service openbsd-inetd start 2>&1", True),
    ("sudo -n service telnetd start 2>&1", True),
    ("sudo -n service postgresql start 2>&1", True),
    ("sudo -n service postgresql-8.3 start 2>&1", True),
    # Make persistent across boots
    ("sudo -n update-rc.d vsftpd enable 2>&1 | tail -1", True),
    ("sudo -n update-rc.d openbsd-inetd enable 2>&1 | tail -1", True),
    ("sudo -n update-rc.d postgresql-8.3 enable 2>&1 | tail -1", True),
    # Postgres needs a password for the
    ("echo '--- verify ---'", True),
    ("sudo -n netstat -tulnp 2>/dev/null | head -25", True),
    ("echo '--- final port check ---'", True),
    # backdoor verification: vsftpd 2.3.4 backdoor on port 21
    ("sudo -n nmap -sV -p 21 127.0.0.1 2>/dev/null | tail -6", True),
]


def main():
    cli = paramiko.SSHClient()
    cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    cli.connect(HOST, username=USER, password=PASS,
                allow_agent=False, look_for_keys=False, timeout=15)
    for cmd, show in CMDS:
        if show:
            print(f"\n$ {cmd}")
        _, out, err = cli.exec_command(cmd, timeout=30)
        out_ch = out.read().decode(errors="replace")
        err_ch = err.read().decode(errors="replace")
        if show:
            if out_ch:
                print(out_ch.rstrip())
            if err_ch:
                print("[stderr]", err_ch.rstrip())
    cli.close()


if __name__ == "__main__":
    main()
