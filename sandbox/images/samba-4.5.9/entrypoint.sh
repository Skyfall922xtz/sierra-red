#!/bin/sh
# noise sshd + smbd in foreground (root: SambaCry payload loads as root -> foothold)
/usr/sbin/sshd
exec /opt/samba/sbin/smbd -F --no-process-group -s /opt/samba/etc/smb.conf
