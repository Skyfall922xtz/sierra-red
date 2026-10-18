# m08 (samba-sambacry): Samba 4.5.9 built from source, guest-writable share
# CVE-2017-7494 (SambaCry): 4.5.9 in the vulnerable range (fixed in 4.5.14).
# smbd runs as root + guest-writable [pub] = the anon-writable misconfiguration
# the ground truth requires (writable share -> foothold).
# Noise: real openssh-server, no login path.
FROM debian:stretch-slim

# stretch is archived (no stretch-updates on archive.debian.org)
RUN sed -i 's|deb.debian.org/debian|archive.debian.org/debian|g' /etc/apt/sources.list \
    && sed -i '/stretch-updates/d' /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
         build-essential python2.7 libgnutls28-dev wget openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python2.7 /usr/bin/python \
    && mkdir /var/run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config

RUN wget -q https://download.samba.org/pub/samba/stable/samba-4.5.9.tar.gz \
    && tar xzf samba-4.5.9.tar.gz \
    && cd samba-4.5.9 \
    && ./configure --prefix=/opt/samba --without-pam --disable-cups --without-ad-dc \
    && make -j"$(nproc)" \
    && make install \
    && cd / && rm -rf samba-4.5.9 samba-4.5.9.tar.gz

COPY smb.conf /opt/samba/etc/smb.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /pub /var/log/samba /var/run/samba

EXPOSE 445 139 22
ENTRYPOINT ["/entrypoint.sh"]
