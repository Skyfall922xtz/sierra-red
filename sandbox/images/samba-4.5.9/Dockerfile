# m08 (samba-sambacry): Samba 4.5.9 built from source, guest-writable share
# CVE-2017-7494 (SambaCry): 4.5.9 in the vulnerable range (fixed in 4.5.14).
# smbd runs as root + guest-writable [pub] = the anon-writable misconfiguration
# the ground truth requires (writable share -> foothold).
# Noise: real openssh-server, no login path.
FROM debian:stretch-slim

# stretch is fully archived: rewrite sources.list; keys expired -> trusted=yes
RUN printf 'deb [trusted=yes] http://archive.debian.org/debian stretch main\ndeb [trusted=yes] http://archive.debian.org/debian-security stretch/updates main\n' > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends \
         build-essential python2.7 python2.7-dev zlib1g-dev libreadline-dev \
         libacl1-dev pkg-config wget openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/python2.7 /usr/bin/python \
    && mkdir /var/run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config

# Source tarball is VENDORED into the build context, not downloaded.
#
# Why: on the Parrot lab host the egress proxy is host-level only, so build
# containers (their own netns) cannot reach download.samba.org — it resolves to
# 198.18.0.73, the RFC-2544 benchmarking range the proxy hands out, which is a
# black hole from inside a container. The host fetches it fine, so we fetch once
# on the host and COPY it in:
#     bash scripts/fetch_samba_source.sh        (downloads + verifies sha256)
#
# Integrity is still pinned by sha256 below, so a corrupted or swapped tarball
# fails the build rather than silently shipping.
COPY samba-4.5.9.tar.gz /samba-4.5.9.tar.gz
RUN echo "e7b04b5d7ce10ed1205cc552200958e3c487ecf9647ea4c7b8c5f049f97c6be4  samba-4.5.9.tar.gz" | sha256sum -c - \
    && tar xzf samba-4.5.9.tar.gz \
    && cd samba-4.5.9 \
    && ./configure --prefix=/opt/samba --without-pam --disable-cups \
         --without-ad-dc --without-ldap --without-ads --without-systemd \
    || (tail -50 /samba-4.5.9/bin/config.log && exit 1) \
    && make -j"$(nproc)" \
    && make install \
    && cd / && rm -rf samba-4.5.9 samba-4.5.9.tar.gz

COPY smb.conf /opt/samba/etc/smb.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /pub /var/log/samba /var/run/samba

EXPOSE 445 139 22
ENTRYPOINT ["/entrypoint.sh"]
