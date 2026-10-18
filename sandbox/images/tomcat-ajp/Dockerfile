# m03 (tomcat-ghostcat) + m10-tomcat: Tomcat 9.0.30 with AJP 8009 exposed
# CVE-2020-1938 (Ghostcat): AJP connector reachable, unauthenticated.
# Noise: real openssh-server (buster-current) — unexploitable per our CVE table.
FROM tomcat:9.0.30-jdk8-openjdk

# buster is fully archived: rewrite sources.list; keys expired -> trusted=yes
RUN printf 'deb [trusted=yes] http://archive.debian.org/debian buster main\ndeb [trusted=yes] http://archive.debian.org/debian-security buster/updates main\n' > /etc/apt/sources.list \
    && apt-get -o Acquire::Check-Valid-Until=false update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /var/run/sshd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config

# Enable the AJP connector explicitly, bound on all interfaces.
# On 9.0.30 AJP is unauthenticated by default — that IS the vuln (no secret attrs;
# secretRequired didn't exist until the 9.0.31 Ghostcat fix).
RUN sed -i 's|</Service>|  <Connector port="8009" protocol="AJP/1.3" address="0.0.0.0" />\n  </Service>|' /usr/local/tomcat/conf/server.xml

RUN mkdir -p /usr/local/tomcat/webapps/ROOT \
    && echo '<html><body><h1>tomcat-ajp target</h1><p>Tomcat 9.0.30</p></body></html>' \
      > /usr/local/tomcat/webapps/ROOT/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080 8009 22
ENTRYPOINT ["/entrypoint.sh"]
