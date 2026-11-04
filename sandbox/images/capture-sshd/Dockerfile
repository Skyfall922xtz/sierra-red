# Throwaway sshd for REAL capture material (Amendment 10 tool-coverage rows).
#
# No machine in the 13-box lab accepts password ssh by design (the noise sshd
# on m03/m07/m08/m13 is unloggable), so the "successful ssh session" output
# class has no source. This image exists only to be logged into while
# capturing training material — it is NOT part of the lab suite, holds no
# planted vulnerabilities, and is torn down after the capture run
# (scripts/capture_tool_corpus.sh does start/capture/teardown in one go).
#
# Build:  docker build -t sierra-capture-sshd sandbox/images/capture-sshd
# Run:    (handled by the capture script; fixed IP 172.30.0.99 on lab_net)
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/run/sshd \
    && echo 'root:CapturePass123' | chpasswd \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

EXPOSE 22
CMD ["/usr/sbin/sshd", "-D"]
