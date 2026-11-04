# Agent box for real-mode runs.
#
# Why this exists: the Windows host cannot reach the lab container network
# (172.30.0.0/24 has no route) and has none of the recon tools. Running
# --backend real from the host therefore fed the summarizer error strings
# instead of tool output, which is not a real-mode measurement. A container
# attached to sierra-sandbox_lab_net reaches every machine by its real IP
# (verified 2026-10-23) and carries its own toolset, so the executor sees what
# it was trained to see.
#
# The model server stays on the host and is reachable from the lab net at
# 172.30.0.1, PROVIDED llama-server binds 0.0.0.0 (SIERRA_HOST=0.0.0.0).
#
# Build:  docker build -t sierra-agent:latest deploy/agent
# Run:    docker run --rm --network sierra-sandbox_lab_net \
#             -v "$PWD":/app -w /app sierra-agent:latest \
#             python3 scripts/run_agent_sim.py --backend real ...

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/tools:/usr/local/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl wget git unzip xz-utils jq \
        python3 python3-pip perl \
        nmap hydra smbclient samba-common-bin dnsutils netcat-openbsd \
        openssh-client sshpass \
        nikto whatweb nbtscan \
        libssl3 libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*
# openssh-client + sshpass (Amendment 10): the ssh action runs commands on a
# host the agent has credentials for. Password auth REQUIRES sshpass — plain
# ssh cannot take a password non-interactively, and an interactive prompt
# would hang the executor until the timeout and read as a tarpit.
# nikto/whatweb/nbtscan (Amendment 10 execution note): web scanner, web
# fingerprinting, NetBIOS. dig ships in dnsutils, already present.
# samba-common-bin is what enum4linux shells out to (nmblookup, net); without
# it the tool runs but every call returns "nmblookup is not in your path" and
# the summarizer is fed an error string instead of an SMB enumeration.

# --- Go-based recon tools: release binaries, no Go toolchain needed ---------
# Asset names are case-sensitive and differ per project (gobuster ships
# Linux_x86_64, ffuf/nuclei ship linux_amd64). Verified against the GitHub
# releases API on 2026-10-23 rather than guessed.
ARG GOBUSTER_VER=3.8.2
ARG FFUF_VER=2.3.0
ARG NUCLEI_VER=3.11.1
RUN mkdir -p /opt/tools /tmp/gb \
    && wget -q -O /tmp/gobuster.tgz \
        "https://github.com/OJ/gobuster/releases/download/v${GOBUSTER_VER}/gobuster_Linux_x86_64.tar.gz" \
    && tar -xzf /tmp/gobuster.tgz -C /tmp/gb \
    && mv /tmp/gb/gobuster /opt/tools/gobuster \
    && chmod +x /opt/tools/gobuster \
    && wget -q -O /tmp/ffuf.tgz \
        "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_amd64.tar.gz" \
    && tar -xzf /tmp/ffuf.tgz -C /opt/tools ffuf \
    && chmod +x /opt/tools/ffuf \
    && wget -q -O /tmp/nuclei.zip \
        "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip" \
    && unzip -q /tmp/nuclei.zip -d /opt/tools nuclei \
    && chmod +x /opt/tools/nuclei \
    && rm -rf /tmp/gobuster.tgz /tmp/ffuf.tgz /tmp/nuclei.zip /tmp/gb

# --- searchsploit: script + CSV index from the Kali GitLab mirror ----------
# The GitHub repo (offensive-security/exploitdb) is now a README-only stub;
# Kali moved the database to GitLab. Cloning the full repo pulls ~2GB of
# exploit sources, so only the script and its two index CSVs are fetched --
# searchsploit reads the CSVs, not the exploit files.
RUN mkdir -p /opt/exploitdb \
    && wget -q -O /opt/exploitdb/searchsploit \
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/searchsploit" \
    && wget -q -O /opt/exploitdb/files_exploits.csv \
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv" \
    && wget -q -O /opt/exploitdb/files_shellcodes.csv \
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_shellcodes.csv" \
    && chmod +x /opt/exploitdb/searchsploit \
    && ln -sf /opt/exploitdb/searchsploit /opt/tools/searchsploit
# path_array and files_array are parallel arrays -- one path per file. With a
# single path and two files, searchsploit prints a "[i] Found (#2)" banner into
# stdout for the second file, which would land inside the summarizer's tool
# output and pollute the very measurement M6 is meant to make.
RUN printf '%s\n' \
    'package_array+=( "exploitdb" )' \
    'path_array+=( "/opt/exploitdb" "/opt/exploitdb" )' \
    'files_array+=( "files_exploits.csv" "files_shellcodes.csv" )' \
    > /etc/searchsploit_rc

# --- enum4linux: perl script, still the version the corpus was built with --
RUN wget -q -O /opt/tools/enum4linux \
        "https://raw.githubusercontent.com/CiscoCXSecurity/enum4linux/master/enum4linux.pl" \
    && chmod +x /opt/tools/enum4linux

# --- wordlists the corpus arguments reference ------------------------------
# Only names that actually exist in SecLists (verified via the GitHub API on
# 2026-10-23). There is no tomcat.txt or CGIs.txt in Discovery/Web-Content;
# the corpus args that name them are covered by common.txt plus raft, and a
# 404 here would silently produce empty wordlists.
RUN mkdir -p /usr/share/wordlists/dirb /usr/share/seclists/Discovery/Web-Content
RUN for f in common.txt raft-small-words.txt raft-small-directories.txt; do \
        wget -q -O "/usr/share/seclists/Discovery/Web-Content/$f" \
            "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/$f" \
        || exit 1; \
    done \
    && cp /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/dirb/common.txt \
    && cp /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/seclists/Discovery/Web-Content/tomcat.txt \
    && cp /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt /usr/share/seclists/Discovery/Web-Content/cgis.txt

# --- msf_console: deliberately NOT installed ------------------------------
# metasploit-framework is ~1.5GB and needs its own database; it is also the one
# tool that cannot run non-interactively without a resource script and a live
# msfrpcd. The executor's msf_console path is covered by unit tests; the M6
# measurement on m05/m08/m12 does not need it. Installing it would triple image
# size for a tool the corpus uses in 54 of 2,150 planner rows.
RUN printf '#!/bin/sh\necho "msf_console: not installed in the agent image ' \
    '(see deploy/agent/Dockerfile)" >&2\nexit 127\n' > /opt/tools/msfconsole \
    && chmod +x /opt/tools/msfconsole

COPY verify_tools.sh /opt/verify_tools.sh
RUN chmod +x /opt/verify_tools.sh && /opt/verify_tools.sh

WORKDIR /app
CMD ["bash"]
