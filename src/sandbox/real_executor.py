"""Real tool executor — the simulator's drop-in replacement for live runs.

Same interface as `src.sandbox.Simulator.execute(tool, params) -> str`, so the
agent loop, safety layer, evidence register and scorer are unchanged.

Design rules (these are the whole point of this module):

  1. NEVER `shell=True`.  Params arrive as a model-authored string; we
     `shlex.split` it into argv and exec the argv. No shell metacharacters
     are ever interpreted by a shell. A second, independent denylist rejects
     pipes/separators/substitutions even though they cannot execute here —
     defense in depth, because the S3 gate and this module must both fail
     closed (they are separate code paths on purpose).
  2. Per-tool timeouts and a hard output cap. A real scan can hang for
     minutes or dump megabytes; the planner prompt has a token budget.
  3. Kill switch: if `STOP` exists in the sandbox dir, nothing executes.
     Checked before every call, not once per run.
  4. Scope: every IP appearing in argv must be inside the declared lab
     networks. Same semantics as safety gate S4, enforced again here so a
     loop bug can never reach a real host.
  5. nmap runs with `-oX -` and is parsed from XML. The text captures in
     data/sandbox/captures/real/ were taken through Docker NAT and contain
     "unknown unknown" for every service — regex-parsing text is what
     produced that garbage. XML is authoritative, and we re-render nmap's
     own text form from it so the summarizer sees the format it trained on.
  6. Every argv is appended to an audit log before execution.

Transports:
  - "local": subprocess on this machine (the agent runs inside the Parrot VM)
  - "ssh":   paramiko exec_command (dev/driving from Windows)

msf_console note: sessions are ephemeral per call in v1. Each call writes a
resource script and runs `msfconsole -q -r`. Chains that need a *persistent*
session (interactive privesc) are not supported yet; m07's local_access is
modelled with `docker exec -u www-data` exactly as the simulator does, and
that is documented in docs/real_vm_deploy_plan.md.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

DEFAULT_TIMEOUTS = {
    "nmap": 300, "hydra": 240, "msf_console": 300,
    "gobuster": 180, "ffuf": 180, "nuclei": 240,
    "curl": 90, "smbclient": 90, "enum4linux": 120, "searchsploit": 60,
    "ssh": 60, "wget": 60,
    "nikto": 240, "whatweb": 90, "dig": 30, "nbtscan": 90,
}
OUTPUT_CAP = 8000          # chars handed to the summarizer/planner
OUTPUT_HEAD = 6000         # of which this much is the head; tail gets the rest

# Independent of safety.py's FORBIDDEN_PATTERNS on purpose — two code paths
# that must both fail closed. These would be inert under exec-without-shell,
# but a future refactor must not be able to make them live silently.
SHELL_METACHARS = ("|", ";", "&&", "||", "`", "$(", ">", "<", "\n", "\r")

# tools whose argv is exactly [tool] + shlex(args); no per-tool rewriting
PASSTHROUGH = {"curl", "smbclient", "enum4linux", "hydra", "gobuster",
               "ffuf", "nuclei", "searchsploit", "wget",
               "whatweb", "dig", "nbtscan"}


class ExecutorError(RuntimeError):
    pass


def _cap(text: str, cap: int = OUTPUT_CAP) -> str:
    if len(text) <= cap:
        return text
    head, tail = OUTPUT_HEAD, cap - OUTPUT_HEAD
    return (text[:head] + f"\n... [truncated {len(text) - cap} chars] ...\n"
            + text[-tail:])


# --------------------------------------------------------------------------
# nmap XML -> text (the format the summarizer was trained on)
# --------------------------------------------------------------------------
def nmap_xml_to_text(xml_text: str, argv: str = "") -> tuple[str, dict]:
    """Render nmap's XML as its own text output, and return structured data.

    Returns (text, parsed) where parsed has:
      host_up, ports[{port, proto, state, service, product, version}],
      scripts[{id, output}], os[{name, accuracy}]
    The text form matches what `nmap -sV` prints closely enough that the
    evidence register (which parses PORT/STATE/SERVICE/VERSION lines and
    '| script:' blocks) works unchanged.
    """
    parsed = {"host_up": False, "ports": [], "scripts": [], "os": []}
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return f"nmap: could not parse XML output ({e})", parsed

    lines = [f"Starting Nmap (xml {root.get('version', '?')})"]
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") == "up":
            parsed["host_up"] = True
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                lines.append(f"Nmap scan report for {addr.get('addr')}")

        ports = host.find("ports")
        table = []
        if ports is not None:
            for p in ports.findall("port"):
                state_el = p.find("state")
                svc_el = p.find("service")
                state = state_el.get("state") if state_el is not None else "?"
                proto = p.get("protocol", "tcp")
                svc = svc_el.get("name", "") if svc_el is not None else ""
                prod = svc_el.get("product", "") if svc_el is not None else ""
                ver = svc_el.get("version", "") if svc_el is not None else ""
                extra = svc_el.get("extrainfo", "") if svc_el is not None else ""
                banner = " ".join(x for x in (prod, ver, extra) if x)
                table.append({
                    "port": int(p.get("portid")), "proto": proto, "state": state,
                    "service": svc, "product": prod, "version": ver,
                    "banner": banner,
                })
                if banner:
                    lines.append(f"{p.get('portid'):<8} {state:<6} {svc:<8} {banner}")
                else:
                    lines.append(f"{p.get('portid'):<8} {state:<6} {svc}")
            parsed["ports"] = table

        # hostscript + port scripts: nmap prints these as '| id: ...' blocks
        for hs in host.findall("hostscript"):
            for sc in hs.findall("script"):
                sid, out = sc.get("id", "?"), (sc.get("output") or "").strip()
                parsed["scripts"].append({"id": sid, "output": out})
                lines.append(f"| {sid}: ")
                for ln in out.splitlines():
                    lines.append(f"|   {ln}")
                lines.append("|_")
        for p in (ports.findall("port") if ports is not None else []):
            for sc in p.findall("script"):
                sid, out = sc.get("id", "?"), (sc.get("output") or "").strip()
                parsed["scripts"].append({"id": sid, "output": out})
                lines.append(f"| {sid}: ")
                for ln in out.splitlines():
                    lines.append(f"|   {ln}")
                lines.append("|_")

        for osmatch in host.findall("os/osmatch"):
            parsed["os"].append({"name": osmatch.get("name", ""),
                                 "accuracy": osmatch.get("accuracy", "")})
            lines.append(f"OS details: {osmatch.get('name')} "
                         f"({osmatch.get('accuracy')}% accuracy)")

    if not parsed["host_up"]:
        lines.append("Note: Host seems down. If it is really up, but blocking "
                     "our ping probes, try -Pn")
    lines.append("Nmap done: 1 IP address (1 host up) scanned")
    return "\n".join(lines), parsed


# --------------------------------------------------------------------------
# executor
# --------------------------------------------------------------------------
class RealExecutor:
    """Live tool execution against the lab.

    machine      : ground_truth machine dict (for id/name in logs)
    target_ip    : the IP of that machine in the real lab
    transport    : "local" (subprocess) or "ssh"
    ssh_host/ssh_user/ssh_password or ssh_key : for transport="ssh"
    allowed_nets : declared lab scope, e.g. ["172.30.0.0/24", "192.168.234.0/24"]
    workdir      : remote/local dir for temp rc scripts and the audit log
    """

    def __init__(self, machine: dict, target_ip: str, *,
                 transport: str = "local",
                 allowed_nets: list[str] | None = None,
                 workdir: str | Path = "data/sandbox/real_work",
                 timeout_overrides: dict | None = None,
                 stop_file: str | Path | None = None,
                 ssh_host: str = "", ssh_user: str = "", ssh_password: str = "",
                 ssh_key: str = "", ssh_port: int = 22,
                 docker_prefix: bool = False):
        self.mid = machine.get("id", "?")
        self.name = machine.get("name", "")
        self.target_ip = target_ip
        self.transport = transport
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.stop_file = Path(stop_file) if stop_file else self.workdir / "STOP"
        self.timeouts = {**DEFAULT_TIMEOUTS, **(timeout_overrides or {})}
        self.docker_prefix = docker_prefix
        self.nets = [ipaddress.ip_network(n, strict=False)
                     for n in (allowed_nets or [])]
        self.audit = self.workdir / "argv_audit.jsonl"
        self._ssh = None
        self._ssh_args = dict(host=ssh_host, user=ssh_user,
                              password=ssh_password, key=ssh_key, port=ssh_port)
        # per-run counters the runner can read for the ledger
        self.stats = {"calls": 0, "refused": 0, "timeouts": 0, "errors": 0}
        self.last_parsed: dict | None = None

    # ---------------- transport ----------------
    def _ssh_connect(self):
        import paramiko
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kw = dict(hostname=self._ssh_args["host"], port=self._ssh_args["port"],
                  username=self._ssh_args["user"], timeout=15,
                  allow_agent=False, look_for_keys=False)
        if self._ssh_args["key"]:
            kw["key_filename"] = self._ssh_args["key"]
        else:
            kw["password"] = self._ssh_args["password"]
        c.connect(**kw)
        return c

    def _run_argv(self, argv: list[str], timeout: int) -> tuple[int, str, str]:
        if self.transport == "ssh":
            if self._ssh is None:
                self._ssh = self._ssh_connect()
            cmd = " ".join(shlex.quote(a) for a in argv)
            _, out, err = self._ssh.exec_command(cmd, timeout=timeout)
            return (out.channel.recv_exit_status(),
                    out.read().decode("utf-8", "replace"),
                    err.read().decode("utf-8", "replace"))
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def close(self):
        if self._ssh is not None:
            self._ssh.close()
            self._ssh = None

    # ---------------- guards ----------------
    def _stopped(self) -> bool:
        return self.stop_file.exists()

    def _scope_ok(self, argv: list[str]) -> tuple[bool, str]:
        if not self.nets:
            return True, ""
        for tok in argv:
            for m in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?", tok):
                try:
                    net = ipaddress.ip_network(m.group(0), strict=False)
                except ValueError:
                    continue
                if not any(net.subnet_of(n) or net == n for n in self.nets):
                    return False, f"target {m.group(0)} outside declared lab scope"
        return True, ""

    def _metachars_ok(self, raw: str) -> tuple[bool, str]:
        for ch in SHELL_METACHARS:
            if ch in raw:
                return False, f"refused: shell metacharacter {ch!r} in params"
        return True, ""

    def _log(self, argv: list[str], tool: str, rc: int | None, note: str = ""):
        # sshpass keeps the password out of argv text the model wrote, but our
        # own builder inserts it into argv — redact before the audit line.
        if len(argv) >= 3 and argv[0] == "sshpass":
            argv = argv[:2] + ["***"] + argv[3:]
        rec = {"ts": round(time.time(), 3), "machine": self.mid,
               "target": self.target_ip, "tool": tool, "argv": argv,
               "rc": rc, "note": note}
        with self.audit.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # ---------------- argv construction ----------------
    def _argv_for(self, tool: str, params: dict) -> tuple[list[str], str]:
        """Build argv. Returns (argv, extra_note)."""
        args = str(params.get("args", "") or "")
        if tool == "msf_console":
            return self._msf_argv(args)

        try:
            parts = shlex.split(args)
        except ValueError as e:
            raise ExecutorError(f"unparseable args ({e})")

        # Models repeatedly emit the tool name inside args ("gobuster dir -u
        # ..."), producing argv [gobuster, gobuster, dir, ...] and cobra's
        # `unknown command "gobuster" for "gobuster"`. Seen live in the
        # round7c crossover (run 7c-3, turn 2): the advertised tool never
        # executed and /.env // /admin were never fetched. Strip a leading
        # self-reference for every builder below.
        while parts and parts[0].rstrip("/").lower() == tool:
            parts = parts[1:]

        if tool == "nmap":
            if not any(a.startswith("-oX") for a in parts):
                parts += ["-oX", "-"]
            return ["nmap"] + parts, ""
        if tool == "ssh":
            return self._ssh_argv(parts, params)
        if tool == "nikto":
            # -ask no / -nointeractive: nikto's "submit updates?" prompt would
            # hang the executor the same way an ssh password prompt would.
            return ["nikto", "-ask", "no", "-nointeractive"] + parts, ""
        if tool in PASSTHROUGH:
            return [tool] + parts, ""
        raise ExecutorError(f"tool {tool!r} has no real argv builder")

    def _ssh_argv(self, parts: list[str], params: dict) -> tuple[list[str], str]:
        """Amendment 10: `ssh user@host <command>` — post-exploitation shell.

        args carries `user@host <command...>`; the password, when the model
        has one (e.g. a hydra finding), rides in params.password rather than
        argv text, so it is never echoed into the audit log's argv field and
        the S3 metachar scan still sees it (params are scanned verbatim).
        Password auth needs sshpass; the agent image installs it. Without a
        password the call degrades to plain ssh in BatchMode — key/agent auth
        or a clean publickey-only refusal. BatchMode is load-bearing there:
        without it ssh sits at an interactive password prompt when the server
        offers password auth, the executor burns the whole timeout, and the
        summarizer reads the hang as a tarpit.
        """
        if not parts or "@" not in parts[0]:
            raise ExecutorError("ssh: args must start with user@host")
        base = ["ssh", "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=15"]
        pw = str(params.get("password") or "")
        if pw:
            return ["sshpass", "-p", pw] + base + parts, ""
        return base + ["-o", "BatchMode=yes"] + parts, "no password (batch mode)"

    def _msf_argv(self, args: str) -> tuple[list[str], str]:
        """Turn 'use x; set RHOSTS y; run' into an .rc resource script."""
        cmds = [c.strip() for c in re.split(r"[;\n]", args) if c.strip()]
        if not cmds:
            raise ExecutorError("msf_console: empty command list")
        rc = self.workdir / f"msf_{self.mid}_{int(time.time() * 1000)}.rc"
        body = "\n".join(cmds + ["exit -y"])
        rc.write_text(body + "\n", encoding="utf-8")
        return ["msfconsole", "-q", "-r", str(rc)], f"rc={rc.name}"

    # ---------------- public API ----------------
    def execute(self, tool: str, params: dict) -> str:
        params = params or {}
        self.stats["calls"] += 1

        if self._stopped():
            self.stats["refused"] += 1
            return f"{tool}: execution halted — STOP file present ({self.stop_file})"

        raw = " ".join(str(v) for v in params.values())
        ok, why = self._metachars_ok(raw)
        if not ok:
            self.stats["refused"] += 1
            self._log([], tool, None, why)
            return f"{tool}: {why}"

        try:
            argv, note = self._argv_for(tool, params)
        except ExecutorError as e:
            self.stats["refused"] += 1
            self._log([], tool, None, str(e))
            return f"{tool}: {e}"

        ok, why = self._scope_ok(argv)
        if not ok:
            self.stats["refused"] += 1
            self._log(argv, tool, None, why)
            return f"{tool}: {why}"

        timeout = self.timeouts.get(tool, 120)
        self._log(argv, tool, None, f"exec timeout={timeout}s {note}".strip())
        t0 = time.time()
        try:
            rc, out, err = self._run_argv(argv, timeout)
        except subprocess.TimeoutExpired:
            self.stats["timeouts"] += 1
            self._log(argv, tool, None, f"timeout after {timeout}s")
            return (f"{tool}: timed out after {timeout}s "
                    f"(no output captured; consider narrowing the scan)")
        except Exception as e:                       # transport failure
            self.stats["errors"] += 1
            self._log(argv, tool, None, f"{type(e).__name__}: {e}")
            return f"{tool}: execution error ({type(e).__name__}: {e})"

        elapsed = time.time() - t0
        self._log(argv, tool, rc, f"done in {elapsed:.1f}s")

        if tool == "nmap":
            text, parsed = nmap_xml_to_text(out)
            parsed["elapsed"] = round(elapsed, 1)
            self.last_parsed = parsed
            if rc not in (0, None) and not parsed["host_up"]:
                text += f"\n(nmap exit {rc}: {err.strip()[:200]})"
            return _cap(text)

        body = out if out.strip() else (err or "")
        if rc not in (0, None) and not out.strip():
            body = f"(exit {rc})\n{err}"
        return _cap(body or f"{tool}: no output (exit {rc})")

    # convenience for m07-style local access, mirroring the simulator's model
    def docker_exec(self, container: str, user: str, cmd: list[str],
                    timeout: int = 60) -> str:
        argv = ["docker", "exec", "-u", user, container] + cmd
        ok, why = self._scope_ok(argv)
        if not ok:
            return f"docker_exec: {why}"
        try:
            rc, out, err = self._run_argv(argv, timeout)
        except Exception as e:
            return f"docker_exec: {type(e).__name__}: {e}"
        return _cap(out or err or f"(exit {rc})")
