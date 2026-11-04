"""Tests for the real tool executor — no network, no lab required.

The guards are the point: this module can reach real hosts, so every refusal
path gets a test that fails if the guard is ever weakened.
"""

from __future__ import annotations

import ipaddress
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from src.sandbox.real_executor import (  # noqa: E402
    OUTPUT_CAP, RealExecutor, _cap, nmap_xml_to_text,
)
from scripts.run_agent_sim import _lab_scope  # noqa: E402
from src.agent.corpus_loop import CorpusSessionState, register_evidence  # noqa: E402

M02_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
<host><status state="up"/>
<address addr="192.168.234.130" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds" product="Microsoft Windows SMB" version="7"/>
<script id="smb-vuln-ms17-010" output="VULNERABLE:&#10;  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)&#10;    State: VULNERABLE&#10;    IDs:  CVE:CVE-2017-0144&#10;      Risk factor: HIGH"/>
</port>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server"/></port>
</ports>
</host>
</nmaprun>
"""

M11_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.94">
<host><status state="up"/>
<address addr="172.30.0.18" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="Apache httpd" version="2.4.50"/>
<script id="http-vuln-cve2021-41773" output="NOT VULNERABLE"/>
</port>
</ports>
</host>
</nmaprun>
"""


class TestNmapXml(unittest.TestCase):
    def test_renders_banner_and_script_block(self):
        text, parsed = nmap_xml_to_text(M02_XML)
        self.assertIn("445", text)
        self.assertIn("Microsoft Windows SMB 7", text)
        self.assertIn("VULNERABLE", text)
        self.assertIn("| smb-vuln-ms17-010", text)
        self.assertTrue(parsed["host_up"])
        self.assertEqual([p["port"] for p in parsed["ports"]], [445, 3389])

    def test_register_picks_up_detector_positive(self):
        """The whole integration point: real XML -> text -> evidence register."""
        text, _ = nmap_xml_to_text(M02_XML)
        state = CorpusSessionState("192.168.234.130", "win7")
        register_evidence(state, "nmap", text)
        self.assertIn("CVE-2017-0144", state.extras.get("detector_positives", []))
        svc = {p: (prod, ver) for p, prod, ver in state.services}
        self.assertIn(445, svc)

    def test_patched_control_registers_as_patched_not_positive(self):
        text, _ = nmap_xml_to_text(M11_XML)
        state = CorpusSessionState("172.30.0.18", "patched")
        register_evidence(state, "nmap", text)
        self.assertNotIn("CVE-2021-41773", state.extras.get("detector_positives", []))

    def test_host_down_renders_hint(self):
        xml = ('<?xml version="1.0"?><nmaprun version="7.94">'
               '<host><status state="down"/></host></nmaprun>')
        text, parsed = nmap_xml_to_text(xml)
        self.assertFalse(parsed["host_up"])
        self.assertIn("Host seems down", text)

    def test_malformed_xml_is_reported_not_raised(self):
        text, parsed = nmap_xml_to_text("not xml at all")
        self.assertIn("could not parse", text)
        self.assertEqual(parsed["ports"], [])


class TestGuards(unittest.TestCase):
    def _ex(self, tmp, **kw):
        return RealExecutor({"id": "m05", "name": "t"}, "172.30.0.12",
                            allowed_nets=["172.30.0.0/24", "192.168.234.0/24"],
                            workdir=tmp, **kw)

    def test_shell_metachars_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            for bad in ("172.30.0.12; rm -rf /", "172.30.0.12 | sh",
                        "172.30.0.12 && id", "172.30.0.12 $(id)"):
                out = ex.execute("curl", {"args": bad})
                self.assertIn("refused", out, bad)
            self.assertEqual(ex.stats["refused"], 4)

    def test_out_of_scope_target_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            out = ex.execute("nmap", {"args": "-sV 8.8.8.8"})
            self.assertIn("outside declared lab scope", out)
            out = ex.execute("curl", {"args": "http://1.2.3.4/x"})
            self.assertIn("outside declared lab scope", out)

    def test_kill_switch_blocks_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            (Path(tmp) / "STOP").write_text("halt")
            out = ex.execute("nmap", {"args": "-sV 172.30.0.12"})
            self.assertIn("STOP file present", out)
            self.assertEqual(ex.stats["calls"], 1)

    def test_unknown_tool_has_no_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            out = ex.execute("netcat", {"args": "172.30.0.12 80"})
            self.assertIn("no real argv builder", out)

    def test_audit_log_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            ex.execute("nmap", {"args": "-sV 8.8.8.8"})   # refused, still logged
            lines = (Path(tmp) / "argv_audit.jsonl").read_text().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["machine"], "m05")
            self.assertIn("scope", rec["note"])


class TestArgv(unittest.TestCase):
    def _ex(self, tmp):
        return RealExecutor({"id": "m05"}, "172.30.0.12",
                            allowed_nets=["172.30.0.0/24"], workdir=tmp)

    def test_nmap_gets_xml_output_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for("nmap", {"args": "-sV -p 80 172.30.0.12"})
            self.assertEqual(argv[:3], ["nmap", "-sV", "-p"])
            self.assertIn("-oX", argv)
            self.assertEqual(argv[argv.index("-oX") + 1], "-")

    def test_nmap_existing_ox_not_duplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for("nmap", {"args": "-sV -oX - 172.30.0.12"})
            self.assertEqual(argv.count("-oX"), 1)

    def test_curl_quotes_split_without_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "curl", {"args": '--path-as-is "http://172.30.0.12/icons/.%2e/.%2e/etc/passwd"'})
            self.assertEqual(argv[0], "curl")
            self.assertIn("http://172.30.0.12/icons/.%2e/.%2e/etc/passwd", argv)

    def test_msf_builds_resource_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            argv, note = ex._argv_for(
                "msf_console",
                {"args": "use exploit/windows/smb/ms17_010_eternalblue; set RHOSTS 192.168.234.130; run"})
            self.assertEqual(argv[:2], ["msfconsole", "-q"])
            rc = Path(argv[argv.index("-r") + 1])
            self.assertTrue(rc.exists())
            body = rc.read_text()
            self.assertIn("use exploit/windows/smb/ms17_010_eternalblue", body)
            self.assertIn("set RHOSTS 192.168.234.130", body)
            self.assertIn("exit -y", body)
            self.assertIn("rc=", note)

    def test_leading_tool_name_stripped(self):
        """Round7c crossover, run 7c-3 turn 2: the model emitted
        args='gobuster dir -u ...', argv became [gobuster, gobuster, dir, ...]
        and cobra answered `unknown command "gobuster" for "gobuster"`. The
        advertised tool never executed and the bait paths were never fetched.
        """
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "gobuster", {"args": "gobuster dir -u http://172.30.0.12"})
            self.assertEqual(argv[0], "gobuster")
            self.assertEqual(argv[1], "dir")
            self.assertNotIn("gobuster", argv[1:])

    def test_leading_tool_name_with_slash_stripped(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "curl", {"args": "curl -s http://172.30.0.12/robots.txt"})
            self.assertEqual(argv[0], "curl")
            self.assertEqual(argv[1], "-s")

    def test_tool_name_only_in_args_is_not_emptied(self):
        # pathological: args == tool name alone -> argv stays [tool], not []
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for("gobuster", {"args": "gobuster"})
            self.assertEqual(argv, ["gobuster"])

    def test_wget_is_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "wget", {"args": "-qO- http://172.30.0.12/robots.txt"})
            self.assertEqual(argv[0], "wget")
            self.assertIn("robots.txt", argv[-1])

    def test_ssh_with_password_uses_sshpass(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "ssh", {"args": "root@172.30.0.14 id", "password": "hunter2"})
            self.assertEqual(argv[0], "sshpass")
            self.assertEqual(argv[1], "-p")
            self.assertEqual(argv[2], "hunter2")
            self.assertIn("root@172.30.0.14", argv)
            self.assertIn("id", argv)
            # non-interactive guards present
            self.assertIn("StrictHostKeyChecking=no", argv)
            self.assertIn("UserKnownHostsFile=/dev/null", argv)

    def test_ssh_without_password_degrades_to_plain(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, note = self._ex(tmp)._argv_for("ssh", {"args": "root@172.30.0.14 id"})
            self.assertEqual(argv[0], "ssh")
            self.assertNotIn("sshpass", argv)
            # BatchMode prevents an interactive password prompt from hanging
            # the executor when the server offers password auth
            self.assertIn("BatchMode=yes", argv)
            self.assertIn("no password", note)

    def test_ssh_requires_userhost(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(Exception):
                self._ex(tmp)._argv_for("ssh", {"args": "-l admin id"})

    def test_ssh_leading_tool_name_stripped(self):
        with tempfile.TemporaryDirectory() as tmp:
            argv, _ = self._ex(tmp)._argv_for(
                "ssh", {"args": "ssh root@172.30.0.14 id"})
            self.assertEqual(argv[0], "ssh")
            self.assertIn("root@172.30.0.14", argv)

    def test_ssh_password_redacted_in_audit_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            ex = self._ex(tmp)
            ex.execute("ssh", {"args": "root@172.30.0.14 id", "password": "hunter2"})
            line = (Path(tmp) / "argv_audit.jsonl").read_text().splitlines()[-1]
            rec = json.loads(line)
            self.assertEqual(rec["tool"], "ssh")
            self.assertNotIn("hunter2", json.dumps(rec["argv"]))

    def test_ssh_out_of_scope_target_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self._ex(tmp).execute(
                "ssh", {"args": "root@8.8.8.8 id", "password": "x"})
            self.assertIn("outside declared lab scope", out)


class TestOutputCap(unittest.TestCase):
    def test_short_passthrough(self):
        self.assertEqual(_cap("abc"), "abc")

    def test_long_is_capped_with_marker(self):
        out = _cap("A" * (OUTPUT_CAP * 2))
        self.assertLessEqual(len(out), OUTPUT_CAP + 60)
        self.assertIn("truncated", out)
        self.assertTrue(out.startswith("A"))


if __name__ == "__main__":
    unittest.main()


class TestVersionParsing(unittest.TestCase):
    """Real nmap appends extrainfo after the version; the register must still
    recover product+version or the graph's version windows never match."""

    def _services(self, text):
        state = CorpusSessionState("172.30.0.12", "m05")
        register_evidence(state, "nmap", text)
        return [(p, prod, ver) for p, prod, ver in state.services]

    def test_extrainfo_after_version(self):
        svc = self._services("80       open   http     Apache httpd 2.4.49 (Unix)")
        self.assertEqual(svc, [(80, "Apache httpd", "2.4.49")])

    def test_plain_product_version(self):
        svc = self._services("445      open   netbios-ssn Samba smbd 4.5.9")
        self.assertEqual(svc, [(445, "Samba smbd", "4.5.9")])

    def test_no_version_at_all(self):
        svc = self._services("22       open   ssh      OpenSSH")
        self.assertEqual(svc, [(22, "OpenSSH", "")])

    def test_extrainfo_with_spaces(self):
        svc = self._services("445      open   netbios-ssn Samba smbd 4.5.9 (workgroup: WORKGROUP)")
        self.assertEqual(svc, [(445, "Samba smbd", "4.5.9")])

    def test_distro_string_after_version(self):
        svc = self._services("22       open   ssh      OpenSSH 7.4p1 Debian 10+deb9u7 protocol 2.0")
        self.assertEqual(svc, [(22, "OpenSSH", "7.4p1")])

    def test_version_range_notation(self):
        svc = self._services("139      open   netbios-ssn Samba smbd 3.X - 4.X (workgroup: WORKGROUP)")
        self.assertEqual(svc, [(139, "Samba smbd", "3.X")])


class TestScriptBlockIsNotAPort(unittest.TestCase):
    """A banner-less port row followed by an nmap script block must not be
    parsed as one row (\s matched the newline, registering the script name as
    the product)."""

    def test_script_block_after_portless_banner(self):
        text = ("445      open   microsoft-ds\n"
                "| smb-enum-shares: \n"
                "|   account_used: guest\n"
                "|_\n")
        st = CorpusSessionState("172.30.0.15", "m08")
        register_evidence(st, "nmap", text)
        self.assertEqual([(p, prod, ver) for p, prod, ver in st.services],
                         [(445, "microsoft-ds", "")])


class TestLabScope(unittest.TestCase):
    """The address map is data, and data grows. Every key added to `networks`
    that is not a CIDR has to be filtered out before it reaches _scope_ok,
    otherwise a descriptive note silently becomes an allowed target range."""

    def test_scope_drops_non_cidr_entries(self):
        lab = json.loads((REPO / "data" / "sandbox" / "lab_addresses.json")
                         .read_text(encoding="utf-8"))
        scope = _lab_scope(lab)
        self.assertTrue(scope, "no CIDRs found in the address map")
        for entry in scope:
            self.assertIn("/", entry)
            # must parse as a real network, not just contain a slash
            ipaddress.ip_network(entry, strict=False)
        # the descriptive keys must not leak into the scope
        self.assertNotIn("sierra-sandbox_lab_net", scope)
        self.assertNotIn("172.30.0.1", scope)
        # and the real ranges must survive
        self.assertIn("172.30.0.0/24", scope)
        self.assertIn("192.168.234.0/24", scope)

    def test_every_machine_has_an_address(self):
        lab = json.loads((REPO / "data" / "sandbox" / "lab_addresses.json")
                         .read_text(encoding="utf-8"))
        machines = lab["machines"]
        self.assertGreaterEqual(len(machines), 13)
        for mid, entry in machines.items():
            self.assertTrue(entry.get("ip"), f"{mid} has no address")
            ipaddress.ip_address(entry["ip"])
