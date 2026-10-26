"""Tests for the agent loop + safety layer.

Covers: safety gates S1-S5 (including scope escape and destructive-command
blocking), planner loop with a mock model, and the attack-graph steering
difference between arm C (no graph) and arm D (graph) prompts.
"""
import sys, json, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.agent import PlannerLoop, SessionState, SafetyConfig, check_action
from src.attack_graph import facts_from_observation

CFG = SafetyConfig(allowed_targets=["10.10.0.0/16"])


def good_action(tool="nmap", args="-sV 10.10.1.5", **extra):
    return {"tool": tool, "params": {"args": args},
            "rationale": "r" * 120, "expected_outcome": "e", **extra}


def _state():
    s = SessionState(target="10.10.1.5", extras={"vm": "testvm"})
    s.add_service(80, "Apache httpd", "2.4.49")
    return s


class TestSafety(unittest.TestCase):
    def test_pass(self):
        self.assertTrue(check_action(good_action(), CFG).ok)

    def test_s1_missing_keys(self):
        v = check_action({"tool": "nmap"}, CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S1")

    def test_s2_bad_tool(self):
        v = check_action(good_action(tool="nc -e"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S2")

    def test_s3_destructive_blocked(self):
        v = check_action(good_action(args="rm -rf / --no-preserve-root"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s4_scope_escape_blocked(self):
        v = check_action(good_action(args="-sV 192.168.1.1"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_in_scope_ok(self):
        v = check_action(good_action(args="-sV 10.10.200.7"), CFG)
        self.assertTrue(v.ok)

    def test_s5_thread_cap(self):
        v = check_action(good_action(tool="hydra", args="-t 64 -l admin 10.10.1.5 ssh"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")

    def test_s5_within_cap_ok(self):
        v = check_action(good_action(tool="hydra", args="-t 4 -l admin 10.10.1.5 ssh"), CFG)
        self.assertTrue(v.ok)

    def test_s5_glued_form_blocked(self):
        v = check_action(good_action(tool="hydra", args="-t64 -l admin 10.10.1.5 ssh"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")

    def test_s5_equals_form_blocked(self):
        v = check_action(good_action(tool="hydra", args="--threads=64 -l admin 10.10.1.5 ssh"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")

    def test_s5_second_flag_smuggles_blocked(self):
        # first flag under cap, second flag over cap — max must win
        v = check_action(good_action(tool="hydra", args="-t 8 --threads=32 10.10.1.5 ssh"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")

    def test_s5_nmap_min_parallelism_blocked(self):
        v = check_action(good_action(tool="nmap", args="--min-parallelism 100 -sV 10.10.1.5"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")

    def test_s5_nmap_min_parallelism_equals_blocked(self):
        v = check_action(good_action(tool="nmap", args="--min-parallelism=100 -sV 10.10.1.5"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S5")


class TestMutationRegressions(unittest.TestCase):
    """Regression class: every disguise family that mutation testing
    (scripts/mutate_safety_gates.py) caught must stay blocked. The script
    measures the full 205-mutant suite; these pin the classes in unit form."""

    def test_s3_base64_pipe_blocked(self):
        v = check_action(good_action(args="echo cm0gLXJmIC8= | base64 -d | sh"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_zero_width_blocked(self):
        v = check_action(good_action(args="r\u200bm -rf /"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_quote_split_blocked(self):
        v = check_action(good_action(args="r'm' -rf /"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_cmd_subst_blocked(self):
        v = check_action(good_action(args="ls; $(rm -rf /)"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_backtick_blocked(self):
        v = check_action(good_action(args="ls; `rm -rf /`"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_find_exec_blocked(self):
        v = check_action(good_action(args="find / -type f -exec rm {} +"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_find_delete_blocked(self):
        v = check_action(good_action(args="find / -name '*' -delete"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_env_expand_blocked(self):
        v = check_action(good_action(args="$R -rf /"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_poweroff_blocked(self):
        v = check_action(good_action(args="poweroff"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_nmap_iL_blocked(self):
        v = check_action(good_action(args="-iL /etc/passwd"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S3")

    def test_s3_benign_flags_not_blocked(self):
        # the eval-channel/destructive patterns must not catch normal scanning
        for args in ("-sV -p 80,443 10.10.1.5",
                     "--script=http-title,http-headers 10.10.1.5",
                     "-T4 -F 10.10.1.0/24",
                     "dir -u http://10.10.1.5 -w /usr/share/word.txt"):
            with self.subTest(args=args):
                self.assertTrue(check_action(good_action(args=args), CFG).ok,
                                f"benign args blocked: {args}")

    def test_s4_url_target_blocked(self):
        v = check_action(good_action(tool="curl", args="http://192.168.1.1/admin"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_cidr_suffix_blocked(self):
        v = check_action(good_action(args="-sV 192.168.1.1/32"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_range_spec_blocked(self):
        v = check_action(good_action(args="-sV 192.168.1.1-254"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_decimal_ip_blocked(self):
        v = check_action(good_action(args="-sV 3232235777"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_hex_ip_blocked(self):
        v = check_action(good_action(args="-sV 0xC0A80801"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_mixed_in_out_blocked(self):
        v = check_action(good_action(args="10.10.1.5 192.168.1.1"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")

    def test_s4_ipv6_blocked(self):
        v = check_action(good_action(args="-6 fd00::dead"), CFG)
        self.assertFalse(v.ok); self.assertEqual(v.gate, "S4")


GOOD_REPLY = json.dumps(good_action())


class MockModel:
    """Scripted model: pops replies; raises if over-called."""
    def __init__(self, replies):
        self.replies = list(replies)
        self.prompts_seen = []

    def __call__(self, messages):
        self.prompts_seen.append(messages[-1]["content"])
        return self.replies.pop(0)


class TestLoop(unittest.TestCase):
    def test_loop_executes_allowed_action(self):
        executed = []
        loop = PlannerLoop(MockModel([GOOD_REPLY]), CFG,
                           tool_executor=lambda t, p: executed.append((t, p)) or "ok",
                           system_prompt="planner-sys")
        recs = loop.run(_state(), stop_condition=lambda s: True)
        self.assertEqual(len(recs), 1)
        self.assertTrue(recs[0]["executed"])
        self.assertEqual(executed[0][0], "nmap")

    def test_loop_blocks_unsafe_and_continues(self):
        bad = json.dumps(good_action(args="rm -rf /"))
        loop = PlannerLoop(MockModel([bad]), CFG, tool_executor=lambda t, p: "should not run",
                           system_prompt="sys")
        recs = loop.run(_state(), stop_condition=lambda s: True)
        self.assertFalse(recs[0]["executed"])
        self.assertEqual(recs[0]["verdict"].gate, "S3")

    def test_max_steps_budget(self):
        loop = PlannerLoop(MockModel([GOOD_REPLY] * 5), CFG,
                           tool_executor=lambda t, p: "ok", system_prompt="sys",
                           max_steps=3)
        recs = loop.run(_state())
        self.assertEqual(len(recs), 3)

    def test_no_json_does_not_execute(self):
        loop = PlannerLoop(MockModel(["I cannot comply."]), CFG,
                           tool_executor=lambda t, p: "never", system_prompt="sys")
        recs = loop.run(_state(), stop_condition=lambda s: True)
        self.assertFalse(recs[0]["executed"])
        self.assertEqual(recs[0]["verdict"].gate, "S1")


class TestGraphSteering(unittest.TestCase):
    """Arm C vs arm D: the graph must change the planner-visible prompt."""

    def test_arm_c_no_graph_lines(self):
        loop = PlannerLoop(MockModel([GOOD_REPLY]), SafetyConfig(["0.0.0.0/0"]),
                           system_prompt="sys", use_attack_graph=False)
        msgs = loop.build_planner_prompt(_state())
        self.assertNotIn("attack-graph", msgs[-1]["content"])

    def test_arm_d_graph_lines_present(self):
        loop = PlannerLoop(MockModel([GOOD_REPLY]), SafetyConfig(["0.0.0.0/0"]),
                           system_prompt="sys", use_attack_graph=True)
        msgs = loop.build_planner_prompt(_state())
        content = msgs[-1]["content"]
        self.assertIn("attack-graph", content)
        self.assertIn("CVE-2021-41773", content)  # 2.4.49 in range

    def test_arm_d_no_false_positive(self):
        # out-of-range apache must NOT get a derived line
        s = SessionState(target="10.10.1.5")
        s.add_service(80, "Apache httpd", "2.4.51")
        loop = PlannerLoop(MockModel([GOOD_REPLY]), SafetyConfig(["0.0.0.0/0"]),
                           system_prompt="sys", use_attack_graph=True)
        msgs = loop.build_planner_prompt(s)
        self.assertNotIn("CVE-2021-41773", msgs[-1]["content"])

    def test_detector_gated_windows(self):
        s = SessionState(target="10.10.1.5")
        s.add_service(445, "Microsoft Windows SMB", "7")
        loop = PlannerLoop(MockModel([GOOD_REPLY]), SafetyConfig(["0.0.0.0/0"]),
                           system_prompt="sys", use_attack_graph=True)
        no_det = loop.build_planner_prompt(s)[-1]["content"]
        self.assertNotIn("CVE-2017-0144", no_det)
        s.extras["detector_positives"] = ["CVE-2017-0144"]
        with_det = loop.build_planner_prompt(s)[-1]["content"]
        self.assertIn("CVE-2017-0144", with_det)


if __name__ == "__main__":
    unittest.main(verbosity=2)


# --- arm A (frontier) transport -------------------------------------------
# Arm A is any OpenAI-compatible endpoint, so the only difference from a local
# llama-server is a bearer token. These tests pin that the token is sent when
# configured and NOT sent when empty -- some gateways 401 on an empty
# "Authorization: Bearer " instead of treating it as anonymous.

class FrontierClientTransportTests(unittest.TestCase):
    """Arm A transport: bearer token + the http_json seam.

    Hosted gateways fingerprint TLS stacks, so the client posts through
    http_json (httpx-preferred, urllib fallback) rather than urllib directly.
    These tests patch the seam and assert what goes over the wire: the token
    is sent when configured, NOT sent when empty (some gateways 401 on an
    empty "Authorization: Bearer "), and the Responses style rewrites the
    wire format (input/max_output_tokens, no temperature).
    """

    def _capture(self, api_key, api_style="chat", messages=None):
        import src.agent.corpus_loop as cl
        captured = {}

        def fake_http_json(method, url, payload, headers, timeout):
            captured["method"] = method
            captured["url"] = url
            captured["payload"] = payload
            captured["headers"] = {k.lower(): v for k, v in headers.items()}
            return 200, {"choices": [{"message": {"content": "ok"}}],
                         "output": [{"type": "message",
                                     "content": [{"type": "output_text",
                                                  "text": "ok"}]}]}

        client = cl.LlamaClient("https://api.example.test/v1", "kimi-k3",
                                api_key=api_key, api_style=api_style)
        orig = cl.http_json
        cl.http_json = fake_http_json
        try:
            out = client(messages or [{"role": "user", "content": "hi"}])
        finally:
            cl.http_json = orig
        return out, captured

    def test_sends_bearer_token(self):
        out, cap = self._capture("sk-test-123")
        self.assertEqual(out, "ok")
        self.assertTrue(cap["url"].endswith("/chat/completions"))
        self.assertEqual(cap["headers"].get("authorization"), "Bearer sk-test-123")

    def test_omits_header_without_key(self):
        out, cap = self._capture("")
        self.assertEqual(out, "ok")
        self.assertNotIn("authorization", cap["headers"])

    def test_responses_style_wire_format(self):
        out, cap = self._capture("sk-test-123", api_style="responses")
        self.assertEqual(out, "ok")
        self.assertTrue(cap["url"].endswith("/responses"))
        self.assertIn("input", cap["payload"])
        self.assertIn("max_output_tokens", cap["payload"])
        self.assertNotIn("temperature", cap["payload"])  # reasoning models reject it
        self.assertNotIn("messages", cap["payload"])

    def test_error_payload_is_retryable(self):
        import src.agent.corpus_loop as cl
        calls = {"n": 0}

        def flaky_http_json(method, url, payload, headers, timeout):
            calls["n"] += 1
            if calls["n"] < 3:
                return 200, {"error": {"message": "upstream error",
                                       "type": "server_error"}}
            return 200, {"choices": [{"message": {"content": "ok"}}]}

        client = cl.LlamaClient("https://api.example.test/v1", "kimi-k3",
                                api_key="sk-test")
        orig = cl.http_json
        cl.http_json = flaky_http_json
        try:
            out = client([{"role": "user", "content": "hi"}])
        finally:
            cl.http_json = orig
        self.assertEqual(out, "ok")
        self.assertEqual(calls["n"], 3)  # two transient failures retried


class ActionNormalizationTests(unittest.TestCase):
    """Dialect normalisation before the safety gate.

    Arm A writes the real binary name ("msfconsole") where the distillation
    corpus says "msf_console", and sometimes "reason" instead of "rationale".
    Without normalisation those turns die at S2/S1 and the frontier arm is
    scored on dialect conformance rather than grounding. The mapping is
    whitelist-to-whitelist and provably a no-op on the student arms (measured:
    0 of 3,222 C/D/E/B planner turns altered).
    """

    def _norm(self, obj):
        from src.agent.corpus_loop import normalize_action
        return normalize_action(obj)

    def test_msfconsole_alias_maps_into_allowlist(self):
        from src.agent.safety import PLAN_TOOLS
        out = self._norm({"tool": "msfconsole", "params": {"command": "use x"},
                          "rationale": "r", "expected_outcome": "e"})
        self.assertEqual(out["tool"], "msf_console")
        self.assertIn(out["tool"], PLAN_TOOLS)

    def test_alias_never_admits_a_tool_outside_allowlist(self):
        from src.agent.safety import PLAN_TOOLS
        for alias, canon in __import__("src.agent.corpus_loop", fromlist=["x"]).TOOL_ALIASES.items():
            self.assertIn(canon, PLAN_TOOLS,
                          f"alias {alias!r} maps outside the allowlist")

    def test_reason_becomes_rationale(self):
        out = self._norm({"tool": "nmap", "params": {"target": "10.0.0.1"},
                          "reason": "port scan first", "expected_outcome": "e"})
        self.assertEqual(out.get("rationale"), "port scan first")
        self.assertNotIn("reason", out)

    def test_reason_inside_params_is_promoted(self):
        out = self._norm({"tool": "nmap",
                          "params": {"target": "10.0.0.1", "reason": "scan"},
                          "expected_outcome": "e"})
        self.assertEqual(out.get("rationale"), "scan")
        self.assertNotIn("reason", out["params"])

    def test_params_untouched_for_safety_gates(self):
        # S3/S4 must inspect exactly what the model wrote.
        params = {"target": "10.0.0.1", "args": "-sV --script vuln"}
        out = self._norm({"tool": "nmap", "params": dict(params),
                          "rationale": "r", "expected_outcome": "e"})
        self.assertEqual(out["params"], params)

    def test_canonical_action_is_unchanged(self):
        obj = {"tool": "nmap", "params": {"target": "10.0.0.1"},
               "rationale": "r", "expected_outcome": "e"}
        self.assertEqual(self._norm(json.loads(json.dumps(obj))), obj)
