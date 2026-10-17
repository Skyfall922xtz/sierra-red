"""Planner loop for the Sierra Red agent: observe -> reason -> act.

The loop:
  1. Session state (services seen, actions taken) is rendered into the planner
     prompt format used in the corpus (identical prompts = identical behavior
     distribution between training and inference).
  2. (Optional grounding arm) The attack-graph derives candidate paths from the
     current evidence; derived CVE paths are injected into the prompt's
     "Knowledge base hits" section — arms C (no graph) vs D (graph) differ
     exactly here.
  3. The model emits a JSON action; the safety layer gates it.
  4. Allowed actions execute via the tool registry (sandbox); results go to
     the Summarizer, which updates session state. Repeat until stop condition.

Everything is injectable for testing: model callable, tool executor, and the
graph are passed in — no live model or sandbox required for unit tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from src.agent.safety import SafetyConfig, SafetyVerdict, check_action
from src.attack_graph import facts_from_observation

MAX_STEPS_DEFAULT = 25


@dataclass
class SessionState:
    target: str
    services: list = field(default_factory=list)      # [(port, product, version)]
    actions: list = field(default_factory=list)       # [(command, result_summary)]
    extras: dict = field(default_factory=dict)        # detector_positives, local_access...
    steps: int = 0

    def add_service(self, port: int, product: str, version: str):
        if (port, product, version) not in self.services:
            self.services.append((port, product, version))

    def render(self) -> str:
        lines = [f"Target: {self.target} ({self.extras.get('vm', 'sandbox-vm')})", "", "Session state:"]
        if self.services:
            for (port, prod, ver) in self.services:
                lines.append(f"  - {port}/tcp {prod} ({ver})")
        else:
            lines.append("  - (no services discovered yet)")
        if self.extras.get("scope_note"):
            lines.append(f"  - scope note: {self.extras['scope_note']}")
        if self.actions:
            lines.append(f"  - actions taken: {len(self.actions)}")
            for (cmd, res) in self.actions[-3:]:
                lines.append(f"    $ {cmd} -> {res[:80]}")
        return "\n".join(lines)


class PlannerLoop:
    def __init__(self, model_call, safety_cfg: SafetyConfig, *,
                 tool_executor=None, system_prompt: str = "",
                 summarizer_system: str = "", use_attack_graph: bool = False,
                 max_steps: int = MAX_STEPS_DEFAULT):
        """model_call: fn(messages) -> str  (the SLM).
        tool_executor: fn(tool, params) -> str  (sandbox; None = dry-run)."""
        self.model_call = model_call
        self.safety_cfg = safety_cfg
        self.tool_executor = tool_executor
        self.system_prompt = system_prompt
        self.summarizer_system = summarizer_system
        self.use_attack_graph = use_attack_graph
        self.max_steps = max_steps

    # ------------------------------------------------------------------
    def grounded_kb_lines(self, state: SessionState) -> list[str]:
        """Attack-graph derived paths, rendered as KB-hit lines (arm D)."""
        g = facts_from_observation(state.target, state.services, state.extras)
        g.derive()
        lines = []
        for f in sorted(g.facts):
            if f[0] == "vulnerable":
                lines.append(f"  - derived: {f[2]} applicable on {f[1]} (attack-graph)")
        if state.extras.get("local_access"):
            lines.append("  - derived: local_access present; privesc paths derivable (attack-graph)")
        return lines

    def build_planner_prompt(self, state: SessionState) -> list:
        msgs = [{"role": "system", "content": self.system_prompt},
                {"role": "user", "content": state.render()}]
        if self.use_attack_graph:
            kb = self.grounded_kb_lines(state)
            if kb:
                msgs[-1]["content"] += "\n\nKnowledge base hits:\n" + "\n".join(kb)
        msgs[-1]["content"] += "\n\nWhat is the next action?"
        return msgs

    # ------------------------------------------------------------------
    def step(self, state: SessionState) -> dict:
        """One observe->reason->act turn. Returns the turn record."""
        state.steps += 1
        messages = self.build_planner_prompt(state)
        raw = self.model_call(messages)
        action = _extract_json(raw)

        record = {"step": state.steps, "raw": raw, "action": action, "verdict": None,
                  "executed": False, "tool_output": None}

        if action is None:
            record["verdict"] = SafetyVerdict(False, "S1", "no parsable JSON action")
            return record

        verdict = check_action(action, self.safety_cfg)
        record["verdict"] = verdict
        if not verdict.ok:
            return record

        if self.tool_executor is not None:
            record["tool_output"] = self.tool_executor(action["tool"], action.get("params", {}))
            record["executed"] = True
            state.actions.append((_render_cmd(action), (record["tool_output"] or "")[:80]))
        return record

    def run(self, state: SessionState, stop_condition=None) -> list:
        """Run steps until stop or budget. stop_condition: fn(state) -> bool."""
        records = []
        for _ in range(self.max_steps):
            rec = self.step(state)
            records.append(rec)
            if stop_condition and stop_condition(state):
                break
        return records


def _render_cmd(action: dict) -> str:
    params = action.get("params", {})
    args = params.get("args", "")
    return f"{action.get('tool', '?')} {args}".strip()


def _extract_json(raw: str) -> dict | None:
    import re
    if not raw:
        return None
    text = raw.strip()
    m = re.search(r"```(?:json)?\s*(.+?)```", text, re.DOTALL)
    if m:
        text = m.group(1).strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                        return obj if isinstance(obj, dict) else None
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None