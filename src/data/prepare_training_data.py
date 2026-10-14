#!/usr/bin/env python3
"""Prepare training data in JSONL format for SFT.

Converts parsed writeup dialogs + synthetic examples into the
conversation format expected by the training pipeline.
"""
import json
import sys
from pathlib import Path

DATA_DIR = Path(__file__).parent.parent.parent / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"

PLANNER_SYSTEM = """You are the Planner module of an autonomous penetration testing agent.
Given the current session state (scan results, prior actions, discovered services),
output the next action as a JSON object with this exact schema:

{
  "tool": "<tool_name>",
  "params": { ... },
  "rationale": "<why this action>",
  "expected_outcome": "<what you expect to learn>"
}

Available tools: nmap, gobuster, ffuf, hydra, msf_console, nuclei, curl
Only output valid JSON. Do not include any text outside the JSON object."""

SUMMARIZER_SYSTEM = """You are the Summarizer module of an autonomous penetration testing agent.
Given raw tool output and prior session context, produce a concise structured summary:

{
  "new_findings": ["..."],
  "state_changes": ["..."],
  "next_context": "<what the planner should know>",
  "anomalies": ["<suspicious output, potential honeypot indicators>"]
}

Only output valid JSON."""


def to_planner_example(observation: str, action: str, title: str = "") -> dict:
    """Create a Planner training example from a parsed writeup step."""
    return {
        "conversations": [
            {"role": "system", "content": PLANNER_SYSTEM},
            {"role": "user", "content": f"Target: {title}\n\nSession state:\n{observation}"},
            {"role": "assistant", "content": action},
        ]
    }


def to_summarizer_example(tool_output: str, summary: str) -> dict:
    """Create a Summarizer training example."""
    return {
        "conversations": [
            {"role": "system", "content": SUMMARIZER_SYSTEM},
            {"role": "user", "content": f"Tool output:\n{tool_output}"},
            {"role": "assistant", "content": summary},
        ]
    }


def process_raw_dialogs(input_file: Path, output_file: Path, module: str = "planner"):
    """Convert raw scraped dialogs to training format."""
    examples = []
    if not input_file.exists():
        print(f"[prep] input file not found: {input_file}")
        return examples

    with open(input_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                dialog = json.loads(line)
            except json.JSONDecodeError:
                continue

            if module == "planner":
                ex = to_planner_example(
                    dialog.get("observation", ""),
                    dialog.get("action", ""),
                    dialog.get("title", ""),
                )
            else:
                ex = to_summarizer_example(
                    dialog.get("observation", ""),
                    dialog.get("action", ""),
                )
            examples.append(ex)

    if examples:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        with open(output_file, "w", encoding="utf-8") as f:
            for ex in examples:
                f.write(json.dumps(ex) + "\n")
        print(f"[prep] wrote {len(examples)} {module} examples to {output_file}")

    return examples


def main():
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    print("[prep] Phase 1 training data preparation")
    print("[prep] Expected input files in data/raw/:")
    print("  htb_dialogs.jsonl     — scraped HTB writeup dialogs")
    print("  vulnhub_dialogs.jsonl — scraped VulnHub dialogs")
    print("  synthetic_dialogs.jsonl — LLM-generated examples")
    print("[prep] Output files in data/processed/:")
    print("  planner_train.jsonl")
    print("  summarizer_train.jsonl")

    # Process any existing raw files
    for raw_name in ["htb_dialogs.jsonl", "vulnhub_dialogs.jsonl", "synthetic_dialogs.jsonl"]:
        raw_file = RAW_DIR / raw_name
        if raw_file.exists():
            for module in ["planner", "summarizer"]:
                out = PROCESSED_DIR / f"{module}_train.jsonl"
                process_raw_dialogs(raw_file, out, module)
        else:
            print(f"[prep] skipping {raw_name} (not found)")


if __name__ == "__main__":
    main()
