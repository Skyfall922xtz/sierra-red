# Sierra Red — Advanced SLM-Based Autonomous Red Team Agent

An autonomous, on-prem AI pentesting agent that goes beyond scripted scans. Sierra Red uses a
two-phase Planner/Summarizer architecture grounded in a local vulnerability knowledge graph,
with structured JSON output validation and an adversarial safety layer.

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        ORCHESTRATOR                             │
│  (custom Python state machine — session persistence, logging)   │
│                                                                 │
│  ┌──────────┐    plan (JSON)    ┌──────────────┐               │
│  │ PLANNER  │ ────────────────► │  SAFETY      │               │
│  │   LLM    │                   │  VALIDATOR   │               │
│  │          │ ◄──────────────── │  (schema +   │               │
│  └──────────┘   context         │   whitelist) │               │
│       ▲                         └──────┬───────┘               │
│       │                                │ approved              │
│       │ context                         ▼                       │
│  ┌────┴───────┐              ┌──────────────────┐              │
│  │ SUMMARIZER │              │   TOOL EXECUTOR  │              │
│  │    LLM     │              │  (subprocess:    │              │
│  │            │              │   nmap, gobuster, │              │
│  └────────────┘              │   hydra, msf RPC)│              │
│       ▲                      └────────┬─────────┘              │
│       │ tool output                    │ result                 │
│       └────────────────────────────────┘                        │
│                                                                 │
│  ┌──────────────────────────────────────────────────┐          │
│  │          VULNERABILITY KNOWLEDGE GRAPH           │          │
│  │  (CVE + ATT&CK — scores/prioritizes targets)    │          │
│  └──────────────────────────────────────────────────┘          │
└─────────────────────────────────────────────────────────────────┘
```

## Module Breakdown

### 1. Planner (LLM)
- **Input:** Current session state (scan results, memory of past actions, KB query results)
- **Output:** Structured JSON plan: `{tool, params, rationale, expected_outcome}`
- **Model:** Teacher = Ternary-Bonsai-2-27B (inference-only); Student = `mlabonne/Qwen3-8B-abliterated`, LoRA on cloud
- **Prompt strategy:** Few-shot with JSON schema enforcement, chain-of-thought rationale

### 2. Summarizer (LLM)
- **Input:** Raw tool output (nmap XML, gobuster text, etc.) + prior context
- **Output:** Updated session memory (structured summary of findings, state changes)
- **Model:** Same fine-tuned Qwen 3.8, different system prompt
- **Purpose:** Prevents context bloat, enables long sessions

### 3. Safety Validator
- **JSON Schema validation:** Rejects malformed plans
- **Command whitelist:** Only allows known-safe tool invocations (no rm, no shell escapes)
- **Adversarial detection:** Flags suspicious tool output (unexpected banners, potential honeypots)
- **Second-LLM check (optional):** "Is this action safe to execute?" pre-flight

### 4. Tool Executor
- Nmap (port/OS scanning)
- Gobuster / FFUF (web content discovery)
- Hydra (credential brute-forcing)
- Metasploit RPC (exploitation)
- Optional: Masscan, Nuclei, Wappalyzer
- All tools run in Docker/Kali containers for isolation
- Returns structured output to Summarizer

### 5. Vulnerability Knowledge Graph
- Local graph database (SQLite + NetworkX for prototyping)
- Nodes: CVEs, services, exploits, ATT&CK techniques
- Edges: affects, exploited-by, preceded-by, detected-by
- Query: given discovered service + version, return ranked list of applicable exploits

### 6. Orchestrator (Custom State Machine)
- Session management (save/resume)
- Action loop: Plan → Validate → Execute → Summarize → Plan
- Logging: every action, result, and decision
- Metrics collection for ablation studies

## Data Pipeline (Phase 1 Deliverable)

### Sources
1. **CTF Benchmarks:** XBOW (104 tasks), PicoCTF/OverTheWire (HackSynth's 200 tasks)
2. **Write-ups:** HTB/VulnHub scraped as JSONL SFT dialogs
3. **CVE Feed:** MITRE CVE database → knowledge graph nodes
4. **ATT&CK:** MITRE STIX bundles → technique mappings
5. **Synthetic:** LLM-generated nmap outputs + expert actions (filtered)

### Format
Each training example:
```json
{
  "conversations": [
    {"role": "system", "content": "You are the Planner for an autonomous pentesting agent..."},
    {"role": "user", "content": "State: nmap found ports 22,80,443 on 10.0.0.5..."},
    {"role": "assistant", "content": "{\"tool\": \"gobuster\", \"params\": {...}, \"rationale\": \"...\"}"}
  ]
}
```

## Safety Design

- **Whitelist-first:** Tools must be explicitly allowed; no arbitrary shell
- **Schema enforcement:** Every plan must parse against JSON schema
- **Sandbox isolation:** All execution in ephemeral Docker containers
- **Adversarial checks:** Detect and flag honeypot/bait indicators
- **Audit log:** Every action logged with timestamp, rationale, and result

## Evaluation Plan

Ablation configs:
1. SLM-only (no planner loop)
2. Planner-only (no summarizer)
3. Full Planner + Summarizer + KB
4. Optional: RL-enhanced

Metrics: vulns found (CVSS), coverage %, efficiency (calls/exploit), decision quality, safety violations, adaptivity, latency.
