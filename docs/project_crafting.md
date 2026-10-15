# Project Crafting — 2026 Landscape & Recommended Shape

## What the current landscape says (researched Oct 2026)

### 1. "LLM pentesting agent" is now a crowded, commoditized headline
- **Deng et al. 2025** (arXiv 2602.17622, "What Makes a Good LLM Agent for Real-world Pentesting?") — systematic review of **28 LLM pentesting systems**; failure taxonomy: Type A capability gaps (42%), Type B complexity barriers (58%). PENTESTGPT V2 hits **85% XBOW / 12-13 machines** on GPT-5.
- **Shannon (Keygraph)** — 96.15% XBOW, hint-free, autonomous.
- **Sultan et al. (Backbone or Backbone-Architecture?)** — 2,700+ runs, 9 scaffolds × 10 backbones on XBOW. Key findings:
  - A deliberately lean agent on a good backend reaches **101/104** — matching "v2-class" bespoke systems.
  - **"More architecture can make an agent worse"** — the v2 planner scored 72 vs 90 with the same model.
  - Mid-size open backbones: **Qwen3.6-35B-thinking: 52/104**. Small open models trail far behind frontier on raw solve rate.

**Implication:** a planner/summarizer agent that solves CTFs is no longer a contribution. The original scope's "novel axes" (two-phase loop, JSON output, sandboxing) are all now table stakes in the field.

### 2. Neuro-symbolic grounding of agentic pentesting is the live frontier
- **ESORICS 2026 workshop: "Automating Attack Graph Construction for Agentic Pentesting — Towards Neuro-Symbolic Vulnerability Hunting"** — parses Nmap/Trivy/Semgrep into MulVAL/Datalog predicates; symbolic inference generates auditable attack paths that steer the LLM agent. Explicitly: "structured attack graphs could serve as guardrails for LLM pentesting agents, restricting exploitation to derived attack paths."
- **NeuroLog (2026)** — LLM as fact-extractor + Datalog + SMT; re-discovers CVEs, files new bugs upstream. "LLM perceives; Datalog proves."
- **QRS (2026)** — rule-synthesizing neuro-symbolic triad; 5 new CVEs on PyPI.
- **G-SPEC (2025, 5G agentic networks)** — decisive for our argument: ablation shows **knowledge-graph validation contributed 68% of safety gains, SHACL policy 24%, fine-tuning only 8%**. Even strong domain agents "require deterministic graph validation."

**Implication:** the scope's "Knowledge-Grounded Reasoning" axis is the one axis that is still genuinely novel — and the literature says it's where the value is, not in the model.

### 3. Distillation of structured reasoning into small security models is an established, winning pattern
- **SIRAJ (2025)** — distilled **8B red-teamer via structured-reasoning SFT+RL that surpasses the 671B DeepSeek-R1** on attack success rate. Direct precedent: small distilled security model > much larger general model on the narrow task.
- **KDA (2025)** — knowledge-distilled attacker (ensemble of SOTA attackers → one open model).
- **security-slm-unsloth-1.5b** — edge security SLM, offline, 4GB RAM.
- **redsec-7b-distill** — distilled LoRA adapter for authorized pentesting (0/24 refusals, 24/24 structured).
- **SIEM detection-query paper (2025)** — teacher (Claude) generates CoT-rationale dataset → QLoRA 8B student "outperformed several large proprietary LLMs on query accuracy."

**Implication:** fine-tuning as "capability injection" is weak (G-SPEC: 8% of safety gain). Distillation as "structured-reasoning transfer to a small offline model" is strong, citable, and matches SIRAJ.

## Recommended project shape (original attacker idea kept)

**Title:** *Knowledge-Grounded, Distilled, Air-Gapped Autonomous Red-Team Agent*

### Core research question (SOP-grade, falsifiable)
> "How much of the local-vs-frontier gap in autonomous pentesting is closed by (a) neuro-symbolic attack-graph grounding and (b) structured-reasoning distillation into a small SLM — and does the result make offline, auditable red-teaming viable where frontier APIs are prohibited?"

### What stays from the original scope
- Autonomous attacker core: observe-reason-act loop, tool execution (nmap/nuclei present; gobuster/hydra/msf to add), sandbox VMs, XBOW/PentestGPT-benchmark evaluation, session persistence, dashboard.
- Ablation + honest failure-mode analysis (the scope already demands it — the literature shows this is what reviewers actually reward).

### What changes
1. **Model strategy: teacher-student distillation, not raw SFT.**
   - **Teacher:** Ternary-Bonsai-2-27B (local, free inference, 98.2% FP16 intelligence, retains agentic tool-calling).
   - **Student:** Qwen3-8B (or Qwen2.5-7B) — LoRA/QLoRA on a **cloud GPU (AutoDL 4090/A100, hours, ~$10-30 total)**.
   - **Distillation data:** teacher-generated **structured reasoning trajectories** (SIRAJ-style: decomposed plan→evidence→action with JSON + rationale) on benchmark tasks, mixed with curated writeups (55 dialogs already on disk).
   - **Deployment:** student quantized to GGUF → runs fully offline on the 8GB laptop. The abliterated Qwen2.5-3B on ollama becomes the **edge baseline** (cheapest arm of the ablation), not the star.
   - SOP/CV claim: "distilled a 27B offline backbone into an 8B SLM via structured-reasoning distillation; the distilled student runs air-gapped and narrows the frontier gap by X% at Y% of the cost."

2. **Headline novelty: neuro-symbolic attack-graph grounding.**
   - Upgrade the existing CVE+ATT&CK KB into an **auditable attack-path layer**: scanner evidence → facts → Datalog/MulVAL-style rules → derived attack paths that *steer* the planner (candidate actions restricted/ranked to graph-derived paths).
   - This is exactly the gap the ESORICS'26 workshop paper identifies, and it ties directly to the adjacent honeypots project (neuro-symbolic security agents) — one coherent research identity for the SOP.

3. **Safety layer stays but becomes evidence, not ornament.**
   - Schema validation + command whitelist + scope guard + honeypot/bait detection.
   - Cite G-SPEC: grounding contributed 68% of safety gains, fine-tuning 8%. Our ablation reproduces this claim for red-team agents — that's the experiment.

4. **Evaluation: XBOW + PentestGPT's 13-machine benchmark, 5 arms:**
   | Arm | Backbone | Grounding | Purpose |
   |---|---|---|---|
   | A | frontier API (few runs) | none | frontier reference |
   | B | Bonsai-27B prompted | none | local reference |
   | C | distilled 8B | none | distillation gain |
   | D | distilled 8B + attack graph | yes | grounding gain |
   | E | abliterated 3B + attack graph | yes | edge/cheap arm |
   Metrics: solve rate, CVSS coverage, unsafe/hallucinated actions blocked, tokens/cost/time, offline capability.

### Why this is SOP/CV-strong
- **Falsifiable research question**, not "I built a bot."
- **Three citable deltas:** distillation (SIRAJ), attack-graph grounding (ESORICS'26), safety-grounding > fine-tuning (G-SPEC) — each a real gap we fill with measurements.
- **Real artifacts:** private repo with working agent, KB, dataset, distilled LoRA adapter + GGUF, benchmark harness, paper.
- **Coherent identity:** two projects (honeypots + this) = "neuro-symbolic security agents" thread.
- **Practical hook:** air-gapped/airworthy red-teaming — where frontier APIs are contractually off-limits.

### Effort estimate (10-week term)
- Wk 1-2: KB → attack-graph layer (MulVAL/Datalog-lite), distillation data generator (Bonsai as teacher)
- Wk 3-4: cloud QLoRA of student, GGUF export, offline eval harness
- Wk 5-7: agent integration (planner loop + graph steering + safety layer)
- Wk 8-9: ablation runs (5 arms), metrics, failure analysis
- Wk 10: report/slides/demo

## Open decisions
1. Student model: Qwen3-8B (stronger) vs Qwen2.5-7B (more ecosystem for distill)?
2. Attack-graph engine: MulVAL (Prolog, heavy) vs hand-rolled Datalog-in-Python (pyDatalog, light)?
3. Frontier baseline arm: keep (needs API budget, ~$10-50 for partial XBOW) or drop?
