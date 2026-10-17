# Sierra Red

An autonomous, on-prem AI pentesting agent built on a fine-tuned Qwen SLM with a
Planner/Summarizer architecture, vulnerability knowledge graph grounding, and
multi-layer safety controls.

## Status

**Phase 1: Design & Data** — core deliverables complete

- [x] Architecture design doc
- [x] Repo structure defined
- [x] Dataset pipeline — writeup scraper (VulnHub live scrape, 120 VMs), HTB/GitHub writeup parser (69 writeups → 55 real obs→action dialogs)
- [x] Knowledge graph built — `data/knowledge_graph.db`: 867 ATT&CK techniques, 5,935 NVD CVEs, 4,571 product mappings, CVSS-ranked query path verified
- [x] Training data preparation — two-corpus structure: `data/processed/distill_corpus.jsonl` (3,000 sampler rows, GLM-labeled) + `data/processed/pilot_corpus.jsonl` (285 hand-reasoned seed rows, NVD-verified); KB extended with 8 NVD-verified classic CVEs (EternalBlue, SambaCry, Ghostcat, vsftpd backdoor, Apache traversal/privesc, nginx resolver) after teacher-fact self-audit caught 5/8 wrong-from-memory entries
- [x] Bonsai 2 27B researched — ternary 1.72 bpw compression of Qwen3.8-27B; inference-only (see `docs/phase1_findings.md`)
- [x] Project re-crafted for 2026 landscape + SOP (see `docs/project_crafting.md`) — distillation + attack-graph grounding, no capability fine-tuning race
- [x] Student model staged locally — `Qwen3-8B-abliterated` Q4_K_M downloaded, sha256-verified, loads and generates on the 8 GB card

## Quick Start

```bash
pip install -r requirements.txt

# Build knowledge graph (creates data/knowledge_graph.db)
python src/knowledge_graph/build_graph.py

# Scrape VulnHub VM catalogue
python src/data/scrape_writeups.py

# Prepare training dialogs
python src/data/prepare_training_data.py

# Train the student (runs on a CLOUD GPU — see docs/project_crafting.md)
python training/train.py --config training/configs/lora_config.yaml

# Serve the local student model (two equivalent routes)
bash scripts/run_student.sh        # llama.cpp server, port 8090
ollama run sierra-student          # ollama (registered from scripts/Modelfile.student)
```

## Models

| Role | Model | Runtime | Status |
|---|---|---|---|
| Teacher | GLM 5.3 Flash | cloud API | distillation teacher — authored the full SFT corpus `data/processed/distill_corpus.jsonl` (3,000 validated examples: 1,800 planner incl. multi-step chains, 1,200 summarizer incl. 270 adversarial honeypot cases); every example passed the schema + tool-allowlist validator |
| Seed rows | Hermes (hand-reasoned) | local | `data/processed/pilot_corpus.jsonl` — 285 hand-authored rows covering ~130 distinct reasoning situations (scope refusals, version-window discipline, contradiction resolution, tool-failure handling, stop conditions, multi-target triage, honeypot calibration); every cited CVE NVD-verified and present in the KB |
| Student | Qwen3-8B-abliterated Q4_K_M (bartowski imatrix) | llama.cpp / ollama | **local, single copy** — ollama blob `sha256-361557e6…81ead` (5.0 GB; no project duplicate), 27.2 tok/s on the 8 GB card |
| Student (train) | `mlabonne/Qwen3-8B-abliterated` bf16 | HF → cloud LoRA | to train on AutoDL |
| Edge arm | qwen2.5-3b-instruct-abliterated | ollama | local, ablation only |

Note: the student is a **thinking** model — it emits a reasoning trace before answering (handle or suppress with `/no_think` in the agent loop).

## Hardware

- **Local GPU:** RTX 4060 Laptop (8 GB VRAM) — runs the 8B Q4_K_M student locally; the 27B local reference model can run in its place for offline batch corpus generation, one at a time
- **Training:** cloud GPU (AutoDL A100/4090) — bf16 LoRA of the 8B student, no quantization needed

## Safety

This tool is designed for authorized security testing only. All execution is
sandboxed in Docker containers with command whitelisting and schema validation.

## License

TBD
