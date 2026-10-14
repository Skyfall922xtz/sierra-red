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
- [x] Training data preparation — `data/processed/planner_train.jsonl` + `summarizer_train.jsonl` (55 each; seed set, synthetic expansion is Phase 2)
- [x] Bonsai 2 27B researched — ternary 1.72 bpw compression of Qwen3.8-27B; inference-only (see `docs/phase1_findings.md`)

## Quick Start

```bash
# Install dependencies (TODO: requirements.txt pending)
pip install -r requirements.txt

# Scrape writeups (TODO)
python src/data/scrape_writeups.py

# Build knowledge graph (TODO)
python src/knowledge_graph/build_graph.py

# Train model (TODO)
python training/train.py --config training/configs/qlora_config.yaml
```

## Hardware

- **GPU:** RTX 4060 Laptop (8GB VRAM) — QLoRA with 4-bit quantization required
- **Base model:** Qwen 3.8 (Bonsai 2) — path TBD

## Safety

This tool is designed for authorized security testing only. All execution is
sandboxed in Docker containers with command whitelisting and schema validation.

## License

TBD
