# Sierra Red

An autonomous, on-prem AI pentesting agent built on a fine-tuned Qwen SLM with a
Planner/Summarizer architecture, vulnerability knowledge graph grounding, and
multi-layer safety controls.

## Status

**Phase 1: Design & Data** — in progress

- [x] Architecture design doc
- [x] Repo structure defined
- [ ] Dataset pipeline (writeup scraper, CVE/ATT&CK ingestion)
- [ ] Knowledge graph prototype
- [ ] Training data preparation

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
