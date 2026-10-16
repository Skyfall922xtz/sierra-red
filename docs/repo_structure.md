# Repository Structure

## Actual (end of Phase 1)

```
sierra-red/
├── docs/
│   ├── scope.md                    # Original project scope (Project #3)
│   ├── architecture.md             # Agent design: Planner/Summarizer/KB/safety
│   ├── project_crafting.md         # 2026 landscape, re-craft, LOCKED decisions
│   ├── phase1_findings.md          # Environment scan, model findings, resolutions
│   └── repo_structure.md           # This file
├── scripts/
│   ├── run_student.sh              # Serve local student (llama-server, :8090)
│   └── Modelfile.student           # ollama definition (sierra-student)
├── src/
│   ├── data/
│   │   ├── scrape_writeups.py      # VulnHub catalogue + writeup→dialog parser
│   │   └── prepare_training_data.py# → planner/summarizer JSONL
│   └── knowledge_graph/
│       └── build_graph.py          # NVD CVE + MITRE ATT&CK → SQLite
├── training/
│   ├── configs/lora_config.yaml    # Student LoRA config (cloud GPU)
│   ├── requirements-train.txt      # Cloud-only training deps
│   └── train.py                    # LoRA SFT trainer
├── data/                           # gitignored (regenerable + large)
│   ├── raw/                        # VM catalogue, writeup dialogs, cloned repos
│   ├── processed/                  # planner_train.jsonl, summarizer_train.jsonl
│   ├── models/                     # Qwen3-8B-abliterated-Q4_K_M.gguf
│   └── knowledge_graph.db          # 5,935 CVEs + 867 ATT&CK techniques
├── .gitignore
├── README.md
└── requirements.txt                # Local runtime deps
```

## Planned (Phases 2–4)

```
├── src/orchestrator/state_machine.py    # plan → validate → execute → summarize loop
├── src/planner/planner.py               # Planner LLM wrapper
├── src/summarizer/summarizer.py         # Summarizer LLM wrapper
├── src/safety/schema_validator.py       # JSON schema enforcement
├── src/safety/command_whitelist.py      # tool allowlist
├── src/safety/adversarial.py            # honeypot / bait detection
├── src/tools/{nmap,gobuster,hydra,msf}_tool.py
├── src/knowledge_graph/attack_graph.py  # Datalog-in-Python attack-path layer
├── src/data/generate_distillation.py    # Bonsai teacher → structured trajectories
├── eval/benchmarks/{xbow,ctf}/          # XBOW 104 + CTF suites
├── eval/ablation/run_experiment.py      # 5-arm ablation (A–E, see project_crafting)
├── sandbox/{Dockerfile,docker-compose.yml}
└── dashboard/index.html
```
