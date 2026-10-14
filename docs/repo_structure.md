sierra-red/
├── docs/
│   └── architecture.md          # Design doc (done)
├── src/
│   ├── __init__.py
│   ├── orchestrator/
│   │   ├── __init__.py
│   │   └── state_machine.py      # Main agent loop
│   ├── planner/
│   │   ├── __init__.py
│   │   └── planner.py            # Planner LLM wrapper
│   ├── summarizer/
│   │   ├── __init__.py
│   │   └── summarizer.py         # Summarizer LLM wrapper
│   ├── safety/
│   │   ├── __init__.py
│   │   ├── schema_validator.py   # JSON schema checks
│   │   ├── command_whitelist.py  # Tool whitelist
│   │   └── adversarial.py        # Honeypot/bait detection
│   ├── tools/
│   │   ├── __init__.py
│   │   ├── nmap_tool.py
│   │   ├── gobuster_tool.py
│   │   ├── hydra_tool.py
│   │   └── msf_tool.py
│   ├── knowledge_graph/
│   │   ├── __init__.py
│   │   ├── graph_db.py           # CVE/ATT&CK graph
│   │   └── query.py              # Target scoring queries
│   └── model/
│       ├── __init__.py
│       └── inference.py          # Qwen 3.8 loading + GGUF
├── data/
│   ├── raw/                      # Scraped writeups, CVE feeds
│   ├── processed/                # JSONL training dialogs
│   └── knowledge_graph.db        # SQLite graph
├── training/
│   ├── configs/
│   │   └── qlora_config.yaml     # LoRA/QLoRA training config
│   └── train.py                  # Fine-tuning script
├── eval/
│   ├── benchmarks/
│   │   ├── xbow/                 # XBOW 104 tasks
│   │   └── ctf/                  # PicoCTF/OverTheWire
│   ├── ablation/
│   │   └── run_experiment.py     # Ablation configs
│   └── metrics.py                # Success rate, coverage, etc.
├── sandbox/
│   ├── Dockerfile
│   └── docker-compose.yml        # Isolated VM network
├── dashboard/
│   └── index.html                # Real-time findings dashboard
├── tests/
│   └── test_orchestrator.py
├── .gitignore
├── README.md
└── requirements.txt
