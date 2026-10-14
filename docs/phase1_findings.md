# Phase 1 Findings

## Environment

| Component | Status |
|-----------|--------|
| GPU | NVIDIA GeForce RTX 4060 Laptop, 8.2 GB VRAM (~3.5 GB free after system) |
| Python | 3.14.7 (hermes-managed, clean — no ML deps installed) |
| Tools present | nmap, nuclei, curl, ollama |
| Tools missing | gobuster, hydra, msfconsole, masscan, ffuf (Phase 3 install target) |
| Git | Configured (user: skyfall37), repo: https://github.com/Skyfall922xtz/sierra-red |

## Model Discrepancy: "Qwen 3.8 from Bonsai 2" → Actually 27B ternary Bonsai

The user referenced a "Qwen 3.8 from Bonsai 2" as already downloaded. No 3.8B model
was found anywhere on disk. The actual Bonsai model present is:

- **Name:** Ternary-Bonsai-2-27B-PTQ1_0.gguf (Qwen3-family derivative, ternary PTQ)
- **Path:** `C:/School/Projects/Granular Neuro-Symbolic Reasoning/.../models/Ternary-Bonsai-2-27B-PTQ1_0.gguf`
- **Size:** ~5.9 GB weights + 629 MB vision proj
- **Source project:** "Granular Neuro-Symbolic Reasoning for Adaptive Honeypots"

### Implications for Phase 2 (Fine-Tuning)

| Option | Feasible on 8 GB? | Notes |
|--------|-------------------|-------|
| LoRA fine-tune 27B ternary GGUF | **No** | peft/transformers cannot fine-tune GGUF; ternary is inference-only |
| QLoRA 4-bit LoRA-finetune 27B | **No** | ~27B params in 4-bit = ~14 GB VRAM minimum; far exceeds 8 GB |
| bf16 LoRA-finetune 27B | **No** | ~27 GB VRAM, impossible |
| bf16 LoRA-finetune Qwen2.5-3B | **Yes** | ~6 GB weights + small adapters; batch 1, seq 512, grad checkpointing |
| bf16 LoRA-finetune Qwen2.5-7B | Borderline | ~7 GB weights — cuts it close; use QLoRA (4-bit) for safety margin |

### Recommendation

1. **Use the 27B Ternary-Bonsai as a strong inference/backbone**: run via llama-cpp
   (no VRAM training needed; ~7 GB fits in the 8 GB card). Repurpose as:
   - Knowledge distillation teacher (generate synthetic SFT data)
   - Judge for action quality / adversarial detection
   - Evaluation baseline vs. our fine-tuned small model

2. **For the actual fine-tuning target**, obtain a HuggingFace bf16 checkpoint of
   Qwen2.5-3B-Instruct (download via hfdick or HF CLI). This is what the training
   config is sized for. It is small enough to train and still benefits from domain
   fine-tuning on the curated dataset.

3. The `qlora_config.yaml` `base_model_path` has been updated to point at the
   found GGUF (as the inference backbone) with a clear note that a HF bf16
   checkpoint is needed for the training run itself.

## Data Pipeline Status

See `data/` directory for artifacts:
- `data/raw/` — scraped writeups (JSONL), CVE/ATT&CK raw feeds
- `data/processed/` — training dialogs (planner_train.jsonl, summarizer_train.jsonl)
- `data/knowledge_graph.db` — SQLite graph (CVSS-ranked CVEs + ATT&CK techniques)

## Open Questions (for user)

1. Proceed with Qwen2.5-3B-Instruct (HF, bf16) as the finetune target?
2. Keep the 27B Ternary-Bonsai as the inference backbone for data-gen + evaluation?
3. Install missing pentest tools (gobuster/hydra/etc.) for Phase 3, or containerize them?
