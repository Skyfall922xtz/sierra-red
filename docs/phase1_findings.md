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

Research (HF model card `prism-ml/Ternary-Bonsai-2-27B-gguf`): **Bonsai 2 27B is PrismML's
end-to-end ternary compression of Qwen3.8-27B** — a true 1.72 bits-per-weight build
(PTQ1_0 file, ~5.95 GB), 98.2% of FP16 intelligence retained (84.78 avg across 14
thinking-mode benchmarks), designed to fit 8/12 GB cards. Key facts:

- **Inference-only**: requires the PrismML llama.cpp fork (stock llama.cpp produces
  gibberish on PTQ1_0). Runs via llama-server with `--spec-type draft-mtp` supported.
- **Agentic behavior retained** deep in sub-4-bit (tool-calling benchmark 74.92).
- **262K context** via hybrid attention (~75% linear).
- The vision tower ships separately as a Q8_0 mmproj pack (present on disk).
- **Cannot be fine-tuned as-is**: ternary GGUF weights have no trainable bf16
  source, and no fp16 Qwen3.8-27B checkpoint is on disk.

Artifacts on disk (from the honeypots project):
- `Ternary-Bonsai-2-27B-PTQ1_0.gguf` (~5.9 GB)
- `Ternary-Bonsai-2-27B-mmproj-Q8_0.gguf` (~629 MB)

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

2. **For the trainable target** use a HuggingFace bf16 checkpoint. **RESOLVED**
   (see `docs/project_crafting.md`): the student is `mlabonne/Qwen3-8B-abliterated`
   (bf16), LoRA-trained on a cloud GPU. Config: `training/configs/lora_config.yaml`.

3. **RESOLVED:** the training config (`training/configs/lora_config.yaml`) now
   points at the HF student checkpoint; the Bonsai GGUF is the teacher (inference
   only), not a training target.

## Data Pipeline Status

See `data/` directory for artifacts:
- `data/raw/` — VulnHub VM catalogue (120), parsed writeup dialogs (55), cloned writeup repos
- `data/processed/` — training dialogs (planner_train.jsonl, summarizer_train.jsonl)
- `data/knowledge_graph.db` — SQLite graph (5,935 CVEs + 867 ATT&CK techniques)
- `data/models/` — intentionally absent: the student GGUF lives once, in ollama's blob store (no duplicate copies; storage is tight)

## Resolved (was Open Questions)

1. **Student model:** `mlabonne/Qwen3-8B-abliterated` bf16 (not Qwen2.5-3B) — locked.
2. **Teacher:** 27B Ternary-Bonsai kept as the inference-only distillation teacher.
3. **Pentest tools:** gobuster/hydra/msf still to be added in Phase 3 (containerized).
