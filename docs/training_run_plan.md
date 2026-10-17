# Training Run Plan — Cloud LoRA Distillation (Qwen3-8B-abliterated)

_Status: pre-flight. Not yet launched. Owner: user rents the box, agent runs pre-flight._
_Config: `training/configs/lora_config.yaml` (synced 2026-10-17, commit `7b592bc`)._
_Data: `data/processed/train_mix.jsonl` = 3,255 rows (distill_corpus 3,000 + pilot_corpus 255 train, 30 holdout), uniform 3-message schema, validated._

## Why cloud, not laptop

bf16 8B ≈ 16 GB weights + LoRA adapters + activations. The 8GB RTX 4060 Laptop
cannot host the *training*; it serves the exported Q4_K_M GGUF afterward (inference only).

## Step 0 — Rent

- **Recommendation: RTX 4090-24G** (AutoDL). ~2h wall for this run, few dollars.
- A100-40G works too (<1h) and would allow batch size 4 (halves wall time).
- Disk needed: ≥ 40 GB (16 GB bf16 base + checkpoint + merged model + GGUF).

## Step 1 — Upload

```
data/processed/train_mix.jsonl     # ~4-5 MB (gitignored → scp it)
training/train.py
training/configs/lora_config.yaml
requirements.txt
```

## Step 2 — Box setup

```bash
pip install -r requirements.txt
# verify base model present (or pre-download):
python -c "from transformers import AutoTokenizer; AutoTokenizer.from_pretrained('mlabonne/Qwen3-8B-abliterated')"
huggingface-cli download mlabonne/Qwen3-8B-abliterated   # ~16 GB, do this first
```

## Step 3 — 20-step sanity check (MANDATORY before the full run)

```bash
# temporarily override max_steps
python training/train.py --config training/configs/lora_config.yaml   # with max_steps temporarily set to 20 in the YAML (train.py reads only the config)
```

Pass criteria: loss decreases over 20 steps, no OOM, tokenization preview sane
(inspect one decoded batch), logging writes cleanly. This is the insurance
against burning a paid GPU-hour on a silent config/tokenization bug.

## Step 4 — Full run

```bash
python training/train.py --config training/configs/lora_config.yaml
```

- `max_steps: 1020` = 3,255 rows at (bs 2 × grad-accum 4 = 8 effective) ≈ 407 steps/epoch × 2.5 epochs.
- Epochs decision: 2.5 recommended for 3,255 rows (more epochs risks memorizing
  the sampler templates in the 3,000-row arm). If loss is still falling at
  step 1020, resume with +400 steps — cheap.
- Expected: train loss from ~2.x → <1.0; watch for plateau (template memorization
  shows as very low loss very early with zero eval movement).

## Step 5 — Export & deploy (single-copy rule)

```bash
bash training/export_gguf.sh          # merge adapter → GGUF Q4_K_M
# ollama: register new blob, DELETE the old 5.0 GB blob (sha256-361557e6…).
# Storage rule: exactly one student GGUF on disk at any time.
```

## Step 6 — Supervised live eval (user present)

- Holdout: ~30 pilot rows NOT in train_mix (carve out before training — see
  Open item below). Score: JSON schema validity, tool-allowlist compliance,
  KB-grounded CVE citations, honest-negative behavior on adversarial traps.
- Serve via `scripts/run_student.sh` (llama.cpp :8090) or `ollama run sierra-student`.

## Open items (decide before/after launch)

1. **Holdout carve-out**: build `pilot_holdout.jsonl` (~30 rows) and exclude from
   train_mix BEFORE the run. If the run happens without it, eval becomes vibes-only.
2. GPU choice (4090 vs A100).
3. Epochs (2.5 vs 3.5).

## Post-training work (Wk 5-7 of the roadmap)

Agent integration with the fine-tuned student in the loop:
planner loop + attack-graph steering + safety layer (see `docs/project_crafting.md`).
