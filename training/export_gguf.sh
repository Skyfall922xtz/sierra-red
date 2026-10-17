#!/usr/bin/env bash
# Merge the LoRA adapter into the bf16 base and export a Q4_K_M GGUF.
#
# Runs on the CLOUD GPU box after training/train.py (or on any machine with the
# merged weights + llama.cpp). Produces the artifact deployed offline on the 8GB laptop.
#
# Usage:  bash training/export_gguf.sh <adapter_dir> <merged_out_dir> [quant]
set -euo pipefail

ADAPTER_DIR="${1:?adapter dir required, e.g. ./outputs/sierra_red_student}"
MERGED_DIR="${2:?merged output dir required, e.g. ./outputs/sierra_red_merged}"
QUANT="${3:-Q4_K_M}"

echo "[export] merging LoRA adapter: $ADAPTER_DIR -> $MERGED_DIR"
# NOTE: the base model is loaded explicitly (NOT from the adapter dir): after
# trainer.save_model() the adapter dir contains only adapter weights + tokenizer,
# not the full base — loading AutoModelForCausalLM from it would crash.
python - "$ADAPTER_DIR" "$MERGED_DIR" <<'PY'
import sys
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

adapter_dir, merged_dir = sys.argv[1], sys.argv[2]
BASE = "mlabonne/Qwen3-8B-abliterated"   # keep in sync with lora_config.yaml
base = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype="bfloat16", device_map="cpu")
tok = AutoTokenizer.from_pretrained(adapter_dir)   # tokenizer was saved with the adapter
merged = PeftModel.from_pretrained(base, adapter_dir).merge_and_unload()
merged.save_pretrained(merged_dir)
tok.save_pretrained(merged_dir)
print(f"[export] merged model written to {merged_dir}")
PY

echo "[export] converting to GGUF ($QUANT)"
# Requires llama.cpp tools. Location resolution order:
#   1. LLAMA_CPP_DIR env var
#   2. sibling clone of llama.cpp (../llama.cpp relative to repo root)
# Clone it first if missing:  git clone https://github.com/ggml-org/llama.cpp
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LLAMA_CPP_DIR="${LLAMA_CPP_DIR:-$(dirname "$REPO_ROOT")/llama.cpp}"
if [[ ! -f "$LLAMA_CPP_DIR/convert_hf_to_gguf.py" ]]; then
  echo "ERROR: convert_hf_to_gguf.py not found at $LLAMA_CPP_DIR" >&2
  echo "Set LLAMA_CPP_DIR or: git clone https://github.com/ggml-org/llama.cpp $LLAMA_CPP_DIR" >&2
  exit 1
fi
python "$LLAMA_CPP_DIR/convert_hf_to_gguf.py" "$MERGED_DIR" \
  --outfile "$MERGED_DIR/model-f16.gguf" --outtype f16
if ! command -v llama-quantize >/dev/null 2>&1; then
  echo "ERROR: llama-quantize not on PATH. Build llama.cpp or install its release binaries." >&2
  exit 1
fi
llama-quantize "$MERGED_DIR/model-f16.gguf" "$MERGED_DIR/model-${QUANT}.gguf" "$QUANT"

echo "[export] done: $MERGED_DIR/model-${QUANT}.gguf"
echo "[export] deploy: copy to data/models/ on the laptop and run scripts/run_student.sh"
