#!/usr/bin/env bash
# v4.1 export: LoRA merge -> f16 GGUF. Quantisation is a separate step so this
# script's success/failure is unambiguous.
set -euo pipefail

export PATH=/root/miniconda3/bin:$PATH
export HF_HOME=/root/autodl-tmp/hf-cache
export HF_HUB_OFFLINE=1
export TRANSFORMERS_OFFLINE=1

REPO=/root/autodl-tmp/sierra-red
ADAPTER="$REPO/outputs/sierra_red_student_v4_1"
MERGED="$REPO/outputs/sierra_red_merged_v4_1"

cd "$REPO"
mkdir -p "$MERGED"

python - "$ADAPTER" "$MERGED" <<'PY'
import sys
from peft import PeftModel
from transformers import AutoModelForCausalLM, AutoTokenizer

adapter_dir, merged_dir = sys.argv[1], sys.argv[2]
base = AutoModelForCausalLM.from_pretrained(
    "mlabonne/Qwen3-8B-abliterated", torch_dtype="bfloat16", device_map="cpu"
)
tok = AutoTokenizer.from_pretrained(adapter_dir)
merged = PeftModel.from_pretrained(base, adapter_dir).merge_and_unload()
merged.save_pretrained(merged_dir)
tok.save_pretrained(merged_dir)
print("MERGED_OK")
PY

cd /root/llama.cpp
python convert_hf_to_gguf.py "$MERGED" \
    --outfile "$MERGED/model-f16.gguf" \
    --outtype f16

echo "CONVERT_OK"
ls -l "$MERGED/model-f16.gguf" | awk '{print "f16 GGUF bytes:", $5}'
