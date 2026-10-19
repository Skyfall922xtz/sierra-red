#!/bin/bash
# v2 export chain: reuse the built llama.cpp tooling; merge v2 adapter -> f16 -> Q4_K_M.
set -e
source /root/miniconda3/etc/profile.d/conda.sh && conda activate base

export HF_HOME=/root/autodl-tmp/hf
export HF_ENDPOINT=https://hf-mirror.com
export HF_HUB_OFFLINE=1
export LLAMA_CPP_DIR=/root/autodl-tmp/llama.cpp

if [ ! -x "$LLAMA_CPP_DIR/build/bin/llama-quantize" ]; then
  echo "[v2export] building llama-quantize (missing)"
  cd "$LLAMA_CPP_DIR"
  cmake -B build -DGGML_NATIVE=ON > /root/autodl-tmp/cmake.log 2>&1 || cmake -B build
  cmake --build build --target llama-quantize -j 16 >> /root/autodl-tmp/cmake.log 2>&1
fi
export PATH="$LLAMA_CPP_DIR/build/bin:$PATH"

cd /root/autodl-tmp/sierra
bash training/export_gguf.sh \
  /root/autodl-tmp/outputs/sierra_red_student_v2 \
  /root/autodl-tmp/outputs/sierra_red_merged_v2 \
  Q4_K_M

echo "[v2export] ALL-DONE"
