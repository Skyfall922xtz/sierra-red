#!/bin/bash
# One-shot remote chain: clone llama.cpp -> build llama-quantize -> run GGUF export.
# Launched by the host via SSH; logs to /root/autodl-tmp/export.log
set -e
source /root/miniconda3/etc/profile.d/conda.sh && conda activate base

export HF_HOME=/root/autodl-tmp/hf
export HF_ENDPOINT=https://hf-mirror.com
export HF_HUB_OFFLINE=1
export LLAMA_CPP_DIR=/root/autodl-tmp/llama.cpp

echo "[chain] step 1/4: llama.cpp clone"
if [ ! -f "$LLAMA_CPP_DIR/convert_hf_to_gguf.py" ]; then
  git clone --depth 1 https://github.com/ggml-org/llama.cpp "$LLAMA_CPP_DIR" \
    || (source /etc/network_turbo 2>/dev/null; \
        git clone --depth 1 https://github.com/ggml-org/llama.cpp "$LLAMA_CPP_DIR")
fi

echo "[chain] step 2/4: python gguf package"
pip install -q gguf 2>&1 | tail -1 || true

echo "[chain] step 3/4: build llama-quantize"
cd "$LLAMA_CPP_DIR"
if [ ! -x build/bin/llama-quantize ]; then
  cmake -B build -DGGML_NATIVE=ON > /root/autodl-tmp/cmake.log 2>&1 || cmake -B build
  cmake --build build --target llama-quantize -j 16
fi
export PATH="$LLAMA_CPP_DIR/build/bin:$PATH"
llama-quantize --version || true

echo "[chain] step 4/4: merge + convert + quantize"
cd /root/autodl-tmp/sierra
bash training/export_gguf.sh \
  /root/autodl-tmp/outputs/sierra_red_student \
  /root/autodl-tmp/outputs/sierra_red_merged \
  Q4_K_M

echo "[chain] ALL-DONE"
