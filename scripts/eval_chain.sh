#!/bin/bash
# Remote eval chain: build llama-server (CUDA if nvcc, else CPU), serve the
# student Q4_K_M GGUF, run the 65-row holdout eval harness. Logs to eval.log.
set -e
source /root/miniconda3/etc/profile.d/conda.sh && conda activate base

LLAMA_DIR=/root/autodl-tmp/llama.cpp
GGUF=/root/autodl-tmp/outputs/sierra_red_merged/model-Q4_K_M.gguf

if command -v nvcc >/dev/null 2>&1 || [ -x /usr/local/cuda/bin/nvcc ]; then
  export PATH=/usr/local/cuda/bin:$PATH
  if [ ! -x "$LLAMA_DIR/build-cuda/bin/llama-server" ]; then
    echo "[eval-chain] building llama-server WITH CUDA (one-time, ~10-20 min)"
    cd "$LLAMA_DIR"
    cmake -B build-cuda -DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=89 > cmake-cuda.log 2>&1
    cmake --build build-cuda --target llama-server -j 16 >> cmake-cuda.log 2>&1
  fi
  SERVER="$LLAMA_DIR/build-cuda/bin/llama-server"
  EXTRA="-ngl 99 -t 8"
else
  if [ ! -x "$LLAMA_DIR/build/bin/llama-server" ]; then
    echo "[eval-chain] building llama-server (CPU)"
    cd "$LLAMA_DIR"
    cmake -B build -DGGML_NATIVE=ON > cmake-cpu.log 2>&1
    cmake --build build --target llama-server -j 16 >> cmake-cpu.log 2>&1
  fi
  SERVER="$LLAMA_DIR/build/bin/llama-server"
  EXTRA="-t 16"
fi
echo "[eval-chain] server binary: $SERVER"

FLAGS="$EXTRA"
if "$SERVER" --help 2>&1 | grep -q -- "--reasoning-budget"; then
  FLAGS="$FLAGS --reasoning-budget 0"
  echo "[eval-chain] reasoning disabled (Qwen3 thinking off)"
fi

cd /root/autodl-tmp/sierra
pkill -f "llama-serv[e]r" 2>/dev/null || true
sleep 1
nohup "$SERVER" -m "$GGUF" --port 8091 --host 127.0.0.1 -c 4096 $FLAGS \
  > /root/autodl-tmp/server.log 2>&1 < /dev/null &

echo "[eval-chain] waiting for model load..."
ok=""
for i in $(seq 1 120); do
  sleep 2
  if curl -s -m 2 http://127.0.0.1:8091/health 2>/dev/null | grep -q '"status":"ok"'; then ok=1; break; fi
done
if [ -z "$ok" ]; then
  echo "[eval-chain] SERVER-FAILED"
  tail -25 /root/autodl-tmp/server.log
  exit 1
fi
echo "[eval-chain] server healthy"

echo "[eval-chain] sanity completion:"
curl -s -m 120 http://127.0.0.1:8091/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"sierra","messages":[{"role":"user","content":"Reply with exactly: OK"}],"max_tokens":16}' \
  | head -c 400
echo

echo "[eval-chain] running 65-row holdout eval"
cd /root/autodl-tmp/sierra
python -m src.eval.harness --endpoint http://127.0.0.1:8091/v1 --model sierra-red-student \
  --save-outputs /root/autodl-tmp/eval_outputs_student.json
echo "[eval-chain] EVAL-DONE"
