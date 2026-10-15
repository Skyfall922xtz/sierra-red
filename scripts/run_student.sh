#!/usr/bin/env bash
# Sierra Red — local student model server (pre-distillation baseline / post-distillation deploy).
#
# Loads the abliterated Qwen3-8B Q4_K_M student base via llama-server
# (PrismML fork — a llama.cpp superset; standard GGUFs load fine).
#
# Usage:  bash scripts/run_student.sh [port]
# Stop:   Ctrl-C, or kill the PID shown.
#
# NOTE: only one of {bonsai, student} can occupy the 8GB card at a time.

set -euo pipefail

PORT="${1:-8090}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODEL="$REPO_ROOT/data/models/Qwen3-8B-abliterated-Q4_K_M.gguf"

# PrismML llama.cpp fork (ships with the honeypots project; superset of llama.cpp)
LLAMA_SERVER="/c/School/Projects/Granular Neuro-Symbolic Reasoning for Adaptive Honeypots/bin/llama-server.exe"

if [[ ! -f "$MODEL" ]]; then
  echo "model not found: $MODEL" >&2
  exit 1
fi
if [[ ! -f "$LLAMA_SERVER" ]]; then
  echo "llama-server not found at: $LLAMA_SERVER" >&2
  exit 1
fi

echo "[sierra] student model: $MODEL"
echo "[sierra] serving on http://localhost:$PORT  (chat: /v1/chat/completions)"
exec "$LLAMA_SERVER" \
  -m "$MODEL" \
  --port "$PORT" \
  -ngl 99 \
  -fa on \
  -c 8192 \
  -np 1 \
  --jinja \
  --name sierra-student
