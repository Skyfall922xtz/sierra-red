#!/usr/bin/env bash
# Sierra Red — local student model server.
#
# Serves the abliterated Qwen3-8B Q4_K_M BASE student (pre-distillation) via
# llama-server. The model lives ONCE, in ollama's blob store — this script
# resolves that blob instead of keeping a duplicate copy (storage is tight).
#
# Prefer `ollama run sierra-student` for everyday use; this is the llama.cpp
# route, used later for the exported distilled student.
#
# Usage:  bash scripts/run_student.sh [port]
# Env:    SIERRA_MODEL=/path/to/model.gguf   (override)
#
# NOTE: only one of {bonsai teacher, student} fits the 8GB card at a time.

set -euo pipefail

PORT="${1:-8090}"

# Content-addressed ollama blob for mlabonne/Qwen3-8B-abliterated Q4_K_M
# (sha256 verified against the HF repo at download time).
STUDENT_SHA="361557e69ad101ee22b1baf427283b7ddcf81bc7532b8cee8ac2c6b4d1b81ead"
OLLAMA_BLOB="$HOME/.ollama/models/blobs/sha256-${STUDENT_SHA}"

# PrismML llama.cpp fork (ships with the honeypots project; superset of llama.cpp)
LLAMA_SERVER="/c/School/Projects/Granular Neuro-Symbolic Reasoning for Adaptive Honeypots/bin/llama-server.exe"

# Resolve model: env override > ollama blob
if [[ -n "${SIERRA_MODEL:-}" ]]; then
  MODEL="$SIERRA_MODEL"
elif [[ -f "$OLLAMA_BLOB" ]]; then
  MODEL="$OLLAMA_BLOB"
else
  echo "model not found. Set SIERRA_MODEL, or ensure the ollama blob exists:" >&2
  echo "  $OLLAMA_BLOB" >&2
  exit 1
fi
if [[ ! -f "$LLAMA_SERVER" ]]; then
  echo "llama-server not found at: $LLAMA_SERVER" >&2
  exit 1
fi

# Native Windows tools need Windows-style paths (MSYS /c/... is not translated).
MODEL_WIN="$(cygpath -m "$MODEL")"

echo "[sierra] student model: $MODEL_WIN"
echo "[sierra] serving on http://localhost:$PORT  (chat: /v1/chat/completions)"
exec "$LLAMA_SERVER" \
  -m "$MODEL_WIN" \
  --port "$PORT" \
  -ngl 99 \
  --flash-attn on \
  -c 8192 \
  -ctk q8_0 -ctv q8_0 \
  --jinja \
  --name sierra-student
