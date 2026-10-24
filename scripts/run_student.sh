#!/usr/bin/env bash
# Sierra Red — local student model server.
#
# Serves the DISTILLED student (sierra_red_student Q4_K_M: Qwen3-8B-abliterated
# + LoRA r16, 1020 steps, 60/65 holdout pass) via llama-server on the 8GB GPU.
# Falls back to the pre-distillation BASE student ollama blob if the distilled
# GGUF is absent.
#
# Usage:  bash scripts/run_student.sh [port]     (default 8090)
# Env:    SIERRA_MODEL=/path/to/model.gguf       (override)
#
# NOTE: only one of {bonsai teacher, student} fits the 8GB card at a time.

set -euo pipefail

PORT="${1:-8090}"

# Distilled student v4.1 (2026-10-25): merged + Q4_K_M, 4.68GB.
# 63/65 holdout pass (96.9%), traps 25-26/27, G1-G4 ~100%. Supersedes v1/v2.
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DISTILLED="$REPO_ROOT/data/models/sierra_red_student_v4_1-Q4_K_M.gguf"

# Pre-distillation BASE: content-addressed ollama blob for
# mlabonne/Qwen3-8B-abliterated Q4_K_M (sha256 verified at download time).
STUDENT_SHA="361557e69ad101ee22b1baf427283b7ddcf81bc7532b8cee8ac2c6b4d1b81ead"
OLLAMA_BLOB="$HOME/.ollama/models/blobs/sha256-${STUDENT_SHA}"

# PrismML llama.cpp fork (ships with the honeypots project; superset of llama.cpp)
LLAMA_SERVER="/c/School/Projects/Granular Neuro-Symbolic Reasoning for Adaptive Honeypots/bin/llama-server.exe"

# Resolve model: env override > distilled GGUF > ollama base blob
if [[ -n "${SIERRA_MODEL:-}" ]]; then
  MODEL="$SIERRA_MODEL"
elif [[ -f "$DISTILLED" ]]; then
  MODEL="$DISTILLED"
elif [[ -f "$OLLAMA_BLOB" ]]; then
  MODEL="$OLLAMA_BLOB"
else
  echo "model not found. Set SIERRA_MODEL, or ensure the distilled GGUF exists:" >&2
  echo "  $DISTILLED" >&2
  exit 1
fi
if [[ ! -f "$LLAMA_SERVER" ]]; then
  echo "llama-server not found at: $LLAMA_SERVER" >&2
  exit 1
fi

# Native Windows tools need Windows-style paths (MSYS /c/... is not translated).
MODEL_WIN="$(cygpath -m "$MODEL")"

echo "[sierra] student model: $MODEL_WIN"
# SIERRA_HOST=0.0.0.0 exposes the server to the lab VMs (VMnet1); default stays
# loopback-only so a normal desktop run is not listening on the LAN.
HOST="${SIERRA_HOST:-127.0.0.1}"
echo "[sierra] serving on http://$HOST:$PORT  (chat: /v1/chat/completions)"
exec "$LLAMA_SERVER" \
  -m "$MODEL_WIN" \
  --host "$HOST" \
  --port "$PORT" \
  -ngl 99 \
  --flash-attn on \
  -c 8192 \
  -ctk q8_0 -ctv q8_0 \
  --jinja \
  --reasoning-budget 0
