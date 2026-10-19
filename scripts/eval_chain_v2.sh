#!/bin/bash
# v2 remote eval chain: serve the v2 Q4_K_M with the already-built CUDA llama-server, run harness.
set -e
source /root/miniconda3/etc/profile.d/conda.sh && conda activate base

LLAMA_DIR=/root/autodl-tmp/llama.cpp
GGUF=/root/autodl-tmp/outputs/sierra_red_merged_v2/model-Q4_K_M.gguf
SERVER="$LLAMA_DIR/build-cuda/bin/llama-server"

cd /root/autodl-tmp/sierra
pkill -f "llama-serv[e]r" 2>/dev/null || true
sleep 1
nohup "$SERVER" -m "$GGUF" --port 8091 --host 127.0.0.1 -c 4096 -ngl 99 -t 8 --reasoning-budget 0 \
  > /root/autodl-tmp/server_v2.log 2>&1 < /dev/null &

ok=""
for i in $(seq 1 90); do
  sleep 2
  if curl -s -m 2 http://127.0.0.1:8091/health 2>/dev/null | grep -q '"status":"ok"'; then ok=1; break; fi
done
if [ -z "$ok" ]; then
  echo "[v2eval] SERVER-FAILED"; tail -20 /root/autodl-tmp/server_v2.log; exit 1
fi
echo "[v2eval] server healthy"
curl -s -m 120 http://127.0.0.1:8091/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"sierra","messages":[{"role":"user","content":"Reply with exactly: OK"}],"max_tokens":16}' | head -c 200
echo
echo "[v2eval] running 65-row holdout eval"
python -m src.eval.harness --endpoint http://127.0.0.1:8091/v1 --model sierra-red-student-v2 \
  --save-outputs /root/autodl-tmp/eval_outputs_student_v2.json
echo "[v2eval] EVAL-DONE"
