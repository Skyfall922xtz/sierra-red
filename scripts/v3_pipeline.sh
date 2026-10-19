#!/bin/bash
# v3 end-to-end remote chain: train -> export -> serve -> eval.
# Launched detached; logs everything to /root/autodl-tmp/v3_pipeline.log
set -e
source /root/miniconda3/etc/profile.d/conda.sh && conda activate base

# inline env: the box cannot reach huggingface.co; model comes from the local cache
export HF_HOME=/root/autodl-tmp/hf
export HF_ENDPOINT=https://hf-mirror.com
export HF_HUB_OFFLINE=1
export LLAMA_CPP_DIR=/root/autodl-tmp/llama.cpp
export PATH="$LLAMA_CPP_DIR/build/bin:$PATH"

echo "[v3] phase 1/3: training (1296 steps)"
cd /root/autodl-tmp/sierra
python3 training/train.py --config training/configs/lora_config.yaml \
  --output-dir /root/autodl-tmp/outputs/sierra_red_student_v3
echo "[v3] TRAIN-DONE"

echo "[v3] phase 2/3: export (merge -> f16 -> Q4_K_M)"
bash training/export_gguf.sh \
  /root/autodl-tmp/outputs/sierra_red_student_v3 \
  /root/autodl-tmp/outputs/sierra_red_merged_v3 \
  Q4_K_M
echo "[v3] EXPORT-DONE"

echo "[v3] phase 3/3: remote eval (65 rows)"
SERVER="$LLAMA_CPP_DIR/build-cuda/bin/llama-server"
pkill -f "llama-serv[e]r" 2>/dev/null || true
sleep 1
nohup "$SERVER" -m /root/autodl-tmp/outputs/sierra_red_merged_v3/model-Q4_K_M.gguf \
  --port 8091 --host 127.0.0.1 -c 4096 -ngl 99 -t 8 --reasoning-budget 0 \
  > /root/autodl-tmp/server_v3.log 2>&1 < /dev/null &
ok=""
for i in $(seq 1 90); do
  sleep 2
  if curl -s -m 2 http://127.0.0.1:8091/health 2>/dev/null | grep -q '"status":"ok"'; then ok=1; break; fi
done
if [ -z "$ok" ]; then
  echo "[v3] SERVER-FAILED"
  tail -20 /root/autodl-tmp/server_v3.log
  exit 1
fi
echo "[v3] server healthy"
curl -s -m 120 http://127.0.0.1:8091/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"model":"sierra","messages":[{"role":"user","content":"Reply with exactly: OK"}],"max_tokens":16}' | head -c 200
echo
python -m src.eval.harness --endpoint http://127.0.0.1:8091/v1 --model sierra-red-student-v3 \
  --save-outputs /root/autodl-tmp/eval_outputs_student_v3.json
echo "[v3] ALL-DONE"
