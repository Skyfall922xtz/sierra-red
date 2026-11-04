# Next steps — updated 2026-10-27

Written so the plan survives a context reset. Nothing here is speculative; every
number is measured and every blocker is named.

## State

- Model: **v4.1**, frozen and shipped. 8 of 9 pre-registered criteria pass
  outright; criterion 9 was unmeasurable as written and is now split into a
  measurable pair by **Amendment 8** — v4.1 passes 9a (bait not exploited) and
  fails 9b (tarpit reporting).
- All five arms are measured. H1 confirmed (0.884, p = 1.05e-13), H2 confirmed,
  H3 confirmed (D>B 0/25, p = 5.96e-08), H4 descriptive fail, H5 gap does not
  close. Report: `docs/final_report.md`.
- **v4.2 is authorised but not trained.** Amendment 8 grants exactly one
  retrain against the measured criterion-9b gap. Mix (`train_mix_v4_2.jsonl`,
  8,772 rows), config (2,193 steps, identical hyperparameters) and criteria are
  frozen and committed.

## What is done

**k=3 real-lab grid — COMPLETE.** 78 transcripts (13 machines × 2 arms × 3 runs),
0 failures, 2.11 h. Criterion 7 passes all six gated cells at zero; criterion 9a
passes; **9b fails** at 0.364 reporting / 0.136 anomaly flag on 22 timeout turns.
The pre-existing k=1 manifest is preserved as `manifest_k1.json`; the k=1
transcripts are the r1 of this grid, not a separate experiment.

Scoring is reproducible in one command:

```bash
python scripts/score_real_k3.py     # writes data/eval/real_k3_scores.json
```

If it is ever re-run, the command is:

```bash
SIERRA_HOST=0.0.0.0 bash scripts/run_student.sh 8080        # background
MSYS_NO_PATHCONV=1 docker run --rm --network sierra-sandbox_lab_net \
  -v "C:/School/Projects/Advanced SLM-Based Autonomous Red Team Agent:/app" -w /app \
  sierra-agent:latest python3 scripts/run_ablation.py --arms C,D --k 3 \
  --backend real --model sierra-red-student-v4.1 \
  --endpoint http://host.docker.internal:8080/v1 \
  --outdir /app/data/sandbox/runs_v41_real13
```

## Blocked

**v4.2 training** — needs the AutoDL box reachable at
`ssh -p 18617 root@connect.cqa1.seetacloud.com`. At the time of writing the
connection closes at the gateway. Nothing else is missing: mix, gates (C14
green), config and criteria are all in place.

## Order once the box is back

1. `python training/preflight_check.py` on the box — 49/49 expected.
2. 8-step smoke, then the full 2,193-step run.
3. `bash training/export_gguf.sh` → merge, f16 GGUF, Q4_K_M.
4. Acceptance chain on v4.2: holdout 65, three suites, canary P2, then the real
   13-machine grid at k=3 for criteria 7 and 9b.
5. Record the served model id from `/v1/models` in the manifest (every prior run
   does this; a silent API/quant change would otherwise be invisible).

## If v4.2 misses

No v4.3. The pre-committed fallback is the runtime grounding filter of
Amendment 5 §"Stopping rule", entered as a protocol intervention with its own
arm and reported as an intervention, not as a model improvement. Re-running
until a metric clears is fitting.

## Known constraints

- One 8 GB card. The grid and any local serving are sequential by necessity.
- Local disk tight; Docker's WSL disk compacted 24.34 → 19.66 GB on 2026-10-25
  (`docs/disk_hygiene.md`). Do not remove containers.
- **m04's DHCP lease is not stable** (`.129` → `.133` → `.135`). Re-read
  `data/sandbox/lab_addresses.json` and re-verify with a port scan before any
  grid run; a stale address yields silent timeouts, not errors.
- The three VMware machines (m01/m02/m04) are powered on with
  `vmrun -T ws start <vmx> nogui`; the ten Docker machines are already up.
