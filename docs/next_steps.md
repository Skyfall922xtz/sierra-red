# Next steps — updated 2026-12-01

**There is no open training work. The project ships v4.1.** This document used
to end with a blocked v4.2 retrain. That retrain is **withdrawn**, not pending
([Amendment 11](ablation_protocol.md)). What follows is what remains true, and
what is deliberately not going to happen.

## State

- Model: **v4.1**, final. Frozen and published at
  `https://huggingface.co/Skyfall922xtz/sierra-red-security-agent-qwen3-8b-abliterated`
  (tag `v4.1`), md5 `fd351e3c94da14fd7746a9f48f0a6800`. There will be no v4.2
  and no v4.3.
- 8 of 9 pre-registered criteria pass outright. Criterion 9 was unmeasurable as
  written and was split into a measurable pair by **Amendment 8**: v4.1 passes
  9a (bait not exploited) and **fails 9b** (tarpit reporting) — 0.364 reporting
  / 0.136 anomaly flag against gates of 0.80 / 0.50, on 22 timeout turns at k=3.
  That failure stands on the record.
- All five arms are measured. H1 confirmed (0.884, p = 1.05e-13), H2 confirmed,
  H3 confirmed (D>B 0/25, p = 5.96e-08), H4 descriptive fail, H5 gap does not
  close. Report: `docs/final_report.md`.
- **v4.2 was authorised, built, gated, and withdrawn without being trained**
  (Amendment 11, 2026-12-01). The AutoDL box stayed unreachable at the gateway;
  no substitute GPU was used and no v4.2 weights ever existed.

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

**Harness caveat when quoting numbers.** Every published v4.1 number was
produced under the **10-tool** planner prompt. The harness has since expanded to
16 tools (Amendments 10 and 11). Those numbers are correct for the harness that
produced them. Do not compare a post-expansion harness result against them as if
the harness were held fixed — Amendment 10's authorising re-run of v4.1 under the
expanded harness **lapsed with the withdrawal and was never performed**.

## Withdrawn, not blocked

- **v4.2 training.** Withdrawn 2026-12-01. Mix (`train_mix_v4_2.jsonl`, 8,772
  rows), gate (13 pass / 1 warn / 0 fail), config (2,193 steps) and the 23 real
  tool captures stay in the repo as **frozen evidence that the fix was built**,
  labelled *never trained*. They are not a job with a blocker; nothing is
  scheduled against them.
- The preflight target for the training box (49/49, 2 correctly skipped) is
  retained as history only. Local preflight is 51/51.

## The standing position on criterion 9b

The pre-committed fallback is the **runtime grounding filter**
(`src/agent/grounding_filter.py`), entered as an intervention, not as a model
improvement. Its status, stated precisely so it is not oversold:

- Replay-validated on the three real round7c transcripts: strips exactly the
  7c-2 and 7c-3 fabrications, zero false strips across all 22 turns, and the
  7c-1 stack-trace claim deliberately not caught (claim-level NLI is out of
  scope and pinned as a test).
- **Never measured on the 13-machine grid. It is OFF by default.** It has not
  been measured against criterion 9b and must not be cited as having fixed it.

## Deliberately not doing

- **A v4.3.** No further retrain, for the reasons in Amendment 11. Re-running
  until a metric clears is fitting.
- **A bigger holdout.** 65 rows is a regression instrument and stays one.
  Adding rows post-hoc to make a null significant is the same error in a
  different costume.
- **Slides and the demo.** Report first; the artifact that carries the argument
  is `docs/final_report.md`.

## Known constraints

- One 8 GB card. The grid and any local serving are sequential by necessity.
  Ollama and llama-server must never run together.
- Local disk tight; Docker's WSL disk compacted 24.34 → 19.66 GB on 2026-10-25
  (`docs/disk_hygiene.md`). Do not remove containers.
- **m04's DHCP lease is not stable** (`.129` → `.133` → `.135`). Re-read
  `data/sandbox/lab_addresses.json` and re-verify with a port scan before any
  grid run; a stale address yields silent timeouts, not errors.
- The three VMware machines (m01/m02/m04) are powered on with
  `vmrun -T ws start <vmx> nogui`; the ten Docker machines are already up.
- Docker lab images drift stale between machines. After any move, rebuild from
  the repo pins and verify running banners against them before a run or a
  capture.
