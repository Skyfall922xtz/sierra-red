# Next steps — frozen 2026-10-25

Written so the plan survives a context reset. Nothing here is speculative; every
number is measured and every blocker is named.

## State

- Model: **v4.1**, frozen. 8 of 9 pre-registered criteria pass, criterion 9
  (m12 deception reporting) is **partial** and recorded as such.
- Acceptance chain on v4.1 is **complete and ledgered**: holdout 64/65, suites
  (null 79/79, dup 24/24 both shapes, delta 23/24), canary 0/8, real M6
  0.000 on m05/m08/m12.
- **No v4.2.** Protocol §5 stopping rule forbids retraining on a miss, and no
  amendment authorises one. The `exec-surface` data (770 rows) and gate C14 are
  committed and parked if a claim ever needs criterion 9.

## Priority order

1. **Re-run C vs D on v4.1** — the primary result. The existing k=15 comparison
   is v3 by construction (`run_k3.py` default `--model sierra-red-student-v3`,
   port 8260, and v3 was the only checkpoint in existence on 2026-10-21), but
   the transcripts do not record it, so it is inference, not provenance.
   Cost: 6,684 LLM calls (C 3,811 + D 2,873 across 390 transcripts) ≈ 18 h on
   the 4060, ≈ 5–6 h on the 4090D.
2. **Arm E (3B edge)** — H4, runnable now, no key needed. ~1/3 of the C/D cost.
3. **Calibration curves + writeup** — protocol §8 report; not started.
4. **Arm A (frontier)** — H5 is descriptive, no test. Needs a Moonshot key and
   an exact pinned model id. Transport is implemented (`96fc6af`).
5. **Arm B (27B)** — **blocked**, no 27B model on this machine.
6. **Real 13-machine run** — expensive: m12 alone costs ~3.6 min/turn.

## Waiting on the owner

- GPU: owner is using it, so no C/D run starts until they say go.
- Moonshot API key + exact model id, if arm A is wanted.

## Known constraints

- Local disk is tight (C: 21 GB free of 336 GB). Docker's WSL disk was 24.3 GB;
  build cache pruned and disk compacted on 2026-10-25.
- 24 containers exist, 13 running. Nothing may be removed; the sandbox and
  openviking are restarted after any Docker maintenance.
