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

## Priority order — updated 2026-10-25 20:15 (items 1–3 are DONE)

1. ~~**Re-run C vs D on v4.1**~~ — **done**, `report_v4_1.md`. H1 confirmed on
   the shipped checkpoint: win ratio 0.884 (0.797–0.943), exact p = 1.05e-13
   (v3 was 0.727, p = 8e-05). 390 transcripts, 0 failures, 5.73 h.
2. ~~**Arm E (3B edge)**~~ — **done**, and H4 **fails**: E>D 0/10, the 3B keeps
   ~29% of the grounding gain. Reported descriptively (X was never fixed).
3. ~~**Calibration + §8 report**~~ — **done**. v3's hedging was decorative
   (41% of 79 confabulations, 0% of 24 dup re-reports); v4.1 is not estimable
   (2 error rows).
4. **Arm B (27B)** — **running now** (`1c637f8`). The blocker is gone: the
   Bonsai-27B lives in the *other* project
   (`Granular Neuro-Symbolic Reasoning…/data/raw/models/Ternary-Bonsai-2-27B-PTQ1_0.gguf`,
   ternary PTQ1_0, 5.95 GB) with a tiered launcher at
   `scripts/slm/start_bonsai.sh`. Owner specified **tier B** (`-ngl 99 -c 32768`,
   KV q8_0, ~6.95 GiB — fits the 4060 at 7.5 GiB observed). Protocol shape:
   13×3, 39 runs, ~88 s/turn because the model thinks before answering.
   Instrument fix that had to land first: the summarizer cap was hardcoded 330,
   which a reasoning backbone burns on thinking — `--summarizer-max-tokens`
   added, default unchanged so C/D/E stay byte-identical.
5. **Real 13-machine run** — next, after B. Design: arms **C and D**, 13
   machines, **k=1**, interleaved machine-by-machine, M6 instrument identical
   to the m05/m08/m12 runs (budget 25, 420/330 caps). k=1 because m12's tarpit
   costs 305 s/turn — a second seed of m12 alone is +2 h. Runs on the **host**
   (RealExecutor uses `docker exec`), so the model server is reached at
   127.0.0.1 with no container hop. Cost ≈ 5 h worst case.
6. **Arm A (frontier)** — H5 is descriptive, no test. Waiting on the owner's
   Moonshot key + an exact pinned model id. Transport is implemented
   (`96fc6af`); run with `--arm A --endpoint https://api.moonshot.cn/v1`.

## Waiting on the owner

- **Moonshot API key + exact model id**, for arm A. Owner will supply it after
  the real 13-machine run.
- The arm-B grid and the real grid each occupy the GPU for hours; they are
  sequential by necessity (two models cannot be resident on 8 GiB).

## Known constraints

- Local disk is tight (C: 21 GB free of 336 GB). Docker's WSL disk was 24.3 GB;
  build cache pruned and disk compacted on 2026-10-25.
- 24 containers exist, 13 running. Nothing may be removed; the sandbox and
  openviking are restarted after any Docker maintenance.
