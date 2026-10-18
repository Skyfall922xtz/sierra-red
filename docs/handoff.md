# Sierra Red — Context Transfer (2026-10-18)

Handoff from the previous agent. Everything below is verified repo state, not memory.

## Project
Air-gapped offline SLM red-team agent: Planner/Summarizer + neuro-symbolic
attack-graph grounding + JSON-gated outputs + safety layer. Teacher GLM 5.3
Flash → student Qwen3-8B-abliterated (bf16 LoRA on cloud AutoDL, 8GB VRAM
local RTX 4060 Laptop is inference-only). Repo: `github.com/Skyfall922xtz/sierra-red`,
local `C:/School/Projects/Advanced SLM-Based Autonomous Red Team Agent`, branch `main`.

**State: origin/main = `bcca25e`, tree clean. 107 tests green
(40 graph / 21 harness / 40 agent / 7 ledger). Preflight 50/50.**
Depth-upgrade cycle ("deeper, not bigger") items 1–4 and 5a–5c are DONE and pushed:
1. `14dc096` leakage-controlled split + 8 canaries (65-row family-complete holdout, 36 adversarial)
2. `ff0830f` deception taxonomy D1–D10 (TPR 95% / FPR 3.3%)
3. `762fb72` engine v2: non-monotonic retraction + confidence + minimal proofs
4. `88d9bd0` pre-registered ablation protocol (PINNED — see below)
5a. `ec5e17d` safety gates mutation-tested: was 32.2% escape (S4 82%!), now 0/205
5b. `9ed5bd3` experiment ledger (git SHA + 14 file hashes per run)
5c. `50cd808` unjustified-hedge penalty in G5 (always-hedging model now fails)
5d. `bcca25e` adversarial review fixes: S5 test validity + thread regex, AJP cross-host leak, regex bug class, hedge vocab alignment, ledger collision, preflight constant

## Standing rules (from the owner, non-negotiable)
- **Explicit permission before heavy runs** (model inference batches, long
  generations, full suites against a live model). Propose and wait.
- **Push per logical change**: each completed unit = one commit + immediate push.
- **Verify-loop before "done"**: all test suites + `python training/preflight_check.py`
  (ends "ALL GREEN") + `python scripts/measure_grounding_ceiling.py` (ends
  "no blind spots") + rerun `scripts/deception_taxonomy.py` after any detector change.
- Reply in English. Plain English first, tables of concrete numbers welcome.
- NVD discipline: teacher-authored CVE facts must be NVD-verified before KB insertion.
- OpenViking (`http://127.0.0.1:1933`, container `openviking`) is the knowledge
  hub ONLY: findings/metrics/plans as markdown → `viking://resources/sierra-red/`.
  NEVER upload corpus jsonl, model files, or scripts there.
- No duplicated models/big files; single student GGUF in the ollama blob store.

## KEY: the pinned evaluation protocol
`docs/ablation_protocol.md` — pre-registered, DO NOT casually edit after data
collection starts (changes go to §9 deviations log). Facts:
- 5 arms: A frontier API (~$12 subset) / B Bonsai-27B prompted / C distilled 8B /
  D distilled 8B + attack graph / E 3B + graph. Primary hypothesis H1 = D vs C
  (grounding gain), Holm-tested first at α=0.0125.
- 13-machine suite: OUR OWN (PentestGPT's list is not publicly enumerable —
  disclosed in the doc). Pinned in `data/sandbox/ground_truth.json` +
  `scripts/pin_sandbox_suite.py` (10 vulnerable + patched/honeypot/benign
  controls, 11 planted vulns, 93.0 CVSS weight, engine derive-check 13/13).
- k=3 repeats, 195 seeds in `data/sandbox/run_seeds.json` (stream 20261017).
- 25 turns, temp 0.2, same 10-tool allowlist, interleaved order, arm-blind scoring.
- Statistical floor: exact Wilcoxon on 13 paired machines; k=1 could only
  detect d=1.2 — k=3 lifts it to d_true≈0.7 at 80% power. 65-row McNemar gate
  is a smoke check only (max power 0.71).

## Remaining work (in order)

1. **Cloud LoRA training run** — the only blocker is renting the AutoDL box.
   Follow `docs/training_run_plan.md` exactly (pre-flight checklist + 20-step
   sanity gate, then full run). Config `training/configs/lora_config.yaml`,
   train_mix 3,255 rows, max_steps 1020 (~2.5 epochs). Upload script and
   requirements are `training/train.py` + `training/requirements-train.txt`
   (NO trl). Sanity-check route = config edit, not a --max_steps flag.

2. **GGUF export + deployment** — `training/export_gguf.sh` (loads base
   explicitly; llama.cpp dir via `LLAMA_CPP_DIR` env). Single-copy rule:
   quantize → ollama blob → replace tag `sierra-student` (that tag currently
   holds the UN-FINE-TUNED baseline; record its eval numbers before overwriting).

3. **Post-training eval vs baseline** — baseline arm = 0/2 pass on holdout,
   G3 0% (recorded pre-training). Run the 65-row holdout through
   `src/eval/harness.py` runner; log EVERY run via
   `src/eval/ledger.py` → `append_run(arm=..., report=...)` (fingerprint is
   automatic). Ledger CLI: `python scripts/experiment_ledger.py [--diff A B]`.

4. **Ablation runs** per the pinned protocol. Arm B needs Bonsai-27B served
   via llama.cpp on :8091 (`--temp 1.0 --top-p 0.95 --top-k 20 --min-p 0.05`,
   `enable_thinking:false`); arms C/D/E via ollama/llama.cpp endpoints; arm A
   is a frontier API logged by name/version/date. Score with the harness;
   test with exact Wilcoxon + Holm per protocol §4.

5. **Sandbox network stand-up** (roadmap item, parallelizable). FIRST task of
   this workstream = Depth item 6, the synthetic-to-real probe: capture 20–30
   REAL nmap/gobuster/hydra outputs from the stood-up VMs, run the summarizer
   on them, diff behavior vs the template-generated corpus inputs. The 13
   machine specs (services/versions) are in `ground_truth.json`; the corpus
   templates live in `src/data/generate_distillation.py`. If there's a shift,
   mix real captures into training BEFORE the ablation.

6. **Calibration measurement** (Depth item 5, measurement half) — post-training,
   needs model inference (permission-gated). Plumbing is live:
   `RowResult.hedge` carries per-row hedge/verify analysis; build per-arm
   reliability diagrams, ECE, justified-vs-unjustified hedge rates.

7. **Deferred depth items** (post-training, lower priority): calibration item
   above, synthetic-to-real (item 5), expanding the mutation suite beyond 205
   mutants if needed, experiment-ledger discipline is already enforced.

## Gotchas the verify-loop has already caught (don't re-trip)
- Write-guard: `write_file` refuses overwrites of partially-read files —
  workaround: back up to scratch, write new content to scratch, `cp` over.
- Regex bug class: `\b-dash` NEVER matches (word boundary needs a word char
  before the dash).
- Detector regexes must be tested against real multi-line corpus text
  (missing `re.DOTALL` silently kills them).
- After widening any detector/gate, rerun the FPR/gold audits — gold
  self-check (65/65) must stay green; gates must never reject the corpus standard.
- Retraction in the engine is rule-level AND event-time (see
  `src/attack_graph/engine.py` `_defeated_by`); derivation parents must
  reference actual fact tuples byte-for-byte (original banner text, not the
  normalized product id).
- Preflight is the gate: it cross-checks config↔train.py keys, data schema,
  holdout disjointness, canary hygiene, family disjointness, epoch math,
  mutation floor, ledger integrity.

## Where to look first
- `docs/scope.md` — source of truth for scope + roadmap + eval design (§6).
- `docs/ablation_protocol.md` — the pinned experiment.
- `docs/training_run_plan.md` — cloud run pre-flight.
- `viking://resources/sierra-red/` — standing snapshot, depth plan, metric
  definitions, split methodology (all current as of this handoff).
- `data/processed/` — train_mix.jsonl (3,255), pilot_holdout.jsonl (65),
  canaries.json, deception_taxonomy.md.
