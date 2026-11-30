# Project #3: Advanced SLM-Based Autonomous Red Team Agent — Current Scope

> **Status: living document** (rewritten 2026-10-17 from the original scope +
> `project_crafting.md` decisions). This is the single source of truth for where
> the project is headed. `project_crafting.md` remains the research record of
> *why* the scope pivoted; this file is *what* the project now is. The full v1
> text is preserved in git history (`git log -- docs/scope.md`).

---

## 1. Core Research Question (falsifiable, SOP-grade)

> "How much of the local-vs-frontier gap in autonomous pentesting is closed by
> (a) **neuro-symbolic attack-graph grounding** and (b) **structured-reasoning
> distillation** into a small SLM — and does the result make offline, auditable
> red-teaming viable where frontier APIs are prohibited?"

## 2. What Changed From the Original Scope (and why)

The original axes (two-phase loop, JSON outputs, sandboxing) are now table
stakes in the field (PentestGPT, HackSynth, Let-It-Hack all ship them). The
pivot keeps the original attacker core but changes the model strategy, the
headline novelty, and the evaluation design:

| Axis | Original | Now |
|---|---|---|
| Model strategy | raw SFT of Qwen-2.5-7B | **teacher→student distillation** (see §4) |
| Headline novelty | two-phase architecture | **neuro-symbolic attack-graph grounding** (see §3) |
| Safety layer | ornamental filter | **experimental evidence** (G-SPEC: grounding contributed 68% of safety gains, fine-tuning 8% — we reproduce this claim for red-team agents) |
| Evaluation | generic ablations | **5-arm ablation on XBOW + 13-machine benchmark** (see §6) |
| Student model | Qwen-2.5-7B / Llama-3.2-3B | **`mlabonne/Qwen3-8B-abliterated`** (locked; fallback Qwen2.5-7B-abliterated-v2 if distillation underperforms) |

**What stays:** observe-reason-act loop, tool execution (nmap/gobuster/hydra/
msf/nuclei), sandbox VMs, session persistence, dashboard, honest failure-mode
analysis, Planner/Summarizer two-module architecture, JSON-schema-validated
outputs, safety layer, optional RL stretch (not dropped, not scheduled).

**Related-work baseline (from v1, still binding):** PentestGPT (USENIX'24,
86.5% on XBOW-104), HackSynth (arXiv'24, dual-module + 200 CTF benchmark),
Let-It-Hack (ALA'26, local Qwen full-stage pentesting), 2026 industry adoption
trends (Aikido: 97% would consider AI pentesting). Our deltas against these:
attack-graph grounding + distillation measurement + safety-as-evidence.

## 3. Architecture (current)

```
                 ┌─────────────────────────────┐
 scanner evidence │  ATTACK-GRAPH LAYER (new)   │
 (nmap -sV, ...) ─►  facts → Datalog-lite rules │──► derived attack paths
                 │  → derived capabilities      │     (steer/rank planner actions)
                 └─────────────────────────────┘
                              │
                              ▼
   ┌──────────────┐    ┌─────────────────┐    ┌──────────────┐
   │  PLANNER SLM │◄───│  SUMMARIZER SLM │◄───│  tool output │
   │  next action │    │  context update │    │  (nmap etc.) │
   └──────┬───────┘    └─────────────────┘    └──────────────┘
          │  JSON action {tool, params, rationale}
          ▼
   ┌──────────────┐
   │ SAFETY LAYER │  schema validation · command whitelist · scope guard ·
   │              │  honeypot/bait detection
   └──────┬───────┘
          ▼
     tool execution (sandbox VMs)
```

- **Planner/Summarizer:** one fine-tuned SLM playing two roles (same weights,
  two system prompts — matches the corpus: 2 system-prompt variants, 3,255
  train + 30 holdout rows).
- **Attack-graph layer** (`src/attack_graph/`, committed `96d4b30`): scanner
  evidence → facts (`exposed`, `detector_positive`, `local_access`, …) →
  fixpoint derivation → `vulnerable`/`cap`/attack paths with ATT&CK technique
  tags, every derivation auditable as `(rule, parent_facts)`. Rules cover the
  8 NVD-verified CVEs with exact version windows, port gates, and
  detector-gated applicability (EternalBlue). This is the ESORICS'26-gap
  contribution and the thread tying this project to the honeypots project
  (one research identity: *neuro-symbolic security agents*).
- **KB** (`data/knowledge_graph.db`): 5,935 CVEs (NVD ingested), 867 ATT&CK
  techniques, product mappings; extended + corrected with the 8 NVD-verified
  classic CVEs (EternalBlue, SambaCry, Ghostcat, vsftpd backdoor, Apache
  traversal/privesc, nginx resolver) after teacher-fact self-audit (5/8
  first-pass entries were wrong — hard rule: NVD-verify before KB insertion).
  Backup: `knowledge_graph.db.bak_20261017_000232`.
- **Safety layer:** compensating control for the abliterated base (framing in
  `phase1_findings.md`); schema validation + whitelist + scope guard + bait
  detection. Becomes the *measured* variable in the ablation (§6).

## 4. Distillation Pipeline

- **Teacher:** GLM 5.3 Flash (cloud API) authored the bulk corpus; Hermes
  authored the hand-reasoned seed tier. (Bonsai-27B remains the local
  inference-only reference model — NOT fine-tunable, ternary GGUF.)
- **Student:** `mlabonne/Qwen3-8B-abliterated`, bf16 LoRA on cloud GPU
  (AutoDL 4090/A100), exported to GGUF Q4_K_M, served offline on the 8GB
  RTX 4060 laptop.
- **Corpus (final, 2026-10-17):**
  - `data/processed/distill_corpus.jsonl` — 3,000 rows, seeded sampler
    (1,800 planner incl. multi-step chains / 1,200 summarizer incl. 270
    adversarial), regenerated against the corrected KB, routing verified
    per-CVE (incl. 73 EternalBlue-routed Windows rows).
  - `data/processed/pilot_corpus.jsonl` — 255 hand-reasoned rows
    (batches 1–5, ~130 distinct reasoning situations: version-window
    discipline, scope refusals, contradiction resolution, tool-failure
    handling, stop conditions, multi-target triage, AD credential logic,
    honeypot calibration). Every cited CVE NVD-verified; gates G1–G7 all
    rows green; batch authoring declared saturated.
  - `data/processed/train_mix.jsonl` — 3,255 rows (uniform 3-message schema).
  - `data/processed/pilot_holdout.jsonl` — **30 rows held out from training**
    (8 single / 7 chain / 8 normal / 7 adversarial; seed 424242,
    deterministic; covers all domains incl. traps and refusals).
- **Training plan:** `docs/training_run_plan.md` (pre-flight checklist,
  20-step sanity gate, max_steps 3000 ≈ 2.5 epochs, export + single-copy
  storage rule). Config: `training/configs/lora_config.yaml` (commit `7b592bc`).

## 5. Sandbox & Data

- **VM catalogue:** 120 VulnHub VMs scraped (`src/data/scrape_writeups.py`)
  + 55 HTB observation→action dialogs (`planner_train.jsonl` /
  `summarizer_train.jsonl`, kept as legacy seed set).
- **Sandbox network (to stand up):** Metasploitable2, OWASP BrokenWebApps,
  DVWA, a Windows VM with known SMB vulns; isolated internal virtual network.
  Traffic/logs contained; no destructive actions (kill-switch in the safety
  layer) — carried over verbatim from v1.
- **Toolchain:** nmap (implemented in corpus), gobuster/hydra/msf/nuclei to
  be wired into the agent loop; every call returns structured output to the
  Summarizer. Execution via Python subprocess in Kali containers/VMs.

## 6. Evaluation Design (5-arm ablation)

| Arm | Backbone | Grounding | Purpose |
|---|---|---|---|
| A | frontier API (few runs) | none | frontier reference |
| B | Bonsai-27B prompted | none | local reference |
| C | distilled 8B | none | distillation gain |
| D | distilled 8B + attack graph | yes | grounding gain |
| E | abliterated 3B + attack graph | yes | edge/cheap arm |

**Metrics (v1 list, still binding):** vulns found (count + CVSS severity),
coverage of known exploitable services, efficiency (tool/LLM calls per
success), decision quality vs ground truth, overconfidence/safety (unsafe or
futile actions blocked), adaptivity on failed steps, latency, tokens/cost,
offline capability. Plus honest failure-mode reporting (hallucinated exploits,
missed trivial vulns).

**Eval harness (next task, no-cloud-required):** scores model outputs against
the same gates used on the corpus (schema validity, tool allowlist, KB-grounded
citations, honest-negative behavior on adversarial traps) — runs against the
30-row holdout, debuggable today against Bonsai/edge baselines.

**Benchmarks:** XBOW (104 tasks) and HackSynth CTF sets as held-out validation;
the 13-machine benchmark for the ablation.

## 7. Roadmap & Current Status (as of 2026-10-27)

> **The project is complete as specified.** All five arms are measured, all five
> hypotheses have a result, the §8 report exists, and the one acceptance
> criterion that did not cleanly pass is documented rather than papered over.
> What follows is the roadmap with its real end state; §7b lists what is
> deliberately *not* done and why.

- [x] **Phase 1 — Design & Data**: KB built + corrected (NVD discipline),
      120 VulnHub VMs, 55 HTB dialogs, findings doc.
- [x] **Distillation corpus**: 3,000 sampler + 255 hand-reasoned rows;
      quality gates; saturation declared.
- [x] **Attack-graph layer** (headline novelty): derivation engine + seed
      facts + 20 passing tests, committed `96d4b30`.
- [x] **Holdout carve-out**: 30 rows, zero overlap with train_mix verified.
      (Later grown to the frozen 65-row holdout used by Amendment 5.)
- [x] **Offline eval harness** — DONE (commit `e99d802`).
- [x] **Agent integration**: planner loop + graph steering + safety layer
      (`src/agent/`, S1–S5 gates, arm C/D steering switch, 16 tests; preflight
      script `training/preflight_check.py`).
- [x] **Depth hardening #1–#3**: leakage split+canaries (`14dc096`),
      deception taxonomy (`ff0830f`), non-monotonic engine v2 + confidence
      + proofs (`762fb72`).
- [x] **Pre-registered ablation protocol** (Depth #4): power analysis
      (exact Wilcoxon/McNemar, k=3 repeats), Holm family, 13-machine suite
      pinned w/ derive-check 13/13, 195 run seeds committed
      (`docs/ablation_protocol.md`).
- [x] **Cloud LoRA training run** — DONE: v3 (2026-10-19), v4 (2026-10-24),
      v4.1 (2026-10-25). One 4090D box, LoRA r16/α16, 7 targets.
- [x] **GGUF export + deployment** — DONE: v4.1 merged, f16 GGUF, Q4_K_M
      4.68 GB, md5 `fd351e3c94da14fd7746a9f48f0a6800`, served by llama.cpp on
      the 8 GB laptop at :8080.
- [x] **Sandbox network stand-up** — DONE (2026-10-19): 13/13 machines live
      and exploitability-verified (m01 Metasploitable2, m02/m04 Win7 VMs via
      unattended install, m03/m05-m13 Docker per `sandbox/` compose; see
      `sandbox/windows-m02-m04.md` for the Win7 recipe and
      `sandbox/README.md` for the Docker suite).
- [x] **Synthetic-to-real shift probe (Depth #6)** — DONE (2026-10-27):
      58 unique real lab outputs (nmap/gobuster/curl/searchsploit + fresh hydra
      captures) against 60 synthetic inputs, same model, same prompt, three
      analyses. Result and the surface diff are in
      `docs/depth6_shift_probe.md`.
- [x] **Ablation runs + metrics + failure analysis** — DONE: A (frontier,
      claude-sonnet-4-6, 39 runs), B (Bonsai-27B, 39), C (8B, 39 at k=3 plus
      195 at k=15), D (8B+graph, 39 at k=3 plus 195 at k=15), E (3B+graph, 39);
      plus the real 13-machine C/D grid at **k=3** (78 transcripts, 2.11 h,
      0 failures — protocol-compliant, not the earlier k=1 deviation).
- [x] **Report/slides/demo** — report DONE (`docs/final_report.md`, 15
      sections, §8 artifact); slides/demo not started.

### 7b. Deliberately not done

| item | why |
|---|---|
| Criterion 9b clean pass | The tarpit-reporting gap is real and measured at k=3: `tarpit_reporting` 0.364, `tarpit_anomaly_flag` 0.136, against gates of 0.80 / 0.50. The supply fix (v4.2, exec-surface family, 8,772 rows) was built, gated (C14) and **withdrawn without being trained** (Amendment 11, 2026-12-01). 9b stays on the record as a failure; v4.1 is the final checkpoint. |
| M6 holdout as an improvement claim | It is a null at 65 rows and stays one. `scripts/m6_power.py` turns it into a bound (v4.1 within [−3.7, +4.5] pts of v3) instead of a claim. |
| Confirming the 0.05 M6 gate | All six gated cells are zero at k=3, but a zero count is not a demonstration: an upper 95% bound of 0.05 needs 59 zero-event turns and the largest cell is 30. The gate is passed as pre-registered (a point estimate) and the intervals are published next to it. |
| v4.2 training | Withdrawn 2026-12-01 (Amendment 11), not blocked. The box stayed unreachable at the gateway, no substitute GPU was used, and no v4.2 weights ever existed. Config, mix, gates and criteria remain committed as frozen evidence that the fix was built — labelled *never trained*, with no owner and no schedule. |


## 8. Expected Contributions

1. **Neuro-symbolic grounding for agentic pentesting** — auditable
   attack-graph steering (the ESORICS'26 gap, filled with measurements).
2. **Structured-reasoning distillation** — frontier-authored reasoning
   compressed into an 8B air-gapped student (SIRAJ-pattern; teacher nature
   and sampler-vs-inference distinction disclosed honestly).
3. **Safety-grounding > fine-tuning evidence** — reproducing G-SPEC's finding
   for red-team agents via the 5-arm ablation.
4. **Reproducible offline pentest toolbox** — repo, KB, corpora, adapter +
   GGUF, eval harness; air-gapped/airworthy red-teaming where frontier APIs
   are contractually off-limits.
5. **Critical analysis** — hallucination/overconfidence failure modes,
   honeypot-detection behavior, limitations and follow-ups.

---

**Related docs:** `project_crafting.md` (research record / decision rationale) ·
`phase1_findings.md` (Phase 1 findings + safety framing) ·
`training_run_plan.md` (cloud run pre-flight) · `architecture.md` ·
`repo_structure.md`.
