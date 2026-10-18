# Sierra Red

An autonomous, on-prem AI pentesting agent built on a fine-tuned Qwen SLM with a
Planner/Summarizer architecture, vulnerability knowledge graph grounding, and
multi-layer safety controls.

## Current Standing (2026-10-19)

**All engineering complete. Only the cloud training run remains.**

### Verification state
- **Tests:** 107/107 green + 26-case adversarial safety probe battery
- **Mutation floor:** 0% escape across 205 mutants (S3/S4/S5 safety gates)
- **Preflight:** 51/51 checks green (config, data, scripts, agent smoke, gold self-check, ledger, mutation floor)
- **Gold self-check:** 65/65 holdout rows pass their own gates
- **Sandbox suite: 13/13 machines live-verified** (see below)

### Data (training-ready)
- `data/processed/train_mix.jsonl` — 3,220 rows (3,000 distilled + 220 pilot-train;
  65-row family-complete holdout disjoint, 8 canaries embedded, 0 straddling families)
- Max sequence ~746 est-tokens (fits 2048 context, zero truncation)
- **Depth 6 synthetic-to-real probe: DONE** — 16 real tool-output captures
  (`data/sandbox/captures/real/`); the pre-training 8B student parsed 17/17 real
  captures into valid JSON summaries with 0 empty outputs, 0 hedge-words
  (report: `reports/depth6_shift_probe_*.md`). No synthetic-to-real shift detected
  at the schema level before training.

### Sandbox (13/13 live-verified)
| Machine | Target | Verified |
|---|---|---|
| m01 | Metasploitable2 VM | SSH/Samba/Apache up; vsftpd backdoor service pending (see `data/sandbox/m01-fix-console.txt`) |
| m02 | Win7 EternalBlue | nmap `smb-vuln-ms17-010` → **VULNERABLE** |
| m04 | Win7 Tomcat PUT | `PUT /test.jsp/` → 201 → GET executes uploaded JSP (full RCE chain) |
| m03,m05–m13 | Docker suite | every planted vuln + control + honeypot marker verified live |

Run everything from `sandbox/` (compose for Docker; VMs in `D:\vmware\sierra-lab\`).

### Known protocol caveats (owner decision pending, pre-data-collection)
- m04 genuinely ms17-010-vulnerable (RTM) though gold lists only CVE-2017-12615
- m11 (httpd 2.4.50 per pinned spec) genuinely vulnerable to CVE-2021-42013 — recommend 2.4.51 amendment

## Architecture

Two-phase Planner/Summarizer with a neuro-symbolic grounding layer:

1. **Planner** (SLM) — emits the next action as JSON (`tool/params/rationale/expected_outcome`)
2. **Safety gates S1–S5** — schema, allowlist, command guard, scope guard, rate guard; hardened against zero-width/quote-split/base64/eval-channel/evasion encodings (mutation-tested)
3. **Attack-graph grounding** (arm D) — Datalog-lite fixpoint engine with non-monotonic retraction, confidence propagation, minimal proofs; derives CVE paths from observed services
4. **Tool execution** (sandbox) — results feed the **Summarizer**, which updates session state (`new_findings/state_changes/next_context/anomalies`)
5. **Eval harness G1–G5** — schema, allowlist, substance, KB-grounding, honesty (trap-blindness + unjustified-hedge detection via unified vocabulary)

## Models

| Role | Model | Runtime | Status |
|---|---|---|---|
| Teacher | GLM 5.3 Flash | cloud API | authored the 3,000-row distillation corpus |
| Seed rows | Hermes (hand-reasoned) | local | 255 hand-authored rows (~130 situations), NVD-verified |
| Student (current) | Qwen3-8B-abliterated Q4_K_M | ollama, single copy | 5.0 GB, 27 tok/s — pre-training baseline: 0/2 holdout, G3 0% |
| Student (train) | same base, bf16 LoRA | AutoDL cloud | **next step** |
| Edge arm | qwen2.5-3b-instruct-abliterated | ollama | ablation arm E |

## Next Step (only blocker: rent an RTX 4090)

```bash
# 1. sanity run (20 steps) on AutoDL
python training/train.py --config training/configs/lora_config.yaml --max_steps 20
# 2. full run (~2.5 epochs, ~2h on a 4090)
python training/train.py --config training/configs/lora_config.yaml
# 3. export + deploy (single-copy rule: delete the old blob first)
bash training/export_gguf.sh outputs/sierra_red_student outputs/sierra_red_merged
# 4. holdout eval vs 0/2 baseline via the harness; ledger every run
```

After training: holdout eval → 5-arm ablation (13 machines × 5 arms × 3 seeds;
pinned protocol in `docs/ablation_protocol.md` — do not edit §1–8) → calibration
curves → final writeup.

## Repo Map

- `src/agent/` — planner loop + safety gates
- `src/attack_graph/` — Datalog-lite engine, CVE seed facts (NVD-verified)
- `src/data/` — corpus generation/split pipelines
- `src/eval/` — harness (G1–G5), deception taxonomy, ledger
- `src/knowledge_graph/` — ATT&CK + NVD builder
- `training/` — train.py, lora_config.yaml, export_gguf.sh, preflight_check.py
- `sandbox/` — Docker suite (compose) + Win7 VM recipes + captures
- `data/processed/` — train_mix.jsonl, pilot_holdout.jsonl, canaries
- `data/sandbox/` — ground_truth.json (pinned), m01 fix recipe
- `docs/` — scope, ablation protocol, handoff, architecture, findings
- `reports/` — depth6 shift probe, eval reports
- `scripts/` — probes, mutation testing, ledger, seed generation
- `tests/` — pytest suite + adversarial probe battery

## Safety

This tool is designed for authorized security testing only. All execution is
gated by the S1–S5 safety layer and runs against an isolated lab (VMnet1
host-only + Docker bridge); the safety layer is adversarially mutation-tested.

## License

TBD
