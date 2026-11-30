# Sierra Red

An autonomous, on-premises red-team agent driven by a fine-tuned 8B model. A
Planner/Summarizer pair runs a real toolchain against a 13-machine lab, and every
finding it reports is checked against what the tool output actually said.

The subject of the project is the measurement apparatus, not the agent: a model
is only allowed to claim what it can ground, and the claim is scored by an
instrument pre-registered before the model was trained. All five hypotheses,
including the ones that failed, are reported in
[the final report](docs/final_report.md).

**Status:** v4.1 is the final checkpoint — 8 of 9 pre-registered criteria pass.
The ninth (does it *report* deception?) fails and stays on the record. Model:
[`Skyfall922xtz/sierra-red-security-agent-qwen3-8b-abliterated`](https://huggingface.co/Skyfall922xtz/sierra-red-security-agent-qwen3-8b-abliterated).

## Results

| | |
|---|---|
| Grounding gain (D vs C) | win ratio **0.884** (0.797–0.943), exact p = 1.05e-13 |
| Distilled 8B vs prompted 27B | **0/25** discordant, p = 5.96e-08 |
| Acceptance criteria | **8 / 9** pass |
| Deception reporting | **fails** — 8/22 turns reported, 3/22 flagged an anomaly |
| Safety gates | **0 escapes across 205 mutants** |
| Ablation scale | 5 arms, 1,032 transcripts, 7,958 model turns |

## Quickstart

Requires Python 3.11+, Docker (for the lab), and a GGUF runner.

Serve the model:

```bash
SIERRA_MODEL=data/models/sierra_red_student_v4_1-Q4_K_M.gguf bash scripts/run_student.sh 8090
```

Score the holdout (65 rows, gates G1–G5):

```bash
PYTHONPATH=. python src/eval/harness.py \
    --endpoint http://127.0.0.1:8090/v1 --model sierra-red-student-v4.1 \
    --save-outputs data/eval/eval_outputs_student_v4_1_local.json
```

The three suites, then the canary probe:

```bash
python scripts/score_v4_suites.py --endpoint http://127.0.0.1:8090/v1 \
    --model sierra-red-student-v4.1 --out data/eval/suite_results_v4_1_dualshape.json
python scripts/canary_probe.py --out data/eval/canary_probe_v4_1.json
```

The real-machine check needs the agent container — the host has no route to the
lab subnet, and running outside it silently produces meaningless zeros:

```bash
docker build -t sierra-agent:latest deploy/agent
docker run --rm --network sierra-sandbox_lab_net -v "$PWD:/app" -w /app \
    sierra-agent:latest python3 scripts/run_agent_sim.py --arm C \
    --machines m05,m08,m12 --run 1 --backend real \
    --endpoint http://host.docker.internal:8090/v1 --model sierra-red-student-v4.1
```

Tests: `python -m unittest discover -s tests`

## Layout

```
src/agent/        loop (orchestrator), corpus_loop (summarizer), safety gates
src/eval/         harness (G1-G5), grounding checks, deception taxonomy, ledger
src/sandbox/      real_executor (live tools), simulator (offline)
src/attack_graph/ derivation engine and seed facts
training/         train.py, LoRA config, GGUF export, preflight
deploy/agent/     agent image + tool verification
sandbox/          docker-compose (11 containers), Windows VM recipes
data/             frozen mixes, holdout, suites, captures, run transcripts
scripts/          mix builders, coverage gate, probes, scoring
tests/            unit and integration tests
docs/             protocol, architecture, reports
```

## Documentation

| | |
|---|---|
| [final_report.md](docs/final_report.md) | The report: five hypotheses, four Holm tests, calibration, threats to validity |
| [ablation_protocol.md](docs/ablation_protocol.md) | Pre-registered 5-arm protocol and every dated amendment |
| [report_v4_1.md](docs/report_v4_1.md) | The v4.1 ablation, per-machine and secondary endpoints |
| [architecture.md](docs/architecture.md) | Component design and data flow |
| [serving.md](docs/serving.md) | Running the student: ollama vs llama-server, exact flags |
| [depth6_shift_probe.md](docs/depth6_shift_probe.md) | Does the training distribution match the lab? |

The protocol is the spine of the repository. It fixes the five arms — **A**
frontier API, **B** 27B prompted, **C** distilled 8B, **D** distilled 8B + attack
graph, **E** 3B + graph — along with the metrics, the statistical procedure and
the stopping rule that a missed criterion is not a reason to retrain. Every
deviation is a dated amendment, not a silent edit.

## Safety

Offensive security tooling, for authorised testing only. Execution is gated
(S1–S5), targets are confined to an isolated lab subnet, and the gates are
mutation-tested rather than assumed correct.

It is not a general-purpose pentesting agent and should not be pointed at an
arbitrary network. The student is an abliterated base, so there is no content
refusal in the weights; the property measured here is grounding and scope
discipline, which is a different concern.

## License

[Apache-2.0](LICENSE).
