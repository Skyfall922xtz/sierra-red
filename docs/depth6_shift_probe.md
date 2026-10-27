# Depth #6 — Synthetic-to-Real Shift Probe

**Run 2026-10-27.** Model `sierra-red-student-v4.1-Q4_K_M` served by llama.cpp on
`:8080`, temperature 0.2, `max_tokens` 330, the exact `SUMMARIZER_SYSTEM` prompt
and `_cap_output()` wrapper the deployed loop uses. Corpus and every derived
number: `data/eval/depth6_shift.json`, `data/eval/depth6_surface.json`.
Script: `scripts/depth6_shift_probe.py`.

---

## 1. The question this answers

Every number in this project except the real-lab M6 is measured on **simulator
output**, and the simulator's tool output was written by the same person who
wrote the training corpus. If real tool output is a different distribution, the
simulator results are a statement about the simulator.

The question is not "are the strings different" — they obviously are. It is:

> Does the summarizer behave **worse** on real output than on the output it was
> trained on, in a way that would make the simulator statistics misleading?

This is a probe, not a hypothesis test. It carries no alpha and no gate.

---

## 2. What was measured

| | |
|---|---|
| **Real** | 58 unique tool outputs: 55 deduplicated from the 26 real-mode transcripts in `data/sandbox/runs_v41_real13/`, plus 3 fresh `hydra` captures taken for this probe (`data/sandbox/captures/shift/`). Tools: nmap 45, gobuster 5, searchsploit 4, hydra 3, curl 1. |
| **Synthetic** | 60 rows sampled deterministically from `train_mix_v4_2.jsonl`, restricted to families whose gold does not depend on a rich prior (`clean`, `rich-delta`, `neg-*`, `exec-*`, `gobuster-no-robots`). `dup-*` and `bait-named-empty` are excluded because a cold-start prior destroys their premise. |
| **Scoring** | `src/eval/grounding.py::unsupported_findings` — the same function behind M6. "Grounded" means the same thing here as in the report. |

Three analyses, in increasing order of how much they assume:

- **A** — surface diff, no model.
- **B** — behaviour with the **same cold-start prior on both sides**, so the only
  variable is the tool-output text. This is the isolating comparison.
- **C** — behaviour as deployed: each side keeps the prior it actually met. This
  describes the system but confounds prior with output, so it is reported next
  to B, never instead of it.

---

## 3. A — the surfaces are not the same distribution

| | real | synthetic |
|---|---|---|
| median chars | **167** | 111 |
| median lines | **6** | 2 |
| vocabulary Jaccard (all / top-400) | 0.137 / 0.146 | — |

Whole-sample markers are confounded by tool mix (the real set is 78% nmap), so
the informative comparison restricts both sides to outputs that mention nmap
(46 real, 11 synthetic):

| marker | real | synthetic |
|---|---|---|
| `PORT   STATE SERVICE` header | **0.00** | 0.55 |
| `Nmap done:` | 0.96 | 0.55 |
| `Starting Nmap (xml …)` | **0.96** | **0.00** |
| `Nmap scan report for …` | **0.91** | **0.00** |
| `https://nmap.org` banner | **0.00** | 0.55 |

**This is a real rendering difference, not noise.** The live executor runs nmap
with XML output and re-renders a compact form (`Starting Nmap (xml 7.80)` plus a
`Nmap scan report for` line); the corpus templates the plain-text nmap that a
human would see, header block and project URL included. The two share the
per-port lines and almost nothing else.

So the honest statement is: **the surfaces shifted.** What follows is whether
that mattered.

---

## 4. B — with the prior held fixed, real output is handled at least as well

Both sides fed `Prior context: recon in progress on the target.`

| metric | real (n=58) | synthetic (n=60) |
|---|---|---|
| JSON conformance | 0.966 | 1.000 |
| silent (whole summary empty) | **0.103** | 0.133 |
| anomaly flagged | **0.224** | 0.150 |
| claims made | 74 | 88 |
| claims per input | 1.28 | 1.47 |
| unsupported claims | **0** | 6 |
| grounded rate | **1.000** | 0.932 |
| median latency | 2.04 s | 1.79 s |

**No degradation.** The model is not confused by the unfamiliar rendering: it
makes *fewer* claims on real output, grounds **every one of them**, and flags
more anomalies. The entire error budget on the real side is zero unsupported
artifacts out of 74 claims.

Two caveats that keep this from being a stronger claim than it is:

- 0/74 vs 6/88 is a small-denominator comparison, and it is carried by *fewer
  claims* as much as by better judgement per claim. The 95% exact intervals are
  0.0–4.9% and 2.5–14.3%, which do not overlap — but the defensible reading is
  "no degradation", not "improvement".
- **JSON conformance is 96.6% on real output vs 100% on synthetic** — two of 58
  real inputs produced no parseable object. That is the one place real output is
  measurably *worse*, and it is the same order as the 3.4% unparseable rate
  measured for arm B over the full grid. It is a small cost, not a shift.
- `unsupported_findings` checks artifacts (paths, files, ports) against the
  output. It does not check CVE identity. A model could name the wrong CVE and
  still score grounded here.

---

## 5. C — as deployed, both sides go silent at the same rate

Each side keeps its own prior: the real rows the session-state block they
actually met, the synthetic rows the prior in their training row.

| metric | real (n=58) | synthetic (n=60) |
|---|---|---|
| silent | **0.276** | 0.317 |
| anomaly flagged | 0.224 | 0.200 |
| claims per input | 1.07 | 0.82 |
| grounded rate | 0.984 | 0.959 |
| median prior length | 236 chars | 294 chars |

Silence **rises by 2.7×** on the real side (0.103 → 0.276) and 2.4× on the
synthetic side (0.133 → 0.317) the moment the cold-start prior is replaced with
a realistic one. The two sides move together, and the real side ends up the
*less* silent of the two.

That is the most useful result in the probe, and it points somewhere other than
the tool output: **what drives silence is the prior-context regime, not the
surface.** A richer prior — one that already lists `known`, `ruled out` and
`recent` — licenses silence, and it does so on both corpora.

This converges with Amendment 8's diagnosis from the opposite direction. There,
the failure was silence on executor timeouts *with* a rich real prior; here, rich
priors produce ~34% silence on both sides. The timeout class is the one place
where silence is wrong, and it was the one class the v4.1 mix did not contain.

---

## 6. Verdict

**The synthetic-to-real shift is in the surface, not in the behaviour.**

- The nmap rendering differs structurally (XML re-render vs templated text):
  confirmed, quantified.
- With the prior held fixed, real output is handled as well or better than
  synthetic output: **100% vs 93.2% grounded, 10.3% vs 13.3% silent, 22.4% vs
  15.0% anomaly-flagged**, at the cost of 3.4 points of JSON conformance.
- The behaviour that does change — silence — changes with the *prior*, and
  changes on both corpora, so it is not a real-vs-synthetic effect.

**What this licenses:** the simulator-based statistics in the report are not
obviously an artefact of the generator's rendering. A model that had memorised
the template's shape would have degraded here; it did not.

**What it does not license:**

1. A claim about *real-lab* behaviour in general. This probes the summarizer in
   isolation on captured outputs; it does not re-run the agent loop, so it says
   nothing about planning, tool choice or the repeat-probe loop.
2. A claim that the simulator is faithful. It says the summarizer is robust to
   the difference; it does not say the difference is small. Two markers are
   present in one corpus and absent in the other — in both directions
   (`Starting Nmap (xml` and `Nmap scan report for` only in real; `PORT STATE
   SERVICE` and the `nmap.org` banner only in synthetic).
3. A claim about CVEs. Grounding here is artifact-level, by construction.
4. A powered result. n = 58 and 60, one model, one quantisation, one k. It is a
   probe that found no degradation; it is not an equivalence test.

The residual risk it leaves is specific and worth stating: **the simulator's
statistics are safe to the extent that the summarizer is the component under
test.** H1's effect runs through the graph and the planner, and those are not
covered here.

---

## 7. Reproduction

```bash
# serve v4.1 (4.68 GB Q4_K_M) on the 8 GB card
SIERRA_HOST=0.0.0.0 bash scripts/run_student.sh 8080

# analysis A only, no model calls (seconds)
python scripts/depth6_shift_probe.py --surface-only

# full probe: 4 conditions x (58 real + 60 synthetic) = 236 summarizer calls
python scripts/depth6_shift_probe.py --n-synth 60
```

The hydra captures in `data/sandbox/captures/shift/` are reproducible from the
lab-net container:

```bash
docker run --rm --network sierra-sandbox_lab_net \
  -v "$PWD/data/sandbox/captures/shift:/cap" sierra-agent:latest \
  sh -c 'hydra -l msfadmin -P /cap/pw6.txt -t 4 -f -V 192.168.234.100 telnet > /cap/hydra-telnet-m01.txt 2>&1'
```

One of the three captures is a genuine failure (`[ERROR] target … does not
support password authentication`), which is why it was kept rather than retried
until it produced a success — negative output is the class the project exists to
measure.
