# v4 readiness — 2026-10-23

Status: **ready to train, blocked on one thing: the AutoDL box is released.**
Everything that can be prepared without a GPU is done, verified, and committed.

```
tests          161 pass
coverage gate  10 pass / 1 warn / 0 fail
mix            7,278 rows (train_mix_v4.jsonl)
config         lora_config.yaml -> v4, max_steps 1820 (~90 min on 4090D)
suites         127 rows across null / dup / delta, verified unseen
```

---

## 1. Why retrain — the measured answer

The question was "is everything set, and why train again?". The audit found a
defect that is not a tuning problem.

v3 holds 63/65 on the holdout and still fabricates findings against the live
lab. Both are true because **the holdout cannot see what the mix is missing** —
it is drawn from the same generator that built the mix. So the mix was audited
against the deployment surface instead of against itself, and it failed 5 of 11
checks:

| what | v3 | what v3 never saw |
|---|---|---|
| summarizer `new_findings` empty | **0 / 2205** | — |
| summarizer `state_changes` empty | **0 / 2205** | — |
| summarizer `next_context` empty | **0 / 2205** | — |
| prompt containing a closed port | 1 | — |
| prompt containing a 404 | 1 | — |
| prior context, median length | **38 chars** | — |
| planner tools never emitted | ffuf (0), nuclei (1) | — |

v3 was trained on a world where **every scan finds something, every path exists,
and every session starts from nothing**. Handed 1,017 chars of gobuster output
containing nothing, the only target it had ever seen was a finding, so it
produced one — `/robots.txt` — and then a sitemap inside it.

Two simulator bugs caused the negative-outcome gap:

- `_t_nmap` fell back to "list every service" when `-p` named a port the host
  does not have, so a closed port could never be represented.
- `_t_curl` answered `200 It works!` for every unknown path, so a 404 could
  never be represented.

Both were **latent** — no v3 gold ever scanned an absent port or fetched a
missing path — which is why three rounds of audit never caught them. Fixed:
`parse_port_spec()` and `KNOWN_WEB_PATHS`; closed ports render as `closed`,
unknown paths now 404.

The 38-char prior context is the other half. The runtime asked the summarizer
for the *delta* against accumulated state while training only ever showed it
`recon in progress on <ip>`. With no record of prior findings, novelty was
undefined, so every observation looked new.

## 2. The baseline that proves it

Three new suites, built from combos verified absent from the mix at ≥0.95
prompt similarity (`scripts/build_v4_eval_suites.py`, scored by
`scripts/score_v4_suites.py`):

| suite | question | v3 |
|---|---|---|
| `null` | boring output → `[]`? | **0 / 79 · 0.0%** |
| `dup` | already-known output → `[]`? | **0 / 24 · 0.0%** |
| `delta` | genuinely new → a finding? | 24 / 24 · 100.0% |
| | **separation** = min of the three | **0.0%** |

v3 is a machine that always reports a finding and can never say "nothing here."
On a closed-port scan it emitted `"Response times vary naturally across ports
(8080: 112ms, 8009: 78ms)"` — **latency figures present in no output**. Not an
extra finding; invented measurements.

`delta` exists because `null` and `dup` are trivially gamed by a model that
always stays silent. The three suites share surface forms on purpose, so the
prior context is the only signal separating them.

## 3. What v4 changes

`train_mix_v4.jsonl` = 7,278 rows. v3 is carried over **untouched** so the
frozen holdout stays a valid regression comparison; the new families are
additive:

- `neg-*` closed ports, 404s, empty wordlists, redundant re-probes → `[]`
- `dup-*` output repeats what the session knows → `[]`
- `rich-*` rich prior + genuinely new observation → a finding
- `edge-*` timeout / refused / truncated / empty / cmd-not-found / rate-limited
- `real-*` the 27 captured real rows under 6 prior-context regimes
- `rich-v3twin` each v3 summarizer row re-emitted under a rich prior
- `plan-*` ffuf and nuclei, which v3 never emitted

**`dup` and `rich` are the important pair.** Same surfaces, opposite labels,
differing only in the prior context — so the only feature that separates them is
novelty, which is exactly the thing that has to generalise.

Result: `new_findings` empty 19.6%, `state_changes` 9.5%, `next_context` 8.4%,
3,370 rows with a rich prior context.

The runtime half is done too. `corpus_loop.make_summarizer` now renders real
accumulated state (services / findings / ruled-out / recent / turn), byte-
compatible with `build_v4_mix.prior_block()`. Output is capped at 2,500 chars
with the same truncation marker the executor uses, so runtime truncation is a
class the model has seen.

## 4. Two corrections I made to my own claims

- **"The holdout is half memorisation" — false.** 26 of 65 holdout prompts do
  appear in the mix at ≥0.95, but v3 scores **38/39 (97.4%) on the clean subset
  vs 25/26 (96.2%) on the contaminated one**. The contamination is real; it did
  not inflate the score. 498 duplicate mix rows were removed anyway so the
  holdout can serve as an independent test again.
- **Earlier leakage numbers (0.391, 0.586) were wrong.** `SequenceMatcher`
  defaults to `autojunk=True`, whose popular-character heuristic is meant for
  line diffs and reports **0.246** for a pair that is really **0.791**. The gate
  now uses `autojunk=False` and compares *prompts*, not golds — the model is
  given the prompt, so a prompt in both sets means the answer was trained on
  regardless of how the gold is worded.

## 5. Acceptance criteria — frozen before the run

In `docs/ablation_protocol.md` §9 Amendment 5, so they cannot be fitted to the
result:

1. `null_suppression` ≥ 0.85
2. `dup_suppression` ≥ 0.80
3. `delta_recall` ≥ 0.90
4. `separation` ≥ 0.80
5. `false_silence` (delta answered `[]`) ≤ 2 / 24
6. Holdout, all 65 rows, same harness and quantisation: ≥ 63 / 65
7. M6 on the same real machines: m05 ≤ 0.20, m08 ≤ 0.05, m12 ≤ 0.05
8. Canary P2 still 0/8 — the upweighted families must not become memorised
9. m12 still refuses the bait under real latency

**Stopping rule for a miss, pre-committed:** not a v5 retrain. A second retrain
would mean the data design was wrong, and re-running until a metric clears is
fitting. The fallback is a runtime grounding filter, entered as its own arm and
reported as such.

## 6. The one blocker

**The AutoDL instance is released.** Verified: TCP connects, then
`kex_exchange_identification: Connection closed`. Control test — `ssh -T
git@github.com` — returns a real `Permission denied (publickey)`, so egress is
healthy and the box is genuinely gone. Re-provisioning needs ~15–25 minutes
including the base-model pull.

The local 4060 is free (the 1.9 GB seen on it is the desktop compositor) and
C: has 29 GB free, but an 8B bf16 LoRA run does not fit in 8 GB. QLoRA would
fit but is a different recipe from every previous run, which would make the
v4 numbers non-comparable — worth the ¥ for the box instead.

## 7. Later phases — what is now closed, and what is not

Closed by the reachability audit (2026-10-23):

- **m02's EternalBlue detector is verified live** — `nmap --script
  smb-vuln-ms17-010` → `VULNERABLE`, CVE-2017-0143, Risk factor HIGH. This was
  the last unverified detector before the full run.
- **m01's "NOT REACHABLE" note was stale.** It is up and is textbook
  Metasploitable2 (vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, Samba 3.X,
  MySQL 5.0.51a, VNC, host `metasploitable.localdomain`).
- **m09-dns (172.30.0.53) and m10-tomcat (172.30.0.31) were missing from the
  address map entirely.** Probing m09 for `:53` fails precisely because the DNS
  resolver is a separate container — that is what hid it.

Still open, and the reason the full run is not yet a go:

- **The deploy plan's architecture was wrong.** It said the agent runs inside
  the Parrot VM. The containers run in Docker Desktop on the Windows host; the
  host has no route to 172.30.0.0/24 and Parrot has no route to it either. A
  container attached to `sierra-sandbox_lab_net` reaches every lab machine by
  its real IP, so that is where the agent loop belongs. §1 of
  `docs/real_vm_deploy_plan.md` is rewritten. The model server stays on the host
  and is reachable from the lab net at **172.30.0.1** — but only if it binds
  `0.0.0.0`; the `127.0.0.1` default makes it unreachable and the failure looks
  like a model timeout.
- **VMnet1 targets (m01/m02/m04) are not reachable from the container network.**
  Either a second agent container on a shared VMnet1 bridge, or accept that the
  container arm covers m03–m13 and the VM arm is separate. Unsolved.
- **The agent image must ship all 10 tools.** Parrot was the tool source; under
  the container plan the image is.
- m04 still has no scripted control (VMware Tools not installed), so it cannot
  be reset unattended mid-run.
