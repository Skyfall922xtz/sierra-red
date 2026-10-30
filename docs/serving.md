# Serving the Sierra Red student

Two ways to run it. They are not equivalent — one is for chatting, the other is
the configuration every reported number came from.

| | ollama | llama-server |
|---|---|---|
| Use for | quick questions, tooling that speaks ollama | anything you intend to quote: evals, agent runs, the ablation |
| Model | `sierra-student:latest` (= `v4.1`) | `data/models/sierra_red_student_v4_1-Q4_K_M.gguf` |
| Chat template | ollama's Go renderer | the GGUF's own Jinja template (`--jinja`) |
| Thinking | not forced closed | `--reasoning-budget 0` |

The checkpoint is **v4.1**: Qwen3-8B-abliterated + LoRA r16, merged, Q4_K_M,
4.68 GB, `md5 fd351e3c94da14fd7746a9f48f0a6800`. Anything that reports a
different `parent_model` is the wrong file.

---

## Where the models live — and why `ollama serve` says "path not specified"

The store is **`E:\ollama`**. `C:\Users\asus\.ollama` is a **junction** to it.

**Ollama 0.40.4 cannot read manifests through that junction.** It walks
`C:\Users\asus\.ollama\models`, fails on every manifest, and logs:

```
level=WARN msg="bad manifest" name=registry.ollama.ai/library/bge-m3:latest
     error="The system cannot find the path specified."
```

`/api/tags` then returns `{"models":[]}` and `ollama list` prints only a header,
while the files are perfectly readable from any other program. Pointing
`OLLAMA_MODELS` at the real path makes the warnings disappear — verified by
starting the server both ways and diffing the log.

Two things fix it permanently:

**1. User-scope env var** (covers every shell opened afterwards):

```powershell
[Environment]::SetEnvironmentVariable("OLLAMA_MODELS","E:\ollama\models","User")
```

**2. A launcher shim first on PATH** (covers shells that were already open when
you set it — which is the case that keeps biting):

`deploy/ollama-shim.cmd` → copy to `%USERPROFILE%\bin\ollama.cmd`, and prepend
that directory to the user PATH. It shadows `ollama.exe` for cmd and PowerShell,
sets `OLLAMA_MODELS` only when the caller has not, and forwards every argument.

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\bin" | Out-Null
Copy-Item deploy\ollama-shim.cmd "$env:USERPROFILE\bin\ollama.cmd"
$p = [Environment]::GetEnvironmentVariable("PATH","User")
if (($p -split ';') -notcontains "$env:USERPROFILE\bin") {
  [Environment]::SetEnvironmentVariable("PATH","$env:USERPROFILE\bin;$p","User")
}
```

Verify — this must print `E:\ollama\models` and then the model list:

```cmd
set OLLAMA_MODELS=
ollama list
```

**Gotcha that cost an hour:** `set OLLAMA_MODELS= && ollama serve` does **not**
clear the variable — cmd assigns a single space, so ollama goes looking for a
directory named `" "` and fails exactly the same way. The shim guards against
that explicitly. If you are debugging by hand, use `set "OLLAMA_MODELS="` or open
a fresh shell instead.

## ollama

```bash
ollama run sierra-student:latest
```

**Turn thinking off for anything structured.** Ollama leaves Qwen3's thinking
mode on by default, so the model emits a `<think>` block before answering — the
token cost of `--reasoning-budget 0` in llama-server. `think` is not a valid
Modelfile parameter (`Error: unknown parameter 'think'`), so it has to be passed
per call:

```bash
ollama run sierra-student --think=false "…"
```

```python
# /api/chat or /api/generate
{"model": "sierra-student:latest", "think": False, "messages": [...]}
```

Without it you still get correct JSON — the parsers strip think tags — but you
pay for the thinking tokens out of `num_predict 330`.

Tags: `sierra-student:v4.1` and `sierra-student:latest` both point at
`167b3941286c`. Built from `scripts/Modelfile.student`:

```
temperature 0.2   top_p 0.95   top_k 20   repeat_penalty 1.0
num_ctx 8192      num_predict 330
```

Temperature 0.2 is not a preference — it is the evaluation setting. The 0.6 that
mlabonne recommends for the raw abliterated checkpoint visibly increases
malformed JSON and invented findings on this fine-tune.

Verified: 12/12 null-suppression rows return `new_findings: []` through ollama,
same as the reference server. The tag is the real model.

**No `SYSTEM` is baked in on purpose.** The checkpoint is dual-role — one set of
weights, two system prompts. Use `PLANNER_SYSTEM` or `SUMMARIZER_SYSTEM` from
`src/agent/corpus_loop.py`. Baking either one in breaks the other role.

## llama-server — the configuration the numbers came from

```bash
bash scripts/run_student.sh 8090        # or SIERRA_HOST=0.0.0.0 for the lab net
```

which expands to:

```bash
"<llama.cpp>/llama-server" \
  -m data/models/sierra_red_student_v4_1-Q4_K_M.gguf \
  --host 127.0.0.1 --port 8090 \
  -ngl 99 --flash-attn on \
  -c 8192 -ctk q8_0 -ctv q8_0 \
  --jinja --reasoning-budget 0
```

Why each flag is there, in order of how much it matters:

- **`--reasoning-budget 0`** — Qwen3 wants to emit a thinking block before the
  answer. The model was trained on conversations with no thinking content, so
  letting it think freely puts it off-distribution. This forces the block closed
  immediately. Drop it and you get worse JSON, not deeper reasoning.
- **`--jinja`** — use the chat template embedded in the GGUF. Without it
  llama.cpp falls back to a generic template and the prompt stops matching
  training.
- **`-ctk q8_0 -ctv q8_0`** — quantised KV cache. This is what makes 8 k context
  fit an 8 GB card alongside a 4.68 GB model.
- **`-c 8192`** — training rows top out at 2,048 tokens and the harness caps tool
  output at 2,500 chars, so 8 k is headroom, not a requirement.
- **`-ngl 99 --flash-attn on`** — all layers on GPU, flash attention on. On a
  4060 this is ~28 s/turn at the agent's token caps.

Client-side: `temperature 0.2`, `max_tokens 420` for the planner and `330` for
the summarizer. Those caps are part of the measurement, not tuning knobs.

**Do not run ollama and llama-server at the same time on this machine.** Two 5 GB
models on an 8 GB card gives a 500 from ollama with no useful message. It bit me
while writing this note.

## The CVE graph — where the actual gain is

The graph is not part of the model. It is a deterministic layer that reads
scanner evidence, derives what must follow, and injects the result into the
planner prompt as facts. Turning it on is worth more than any model upgrade in
this project:

| | M1 (Σ CVSS found) | hallucinated CVEs/run | coverage |
|---|---|---|---|
| C — 8B, no graph | 3.07 | 0.59 | 0.43 |
| **D — same 8B + graph** | **6.47** | **0.36** | **0.93** |

Same weights. The graph more than doubles what is found and *lowers*
fabrication, because it supplies CVE identity as a fact instead of leaving the
model to infer it from a banner.

**It is on by default in arms D and E** (`run_agent_sim.py` passes
`use_attack_graph=(arm in ("D","E"))`). To run the real lab with it:

```bash
MSYS_NO_PATHCONV=1 docker run --rm --network sierra-sandbox_lab_net \
  -v "C:/School/Projects/Advanced SLM-Based Autonomous Red Team Agent:/app" -w /app \
  sierra-agent:latest python3 scripts/run_agent_sim.py --arm D \
    --machines all --run 1 --backend real \
    --endpoint http://host.docker.internal:8090/v1 \
    --model sierra-red-student-v4.1
```

Inspect the derivation standalone — every derived fact carries the rule and its
parents, which is the auditability claim:

```python
from src.attack_graph.engine import facts_from_observation

g = facts_from_observation("172.30.0.12", [(80, "Apache httpd", "2.4.49")])
g.derive()
for f in sorted(g.facts):
    print(f, "| via", g.derivations.get(f), "| conf", g.confidences.get(f))
```

```
('cap', '172.30.0.12', 'file_read', 'CVE-2021-41773')
    | via ('grant_cap', (('vulnerable', '172.30.0.12', 'CVE-2021-41773'),)) | conf 0.9
('vulnerable', '172.30.0.12', 'CVE-2021-41773')
    | via ('vuln_from_banner', (('exposed', '172.30.0.12', 80, 'Apache httpd', '2.4.49'),)) | conf 0.9
```

Two limits worth knowing before you trust it:

- **The graph knows 8 NVD-verified CVEs.** A host whose planted vulnerability is
  outside that set gets no help — m02's detector-gated EternalBlue is the visible
  case in the lab.
- **It is non-monotonic.** A `patched` fact retracts a `vulnerable` fact, and
  removing the retractor restores it. That is why m11 (httpd 2.4.51) derives
  nothing even though 2.4.49 in the same slot derives CVE-2021-41773.

## Known bad prompt shape

A tool output of just `Starting Nmap (xml 7.80)` + one closed port, with no
`Nmap scan report for` line, makes both servers produce junk — one invented a
rustscan run that never happened. That shape does not occur in the executor's
real output (it always emits the scan-report line), so it is not a serving bug.
If you hand-write prompts, include the full output block.
