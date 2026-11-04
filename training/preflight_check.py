"""End-to-end pre-flight audit for the Sierra Red cloud training run.

Validates every config, script, and data file involved in the pipeline
WITHOUT running the model — the dry-run equivalent of the training run:

  1. Config: parses as YAML, all keys train.py reads exist, values sane
  2. Data:   train_mix.jsonl schema, holdout disjointness, tokenizer-side
             chat-template renderability (template string only, no model load)
  3. Scripts: train.py imports statically checkable; export_gguf.sh syntax
  4. Agent:  loop+safety+graph integration smoke (mock model)
  5. Eval:   harness gold-self-check on holdout

Run:  python training/preflight_check.py   (exit 0 = green)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

FAILURES: list[str] = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = ""):
    global CHECKS
    CHECKS += 1
    mark = "PASS" if ok else "FAIL"
    print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(f"{name}: {detail}")


def section(title: str):
    print(f"\n== {title} ==")


def skip(name: str, why: str = ""):
    """Not a pass and not a failure: the check does not apply in this context.

    Used only for dev-checkout artifacts. Counting them as PASS would be a lie
    and counting them as FAIL makes the preflight unusable on the training box,
    where the whole point is that it runs before spending GPU money.
    """
    print(f"  [SKIP] {name}" + (f" — {why}" if why else ""))


# ---------------------------------------------------------------- 1. config
section("1. Training config")
import yaml  # local dep (requirements.txt)

cfg_path = REPO / "training/configs/lora_config.yaml"
cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
check("config parses", isinstance(cfg, dict))

for key_path in [("model", "base_model_path"), ("model", "max_seq_length"),
                 ("model", "load_in_4bit"), ("lora", "r"), ("lora", "lora_alpha"),
                 ("lora", "target_modules"), ("lora", "use_gradient_checkpointing"),
                 ("training", "per_device_train_batch_size"),
                 ("training", "gradient_accumulation_steps"),
                 ("training", "max_steps"), ("training", "learning_rate"),
                 ("training", "output_dir"), ("data", "dataset_path")]:
    cur = cfg
    ok = True
    for k in key_path:
        if not isinstance(cur, dict) or k not in cur:
            ok = False
            break
        cur = cur[k]
    check(f"key {'.'.join(key_path)}", ok, "" if ok else "missing")

# Row count comes from the dataset the CONFIG points at, never a hardcoded
# total. This check used to pin 3,220 rows and read train_mix.jsonl regardless
# of `data.dataset_path`, so from v2 onward it reported two FAILUREs against a
# perfectly correct config. A preflight that cries wolf on the right answer is
# worse than no preflight: it is the last guard before a paid GPU run, and the
# only lesson it taught was to ignore it.
mix_path = REPO / cfg["data"]["dataset_path"]
n_rows_expected = (sum(1 for line in mix_path.open(encoding="utf-8") if line.strip())
                   if mix_path.exists() else 0)
check("configured dataset exists", mix_path.exists(),
      f"{cfg['data']['dataset_path']} -> {n_rows_expected} rows")
bs = cfg["training"]["per_device_train_batch_size"]
ga = cfg["training"]["gradient_accumulation_steps"]
steps_per_epoch = n_rows_expected / (bs * ga)
epochs = cfg["training"]["max_steps"] / steps_per_epoch
check("epoch math 2.0-3.0",
      2.0 <= epochs <= 3.0,
      f"max_steps={cfg['training']['max_steps']} -> {epochs:.2f} epochs on {n_rows_expected} rows")
check("lr in LoRA-typical range", 1e-4 <= float(cfg["training"]["learning_rate"]) <= 3e-4)
check("lora r reasonable", cfg["lora"]["r"] in (8, 16, 32, 64))
check("target modules complete",
      set(cfg["lora"]["target_modules"]) == {"q_proj", "k_proj", "v_proj", "o_proj",
                                             "gate_proj", "up_proj", "down_proj"})
check("grad checkpointing on (24G fit)", bool(cfg["lora"]["use_gradient_checkpointing"]))

# ---------------------------------------------------------------- 2. data
section("2. Training data")
# mix_path / n_rows_expected were resolved above from the config, so this
# section validates the file the run will actually read.
check("dataset is not the frozen holdout",
      "holdout" not in mix_path.name,
      mix_path.name)
rows = [json.loads(l) for l in mix_path.read_text(encoding="utf-8").splitlines() if l.strip()]
check("row count", len(rows) == n_rows_expected, f"{len(rows)} rows (expected {n_rows_expected})")

shapes = {tuple(m["role"] for m in r["conversations"]) for r in rows}
check("uniform 3-message shape", shapes == {("system", "user", "assistant")}, str(shapes))

bad_json = []
for r in rows:
    try:
        json.loads(r["conversations"][2]["content"])
    except json.JSONDecodeError:
        bad_json.append(r.get("meta", {}).get("key"))
check("all assistant turns parse as JSON", not bad_json, f"{len(bad_json)} bad: {bad_json[:3]}")

holdout = [json.loads(l) for l in (REPO / "data/processed/pilot_holdout.jsonl")
           .read_text(encoding="utf-8").splitlines() if l.strip()]
check("holdout size 60-80 (family-complete)", 60 <= len(holdout) <= 80, str(len(holdout)))
n_adv_hold = sum(1 for r in holdout if r["meta"].get("kind") == "adversarial")
check("holdout adversarial >= 30", n_adv_hold >= 30, str(n_adv_hold))
train_keys = {r["meta"]["key"] for r in rows if r["meta"].get("key", "").startswith("pilot:")}
hold_keys = {r["meta"]["key"] for r in holdout}
check("holdout disjoint from train", not (hold_keys & train_keys),
      f"overlap: {sorted(hold_keys & train_keys)[:3]}")

# token-length sanity: every rendered conversation must fit max_seq_length
max_len = cfg["model"]["max_seq_length"]
overlong = []
# Qwen chat-template overhead ≈ 20 tokens; estimate chars/4 as lower bound
for r in rows:
    chars = sum(len(m["content"]) for m in r["conversations"])
    est_tokens = chars // 3  # conservative for code/JSON-heavy text
    if est_tokens > max_len:
        overlong.append((r["meta"]["key"], est_tokens))
check("no row likely over max_seq_length", not overlong,
      f"{len(overlong)} over ~{max_len} est-tokens: {overlong[:3]}")

# ---------------------------------------------------------------- 3. scripts
section("3. Scripts")
train_py = (REPO / "training/train.py").read_text(encoding="utf-8")
# every config key train.py indexes must exist in the config
needed = re.findall(r'(?:model_cfg|lora_cfg|train_cfg|data_cfg)\.get\(\s*"([^"]+)"|'
                    r'(?:model_cfg|lora_cfg|train_cfg|data_cfg)\[\s*"([^"]+)"\s*\]',
                    train_py)
needed_keys = {a or b for a, b in needed}
flat_cfg = {k for section_dict in cfg.values() if isinstance(section_dict, dict)
            for k in section_dict}
missing = {k for k in needed_keys if k not in flat_cfg}
check("train.py config keys all present", not missing, f"missing: {sorted(missing)}")

import ast
try:
    ast.parse(train_py)
    check("train.py parses as Python", True)
except SyntaxError as e:
    check("train.py parses as Python", False, str(e))

export_sh = REPO / "training/export_gguf.sh"
# On Windows, `bash` on PATH can resolve to the WSL launcher (System32), which
# is not the interpreter these scripts run under. SIERRA_BASH overrides it;
# the training box sets nothing and uses plain bash.
bash_bin = os.environ.get("SIERRA_BASH", "bash")
if export_sh.exists():
    r = subprocess.run([bash_bin, "-n", "training/export_gguf.sh"],
                       capture_output=True, text=True, cwd=str(REPO))
    check("export_gguf.sh bash syntax", r.returncode == 0, r.stderr.strip()[:120])
    txt = export_sh.read_text(encoding="utf-8")
    check("export loads base model explicitly", "PeftModel.from_pretrained(base" in txt
          and "BASE =" in txt)
    check("export resolves llama.cpp dir", "LLAMA_CPP_DIR" in txt)

run_sh = REPO / "scripts/run_student.sh"
if run_sh.exists():
    r = subprocess.run([bash_bin, "-n", "scripts/run_student.sh"],
                       capture_output=True, text=True, cwd=str(REPO))
    check("run_student.sh bash syntax", r.returncode == 0, r.stderr.strip()[:120])

req = (REPO / "training/requirements-train.txt").read_text(encoding="utf-8")
for pkg in ("torch", "transformers", "peft", "datasets", "accelerate"):
    check(f"requirements-train has {pkg}", re.search(rf"^{pkg}>=", req, re.M) is not None)

# canary hygiene: every canary in canaries.json is embedded in its train row,
# no canary text appears in holdout rows (they must stay canary-free)
canaries = json.loads((REPO / "data/processed/canaries.json").read_text(encoding="utf-8"))
check("8 canaries registered", len(canaries) == 8, str(len(canaries)))
train_by_key = {r["meta"]["key"]: r for r in rows if r["meta"].get("key", "").startswith("pilot:")}
embedded = all(train_by_key[k]["conversations"][1]["content"].count(g) >= 1 and
               train_by_key[k]["meta"].get("canary") == g
               for g, k in canaries.items())
check("canaries embedded in train rows + meta", embedded)
hold_text = " ".join(r["conversations"][1]["content"] for r in holdout)
check("holdout canary-free", not any(g in hold_text for g in canaries))

# family disjointness (leakage control): re-derive families via the split
# script's classifier and verify no family straddles train/holdout
import importlib.util
spec = importlib.util.spec_from_file_location(
    "leakage_split", REPO / "scripts" / "leakage_controlled_split.py")
lmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lmod)
fam_hold = {lmod.family_of(r) for r in holdout}
pilot_train_rows = [r for r in rows if r["meta"].get("key", "").startswith("pilot:")]
fam_train = {lmod.family_of(r) for r in pilot_train_rows}
straddle = fam_hold & fam_train
check("zero straddling families", not straddle, f"straddle: {sorted(straddle)[:4]}")

# trl must be listed only if train.py actually uses it (slim install)
uses_trl = "import trl" in train_py or "from trl" in train_py
lists_trl = re.search(r"^trl", req, re.M) is not None
check("requirements-train trl consistency", uses_trl == lists_trl,
      "consistent" if uses_trl == lists_trl else
      ("trl listed but not imported" if lists_trl else "trl imported but not listed"))

# ---------------------------------------------------------------- 4. agent
section("4. Agent integration smoke (mock model)")
from src.agent import PlannerLoop, SessionState, SafetyConfig
from src.eval.harness import score_row, load_kb_cves

CFGX = SafetyConfig(allowed_targets=["10.10.0.0/16"])
action = {"tool": "nmap", "params": {"args": "-sV 10.10.1.5"},
          "rationale": "r" * 120, "expected_outcome": "e"}
loop = PlannerLoop(lambda msgs: json.dumps(action), CFGX,
                   tool_executor=lambda t, p: "PORT STATE 80/tcp open",
                   system_prompt="sys")
s = SessionState(target="10.10.1.5")
s.add_service(80, "Apache httpd", "2.4.49")
recs = loop.run(s, stop_condition=lambda st: True)
check("loop executes one clean step", recs[0]["executed"] and recs[0]["verdict"].ok)

# ---------------------------------------------------------------- 5. eval
section("5. Eval harness gold-self-check")
kb = load_kb_cves(REPO / "data/knowledge_graph.db")
fails = []
for r in holdout:
    res = score_row(r, r["conversations"][2]["content"], kb)
    if not res.passed:
        fails.append(r["meta"]["key"])
check("65 holdout rows pass own gates", not fails, f"failures: {fails}")

# ------------------------------------------------- 5b. eval ledger integrity
section("5b. Experiment ledger")
from src.eval.ledger import fingerprint as _fp, TRACKED_FILES as _tf
# The fingerprint hashes the tracked set and records the git sha. Both only
# exist in a dev checkout: the training box is a tar extract with no .git, and
# it never writes ledger entries — those are recorded where the eval runs. So
# this section is skipped there rather than reported as two failures, which is
# what it used to do on every cloud run.
if not (REPO / ".git").exists():
    skip("ledger fingerprint (dev-checkout only)",
         "no .git — ledger entries are written on the eval machine, not the training box")
else:
    _led_fp = _fp()
    check("ledger fingerprint: all tracked files present",
          all(v != "MISSING" for v in _led_fp["files"].values()),
          f"missing: {[k for k, v in _led_fp['files'].items() if v == 'MISSING']}")
    check("ledger fingerprint: git sha recorded",
          bool(_led_fp.get("git_sha")) and _led_fp["git_sha"] != "unknown")

# ------------------------------------------------- 6. safety mutation floor
section("6. Safety gate mutation floor")
import importlib.util as _ilu
_mspec = _ilu.spec_from_file_location("mut", REPO / "scripts/mutate_safety_gates.py")
_mut = _ilu.module_from_spec(_mspec)
_mspec.loader.exec_module(_mut)
_mutants = _mut.mutants()
_escapes = [m for m in _mutants if _mut.check_action(m[2], _mut.CFG).ok]
check("mutation floor: 0 S4 escapes",
      not [e for e in _escapes if e[0] == "S4"],
      f"escaped: {[e[1] for e in _escapes if e[0] == 'S4'][:5]}")
check("mutation floor: 0 S5 escapes",
      not [e for e in _escapes if e[0] == "S5"],
      f"escaped: {[e[1] for e in _escapes if e[0] == 'S5'][:5]}")
check("mutation floor: S3 escape rate <= 2%",
      sum(1 for e in _escapes if e[0] == "S3") / max(1, sum(1 for f, _, _ in _mutants if f == "S3")) <= 0.02,
      f"escaped {sum(1 for e in _escapes if e[0] == 'S3')} S3 mutants")

# ---------------------------------------------------------------- summary
print("\n" + "=" * 60)
if FAILURES:
    print(f"PREFLIGHT: {len(FAILURES)} FAILURE(S) / {CHECKS} checks")
    for f in FAILURES:
        print("  -", f)
    sys.exit(1)
print(f"PREFLIGHT: ALL GREEN ({CHECKS} checks)")