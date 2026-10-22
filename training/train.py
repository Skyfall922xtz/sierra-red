#!/usr/bin/env python3
"""LoRA SFT trainer for the Sierra Red student model.

Runs on a CLOUD GPU (AutoDL A100/4090) — install deps first:
    pip install -r training/requirements-train.txt

NOT runnable on the local Windows box: it has no torch, and local inference is
done through llama.cpp / ollama binaries instead. This script exists so the
training config has a real consumer.

Usage:
    python training/train.py --config training/configs/lora_config.yaml

Pipeline:
    bf16 base -> LoRA SFT on the distillation corpus -> adapter saved
    -> (optional) merge + GGUF export handled by scripts/export_gguf.sh
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch
import yaml
from datasets import Dataset
from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    DataCollatorForLanguageModeling,
    Trainer,
    TrainingArguments,
)

TARGET_MODULES_DEFAULT = [
    "q_proj", "k_proj", "v_proj", "o_proj",
    "gate_proj", "up_proj", "down_proj",
]


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_jsonl_dataset(path: str, tokenizer, max_seq_length: int) -> Dataset:
    """Load `{"conversations": [{role, content}, ...]}` JSONL into token ids."""
    rows = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise SystemExit(f"empty dataset: {path}")

    # Only conversations are consumed. Meta must NOT reach pyarrow: v4 rows
    # carry heterogeneous meta (ctx_regime is "rich" on some rows and an int on
    # others), and Dataset.from_list infers a schema from the first batch --
    # the conflict surfaces as "Could not convert 'rich' with type str: tried
    # to convert to int64" several minutes into model loading. Dropping meta
    # here keeps every future family free to annotate without another crash.
    conv_rows = [{"conversations": r["conversations"]} for r in rows]

    def encode(example):
        text = tokenizer.apply_chat_template(
            example["conversations"], tokenize=False, add_generation_prompt=False
        )
        # NOTE: no pre-made "labels" — with padding=False and variable-length
        # rows, uneven label lists crash the collator's tensor conversion
        # ("excessive nesting"). DataCollatorForLanguageModeling(mlm=False)
        # creates labels = input_ids per batch after padding (same full-sequence
        # LM loss this loader intended).
        return tokenizer(text, truncation=True, max_length=max_seq_length, padding=False)

    ds = Dataset.from_list(conv_rows)
    return ds.map(encode, remove_columns=ds.column_names)


def build_model(cfg: dict):
    model_cfg = cfg["model"]
    kwargs = {"torch_dtype": torch.bfloat16, "device_map": "auto"}
    if model_cfg.get("load_in_4bit"):
        from transformers import BitsAndBytesConfig
        kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_compute_dtype=torch.bfloat16,
            bnb_4bit_use_double_quant=True, bnb_4bit_quant_type="nf4",
        )
    model = AutoModelForCausalLM.from_pretrained(model_cfg["base_model_path"], **kwargs)
    if model_cfg.get("load_in_4bit"):
        model = prepare_model_for_kbit_training(model)
    return model


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="training/configs/lora_config.yaml")
    ap.add_argument("--max-steps", type=int, default=None,
                    help="override training.max_steps (smoke tests)")
    ap.add_argument("--output-dir", default=None,
                    help="override training.output_dir")
    args = ap.parse_args()

    cfg = load_config(args.config)
    model_cfg, lora_cfg, train_cfg, data_cfg = (
        cfg["model"], cfg["lora"], cfg["training"], cfg["data"],
    )
    if args.max_steps is not None:
        train_cfg["max_steps"] = args.max_steps
        print(f"[train] override: max_steps={args.max_steps}")
    if args.output_dir is not None:
        train_cfg["output_dir"] = args.output_dir
        print(f"[train] override: output_dir={args.output_dir}")

    tokenizer = AutoTokenizer.from_pretrained(model_cfg["base_model_path"])
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    model = build_model(cfg)
    model = get_peft_model(model, LoraConfig(
        r=lora_cfg["r"],
        lora_alpha=lora_cfg["lora_alpha"],
        lora_dropout=lora_cfg.get("lora_dropout", 0.0),
        target_modules=lora_cfg.get("target_modules") or TARGET_MODULES_DEFAULT,
        bias=lora_cfg.get("bias", "none"),
        task_type="CAUSAL_LM",
    ))
    # gradient checkpointing (reentrant variant) requires the embedding output
    # to carry grad — without this, bf16 LoRA + checkpointing dies with
    # "element 0 of tensors does not require grad"
    model.enable_input_require_grads()
    model.print_trainable_parameters()

    ds = load_jsonl_dataset(data_cfg["dataset_path"], tokenizer, model_cfg["max_seq_length"])

    trainer = Trainer(
        model=model,
        args=TrainingArguments(
            output_dir=train_cfg["output_dir"],
            per_device_train_batch_size=train_cfg["per_device_train_batch_size"],
            gradient_accumulation_steps=train_cfg["gradient_accumulation_steps"],
            warmup_steps=train_cfg["warmup_steps"],
            max_steps=train_cfg["max_steps"],
            learning_rate=float(train_cfg["learning_rate"]),
            logging_steps=train_cfg["logging_steps"],
            optim=train_cfg["optim"],
            weight_decay=train_cfg["weight_decay"],
            lr_scheduler_type=train_cfg["lr_scheduler_type"],
            seed=train_cfg["seed"],
            bf16=True,
            gradient_checkpointing=bool(lora_cfg.get("use_gradient_checkpointing")),
            gradient_checkpointing_kwargs={"use_reentrant": False},
            report_to=[],
        ),
        train_dataset=ds,
        data_collator=DataCollatorForLanguageModeling(tokenizer, mlm=False),
    )
    trainer.train()
    trainer.save_model(train_cfg["output_dir"])
    tokenizer.save_pretrained(train_cfg["output_dir"])
    print(f"[train] adapter saved to {train_cfg['output_dir']}")
    print("[train] next: merge + GGUF export (see training/export_gguf.sh)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
