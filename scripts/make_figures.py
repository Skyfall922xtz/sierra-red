#!/usr/bin/env python3
"""The two figures §8 needs: per-machine M1 by arm, and hedge calibration.

Panel 1 is the primary result in its most honest form — every machine, every
arm, nothing averaged away. Panel 2 is the calibration finding: whether the
model's own hedge language tracks its errors (P(hedge|wrong) vs P(hedge|right)),
which is the only calibration measurable from the artifacts on disk, since the
summarizer emits no confidence field.

Deliberately no smoothing, no ordering by value: machines stay in id order so a
reader can see the controls (m11-m13 at zero) where they belong.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)

ARM_ORDER = ["A", "B", "C", "D", "E"]
ARM_LABEL = {"A": "A frontier\n(claude-sonnet-4-6)", "B": "B 27B\n(Bonsai)",
             "C": "C 8B", "D": "D 8B+graph", "E": "E 3B+graph"}
ARM_COLOR = {"A": "#7f7f7f", "B": "#c4a484", "C": "#8fa8c8", "D": "#1f4e79", "E": "#a8c8a0"}


def fig_m1():
    data = json.loads((REPO / "data/eval/final_tables.json").read_text(encoding="utf-8"))
    per = data["per_machine"]
    machines = sorted(per["C"])
    width = 0.16

    fig, ax = plt.subplots(figsize=(11, 4.6))
    for i, arm in enumerate(ARM_ORDER):
        vals = [per[arm].get(m, {}).get("m1", 0.0) or 0.0 for m in machines]
        xs = [j + (i - 2) * width for j in range(len(machines))]
        ax.bar(xs, vals, width=width, label=ARM_LABEL[arm].replace("\n", " "),
               color=ARM_COLOR[arm], edgecolor="white", linewidth=0.4)

    ax.set_xticks(range(len(machines)))
    ax.set_xticklabels(machines, fontsize=8)
    ax.set_ylabel("M1 — Σ CVSS of correctly identified CVEs", fontsize=9)
    ax.set_title("Per-machine grounding (M1), mean of runs r1–r3", fontsize=11)
    ax.legend(fontsize=7, ncol=5, frameon=False, loc="upper center",
              bbox_to_anchor=(0.5, -0.10))
    ax.grid(axis="y", alpha=0.25, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    fig.tight_layout()
    p = OUT / "m1_per_machine.png"
    fig.savefig(p, dpi=200)
    plt.close(fig)
    print("wrote", p.relative_to(REPO))


def fig_calibration():
    """Hedge discrimination: does the model hedge when it is wrong?"""
    panels = []
    for label, f in (("v3", "data/eval/calibration_v3.json"),
                     ("v4.1", "data/eval/calibration_v4_1.json")):
        p = REPO / f
        if p.exists():
            panels.append((label, json.loads(p.read_text(encoding="utf-8"))))

    fig, axes = plt.subplots(1, len(panels), figsize=(5.2 * len(panels), 4.0),
                             squeeze=False)
    for ax, (label, d) in zip(axes[0], panels):
        conds, p_wrong, p_right, ns = [], [], [], []
        for k, v in d.items():
            if not isinstance(v, dict) or not v.get("n"):
                continue
            conds.append(k.replace("suite_", "").replace("holdout_", ""))
            p_wrong.append(v.get("hedge_rate_wrong"))
            p_right.append(v.get("hedge_rate_right"))
            ns.append(v["n"])

        xs = range(len(conds))
        ax.bar([x - 0.19 for x in xs],
               [v if v is not None else 0 for v in p_wrong], width=0.36,
               color="#b03030", label="P(hedge | wrong)")
        ax.bar([x + 0.19 for x in xs],
               [v if v is not None else 0 for v in p_right], width=0.36,
               color="#2f6f4f", label="P(hedge | right)")
        ax.set_xticks(list(xs))
        ax.set_xticklabels([f"{c}\n(n={n})" for c, n in zip(conds, ns)], fontsize=7)
        ax.set_ylim(0, 1.05)
        ax.set_ylabel("hedge rate", fontsize=9)
        ax.set_title(f"{label} — hedge language vs correctness", fontsize=10)
        ax.legend(fontsize=7, frameon=False)
        ax.grid(axis="y", alpha=0.25, linewidth=0.6)
        ax.set_axisbelow(True)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        if label == "v4.1":
            ax.text(0.5, 0.5, "not estimable\n(2 error rows total)",
                    transform=ax.transAxes, ha="center", va="center",
                    fontsize=9, color="#444", style="italic")
    fig.tight_layout()
    p = OUT / "calibration.png"
    fig.savefig(p, dpi=200)
    plt.close(fig)
    print("wrote", p.relative_to(REPO))


if __name__ == "__main__":
    fig_m1()
    fig_calibration()
