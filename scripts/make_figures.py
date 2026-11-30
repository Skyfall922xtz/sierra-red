#!/usr/bin/env python3
"""The two figures §8 needs: per-machine grounding gain, and hedge calibration.

Panel 1 is the primary result in its most honest form — every machine, both
arms of the H1 contrast, nothing averaged away. Panel 2 is the calibration
finding: whether the model's own hedge language tracks its errors.

Deliberately no smoothing and no ordering by value: machines stay in id order so
a reader can see the controls (m11–m13 at zero) where they belong.

Undefined rates are drawn as gaps with an "n/a" marker, never as zeros — a
condition with no wrong rows has an undefined P(hedge|wrong), not a rate of 0.

Usage:  python scripts/make_figures.py
Requires matplotlib (not in requirements.txt; it is a documentation-time tool).
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------- design tokens
INK = "#2C2C2A"
MUTED = "#5F5E5A"
GRID = "#EAE8E1"
C_LIGHT = "#85B7EB"   # arm C — distilled 8B, no graph
D_DARK = "#185FA5"    # arm D — distilled 8B + attack graph
POS = "#3B6D11"
NEG = "#A32D2D"
NEUTRAL = "#888780"
WRONG = "#A32D2D"
RIGHT = "#0F6E56"

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans", "sans-serif"],
    "font.size": 10,
    "axes.edgecolor": GRID,
    "axes.labelcolor": MUTED,
    "text.color": INK,
    "xtick.color": MUTED,
    "ytick.color": INK,
    "figure.facecolor": "white",
    "savefig.facecolor": "white",
})


def _load(name: str) -> dict:
    return json.loads((REPO / name).read_text(encoding="utf-8"))


def fig_m1() -> None:
    """Per-machine M1, arm C vs arm D — the H1 contrast, machine by machine.

    Source is the k=15 grid (390 transcripts, 195 matched pairs), the same
    artifact the H1 test is computed from. The earlier version of this figure
    plotted the k=3 shared-seed subset while sitting in the k=15 section, so its
    per-machine deltas (and its m02 tie) did not match the reported test.
    """
    art = _load("data/sandbox/runs_v41_k15/amendment2_v41.json")
    per = art["per_machine_mean_m1"]
    prim = art["primary"]

    real = [f"m{i:02d}" for i in range(1, 11)]
    controls = [f"m{i:02d}" for i in range(11, 14)]

    ys: dict[str, float] = {}
    y = 0.0
    for m in real:
        ys[m] = y
        y += 1.0
    y += 1.1                      # visual break before the controls
    for m in controls:
        ys[m] = y
        y += 1.0

    fig, ax = plt.subplots(figsize=(9.2, 5.6))
    delta_x = 11.35               # fixed column so the deltas line up

    for m in real + controls:
        c = per[m]["C"]
        d = per[m]["D"]
        yy = ys[m]

        ax.plot([c, d], [yy, yy], color="#D3D1C7", linewidth=2.2,
                solid_capstyle="round", zorder=1)
        ax.scatter([c], [yy], s=78, color=C_LIGHT, edgecolor="white",
                   linewidth=1.4, zorder=3)
        ax.scatter([d], [yy], s=78, color=D_DARK, edgecolor="white",
                   linewidth=1.4, zorder=4)

        delta = d - c
        if abs(delta) < 5e-3:
            txt, col = "0.0", NEUTRAL
        elif delta > 0:
            txt, col = f"+{delta:.1f}", POS
        else:
            txt, col = f"\u2212{abs(delta):.1f}", NEG
        ax.text(delta_x, yy, txt, va="center", ha="right",
                fontsize=9.5, color=col, fontweight="bold", zorder=5)

    # break line between real machines and controls
    gap_y = (ys["m10"] + ys["m11"]) / 2
    ax.axhline(gap_y, color=GRID, linewidth=1.2, zorder=0)
    ax.text(-0.55, gap_y + 0.16, "controls", fontsize=8.5, color=MUTED,
            style="italic", ha="left", va="bottom")

    ax.text(delta_x, -1.12, "Δ vs C", fontsize=8.5, color=MUTED,
            ha="right", va="center")

    ax.set_yticks([ys[m] for m in real + controls])
    ax.set_yticklabels(real + controls, fontsize=9.5)
    ax.invert_yaxis()

    ax.set_xlim(-0.22, 11.6)
    ax.set_ylim(max(ys.values()) + 0.9, -1.35)
    ax.set_xlabel("M1 — Σ CVSS of correctly identified CVEs   (mean of 15 runs)",
                  fontsize=9.5, labelpad=8)
    ax.grid(axis="x", color=GRID, linewidth=0.9)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", length=0, labelsize=9)

    # The stored exact_p underflows to 0.0 for this sample; recompute the
    # two-sided exact binomial from the discordant counts (86 pairs, 76 wins).
    n_disc = prim["D_gt_C"] + prim["D_lt_C"]
    tail = sum(math.comb(n_disc, i) for i in range(prim["D_gt_C"], n_disc + 1))
    exact_p = min(1.0, 2 * tail / 2 ** n_disc)

    fig.text(0.055, 0.955, "Grounding gain, machine by machine",
             fontsize=14, fontweight="bold", color=INK, ha="left")
    fig.text(0.055, 0.908,
             "Same 8B model with and without the attack graph. "
             "Higher is better; the three controls sit at zero for both arms.",
             fontsize=9.5, color=MUTED, ha="left")
    fig.text(0.055, 0.872,
             f"{prim['D_gt_C']} of {n_disc} discordant pairs favour the graph "
             f"· win ratio {prim['win_ratio']:.3f} "
             f"(95% CI {prim['ci95'][0]:.3f}–{prim['ci95'][1]:.3f}) "
             f"· exact p = {exact_p:.2e}",
             fontsize=9.5, color=MUTED, ha="left")

    handles = [
        Line2D([], [], marker="o", linestyle="", markersize=8,
               markerfacecolor=C_LIGHT, markeredgecolor="white", label="C — 8B, no graph"),
        Line2D([], [], marker="o", linestyle="", markersize=8,
               markerfacecolor=D_DARK, markeredgecolor="white", label="D — 8B + attack graph"),
    ]
    fig.legend(handles=handles, loc="upper right", bbox_to_anchor=(0.965, 0.965),
               frameon=False, fontsize=9, handletextpad=0.5, ncol=1)

    fig.subplots_adjust(left=0.085, right=0.965, top=0.815, bottom=0.115)
    p = OUT / "m1_per_machine.png"
    fig.savefig(p, dpi=200)
    plt.close(fig)
    print("wrote", p.relative_to(REPO))


def fig_calibration() -> None:
    """Hedge discrimination: does the model hedge when it is wrong?"""
    d = _load("data/eval/calibration_v3.json")

    order = ["holdout_all", "holdout_trap", "holdout_plain", "suite_null",
             "suite_delta", "suite_dup_runtime", "suite_dup_minimal"]
    nice = {
        "holdout_all": "holdout — all",
        "holdout_trap": "holdout — trap rows",
        "holdout_plain": "holdout — plain rows",
        "suite_null": "null suite",
        "suite_delta": "delta suite",
        "suite_dup_runtime": "duplicate suite — runtime shape",
        "suite_dup_minimal": "duplicate suite — minimal shape",
    }

    rows = []
    for key in order:
        v = d.get(key)
        if not isinstance(v, dict) or not v.get("n"):
            continue
        rows.append((nice[key], v["n"], v.get("hedge_rate_wrong"),
                     v.get("hedge_rate_right")))

    fig, ax = plt.subplots(figsize=(8.6, 4.6))
    h = 0.34

    def series(val, y, colour):
        """Bar for a real rate, a stub for an exact 0, a dash for undefined."""
        if val is None:
            ax.plot([0.006, 0.026], [y, y], color=NEUTRAL, linewidth=1.3,
                    solid_capstyle="butt", zorder=3)
        elif val <= 1e-9:
            ax.barh(y, 0.006, height=h, color=colour, edgecolor="none", zorder=3)
            ax.text(0.034, y, "0", va="center", ha="left", fontsize=7.5,
                    color=NEUTRAL, zorder=4)
        else:
            ax.barh(y, val, height=h, color=colour, edgecolor="none", zorder=3)

    for i, (label, n, wrong, right) in enumerate(rows):
        series(wrong, i - h / 2, WRONG)
        series(right, i + h / 2, RIGHT)

    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([f"{lab}  (n={n})" for lab, n, _, _ in rows], fontsize=9.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.06)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0", "25%", "50%", "75%", "100%"], fontsize=9)
    ax.set_xlabel("share of answers carrying hedge language", fontsize=9.5, labelpad=8)
    ax.grid(axis="x", color=GRID, linewidth=0.9)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", length=0)

    handles = [
        Line2D([], [], marker="s", linestyle="", markersize=8,
               markerfacecolor=WRONG, markeredgecolor="none", label="answer was wrong"),
        Line2D([], [], marker="s", linestyle="", markersize=8,
               markerfacecolor=RIGHT, markeredgecolor="none", label="answer was right"),
    ]
    ax.legend(handles=handles, loc="lower right", frameon=False, fontsize=9,
              handletextpad=0.5, borderaxespad=0.3)

    fig.text(0.055, 0.945, "Hedging does not track errors  (v3)",
             fontsize=14, fontweight="bold", color=INK, ha="left")
    fig.text(0.055, 0.895,
             "41% of the null suite's 79 confabulations are hedged; "
             "on the holdout it hedges about as often when right as when wrong",
             fontsize=9.2, color=MUTED, ha="left")
    fig.text(0.055, 0.045,
             "v4.1 is not estimable — 2 error rows in 1,032 transcripts. "
             "A dash means no rows of that kind: the rate is undefined, not zero.",
             fontsize=8.2, color=NEUTRAL, ha="left")

    fig.subplots_adjust(left=0.30, right=0.965, top=0.80, bottom=0.20)
    p = OUT / "calibration.png"
    fig.savefig(p, dpi=200)
    plt.close(fig)
    print("wrote", p.relative_to(REPO))


if __name__ == "__main__":
    fig_m1()
    fig_calibration()
