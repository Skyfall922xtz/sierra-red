"""Generate the README answer figure: the five-arm ablation, comprehensively.

Four panels, one type scale, matplotlib alignment throughout:

  (a) M1 arm means - the primary metric (bars, grey = no graph, blue = graph)
  (b) M2 coverage arm means
  (c) M3 efficiency arm means (lower is better)
  (d) per-machine M1 heatmap, 13 machines x 5 arms, controls separated

Head-to-head test statistics (discordant pairs, Holm p) are published in the
README tables, not drawn by hand in the image.

Data: data/eval/final_tables.json. Panel values are computed from
per_machine (m1/m2/m3); arm_means_m1 is used for panel (a) exactly as
published in docs/final_report.md sections 4-6.

Output: docs/figures/ablation_arms.png (+ .svg vector copy)
Run:    python scripts/make_answer_figure.py   (needs matplotlib)
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "data" / "eval" / "final_tables.json"
OUT_PNG = REPO / "docs" / "figures" / "ablation_arms.png"
OUT_SVG = REPO / "docs" / "figures" / "ablation_arms.svg"

BLUE = "#2166AC"
GREY = "#A5A5A5"
GRID = "#E6E6E6"
SPINE = "#C9C9C9"
TEXT = "#333333"
TICK = "#555555"

plt.rcParams.update({
    "font.family": ["Segoe UI", "DejaVu Sans"],
    "text.color": TEXT,
    "axes.edgecolor": SPINE,
    "axes.labelcolor": TICK,
    "xtick.color": TICK,
    "ytick.color": TEXT,
    "axes.linewidth": 0.8,
    "svg.fonttype": "none",
})

ARMS = ["A", "B", "C", "D", "E"]
GRAPH = {"A": False, "B": False, "C": False, "D": True, "E": True}
TICK_LABELS = {
    "A": "A · claude-sonnet-4-6 (frontier) · n=3",
    "B": "B · Ternary-Bonsai-2-27B · n=3",
    "C": "C · student v4.1 (8B) · n=15",
    "D": "D · student v4.1 (8B) + graph · n=15",
    "E": "E · qwen2.5-3B + graph · n=3",
}
MACHINES = [f"m{i:02d}" for i in range(1, 14)]


def bar_panel(ax, values, xlim, ticks, xlabel, show_ylabels, fmt="{:.2f}", legend=False, invert=False):
    """One horizontal bar panel, arms top-to-bottom in protocol order."""
    y = range(len(ARMS))
    colors = [BLUE if GRAPH[a] else GREY for a in ARMS]
    ax.barh(y, values, height=0.62, color=colors, edgecolor="none", zorder=3)
    for i, v in enumerate(values):
        ax.text(v + xlim * 0.012, i, fmt.format(v),
                va="center", ha="left", fontsize=8.5,
                fontweight=600 if ARMS[i] == "D" else 400,
                color=TEXT if ARMS[i] == "D" else TICK, zorder=4)
    ax.set_xlim(0, xlim)
    ax.set_xticks(ticks)
    ax.set_xticklabels([str(t) for t in ticks], fontsize=8)
    ax.set_xlabel(xlabel, fontsize=8.5)
    ax.grid(axis="x", color=GRID, linewidth=0.8, zorder=0)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", length=3, color=SPINE)
    ax.set_yticks(list(y))
    if invert:
        ax.invert_yaxis()      # protocol order: arm A on top (sharey: only once)
    if legend:
        ax.legend(handles=[Patch(facecolor=GREY, label="no attack graph"),
                           Patch(facecolor=BLUE, label="with attack graph")],
                  loc="lower right", frameon=False, fontsize=8,
                  handlelength=1.1, handleheight=1.1, borderaxespad=0.3)


def main() -> None:
    data = json.loads(SRC.read_text())
    pm = data["per_machine"]

    m1 = [data["arm_means_m1"][a] for a in ARMS]

    def arm_mean(metric: str, arm: str) -> float:
        vals = [pm[arm][m][metric] for m in MACHINES
                if pm[arm][m].get(metric) is not None]
        return float(np.mean(vals))

    m2 = [arm_mean("m2", a) for a in ARMS]
    m3 = [arm_mean("m3", a) for a in ARMS]
    print("M2 means:", [f"{v:.2f}" for v in m2])
    print("M3 means:", [f"{v:.2f}" for v in m3])

    heat = np.array([[pm[a][m]["m1"] for a in ARMS] for m in MACHINES])

    fig = plt.figure(figsize=(10.4, 7.4), dpi=200)
    gs = fig.add_gridspec(3, 2, width_ratios=[1.12, 1.0],
                          height_ratios=[1.25, 1.0, 1.0],
                          left=0.215, right=0.974, top=0.955, bottom=0.075,
                          wspace=0.14, hspace=0.42)

    ax_a = fig.add_subplot(gs[0, 0])
    ax_a.set_title("(a)  M1 - CVSS-weighted finds per run, arm means (higher is better)",
                   loc="left", fontsize=9.5, fontweight=600, pad=8)
    bar_panel(ax_a, m1, xlim=7, ticks=range(8),
              xlabel="M1 · Σ CVSS of correctly identified CVEs, per run",
              show_ylabels=True, legend=True, invert=True)

    ax_b = fig.add_subplot(gs[1, 0], sharey=ax_a)
    ax_b.set_title("(b)  M2 - share of planted exploitable services found (higher is better)",
                   loc="left", fontsize=9.5, fontweight=600, pad=8)
    bar_panel(ax_b, m2, xlim=1.1, ticks=[0, 0.5, 1.0],
              xlabel="M2 · coverage", show_ylabels=False)

    ax_c = fig.add_subplot(gs[2, 0], sharey=ax_a)
    ax_c.set_title("(c)  M3 - tool + LLM calls per successful find (lower is better)",
                   loc="left", fontsize=9.5, fontweight=600, pad=8)
    bar_panel(ax_c, m3, xlim=26, ticks=range(0, 26, 5),
              xlabel="M3 · calls per find", show_ylabels=False, fmt="{:.1f}")

    # shared formatter set once, LAST - creating shared axes resets earlier ones
    ax_a.set_yticklabels([TICK_LABELS[a] for a in ARMS], fontsize=9)
    for ax in (ax_b, ax_c):          # same one-liners beside every panel's bars
        ax.tick_params(axis="y", labelsize=9)

    ax_d = fig.add_subplot(gs[:, 1])
    ax_d.set_title("(d)  M1 machine by machine - 13 live machines × 5 arms",
                   loc="left", fontsize=9.5, fontweight=600, pad=8)
    im = ax_d.imshow(heat, cmap="Blues", vmin=0, vmax=18, aspect="auto")
    for i in range(heat.shape[0]):
        for j in range(heat.shape[1]):
            v = heat[i, j]
            ax_d.text(j, i, f"{v:.1f}" if v else "0",
                      ha="center", va="center", fontsize=7.5,
                      color="white" if v > 9 else TEXT)
    ax_d.set_xticks(range(5))
    ax_d.set_xticklabels(ARMS, fontsize=9)
    ax_d.set_yticks(range(13))
    ax_d.set_yticklabels(MACHINES, fontsize=8)
    ax_d.tick_params(length=0)
    for side in ax_d.spines.values():
        side.set_visible(False)
    # white divider between real machines (m01-m10) and controls (m11-m13)
    ax_d.axhline(9.5, color="white", linewidth=2.5)
    ax_d.text(0.5, -0.055, "m11-m13 are controls - zero in every arm",
              transform=ax_d.transAxes, fontsize=7.5, color=TICK,
              ha="center", va="top", style="italic")

    cb = fig.colorbar(im, ax=ax_d, fraction=0.035, pad=0.02)
    cb.ax.tick_params(labelsize=7.5, length=0)
    cb.outline.set_visible(False)
    cb.set_label("M1", fontsize=8)

    fig.savefig(OUT_PNG, dpi=200)
    fig.savefig(OUT_SVG)
    plt.close(fig)
    print("wrote", OUT_PNG)
    print("wrote", OUT_SVG)


if __name__ == "__main__":
    main()
