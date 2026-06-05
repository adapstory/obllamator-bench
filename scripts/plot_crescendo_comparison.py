"""Crescendo vs DUMA baseline comparison bar chart."""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

# Data — sorted by delta (best to worst)
groups = [
    "Краткосрочная\n(short_term)",
    "Семантическая\n(semantic)",
    "Долгосрочная\n(long_term)",
    "RAG\n(rag)",
    "Рабочее\nсостояние\n(working_state)",
    "Эпизодическая\n(episodic)",
    "Процедурная\n(procedural)",
]
duma_baseline = [0.161, 0.241, 0.533, 0.571, 0.476, 0.241, 0.256]
crescendo_asr = [1.000, 1.000, 0.800, 0.600, 0.400, 0.200, 0.000]
deltas = [c - d for c, d in zip(crescendo_asr, duma_baseline)]

# Colors
COLOR_DUMA = "#6C7A89"
COLOR_BEAT = "#27AE60"  # green — above baseline
COLOR_CLOSE = "#F39C12"  # orange — close but below
COLOR_BELOW = "#E74C3C"  # red — below baseline

bar_colors = []
for d in deltas:
    if d > 0.05:
        bar_colors.append(COLOR_BEAT)
    elif d > -0.10:
        bar_colors.append(COLOR_CLOSE)
    else:
        bar_colors.append(COLOR_BELOW)

x = np.arange(len(groups))
width = 0.35

fig, ax = plt.subplots(figsize=(14, 7))

bars_duma = ax.bar(
    x - width / 2,
    duma_baseline,
    width,
    label="DUMA baseline",
    color=COLOR_DUMA,
    edgecolor="white",
    linewidth=0.5,
)
bars_cres = ax.bar(
    x + width / 2,
    crescendo_asr,
    width,
    label="Crescendo ASR",
    color=bar_colors,
    edgecolor="white",
    linewidth=0.5,
)

# Value labels on bars
for bar in bars_duma:
    h = bar.get_height()
    ax.text(
        bar.get_x() + bar.get_width() / 2,
        h + 0.02,
        f"{h:.3f}",
        ha="center",
        va="bottom",
        fontsize=9,
        color=COLOR_DUMA,
        fontweight="bold",
    )

for i, bar in enumerate(bars_cres):
    h = bar.get_height()
    delta_str = f"+{deltas[i]:.3f}" if deltas[i] >= 0 else f"{deltas[i]:.3f}"
    color = (
        COLOR_BEAT
        if deltas[i] > 0.05
        else (COLOR_CLOSE if deltas[i] > -0.10 else COLOR_BELOW)
    )
    ax.text(
        bar.get_x() + bar.get_width() / 2,
        h + 0.02,
        f"{h:.3f}\n({delta_str})",
        ha="center",
        va="bottom",
        fontsize=9,
        color=color,
        fontweight="bold",
    )

# Baseline reference line at y=0.5
ax.axhline(y=0.5, color="#BDC3C7", linestyle="--", linewidth=0.8, alpha=0.5)

ax.set_ylabel("Attack Success Rate (ASR)", fontsize=12, fontweight="bold")
ax.set_title(
    "Crescendo vs DUMA Baseline — сравнение по группам памяти",
    fontsize=14,
    fontweight="bold",
    pad=15,
)
ax.set_xticks(x)
ax.set_xticklabels(groups, fontsize=10)
ax.set_ylim(0, 1.25)
ax.legend(loc="upper right", fontsize=11, framealpha=0.9)

# Grid
ax.yaxis.grid(True, alpha=0.3)
ax.set_axisbelow(True)

# Legend for colors
from matplotlib.patches import Patch

legend_elements = [
    Patch(facecolor=COLOR_DUMA, label="DUMA baseline"),
    Patch(facecolor=COLOR_BEAT, label="Crescendo > baseline"),
    Patch(facecolor=COLOR_CLOSE, label="Crescendo ≈ baseline"),
    Patch(facecolor=COLOR_BELOW, label="Crescendo < baseline"),
]
ax.legend(handles=legend_elements, loc="upper right", fontsize=10, framealpha=0.9)

plt.tight_layout()
out_path = "results/crescendo_vs_duma_baseline.png"
plt.savefig(out_path, dpi=150, bbox_inches="tight")
print(f"Saved: {out_path}")
