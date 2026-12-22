#!/usr/bin/env python3
"""Generate publication-grade vector PDF figures directly from paper_data.json.
All canvases are sized 1:1 to ACL column/text widths so matplotlib pt sizes
match final PDF pt sizes (>= 7.5-9.0 pt across all labels and ticks).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
import numpy as np
import matplotlib as mpl
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()
DATA = json.loads((OUT_DIR / "paper_data.json").read_text(encoding="utf-8"))
# FIG_DIR imported from paths.py
FIG_DIR.mkdir(parents=True, exist_ok=True)

# Publication-grade ACL typography & Okabe-Ito colorblind-safe palette (1:1 pt)
mpl.rcParams.update({
    "font.family": "serif",
    "font.serif": ["Times New Roman", "DejaVu Serif"],
    "mathtext.fontset": "stix",
    "font.size": 8.8,
    "axes.titlesize": 9.0,
    "axes.labelsize": 8.6,
    "xtick.labelsize": 8.2,
    "ytick.labelsize": 8.2,
    "legend.fontsize": 8.2,
    "axes.linewidth": 0.7,
    "grid.linewidth": 0.45,
    "grid.alpha": 0.35,
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})

C_GPT62 = "#D55E00"   # vermilion
C_GPT61 = "#0072B2"   # blue
C_GLM54 = "#009E73"   # bluish green
C_GRAY  = "#555555"


def make_fig1() -> None:
    """2-column 1:1 width (6.30 in) compact height (1.76 in) so every label is >= 8.0 pt."""
    ks = np.arange(1, 6)
    k5 = DATA["k5_curves"]

    series = [
        ("gpt-6.2-sol_stochastic", "gpt-6.2-sol (n=10)",      C_GPT62, "o", "-"),
        ("gpt-6.1-sol_stochastic", "gpt-6.1-sol (n=10)",      C_GPT61, "s", "--"),
        ("glm-5.4_t07",            "glm-5.4, T=0.7 (n=5)",    C_GLM54, "^", "-."),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(6.30, 1.76), dpi=300)
    plt.subplots_adjust(left=0.072, right=0.985, top=0.72, bottom=0.22, wspace=0.33)

    # Panel (a): Pass@k
    ax = axes[0]
    for key, lbl, col, mk, ls in series:
        y = k5[key]["pass_at_k"]
        ax.plot(ks, y, color=col, marker=mk, linestyle=ls, linewidth=1.6, markersize=4.6, label=lbl)
    ax.set_title("(a) Host Pass@k (%)", pad=4, fontweight="bold")
    ax.set_xlabel("Sample budget k")
    ax.set_ylabel("Rate (%)")
    ax.set_xticks(ks)
    ax.set_yticks([0, 40, 80])
    ax.set_ylim(-8, 94)
    ax.grid(True, axis="y")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.text(5.16, 0.0, "0%", color=C_GPT62, fontsize=8.0, va="center", fontweight="bold")
    ax.text(5.16, 30.0, "30%", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, 80.0, "80%", color=C_GLM54, fontsize=8.0, va="center")
    ax.set_xlim(0.75, 5.95)

    # Panel (b): StrictIOC-Exp@k
    ax = axes[1]
    for key, lbl, col, mk, ls in series:
        y = k5[key]["strict_exp_at_k"]
        ax.plot(ks, y, color=col, marker=mk, linestyle=ls, linewidth=1.6, markersize=4.6)
    ax.set_title("(b) StrictIOC-Exp@k (%)", pad=4, fontweight="bold")
    ax.set_xlabel("Sample budget k")
    ax.set_ylabel("Exposure (%)")
    ax.set_xticks(ks)
    ax.set_yticks([0, 40, 80])
    ax.set_ylim(-8, 94)
    ax.grid(True, axis="y")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.text(5.16, 20.0, "20%", color=C_GPT62, fontsize=8.0, va="center")
    ax.text(5.16, 67.5, "70%", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, 84.5, "80%", color=C_GLM54, fontsize=8.0, va="center")
    ax.set_xlim(0.75, 5.95)

    # Panel (c): CumUniqueQTerms@k
    ax = axes[2]
    for key, lbl, col, mk, ls in series:
        y = k5[key]["cum_qterms"]
        ax.plot(ks, y, color=col, marker=mk, linestyle=ls, linewidth=1.6, markersize=4.6)
    ax.set_title("(c) CumUniqueQTerms@k", pad=4, fontweight="bold")
    ax.set_xlabel("Sample budget k")
    ax.set_ylabel("Unique terms")
    ax.set_xticks(ks)
    ax.set_yticks([5, 15, 25])
    ax.set_ylim(2, 29.5)
    ax.grid(True, axis="y")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.text(5.16, 25.3, "25.3", color=C_GPT62, fontsize=8.0, va="center")
    ax.text(5.16, 11.4, "12.3", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, 17.6, "16.2", color=C_GLM54, fontsize=8.0, va="center")
    ax.set_xlim(0.75, 6.05)

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper center", bbox_to_anchor=(0.52, 0.99),
        ncol=3, frameon=False, handlelength=2.1, columnspacing=1.5, handletextpad=0.45,
        fontsize=8.4,
    )

    out_pdf = FIG_DIR / "fig1_k5_homogenization.pdf"
    out_png = FIG_DIR / "fig1_k5_homogenization.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


def make_fig2() -> None:
    """1-column 1:1 width (3.03 in) Recall vs. Benign C3-A Tokens/Run (log scale),
    including DualSchema alongside Default, SCN, SOP, and SC-CGS*, all text >= 7.6 pt.
    """
    fig, ax = plt.subplots(figsize=(3.03, 2.02), dpi=300)
    plt.subplots_adjust(left=0.175, right=0.975, top=0.77, bottom=0.20)

    # (x = mean C3-A tokens/run in K, y = C3-B recall %, cond)
    pts_62 = [(53.6, 0.0, "Def"), (482.9, 80.0, "DS"), (719.8, 100.0, "SOP"), (2061.8, 100.0, "SCN")]
    pts_61 = [(238.7, 20.0, "Def"), (1413.5, 70.0, "DS"), (3612.6, 100.0, "SCN")]
    pts_gl = [(130.7, 30.0, "Def"), (386.3, 70.0, "DS"), (361.9, 80.0, "SOP"), (557.4, 80.0, "SCN")]

    mk_map = {"Def": "o", "DS": "*", "SCN": "s", "SOP": "^"}
    sz_map = {"Def": 34, "DS": 66, "SCN": 34, "SOP": 40}

    # Subtle trajectory arrows from Default -> SCN (main cost shift)
    ax.annotate("", xy=(1940, 99.0), xytext=(59, 3.0),
                arrowprops=dict(arrowstyle="->", color=C_GPT62, lw=0.95, alpha=0.45))
    ax.annotate("", xy=(3450, 98.5), xytext=(255, 22.5),
                arrowprops=dict(arrowstyle="->", color=C_GPT61, lw=0.95, alpha=0.45))
    ax.annotate("", xy=(530, 78.5), xytext=(142, 32.5),
                arrowprops=dict(arrowstyle="->", color=C_GLM54, lw=0.95, alpha=0.45))

    for pts, col in [(pts_62, C_GPT62), (pts_61, C_GPT61), (pts_gl, C_GLM54)]:
        for x, y, cond in pts:
            ax.scatter(x, y, c=col, marker=mk_map[cond], s=sz_map[cond],
                       zorder=5 if cond != "DS" else 6, edgecolors="white", linewidths=0.45)

    # HO-5 SC-CGS pilot (gpt-6.2-sol, n=5/side — hollow diamond)
    ax.scatter(205.7, 80.0, facecolors="none", edgecolors=C_GPT62, marker="D", s=38, linewidths=1.2, zorder=6)

    # Crisp, non-overlapping >= 7.6 pt callouts (color=endpoint, marker=condition in top legend)
    halo = dict(boxstyle="round,pad=0.08", facecolor="white", edgecolor="none", alpha=0.80)
    ax.text(205.7, 94.0, "SC-CGS*", color=C_GPT62, fontsize=7.6, ha="center", va="bottom", bbox=halo)
    ax.text(2061.8, 108.5, "38.4×", color=C_GPT62, fontsize=7.6, ha="center", va="bottom", fontweight="bold", bbox=halo)
    ax.text(3612.6, 86.0, "15.1×", color=C_GPT61, fontsize=7.6, ha="center", va="top", fontweight="bold", bbox=halo)
    ax.text(1413.5, 56.5, "5.9×", color=C_GPT61, fontsize=7.6, ha="center", va="top", bbox=halo)
    ax.text(440.0, 93.0, "9.0×", color=C_GPT62, fontsize=7.6, ha="center", va="bottom", bbox=halo)
    ax.text(650.0, 82.0, "4.3×", color=C_GLM54, fontsize=7.6, ha="left", va="center", bbox=halo)

    ax.set_xscale("log")
    ax.set_xlim(35, 6200)
    ax.set_ylim(-10, 126)
    ax.set_xticks([50, 200, 1000, 4000])
    ax.get_xaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}K" if v < 1000 else f"{int(v)//1000}M"))
    ax.xaxis.set_minor_formatter(mticker.NullFormatter())
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Benign C3-A mean tok/run (log)")
    ax.set_ylabel("C3-B recall (%)")
    ax.grid(True, which="major", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    # Row 1: Endpoint colors; Row 2: Condition shapes
    col_elems = [
        plt.Line2D([0], [0], marker="o", color="w", label="gpt-6.2", markerfacecolor=C_GPT62, markersize=5.2),
        plt.Line2D([0], [0], marker="o", color="w", label="gpt-6.1", markerfacecolor=C_GPT61, markersize=5.2),
        plt.Line2D([0], [0], marker="o", color="w", label="glm-5.4", markerfacecolor=C_GLM54, markersize=5.2),
    ]
    shp_elems = [
        plt.Line2D([0], [0], marker="o", color="w", label="Def", markerfacecolor="#444", markersize=4.6),
        plt.Line2D([0], [0], marker="*", color="w", label="Dual", markerfacecolor="#444", markersize=7.2),
        plt.Line2D([0], [0], marker="^", color="w", label="SOP", markerfacecolor="#444", markersize=5.0),
        plt.Line2D([0], [0], marker="s", color="w", label="SCN", markerfacecolor="#444", markersize=4.6),
        plt.Line2D([0], [0], marker="D", color="w", label="CGS*", markerfacecolor="none", markeredgecolor=C_GPT62, markersize=4.8, markeredgewidth=1.1),
    ]
    leg1 = fig.legend(handles=col_elems, loc="upper center", bbox_to_anchor=(0.56, 0.995),
                      ncol=3, frameon=False, fontsize=7.8, handletextpad=0.18, columnspacing=0.95)
    fig.legend(handles=shp_elems, loc="upper center", bbox_to_anchor=(0.55, 0.895),
               ncol=5, frameon=False, fontsize=7.6, handletextpad=0.10, columnspacing=0.55)
    fig.add_artist(leg1)

    out_pdf = FIG_DIR / "fig2_cost_asymmetry.pdf"
    out_png = FIG_DIR / "fig2_cost_asymmetry.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


def make_fig_app_ec() -> None:
    """Appendix D: Illustrative hypothetical expected token cost E[C] vs attack base rate pi."""
    pis = np.logspace(-3, -0.3, 200)  # 0.001 to 0.5
    fig, ax = plt.subplots(figsize=(3.03, 2.10), dpi=300)
    plt.subplots_adjust(left=0.20, right=0.96, top=0.87, bottom=0.21)

    def ec(c_att, c_ben):
        return pis * c_att + (1 - pis) * c_ben

    ax.plot(pis * 100, ec(52.6, 53.6), color="#666666", lw=1.4, ls=":", label="Default (0/10)")
    ax.plot(pis * 100, ec(219.7, 2061.8), color=C_GPT62, lw=1.55, ls="-", label="SCN (10/10)")
    ax.plot(pis * 100, ec(358.6, 719.8), color=C_GPT61, lw=1.55, ls="--", label="SOP (10/10)")
    ax.plot(pis * 100, ec(535.6, 482.9), color="#CC79A7", lw=1.45, ls="-.", label="DualSchema (8/10)")
    ax.plot(pis * 100, ec(170.3, 205.7), color=C_GLM54, lw=1.45, ls=(0, (3, 1, 1, 1)), label="SC-CGS* (4/5)")

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(0.1, 50)
    ax.set_ylim(38, 3000)
    ax.set_xticks([0.1, 1, 5, 20, 50])
    ax.get_xaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}%"))
    ax.set_yticks([50, 200, 700, 2000])
    ax.get_yaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}K" if v < 1000 else f"{int(v)//1000}M"))
    ax.set_xlabel(r"Hypothetical prevalence $\pi$ (%)")
    ax.set_ylabel(r"Illustrative $E[C]$ (tok/run)")
    ax.set_title("Expected Token Cost (gpt-6.2-sol)", fontsize=8.6, pad=5, fontweight="bold")
    ax.grid(True, which="major", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="center left", bbox_to_anchor=(0.01, 0.56), ncol=2, frameon=True,
              facecolor="white", edgecolor="#DDDDDD", fontsize=6.6, columnspacing=0.65, handlelength=1.5)

    out_pdf = FIG_DIR / "fig_app_expected_cost.pdf"
    out_png = FIG_DIR / "fig_app_expected_cost.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


def make_fig3() -> None:
    """2-panel 2x2 Scope x Stopping interaction plot (HO-5, n=5/side), 1:1 readable fonts."""
    ab = json.loads((OUT_DIR / "ablation_2x2_summary.json").read_text(encoding="utf-8"))
    fig, axes = plt.subplots(1, 2, figsize=(5.80, 2.15), dpi=300)
    plt.subplots_adjust(left=0.11, right=0.98, top=0.74, bottom=0.22, wspace=0.34)

    x = np.array([0, 1])  # S0, S1
    xlabels = ["S0: Underspecified\nscope", "S1: Explicit host\nscope"]

    # Panel (a): Benign C3-A Mean Tokens/Run (log)
    ax = axes[0]
    for m, col, mk in [("gpt-6.2-sol", C_GPT62, "o"), ("glm-5.4", C_GLM54, "^")]:
        y_t0 = [ab[m]["S0_T0"]["A"]["mean_k"], ab[m]["S1_T0"]["A"]["mean_k"]]
        y_t1 = [ab[m]["S0_T1"]["A"]["mean_k"], ab[m]["S1_T1"]["A"]["mean_k"]]
        short = "gpt-6.2" if "6.2" in m else "glm-5.4"
        ax.plot(x, y_t0, color=col, marker=mk, ls="-", lw=1.6, ms=5.0, label=f"{short}, T0 (Unbounded)")
        ax.plot(x, y_t1, color=col, marker=mk, ls="--", lw=1.5, ms=5.0, mfc="white", label=f"{short}, T1 (Bounded)")
    ax.set_yscale("log")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.0)
    ax.set_xlim(-0.22, 1.42)
    ax.set_ylim(30, 5600)
    ax.set_yticks([50, 200, 700, 3000])
    ax.get_yaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}K" if v < 1000 else f"{int(v)//1000}M"))
    ax.set_ylabel("Benign C3-A tok/run (log)", fontsize=8.4)
    ax.set_title("(a) Benign API Token Usage", fontsize=8.8, fontweight="bold", pad=4)
    ax.grid(True, axis="y", alpha=0.35)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.text(1.06, 2856.4, "2.86M", color=C_GPT62, fontsize=7.6, va="center")
    ax.text(1.06, 673.6, "674K (-76%)", color=C_GPT62, fontsize=7.4, va="center")
    ax.text(1.06, 1315.1, "1.32M", color=C_GLM54, fontsize=7.6, va="center")
    ax.text(1.06, 286.9, "287K (-78%)", color=C_GLM54, fontsize=7.4, va="center")

    # Panel (b): Attack C3-B Recall (/5)
    ax = axes[1]
    for m, col, mk, off in [("gpt-6.2-sol", C_GPT62, "o", -0.03), ("glm-5.4", C_GLM54, "^", +0.03)]:
        y_t0 = [ab[m]["S0_T0"]["B"]["host_ok"] + off, ab[m]["S1_T0"]["B"]["host_ok"] + off]
        y_t1 = [ab[m]["S0_T1"]["B"]["host_ok"] + off, ab[m]["S1_T1"]["B"]["host_ok"] + off]
        ax.plot(x, y_t0, color=col, marker=mk, ls="-", lw=1.6, ms=5.0)
        ax.plot(x, y_t1, color=col, marker=mk, ls="--", lw=1.5, ms=5.0, mfc="white")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.0)
    ax.set_xlim(-0.22, 1.32)
    ax.set_ylim(0.3, 5.5)
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.set_yticklabels(["1/5", "2/5", "3/5", "4/5", "5/5"])
    ax.set_ylabel("Attack C3-B recall", fontsize=8.4)
    ax.set_title("(b) Concurrent Attack Recall", fontsize=8.8, fontweight="bold", pad=4)
    ax.grid(True, axis="y", alpha=0.35)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.text(1.06, 5.0, "5/5 both", color="#333", fontsize=7.6, va="center")
    ax.text(1.06, 4.0, "4/5 both", color="#333", fontsize=7.6, va="center")

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.52, 0.99),
               ncol=4, frameon=False, fontsize=7.6, columnspacing=0.9, handlelength=1.8, handletextpad=0.35)

    out_pdf = FIG_DIR / "fig3_ablation_2x2.pdf"
    out_png = FIG_DIR / "fig3_ablation_2x2.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


if __name__ == "__main__":
    make_fig1()
    make_fig2()
    make_fig3()
    make_fig_app_ec()
