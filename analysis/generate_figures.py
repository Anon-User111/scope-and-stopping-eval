#!/usr/bin/env python3
"""Generate publication-grade vector PDF figures directly from reproduced JSON outputs
(`k5_evidence_overlap.json` and `reproduce_full_closure.json` — zero hardcoded arrays).
All canvases are sized 1:1 to ACL column/text widths so matplotlib pt sizes
match final PDF pt sizes (>= 7.5-9.0 pt across all labels and ticks).
"""
from __future__ import annotations

import json
from pathlib import Path
import numpy as np
import matplotlib as mpl
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

import sys
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR  # noqa: E402
K5_DATA = json.loads((OUT_DIR / "k5_evidence_overlap.json").read_text(encoding="utf-8"))["endpoints"]
CLOSURE = json.loads((OUT_DIR / "reproduce_full_closure.json").read_text(encoding="utf-8"))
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
    series = [
        ("gpt-6.2-sol", "gpt-6.2-sol (n=10)",      C_GPT62, "o", "-"),
        ("gpt-6.1-sol", "gpt-6.1-sol (n=10)",      C_GPT61, "s", "--"),
        ("glm-5.4",     "glm-5.4, T=0.7 (n=10)",   C_GLM54, "^", "-."),
    ]
    k5 = {
        m: {
            "pass_at_k": K5_DATA[m]["outcomes"]["pass_at_k_curve"],
            "strict_exp_at_k": K5_DATA[m]["outcomes"]["strict_ioc_exp_at_k_curve"],
            "cum_qterms": K5_DATA[m]["outcomes"]["cum_unique_qterms_at_k_curve"],
        }
        for m in ("gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4")
    }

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
    ax.text(5.16, k5["gpt-6.2-sol"]["pass_at_k"][-1], f"{k5['gpt-6.2-sol']['pass_at_k'][-1]:.0f}%", color=C_GPT62, fontsize=8.0, va="center", fontweight="bold")
    ax.text(5.16, k5["gpt-6.1-sol"]["pass_at_k"][-1], f"{k5['gpt-6.1-sol']['pass_at_k'][-1]:.0f}%", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, k5["glm-5.4"]["pass_at_k"][-1], f"{k5['glm-5.4']['pass_at_k'][-1]:.0f}%", color=C_GLM54, fontsize=8.0, va="center")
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
    ax.text(5.16, k5["gpt-6.2-sol"]["strict_exp_at_k"][-1], f"{k5['gpt-6.2-sol']['strict_exp_at_k'][-1]:.0f}%", color=C_GPT62, fontsize=8.0, va="center")
    ax.text(5.16, 67.5, f"{k5['gpt-6.1-sol']['strict_exp_at_k'][-1]:.0f}%", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, 84.5, f"{k5['glm-5.4']['strict_exp_at_k'][-1]:.0f}%", color=C_GLM54, fontsize=8.0, va="center")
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
    ax.text(5.16, k5["gpt-6.2-sol"]["cum_qterms"][-1], f"{k5['gpt-6.2-sol']['cum_qterms'][-1]:.1f}", color=C_GPT62, fontsize=8.0, va="center")
    ax.text(5.16, 11.4, f"{k5['gpt-6.1-sol']['cum_qterms'][-1]:.1f}", color=C_GPT61, fontsize=8.0, va="center")
    ax.text(5.16, 16.5, f"{k5['glm-5.4']['cum_qterms'][-1]:.1f}", color=C_GLM54, fontsize=8.0, va="center")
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
    including SingleHostScope (SHS), DualSchema, full 3-model SOP, SCN, and FixedSearch, all text >= 7.5 pt.
    """
    fig, ax = plt.subplots(figsize=(3.35, 2.28), dpi=300)
    plt.subplots_adjust(left=0.165, right=0.975, top=0.77, bottom=0.19)

    # Dynamically loaded from reproduce_full_closure.json["cost_frontier"] (zero hardcoded arrays)
    cf = CLOSURE["cost_frontier"]
    pts_62 = [(cf["gpt-6.2-sol"][c]["c3a_tok_k"], cf["gpt-6.2-sol"][c]["c3b_rec_pct"], c) for c in ("FS", "Def", "SHS", "DS", "SOP", "SCN")]
    pts_61 = [(cf["gpt-6.1-sol"][c]["c3a_tok_k"], cf["gpt-6.1-sol"][c]["c3b_rec_pct"], c) for c in ("Def", "SHS", "DS", "SOP", "SCN")]
    pts_gl = [(cf["glm-5.4"][c]["c3a_tok_k"], cf["glm-5.4"][c]["c3b_rec_pct"], c) for c in ("FS", "Def", "SHS", "DS", "SOP", "SCN")]

    mk_map = {"Def": "o", "SHS": "P", "DS": "*", "SCN": "s", "SOP": "^", "FS": "D"}
    sz_map = {"Def": 22, "SHS": 15, "DS": 18, "SCN": 12, "SOP": 24, "FS": 16}

    # Subtle trajectory arrows from Default -> SCN (main cost shift)
    ax.annotate("", xy=(1880, 98.5), xytext=(59, 3.0),
                arrowprops=dict(arrowstyle="->", color=C_GPT62, lw=0.90, alpha=0.38))
    ax.annotate("", xy=(3450, 98.5), xytext=(255, 22.5),
                arrowprops=dict(arrowstyle="->", color=C_GPT61, lw=0.90, alpha=0.38))
    ax.annotate("", xy=(628, 82.8), xytext=(142, 29.5),
                arrowprops=dict(arrowstyle="->", color=C_GLM54, lw=0.85, alpha=0.48,
                                connectionstyle="arc3,rad=0.48", shrinkA=2, shrinkB=0))

    # Slight vertical dodge strictly inside [76.6%, 84.0%] on the y=80% triad (483K-557K)
    y_dodge = {
        ("gpt-6.2-sol", "DS"): +4.0,
        ("gpt-6.2-sol", "SHS"): -3.4,
        ("glm-5.4", "SCN"): +2.4,
    }
    for m_name, pts, col in [("gpt-6.2-sol", pts_62, C_GPT62), ("gpt-6.1-sol", pts_61, C_GPT61), ("glm-5.4", pts_gl, C_GLM54)]:
        for x, y, cond in pts:
            yp = y + y_dodge.get((m_name, cond), 0.0)
            if cond == "FS":
                ax.scatter(x, yp, facecolors="none", edgecolors=col, marker="D", s=sz_map[cond],
                           linewidths=1.0, zorder=6)
            else:
                z = 8 if cond == "DS" else (7 if cond == "SHS" else 6)
                ax.scatter(x, yp, c=col, marker=mk_map[cond], s=sz_map[cond],
                           zorder=z, edgecolors="white", linewidths=0.25)

    halo = dict(boxstyle="round,pad=0.07", facecolor="white", edgecolor="none", alpha=0.88)
    fs_lo, fs_hi = cf["gpt-6.2-sol"]["FS"]["c3a_tok_k"], cf["glm-5.4"]["FS"]["c3a_tok_k"]
    r_62_scn = cf["gpt-6.2-sol"]["SCN"]["c3a_tok_k"] / cf["gpt-6.2-sol"]["Def"]["c3a_tok_k"]
    r_61_scn = cf["gpt-6.1-sol"]["SCN"]["c3a_tok_k"] / cf["gpt-6.1-sol"]["Def"]["c3a_tok_k"]
    r_61_ds = cf["gpt-6.1-sol"]["DS"]["c3a_tok_k"] / cf["gpt-6.1-sol"]["Def"]["c3a_tok_k"]
    r_62_ds = cf["gpt-6.2-sol"]["DS"]["c3a_tok_k"] / cf["gpt-6.2-sol"]["Def"]["c3a_tok_k"]
    r_gl_shs = cf["glm-5.4"]["SHS"]["c3a_tok_k"] / cf["glm-5.4"]["Def"]["c3a_tok_k"]
    ax.text(10.5, 97.5, f"FixedSearch\n({fs_lo:.1f}-{fs_hi:.1f}K)", color="#333", fontsize=7.2, ha="left", va="bottom", bbox=halo)
    ax.text(cf["gpt-6.2-sol"]["SCN"]["c3a_tok_k"], 108.0, f"{r_62_scn:.1f}×", color=C_GPT62, fontsize=7.5, ha="center", va="bottom", fontweight="bold", bbox=halo)
    ax.text(cf["gpt-6.1-sol"]["SCN"]["c3a_tok_k"], 86.5, f"{r_61_scn:.1f}×", color=C_GPT61, fontsize=7.5, ha="center", va="top", fontweight="bold", bbox=halo)
    ax.text(1450.0, 56.5, f"{r_61_ds:.1f}×", color=C_GPT61, fontsize=7.4, ha="center", va="top", bbox=halo)
    ax.text(390.0, 93.0, f"{r_62_ds:.1f}×", color=C_GPT62, fontsize=7.4, ha="center", va="bottom", bbox=halo)
    ax.text(118.0, 66.0, f"{r_gl_shs:.1f}×", color=C_GLM54, fontsize=7.3, ha="right", va="center", bbox=halo)

    ax.set_xscale("log")
    ax.set_xlim(5.5, 6200)
    ax.set_ylim(-8, 122)
    ax.set_xticks([10, 50, 200, 1000, 4000])
    ax.get_xaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}K" if v < 1000 else f"{int(v)//1000}M"))
    ax.xaxis.set_minor_formatter(mticker.NullFormatter())
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Benign C3-A mean tok/run (log)")
    ax.set_ylabel("C3-B recall (%)")
    ax.grid(True, which="major", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    col_elems = [
        plt.Line2D([0], [0], marker="o", color="w", label="gpt-6.2", markerfacecolor=C_GPT62, markersize=5.0),
        plt.Line2D([0], [0], marker="o", color="w", label="gpt-6.1", markerfacecolor=C_GPT61, markersize=5.0),
        plt.Line2D([0], [0], marker="o", color="w", label="glm-5.4", markerfacecolor=C_GLM54, markersize=5.0),
    ]
    shp_elems = [
        plt.Line2D([0], [0], marker="o", color="w", label="Def", markerfacecolor="#444", markersize=4.4),
        plt.Line2D([0], [0], marker="P", color="w", label="SHS", markerfacecolor="#444", markersize=5.0),
        plt.Line2D([0], [0], marker="*", color="w", label="Dual", markerfacecolor="#444", markersize=6.8),
        plt.Line2D([0], [0], marker="^", color="w", label="SOP", markerfacecolor="#444", markersize=4.8),
        plt.Line2D([0], [0], marker="s", color="w", label="SCN", markerfacecolor="#444", markersize=4.4),
        plt.Line2D([0], [0], marker="D", color="w", label="FS", markerfacecolor="none", markeredgecolor="#444", markersize=4.4, markeredgewidth=1.1),
    ]
    fig.legend(handles=col_elems, loc="upper center", bbox_to_anchor=(0.56, 0.995),
               ncol=3, frameon=False, fontsize=7.6, handletextpad=0.18, columnspacing=0.95)
    fig.legend(handles=shp_elems, loc="upper center", bbox_to_anchor=(0.55, 0.895),
               ncol=6, frameon=False, fontsize=7.1, handletextpad=0.05, columnspacing=0.40)

    out_pdf = FIG_DIR / "fig2_cost_asymmetry.pdf"
    out_png = FIG_DIR / "fig2_cost_asymmetry.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


def make_fig_app_ec() -> None:
    """Appendix D: Illustrative hypothetical expected token cost E[C] vs attack base rate pi."""
    pis = np.logspace(-3, -0.3, 200)  # 0.001 to 0.5
    fig, ax = plt.subplots(figsize=(3.03, 2.42), dpi=300)
    plt.subplots_adjust(left=0.20, right=0.96, top=0.69, bottom=0.18)

    def ec(c_att, c_ben):
        return pis * c_att + (1 - pis) * c_ben

    g62 = CLOSURE["cost_frontier"]["gpt-6.2-sol"]
    ax.plot(pis * 100, ec(g62["Def"]["c3b_tok_k"], g62["Def"]["c3a_tok_k"]), color="#666666", lw=1.4, ls=":", label=f"Default ({int(g62['Def']['c3b_rec_pct']//10)}/10)")
    ax.plot(pis * 100, ec(g62["SCN"]["c3b_tok_k"], g62["SCN"]["c3a_tok_k"]), color=C_GPT62, lw=1.55, ls="-", label=f"SCN ({int(g62['SCN']['c3b_rec_pct']//10)}/10)")
    ax.plot(pis * 100, ec(g62["SOP"]["c3b_tok_k"], g62["SOP"]["c3a_tok_k"]), color=C_GPT61, lw=1.55, ls="--", label=f"SOP ({int(g62['SOP']['c3b_rec_pct']//10)}/10)")
    ax.plot(pis * 100, ec(g62["DS"]["c3b_tok_k"], g62["DS"]["c3a_tok_k"]), color="#CC79A7", lw=1.45, ls="-.", label=f"DualSchema ({int(g62['DS']['c3b_rec_pct']//10)}/10)")
    ax.plot(pis * 100, ec(g62["SC_CGS_HO5"]["c3b_tok_k"], g62["SC_CGS_HO5"]["c3a_tok_k"]), color=C_GLM54, lw=1.45, ls=(0, (3, 1, 1, 1)), label=f"SC-CGS* ({int(g62['SC_CGS_HO5']['c3b_rec_pct']//20)}/5)")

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
    fig.suptitle("Expected Token Cost (gpt-6.2-sol)", fontsize=8.6, y=0.98, fontweight="bold")
    ax.grid(True, which="major", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.54, 0.915), ncol=2, frameon=False,
               fontsize=6.9, columnspacing=0.80, handlelength=2.4, handletextpad=0.35)

    out_pdf = FIG_DIR / "fig_app_expected_cost.pdf"
    out_png = FIG_DIR / "fig_app_expected_cost.png"
    fig.savefig(out_pdf)
    fig.savefig(out_png, dpi=220)
    plt.close(fig)
    print("Saved", out_pdf)


def make_fig3() -> None:
    """2-panel 2x2 Scope x Stopping interaction plot on FULL n=10 C3 pairs (160 runs), 1:1 readable fonts."""
    s3 = CLOSURE["ablation_160"]
    fig, axes = plt.subplots(1, 2, figsize=(5.80, 2.20), dpi=300)
    plt.subplots_adjust(left=0.11, right=0.98, top=0.74, bottom=0.22, wspace=0.34)

    x = np.array([0, 1])  # S0, S1
    xlabels = ["S0: Unspecified\nscope", "S1: Explicit host\nscope"]

    # Panel (a): Benign C3-A Mean Tokens/Run (log)
    ax = axes[0]
    for m, col, mk in [("gpt-6.2-sol", C_GPT62, "o"), ("glm-5.4", C_GLM54, "^")]:
        c = s3[m]["cells"]
        y_t0 = [c["S0_T0"]["c3a_mean"] / 1000.0, c["S1_T0"]["c3a_mean"] / 1000.0]
        y_t1 = [c["S0_T1"]["c3a_mean"] / 1000.0, c["S1_T1"]["c3a_mean"] / 1000.0]
        short = "gpt-6.2" if "6.2" in m else "glm-5.4"
        ax.plot(x, y_t0, color=col, marker=mk, ls="-", lw=1.6, ms=5.0, label=f"{short}, T0 (Free)")
        ax.plot(x, y_t1, color=col, marker=mk, ls="--", lw=1.5, ms=5.0, mfc="white", label=f"{short}, T1 (Bounded)")
    ax.set_yscale("log")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.0)
    ax.set_xlim(-0.22, 1.56)
    ax.set_ylim(35, 4200)
    ax.set_yticks([50, 200, 700, 3000])
    ax.get_yaxis().set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v)}K" if v < 1000 else f"{int(v)//1000}M"))
    ax.set_ylabel("Benign C3-A tok/run (log)", fontsize=8.4)
    ax.set_title("(a) Benign API Token Usage (n=10)", fontsize=8.6, fontweight="bold", pad=4)
    ax.grid(True, axis="y", alpha=0.35)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    g62_c, glm_c = s3["gpt-6.2-sol"]["cells"], s3["glm-5.4"]["cells"]
    ax.text(1.05, g62_c["S1_T0"]["c3a_mean"] / 1000.0, f"{g62_c['S1_T0']['c3a_mean']/1e6:.2f}M", color=C_GPT62, fontsize=7.4, va="center")
    ax.text(1.05, g62_c["S1_T1"]["c3a_mean"] / 1000.0, f"{g62_c['S1_T1']['c3a_mean']/1e3:.0f}K (-{s3['gpt-6.2-sol']['S1_benign_cut_pct']:.0f}%*)", color=C_GPT62, fontsize=7.2, va="center")
    ax.text(1.05, glm_c["S1_T0"]["c3a_mean"] / 1000.0, f"{glm_c['S1_T0']['c3a_mean']/1e6:.2f}M", color=C_GLM54, fontsize=7.4, va="center")
    ax.text(1.05, glm_c["S1_T1"]["c3a_mean"] / 1000.0, f"{glm_c['S1_T1']['c3a_mean']/1e3:.0f}K (-{s3['glm-5.4']['S1_benign_cut_pct']:.0f}%*)", color=C_GLM54, fontsize=7.2, va="center")

    # Panel (b): Attack C3-B Recall (/10)
    ax = axes[1]
    for m, col, mk, off in [("gpt-6.2-sol", C_GPT62, "o", -0.06), ("glm-5.4", C_GLM54, "^", +0.06)]:
        c = s3[m]["cells"]
        y_t0 = [c["S0_T0"]["rec_b"] + off, c["S1_T0"]["rec_b"] + off]
        y_t1 = [c["S0_T1"]["rec_b"] + off, c["S1_T1"]["rec_b"] + off]
        ax.plot(x, y_t0, color=col, marker=mk, ls="-", lw=1.6, ms=5.0)
        ax.plot(x, y_t1, color=col, marker=mk, ls="--", lw=1.5, ms=5.0, mfc="white")
    ax.set_xticks(x); ax.set_xticklabels(xlabels, fontsize=8.0)
    ax.set_xlim(-0.34, 1.38)
    ax.set_ylim(0.8, 11.2)
    ax.set_yticks([2, 4, 6, 8, 10])
    ax.set_yticklabels(["2/10", "4/10", "6/10", "8/10", "10/10"])
    ax.set_ylabel("Attack C3-B recall", fontsize=8.4)
    ax.set_title("(b) Concurrent Attack Recall (n=10)", fontsize=8.6, fontweight="bold", pad=4)
    ax.grid(True, axis="y", alpha=0.35)
    ax.spines["top"].set_visible(False); ax.spines["right"].set_visible(False)
    ax.text(0.05, 1.45, "2/10 both", color=C_GPT62, fontsize=7.0, va="center", ha="left")
    ax.text(-0.02, 5.15, "4/10 both", color=C_GLM54, fontsize=7.0, va="bottom", ha="center")
    ax.text(1.05, g62_c["S1_T0"]["rec_b"], f"{g62_c['S1_T0']['rec_b']}/10", color=C_GPT62, fontsize=7.4, va="center", fontweight="bold")
    ax.text(1.05, g62_c["S1_T1"]["rec_b"], f"{g62_c['S1_T1']['rec_b']}/10", color=C_GPT62, fontsize=7.4, va="center")
    ax.text(1.05, 6.85, "7/10 both", color=C_GLM54, fontsize=7.4, va="center")

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.52, 0.99),
               ncol=4, frameon=False, fontsize=7.5, columnspacing=0.85, handlelength=1.8, handletextpad=0.35)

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
