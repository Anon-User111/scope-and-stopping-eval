# Scope and Stopping in Tool-Using Language Models

Anonymous code and reproducibility artifact for the submission *"Scope and Stopping in Tool-Using Language Models: A Deterministic Replay Protocol for Investigative Evaluation"*.

## Overview

This repository provides:
1. **Read-only telemetry sandbox & evaluation drivers** (`harness/`): pure-JSON ReAct investigation loop, deterministic SQLite telemetry views, token accounting, and all experimental condition runners (`Default`, `Default-CM` count-masked interface control, `Default-EN`, `K=5`, `SCN`, `SOP`, `Pure-Neutral`, `SC-CGS`, full `n=10` `2x2` Scope × Stopping probe, `SingleHostScope`, `DualSchema`, and single-turn `AlertOnly`/`FixedSearch` diagnostics).
2. **Deterministic replay & statistical closure suite** (`analysis/`, `audit_summaries/`): single-source scripts and machine-exported JSON summaries reproducing every table, exact paired sign test, Holm–Bonferroni adjustment, `SharedHostGraph` sensitivity check, full-10 symmetric `K=5` evidence-overlap replay, count-masked parity check, and vector PDF figures (`Figures 1–4`) from the frozen **1,153-trajectory** corpus.
3. **Verbatim prompts & blind coding audit** (`prompts/`, `irr_audit/`): full system/user prompt specifications across all conditions, the 28-run bilingual blind inter-rater reliability (IRR) audit (`Cohen's kappa = 1.00`), and the 8-run blind `DualSchema` residual-miss sheet.

The read-only telemetry SQLite database (`453.3 MB`, `705,556` stored rows across 60 task views), 60 task manifests/gold annotations, and all **1,153 sanitized JSON trajectories** are hosted separately on an anonymous Hugging Face dataset repository:

- **Anonymous Dataset**: `https://huggingface.co/datasets/Anon-User1/scope-stopping-telemetry-eval`

## Quickstart: Reproduce All Paper Results (No API Calls Needed)

### 1. Install lightweight dependencies

```bash
pip install -r requirements.txt
```

*(Python 3.10+ recommended; all core replay and statistical checks rely only on the Python standard library, `numpy`, and `matplotlib`.)*

### 2. Download the frozen dataset and 1,153 trajectories

```bash
python download_data.py --repo-id Anon-User1/scope-stopping-telemetry-eval --local-dir ./data
```

*(Alternatively, point `SCOPE_STOPPING_DATA_DIR=/path/to/dataset` to any local copy.)*

### 3. Run full deterministic reproduction

```bash
python reproduce_all.py --data-dir ./data
```

This generates all audit reports and JSON summaries under `outputs/` and all four publication-grade vector PDF figures under `figures/`. Pre-verified JSON/CSV summaries for the extended matrix completions, shortcut controls, and count-masked interface control are also included under `audit_summaries/`.

## Paper-to-Script Traceability Matrix

| Paper Component | Script / Summary Artifact | Output Artifact |
|---|---|---|
| Table 1 & Sec. 4.1–4.3 (Alert vs. Host rescoring, coverage, correlations) | `analysis/export_dual_verdict_rescore.py`, `analysis/analyze_search_space_coverage.py` | `outputs/dual_verdict_rescore.json`, `outputs/v3_search_space_coverage_and_casestudy.txt` |
| Sec. 4.3 & App. E.3 (Shortcut, volume-matched, `Default-CM` count-masked, `Default-EN`) | `harness/run_v3_count_masked.py`, `harness/run_v3_exp2_english_prompt.py` | `audit_summaries/count_masked_summary.json`, `audit_summaries/step2_experiments_summary.json` |
| Table 2 & Sec. 5.1 (Full-10 symmetric `K=5` evidence-overlap replay) | `analysis/analyze_k5_evidence_overlap.py` | `outputs/k5_evidence_overlap.json`, `audit_summaries/glm54_full10_k5_overlap.json`, `audit_summaries/k5_per_task_curves.csv` |
| Table 4 & Sec. 5.2 (Replay-reachable `StrictIOC` & `B1–B3b` failure audit) | `analysis/acl2027_strict_closure_v2.py`, `analysis/compute_irr_kappa.py` | `outputs/v3_acl2027_strict_closure_v2.txt` (`n=28`, $\kappa=1.00$) |
| Table 5 & Sec. 6.1–6.2 (`SingleHostScope`, `DualSchema`, `SCN`, `SOP`, `AlertOnly`, `FixedSearch`) | `analysis/analyze_dual_schema.py`, `harness/run_v3_exp1_single_host_scope.py`, `harness/run_v3_exp3_baselines.py` | `outputs/dual_schema_summary.json`, `audit_summaries/dual_schema_c1_summary.json`, `audit_summaries/step2_experiments_summary.json`, `audit_summaries/step3_experiments_summary.json` |
| Table 6 & Sec. 6.3 (Full `n=10` `2x2` Scope × Stopping probe) | `analysis/analyze_ablation_2x2.py`, `harness/run_v3_step3_tier2.py` | `outputs/ablation_2x2_summary.json`, `audit_summaries/step3_experiments_summary.json` |
| Figures 1–4 (Main & Appendix vector PDFs) | `analysis/generate_figures.py` | `figures/fig1_k5_homogenization.pdf`, `fig2_cost_asymmetry.pdf`, `fig3_ablation_2x2.pdf`, `fig_app_expected_cost.pdf` |
| Appendix A–E (1,153-run inventory, unrounded token sums, Tier A/B/C registry) | `analysis/acl2027_complete_metric_closure.py`, `analysis/export_paper_data.py` | `outputs/v3_acl2027_complete_metric_closure.txt`, `outputs/paper_data.json`, `audit_summaries/p0_token_and_structure.json` |

## Running Live Model Evaluations (Optional)

All drivers in `harness/` read credentials strictly from standard OpenAI-compatible environment variables (no hardcoded endpoints or keys):

```bash
export OPENAI_BASE_URL="https://api.openai.com/v1"
export OPENAI_API_KEY="your-api-key"
export SCOPE_STOPPING_DATA_DIR="./data"

# Example: Default 60-task suite
python harness/run_v3_full_eval.py --suite default --models gpt-6.2-sol

# Example: Default-CM count-masked tool-interface control (C3 10 pairs)
python harness/run_v3_count_masked.py --models gpt-6.2-sol deepseek-v4.1-flash

# Example: SingleHostScope vs. DualSchema controls (C3 10 pairs)
python harness/run_v3_exp1_single_host_scope.py
python harness/run_v3_dual_schema.py --models gpt-6.2-sol

# Example: Exploratory 2x2 Scope x Stopping probe
python harness/run_v3_ablation_2x2.py --models gpt-6.2-sol
```

See `prompts/all_conditions_prompts.md` for the exact verbatim system and user prompt specifications across all conditions.

## Repository Structure

```text
.
├── README.md
├── LICENSE
├── requirements.txt
├── paths.py                   # Data-directory resolver (env var or ./data)
├── download_data.py           # Hugging Face dataset downloader
├── reproduce_all.py           # One-command reproduction pipeline
├── harness/                   # Read-only sandbox & all evaluation drivers
├── analysis/                  # Replay, statistics, closure, and figure scripts
├── audit_summaries/           # Sanitized machine-exported JSON/CSV audit summaries
├── irr_audit/                 # 28-run bilingual blind coding sheets & labels
└── prompts/                   # Verbatim prompts for all experimental regimes
```

## License & Provenance

Code in this repository is released under the MIT License (`LICENSE`). Underlying security telemetry in the companion dataset is derived from public **DARPA OpTC** logs and **SigmaHQ** detection rules with host/account aliasing, payload redaction, and RFC 5737 documentation IP addresses.
