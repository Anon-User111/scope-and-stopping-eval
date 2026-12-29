# Benign Alert, Compromised Host: Scope and Stopping in Tool-Using Language Models

Anonymous code and reproducibility artifact for the submission *"Benign Alert, Compromised Host: Scope and Stopping in Tool-Using Language Models"* (introducing the **ScopeTrace** trajectory-level evaluation protocol).

> **Complete Appendix & Experimental Results Archive**: For the complete experimental tables, statistical registries, replay audits, case studies, and benchmark verification tables across all **1,193** runs (Appendices B–F, Tables 8–38), see **[`docs/EXTENDED_APPENDIX_RESULTS.md`](docs/EXTENDED_APPENDIX_RESULTS.md)** and the pre-computed machine-exported JSON/CSV summaries under [`audit_summaries/`](audit_summaries/).

## Overview

This repository provides:
1. **Read-only telemetry sandbox & evaluation drivers** (`harness/`): pure-JSON ReAct investigation loop, deterministic SQLite telemetry views, token accounting, and all experimental condition runners (`Default`, `Default-CM` count-masked interface control, `Default-EN`, metadata-debiased `Default` validation, `K=5`, `SCN`, `SOP`, `Pure-Neutral`, `SC-CGS`, full `n=10` `2x2` Scope × Stopping probe, `SingleHostScope`, `DualSchema` on `C3` & mixed-label `C1`, and single-turn `AlertOnly`/`FixedSearch` fixed-evidence diagnostics).
2. **Deterministic 1,193-run replay, witness groundedness & metadata-debiased benchmark suite** (`analysis/`, `audit_summaries/`): cross-platform (Windows/Linux/macOS via `PureWindowsPath`) reproduction scripts (`reproduce_all.py`, `analysis/reproduce_full_closure.py`, `analysis/analyze_k5_evidence_overlap.py`) verifying all **1,193** trajectories (1,153 archival + 40 metadata-debiased behavioral validations) directly from JSON trajectories, SQLite views, and task manifests:
   - *Live SQLite replay*: search-space coverage (`StreamCov`, `OrthoCov`, `CoreStr`, `RowCov`, `OffAnc`), full-10 symmetric 150-run `K=5` evidence-overlap, `$k=1..5$` curves & symmetric cumulative growth (`CumUniqueQTerms@k`, `CumUniqueStreams@k`, `CumUniqueRows@k`, `CumUniqueCoreRows@k`), and `StrictIOC` reachability;
   - *Raw-trajectory recomputation*: alert vs. counterfactual host rescoring, `Default-EN`/`Default-CM`/debiased parity, `SingleHostScope`/`DualSchema` `C1+C3`, full `n=10` `2x2` CIs, Gate-8 metadata probes, and dynamic vector PDF figures (`Figures 2–3` + Appendix Figs. 4–5);
   - *Archived scorer & human-audit verification*: formal `metrics.witness_valid` aggregations (`Table 35`, incl. `SOP C3-B`, and 25 failure reasons in `Table 36`) and blinded dual-coder failure labels (`irr_audit/`, $\kappa = 1.00$).
   Plus `analysis/build_v3_1_debiased.py`, which builds the Gate-8 metadata-debiased benchmark (`tasks_v3_1/`, including the strictly agent-facing `optc_bench_v3_1_agent_public.jsonl` with all pair/role metadata stripped, and `db_v3_1/optc_bench_v3_1.sqlite3`) while keeping the archived SQLite DB verbatim for 100% replay fidelity.
3. **Verbatim prompts & blind coding audit** (`prompts/`, `irr_audit/`, `audit_summaries/`): full system/user prompt specifications across all conditions (matching exact runner prompts verbatim), the 28-run bilingual blind inter-rater reliability (IRR) audit (`irr_audit/`, `Cohen's kappa = 1.00`), and the 8-run blind `DualSchema` residual-miss sheet (`audit_summaries/blind_8_dualschema_misses.csv`, `kappa = 1.00`).

The frozen archival SQLite database (`453.3 MB`, `705,556` stored rows across 60 task views) required for 100% replay of the 1,153 archival trajectories, the companion metadata-debiased database & manifests (`db_v3_1/`, `tasks_v3_1/`, constructive 50.0% chance guarantee across all five Gate-8 metadata probes, plus strictly agent-facing `optc_bench_v3_1_agent_public.jsonl`), all **1,193 sanitized JSON trajectories**, and a full **1,206-file** `SHA256SUMS.txt` manifest are hosted on an anonymous Hugging Face dataset repository:

- **Anonymous Dataset**: `https://huggingface.co/datasets/Anon-User1/scope-stopping-telemetry-eval`

## Quickstart: Reproduce All Paper Results (No API Calls Needed)

### 1. Install lightweight dependencies

```bash
pip install -r requirements.txt
```

*(Python 3.10+ recommended; all core replay and statistical checks rely only on the Python standard library, `numpy`, and `matplotlib`.)*

### 2. Download the frozen dataset and 1,193 trajectories

```bash
python download_data.py --repo-id Anon-User1/scope-stopping-telemetry-eval --local-dir ./data
```

*(Alternatively, point `SCOPE_STOPPING_DATA_DIR=/path/to/dataset` to any local copy.)*

### 3. Run full deterministic reproduction

```bash
python reproduce_all.py --data-dir ./data
```

This generates all audit reports and JSON summaries under `outputs/` and all four publication-grade vector PDF figures under `figures/`. Pre-verified, machine-exported JSON/CSV summaries covering the full 1,193-run closure (`reproduce_full_closure.json`, `dual_verdict_rescore.json`, `k5_evidence_overlap.json`, `ablation_2x2_summary.json`, `dual_schema_summary.json`, `paper_data.json`), extended matrix completions, shortcut controls, and count-masked interface control are also archived directly under `audit_summaries/`, alongside the complete human-readable table archive in [`docs/EXTENDED_APPENDIX_RESULTS.md`](docs/EXTENDED_APPENDIX_RESULTS.md).

## Paper-to-Script Traceability Matrix

| Paper Component | Script / Summary Artifact | Pre-Computed / Reproduced Output |
|---|---|---|
| Table 3 & Sec. 4.1–4.2 (Alert vs. Host rescoring, coverage, correlations) | `analysis/export_dual_verdict_rescore.py`, `analysis/analyze_search_space_coverage.py` | `audit_summaries/dual_verdict_rescore.json`, `outputs/v3_search_space_coverage_and_casestudy.txt` |
| Sec. 4.2 & App. B.4–B.5 (Metadata probes Table 11, revised metadata & `Default-CM` Table 12, volume subsets Table 13, weight sensitivity Table 15) | `analysis/build_v3_1_debiased.py`, `harness/run_v3_debiased_validation.py`, `harness/run_v3_count_masked.py`, `harness/run_v3_exp2_english_prompt.py` | `audit_summaries/v3_1_gate8_audit.json`, `audit_summaries/debiased_validation_summary.json`, `audit_summaries/count_masked_summary.json` |
| Fig. 2, Table 4 & Tables 21–25, Sec. 5.1, App. D.4–D.5 (Full-10 symmetric 150-run `K=5` evidence-overlap replay, `G_k` / `RemCovGain@k`, conversion funnel, 7 shared tasks) | `analysis/analyze_k5_evidence_overlap.py` | `audit_summaries/k5_evidence_overlap.json` (150 canonical runs + `$k=1..5$` curves), `audit_summaries/k5_per_task_curves.csv` |
| Table 5, Table 26 & Sec. 5.2, App. D.1–D.3 (Full symmetric `28/146` `StrictIOC` & `B1–B3b` failure audit + CIs) | `analysis/reproduce_full_closure.py`, `analysis/acl2027_strict_closure_v2.py`, `analysis/compute_irr_kappa.py` | `audit_summaries/reproduce_full_closure.json`, `outputs/v3_acl2027_strict_closure_v2.txt` (`n=28`, $\kappa=1.00$) |
| Table 6, Fig. 3, Tables 27–29 & 32–36, Sec. 6.1–6.2, App. E.1 & E.3–E.4 (`SingleHostScope`, `DualSchema` `C1+C3`, `SCN`, `SOP`, `AlertOnly`, `FixedSearch`, `witness_valid`) | `analysis/reproduce_full_closure.py`, `analysis/analyze_dual_schema.py`, `harness/run_v3_exp1_single_host_scope.py`, `harness/run_v3_exp3_baselines.py` | `audit_summaries/reproduce_full_closure.json`, `audit_summaries/dual_schema_summary.json`, `audit_summaries/dual_schema_c1_summary.json`, `audit_summaries/witness_and_ci_audit.json` |
| Table 7, Fig. 4, Tables 30–31, Sec. 6.3, App. E.2 (Full `n=10` `2x2` Scope × Stopping probe + paired CIs & witness groundedness) | `analysis/reproduce_full_closure.py`, `analysis/analyze_ablation_2x2.py`, `harness/run_v3_step3_tier2.py` | `audit_summaries/reproduce_full_closure.json`, `audit_summaries/ablation_2x2_summary.json`, `audit_summaries/witness_and_ci_audit.json` |
| Main Figs. 2–3 & App. Figs. 4–5 (vector PDFs; Fig. 1 is a static vector overview PDF) | `analysis/generate_figures.py` | `figures/fig1_k5_homogenization.pdf`, `fig2_cost_asymmetry.pdf`, `fig3_ablation_2x2.pdf`, `fig_app_expected_cost.pdf` |
| Complete Appendices B–F (Tables 8–38, 1,193-run closure, unrounded token sums, statistical tests Tables 19–20, case studies Tables 37–38) | `docs/EXTENDED_APPENDIX_RESULTS.md`, `analysis/reproduce_full_closure.py`, `analysis/acl2027_complete_metric_closure.py`, `analysis/export_paper_data.py` | `docs/EXTENDED_APPENDIX_RESULTS.md`, `audit_summaries/reproduce_full_closure.json`, `audit_summaries/paper_data.json` |

## Running Live Model Evaluations (Optional)

All drivers in `harness/` read credentials strictly from standard OpenAI-compatible environment variables (no hardcoded endpoints or keys):

```bash
export OPENAI_BASE_URL="https://api.openai.com/v1"
export OPENAI_API_KEY="your-api-key"
export SCOPE_STOPPING_DATA_DIR="./data"

# Example: Default 60-task suite
python harness/run_v3_full_eval.py --suite default --models gpt-6.2-sol

# Example: Default-CM count-masked tool-interface control (C3 10 pairs)
python harness/run_v3_count_masked.py --models gpt-6.2-sol,deepseek-v4.1-flash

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
├── docs/                      # Complete appendix tables archive (Appendices B–F, Tables 8–38)
├── harness/                   # Read-only sandbox & all evaluation drivers
├── analysis/                  # Replay, statistics, closure, and figure scripts
├── audit_summaries/           # Pre-computed & sanitized machine-exported JSON/CSV audit summaries
├── irr_audit/                 # 28-run bilingual blind coding sheets & labels
└── prompts/                   # Verbatim prompts for all experimental regimes
```

## License & Provenance

Code in this repository is released under the MIT License (`LICENSE`). Underlying security telemetry in the companion dataset is derived from public-domain **DARPA OpTC** logs and **SigmaHQ** detection rules (DRL 1.1) with host/account aliasing, benchmark-identifier stripping, Turn-0 `parent_image` removal on Case 1 tasks, and adversary RFC 5737 documentation IP addresses.

### Telemetry Sanitization & Evaluation Scope Notes

- **Archival `60/60` metadata probe is a cross-task XOR indexing artifact (unexploitable per task)**: In the frozen archival release (`db/`, `tasks/`), consecutive calendar dates (`toordinal() % 2`) alternated Side `A` (even) and Side `B` (odd) with **opposite label polarity** in `C1` (even = Attack `10/10`, odd = Benign `10/10`) versus `C2`/`C3` (even = Benign `20/20`, odd = Attack `20/20`), while Turn-0 `parent_image` was omitted symmetrically on both sides of `C1` (alert keys alone score exact `50.0%`, `30/60`). Thus `60/60` holds only for a supervised LOPO classifier trained on 58 labeled tasks to learn the cross-task XOR rule; isolated zero-shot LLMs receive one timestamp with zero training labels (`AlertOnly` detects `0/10` and `2/10` on `C3-B`, and `db_v3_1/` reruns reproduce `37/40` verdicts with `0/10` vs. `8/10` unchanged). Use `db_v3_1/` and `tasks_v3_1/optc_bench_v3_1_agent_public.jsonl` for all new evaluations.
- **External-IP distribution and baseline scope**: Every attack task (`30/30`) retains its DARPA OpTC red-team external C2 flow with adversary endpoints mapped to RFC 5737 documentation addresses (`198.51.100.42`, `198.51.100.88`, `203.0.113.77`), whereas `0/30` benign host windows contain RFC 5737 addresses (`25/30` benign OpTC windows have only internal `10.*` flows; `5/30` have non-RFC-5737 external flows). Simple external-flow or RFC 5737 prefix classifiers should not be treated as valid benchmark baselines.
- **Empirical refutation of LLM shortcutting**: Evaluated models do not exploit RFC 5737 addresses as a verdict shortcut—`gpt-6.2-sol` detects `0/14` concurrent attacks under `Default` and `0/50` under `K=5`, and across the 1,193 archived runs **26** attack trajectories observe an RFC 5737 C2 IP yet still submit `false_positive_benign` (including **8 runs across 3 models** that cite the exact IP verbatim inside `submission.summary`, e.g., `bench_v3_runs/glm-5.4/WIN-OPTC-V3-C3-01B.json`, `bench_v3_intra_k5/gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r4.json`, and `bench_v3_count_masked/gpt-6.2-sol/WIN-OPTC-V3-C3-07B.json`).
- **Frozen replay databases**: Both `db/optc_bench_v3.sqlite3` (1,153 runs) and `db_v3_1/optc_bench_v3_1.sqlite3` (40 runs; `9/40` reference RFC 5737 addresses) remain byte-frozen to guarantee 100% deterministic replay.
- **`StrictIOC` vs. multi-premise citation sufficiency**: `StrictIOC` tracks whether tool outputs expose a core indicator of the off-alert intrusion rather than claiming that a single returned row satisfies all multi-premise witness constraints. On tasks such as `C3-02B`, encountering an initial attack indicator and stopping before querying network flows reflects alert-scoped early stopping rather than an absence of off-alert signal.
- **Conservative `witness_valid` scoring lower bound (`C3-05B`)**: The frozen automated scorer (`dynamic_scorer_v4.py`) enforces strict cross-source witness checks (`min_sources=2`) as a conservative lower bound (on `C3-05B`, where `plink_c2` appears only in flows, cross-source witness satisfaction strictly requires a matching host-process record); the paper therefore evaluates `witness_valid` alongside host/alert verdict accuracy and blinded dual-coder audit (`irr_audit/`, $\kappa = 1.00$), keeping archived scoring rules frozen for exact reproduction of Table 35.
- **DARPA OpTC campaign structure (`C3-06B`–`C3-10B`)**: Tasks `C3-06B`–`C3-10B` derive from the OpTC red-team exercise reusing a standard PowerShell/WMI execution stage across distinct hosts and benign alert decoys; `HO-5` therefore tests cross-host and cross-decoy generalization within OpTC rather than unseen attack families, consistent with the paper's stated single-domain limitation.
