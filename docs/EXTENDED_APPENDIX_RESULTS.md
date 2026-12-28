# Extended Appendix & Complete Experimental Results Archive

> **Companion Reference Archive** for *"Scope and Stopping in Tool-Using Language Models: Evidence Coverage, Verdict Concentration, and Verification Cost"*.
>
> This document preserves the complete, uncondensed experimental tables, statistical registries, replay audits, case studies, and benchmark verification reports across all **1,193** submitted trajectories (1,153 on the frozen archival SQLite benchmark + 40 on the companion metadata-debiased benchmark) so reviewers and readers can inspect every underlying number directly without needing to execute the offline reproduction pipeline locally.
>
> All numbers below are deterministically reproducible via `python reproduce_all.py --data-dir ./data` using the anonymous Hugging Face dataset (`https://huggingface.co/datasets/Anon-User1/scope-stopping-telemetry-eval`) and match the machine-exported JSON/CSV summaries under [`audit_summaries/`](../audit_summaries/).

---

## Table of Contents

- [Appendix A — Configuration, Token Accounting, and Statistical Registry](#appendix-a--configuration-token-accounting-and-statistical-registry)
  - [A.1 Reproducibility and Artifact Packaging](#a1-reproducibility-and-artifact-packaging)
  - [A.2 Model Cohort, Unified 1,193-Run Inventory, and Harness Settings (Tables 8–10)](#a2-model-cohort-unified-1193-run-inventory-and-harness-settings)
  - [A.3 Exact Unrounded API Token Accounting (Tables 11–12)](#a3-exact-unrounded-api-token-accounting)
  - [A.4 Complete 30-Pair Testbed Construction Manifest (Table 13)](#a4-complete-30-pair-testbed-construction-manifest)
  - [A.5 Complete Three-Tier Statistical Analysis Registry (Table 14)](#a5-complete-three-tier-statistical-analysis-registry)
  - [A.6 Key Prompt Clauses and Expanded Limitations](#a6-key-prompt-clauses-and-expanded-limitations)
  - [A.7 Full n=10 Crossed 2×2 Unrounded Totals and HO-5 Split (Table 15)](#a7-full-n10-crossed-22-unrounded-totals-and-ho-5-split)
  - [A.8 Controlled Interventions, Language Check, Witness Groundedness, and Single-Turn Baselines (Tables 16–17)](#a8-controlled-interventions-language-check-witness-groundedness-and-single-turn-baselines)
- [Appendix B — Bilingual IOC Audit Protocol, Full K=5 Replay Overlap, Common-Support Audit, and 28-Run Table (Tables 18–22)](#appendix-b--bilingual-ioc-audit-protocol-full-k5-replay-overlap-common-support-audit-and-28-run-table)
- [Appendix C — Case Studies and Benign FP Excerpts (Table 23)](#appendix-c--case-studies-and-benign-fp-excerpts)
- [Appendix D — Illustrative Token-Budget Sensitivity](#appendix-d--illustrative-token-budget-sensitivity)
- [Appendix E — Benchmark Construction, Sanitization, Seven-Gate Audit, Shortcut Controls, and Gate-8 Debiased Release (Tables 24–30)](#appendix-e--benchmark-construction-sanitization-seven-gate-audit-shortcut-controls-and-gate-8-debiased-release)

---

## Appendix A — Configuration, Token Accounting, and Statistical Registry

### A.1 Reproducibility and Artifact Packaging

- **Trajectory Corpus (1,193 submitted JSON runs)**:
  - **1,153 archival runs** on the frozen archival release (`db/optc_bench_v3.sqlite3`, 453.3 MB):
    - 618 baseline archive runs
    - 80 `HO-5` 2×2 probe runs
    - 60 `DualSchema` `C3` runs
    - 170 controlled baselines and ablations: 60 `SingleHostScope`, 30 `Default-EN`, 80 `AlertOnly`/`FixedSearch`
    - 125 matrix completions: 80 `Dev-5` 2×2, 25 `glm-5.4` `K=5` (`C3-06B..10B`), 20 `gpt-6.1-sol` `SOP`
    - 40 `Default-CM` count-masked interface controls
    - 60 `DualSchema` `C1` mixed-label controls
  - **40 behavioral validation runs** on the companion metadata-debiased release (`db_v3_1/optc_bench_v3_1.sqlite3`, `tasks_v3_1/`).
- **Databases & Manifests**:
  - Frozen archival SQLite database (`db/optc_bench_v3.sqlite3`, 453.3 MB, derived from public-domain DARPA OpTC records and SigmaHQ Detection Rule License [DRL 1.1] rules).
  - Companion metadata-debiased SQLite database and manifests (`db_v3_1/optc_bench_v3_1.sqlite3`, `tasks_v3_1/`, including the strictly agent-facing manifest `optc_bench_v3_1_agent_public.jsonl` with all pair/role metadata stripped).
- **Analysis & Reproduction Pipeline**:
  - `reproduce_all.py`, `analysis/acl2027_complete_metric_closure.py`, `analysis/analyze_k5_evidence_overlap.py`, `analysis/reproduce_full_closure.py`, `analysis/build_v3_1_debiased.py`, dynamic figure generators (`analysis/generate_figures.py`), full 1,206-file `SHA256SUMS.txt` checksums, and verbatim bilingual audit logs (`irr_audit/`).
- **Software Environment**: Python 3.11, SQLite 3, NumPy, Matplotlib (cross-platform Windows/POSIX path handling via `PureWindowsPath`). All runs were executed between February and December 2026 against fixed API endpoint snapshots.

### A.2 Model Cohort, Unified 1,193-Run Inventory, and Harness Settings

- **Evaluated LLMs and fixed-model conditioning**:
  - `deepseek-v4.1-flash` (DeepSeek; chat wire, `temperature=0.0`)
  - `qwen4-max` (Qwen; chat wire, `temperature=0.0`)
  - `glm-5.4` (GLM; chat-wire reasoning model, `reasoning_effort=low`, `temperature=0.0`, elevated to `0.7` in `K=5`)
  - `gpt-6.1-sol` / `gpt-6.2-sol` (GPT; `/responses` wire, `reasoning_effort=medium` with vendor-default stochastic decoding, which rejects custom temperature settings)
  - Standard multi-turn runs use `max_output_tokens=8,192` (`16,384` for `glm-5.4`; `4,096` in `Dev-BC`/`Dev-CGS`/`SC-CGS`) and `max_return_tokens=100,000` per tool call.
  - All statistical tests condition strictly on these five evaluated model endpoints without extrapolating to unseen members of their broader model families.

- **1,193-run inventory and global token-fallback ledger**:
  - `0` duplicate run records, `0` driver errors, `1,193/1,193` `submitted`, `1,193/1,193` `total = input + output`, `1,191/1,193 = 99.83%` API-native token accounting; `1,113/1,113` multi-turn runs use `max_calls=None`, plus `80` single-turn `AlertOnly`/`FixedSearch` diagnostics.
  - Across the 435 post-758 extension and validation runs, `435/435 (100.0%)` use API-native tokens with `0/435` ceiling hits (max turn `25 <= 35`).
  - **Only two single-turn estimated-token fallbacks in the 1,193-run corpus**:
    1. Benign control `gpt-6.1-sol/WIN-OPTC-V3-C2-10A.json` (`Conc-14-A`) Turn 1/5 (`source="estimated"`, `8,452 / 226,242 = 3.7%` of that run) — falls outside the `Conc-14-B` and `C3` token aggregates in Tables 3, 6, and 7.
    2. Benign control `gpt-6.1-sol/WIN-OPTC-V3-C3-08A.json` (`DualSchema C3-A`) Turn 4/9 (`source="estimated"`, `8,032 / 106,669 = 7.5%` of that run, or `0.057%` of `gpt-6.1-sol`'s `14,134,992` `DualSchema C3-A` sum) — retained verbatim in Tables 6 and 16 and their ratio numerators (`5.92×` unchanged without it).
  - **Interrupted partial runs**: Two excluded `glm-5.4` `C3-06B` runs: `WIN-OPTC-V3-C3-06B_r1.json` (`false_positive_benign`, 2 calls, 3 turns, 17,789 tokens) and `WIN-OPTC-V3-C3-06B_r2.json` (`false_positive_benign`, 3 calls, 4 turns, 21,835 tokens). Including both partial runs in the symmetric 192-run early-stop pool yields `194` runs / `148` failed runs with `0` additional replay-reachable `StrictIOC` hits (`28/148 = 18.9%`).

#### Table 8: Unified 1,193-Run Asset, Condition, Decoding, and Analysis-Unit Ledger

| Condition / Subset | Runs | Endpoints (Counts) | Ceil. / Decoding | RQ & Unit | Design Role |
|---|---:|---|---|---|---|
| `Default` (All 60) | 300 | All 5 (×60) | 35; `T=0` / def. | RQ1: 14p / 5 LLMs | Primary observational |
| `Default-EN` (`C3-B`) | 30 | `gpt-6.2`/`glm-5.4`/`ds` (10 ea.) | 35; same as `Def.` | RQ1: lang. check | Controlled English |
| `Default-CM` (`C3`) | 40 | `gpt-6.2`/`ds` (20 ea.) | 35; no `count` | RQ1: shortcut check | Count-masked UI |
| Debiased `Default` (`C3`) | 40 | `gpt-6.2`/`ds` (20 ea.) | 35; debiased DB | RQ1: meta. debias | Behavioral validation |
| `K=5` Complete (30 cells) | 150 | Low-3 (50 ea.) | 35; def. / `T=0.7` | RQ2: sym. n=10 | Repeated sampling |
| `K=5` Partial (`C3-06B`) | 2 | `glm-5.4` (2) | 35; `T=0.7` | Sens. (146→148) | Excluded from curves |
| `SCN` (`C2-Conc`+`C3`) | 76 | `gpt-6.1/6.2` (28 ea.), `glm` (20) | 35; `T=0` / def. | RQ3: model pairs | Bundled observational |
| `SOP` (`C3`, All 5) | 100 | All 5 (×20, incl. `6.1`) | 35; `T=0` / def. | RQ3: 10p (4F/5M) | Bundled observational |
| `Dev-BC` + `Dev-CGS` | 15 | `gpt-6.2-sol` (5 + 10) | 35; def., 4K out | `Dev-5` tuning | Prompt dev. only |
| `Pure-Neutral` (`Dev-5` B) | 10 | `gpt-6.2` (5), `glm` (5) | 18/25; def./`T=0` | RQ1 clause check | Bundled control |
| `HO-5 SC-CGS` (`C3` 5p) | 10 | `gpt-6.2-sol` (10) | 15; def., 4K out | RQ3 `HO-5` pilot | Bundled exploratory |
| `AlertOnly`/`FixedSearch` | 80 | `gpt-6.2` (40), `glm` (40) | 1-turn; fixed | RQ3: retrieval diag. | Zero-tool / fixed-evid. |
| `SingleHostScope` (`C3`) | 60 | Low-3 (20 ea.) | 35; `T=0` / def. | RQ3: scope-only | Controlled ablation |
| `DualSchema` (`C3`) | 60 | Low-3 (20 ea.) | 35; `T=0` / def. | RQ3: dual fields | Controlled schema |
| `DualSchema` (`C1`) | 60 | Low-3 (20 ea.) | 35; same as `C3` | RQ3: alert-pos. rec. | Mixed-label check |
| Full `2×2` (`C3`, 10p) | 160 | `gpt-6.2` (80), `glm` (80) | 35; `T=0` / def. | RQ3: n=10 / cell | Crossed `S0/S1×T0/T1` |
| **Combined Corpus** | **1,193** | **1,193/1,193 submitted; 1,191/1,193 API-native (99.83%); 0 errors; 0 duplicate records.** | | | |

#### Table 9: Pre-Extension 10-Column Participation Matrix (618-Run Baseline Archive)

| Model | Family | Def (60) | SOP C3 | SCN C2 | SCN C3 | K=5 Comp. | K=5 Part. | PN (5) | Dev / HO-5 CGS |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `qwen4-max` | Qwen | 60 | 20 | — | — | — | — | — | — |
| `deepseek-v4.1-flash` | DeepSeek | 60 | 20 | — | — | — | — | — | — |
| `gpt-6.1-sol` | GPT | 60 | — | 8 | 20 | 50 (10×5) | 0 | — | — |
| `gpt-6.2-sol` | GPT | 60 | 20 | 8 | 20 | 50 (10×5) | 0 | 5 (c=18) | 5 + 10 + 10 |
| `glm-5.4` | GLM | 60 | 20 | — | 20 | 25 (5×5) | 2 (`C3-06B`) | 5 (c=25) | — |
| **Total** | **4** | **300** | **80** | **16** | **60** | **125** | **2** | **10** | **25** |

#### Table 10: Harness Ceiling and Observed Call/Turn Ranges (618-Run Baseline Archive)

| Condition (Driver Ceiling) | n | Calls (min–max) | Turns (min–max) | Reached Ceiling |
|---|---:|---:|---:|---:|
| Default (ceil=35) | 300 | 2–24 | 3–25 | 0/300 |
| SOP (ceil=35) | 80 | 3–19 | 4–21 | 0/80 |
| SCN (ceil=35) | 76 | 4–23 | 5–24 | 0/76 |
| K=5 Complete (ceil=35) | 125 | 2–12 | 3–14 | 0/125 |
| K=5 Partial `C3-06B` (ceil=35) | 2 | 2–3 | 3–4 | 0/2 |
| Dev Budget-Control (ceil=35) | 5 | 7–13 | 9–15 | 0/5 |
| Dev CGS v1 (ceil=35) | 10 | 7–12 | 9–14 | 0/10 |
| Pure-Neutral `gpt-6.2-sol` (ceil=18) | 5 | 5–7 | 6–8 | 0/5 |
| Pure-Neutral `glm-5.4` (ceil=25) | 5 | 3–11 | 4–12 | 0/5 |
| Held-Out SC-CGS (ceil=15) | 10 | 6–14 | 7–15 | 1/10 (`C3-10A`) |

*(All 575 post-618 runs — 535 archival extensions plus 40 metadata-debiased validations — hit 0/575 ceilings, max turn 30 <= 35. `SC-CGS` in-memory notices at call-10 and turn-14 are not serialized in saved JSON [0/10]; inferred triggered on 9/10 [all except `C3-06B` at 6 calls] and 1/10 [`C3-10A`] runs, respectively.)*

---

### A.3 Exact Unrounded API Token Accounting

- Main-text ratios are computed from exact unrounded sums rather than rounded display values (e.g., `gpt-6.2-sol` `C3-A` `SCN/Default = 20,618,283 / 536,417 = 38.4370 -> 38.44×`, whereas rounded display `2061.8 / 53.6 = 38.47×`).
- **Five-model `SOP` vs. `Default` `C3` comparison (`n=10`/side)** — `C3-A` ratios (aggregate / geometric mean) and `C3-B` recall:
  - `gpt-6.2-sol`: `13.42× / 13.49×` (`0/10 -> 10/10`, `-65.1%` vs. `SCN`)
  - `gpt-6.1-sol`: `8.52× / 7.37×` (`2/10 -> 9/10`, `9/0/1` on `C3-A`, `-43.7%` vs. `SCN`)
  - `glm-5.4`: `2.77× / 2.90×` (`3/10 -> 8/10`, `-35.1%` vs. `SCN`)
  - `qwen4-max`: `2.72× / 3.36×` (`6/10 -> 10/10`)
  - `deepseek-v4.1-flash`: `1.22× / 1.73×` (`8/10 -> 9/10`)
  - All four non-`gpt-6.1-sol` models score `10/10` benign on `C3-A` under both `Default` and `SOP`.
- **Low-3 `C3-A` geometric-mean ratios vs. `Default`** (`gpt-6.2-sol / gpt-6.1-sol / glm-5.4`):
  - `SingleHostScope`: `7.78× / 2.41× / 1.13×`
  - `DualSchema`: `8.02× / 4.69× / 2.29×`
  - `SCN`: `33.46× / 17.21× / 5.40×`

#### Table 11: Exact Machine-Exported Integer Sums and Arithmetic Means (Archive + `gpt-6.1-sol` `SOP`)

| Group / Metric | Model | n | Raw Sum (int) | Raw Mean | Display (K/run) |
|---|---|---:|---:|---:|---:|
| Default Conc-14-B | `deepseek-v4.1-flash` | 14 | 21,991,915 | 1,570,851.07 | 1,570.9K |
| Default Conc-14-B | `qwen4-max` | 14 | 23,902,465 | 1,707,318.93 | 1,707.3K |
| Default Conc-14-B | `gpt-6.1-sol` | 14 | 7,780,003 | 555,714.50 | 555.7K |
| Default Conc-14-B | `glm-5.4` | 14 | 2,086,573 | 149,040.93 | 149.0K |
| Default Conc-14-B | `gpt-6.2-sol` | 14 | 656,455 | 46,889.64 | 46.9K |
| Default C3-A | `gpt-6.2-sol` | 10 | 536,417 | 53,641.70 | 53.6K |
| Default C3-B | `gpt-6.2-sol` | 10 | 526,094 | 52,609.40 | 52.6K |
| SCN C3-A | `gpt-6.2-sol` | 10 | 20,618,283 | 2,061,828.30 | 2,061.8K |
| SCN C3-B | `gpt-6.2-sol` | 10 | 2,197,349 | 219,734.90 | 219.7K |
| Default C3-A | `gpt-6.1-sol` | 10 | 2,386,820 | 238,682.00 | 238.7K |
| Default C3-B | `gpt-6.1-sol` | 10 | 6,002,802 | 600,280.20 | 600.3K |
| SCN C3-A | `gpt-6.1-sol` | 10 | 36,126,044 | 3,612,604.40 | 3,612.6K |
| SCN C3-B | `gpt-6.1-sol` | 10 | 20,995,418 | 2,099,541.80 | 2,099.5K |
| Default C3-A | `glm-5.4` | 10 | 1,306,501 | 130,650.10 | 130.7K |
| Default C3-B | `glm-5.4` | 10 | 1,484,381 | 148,438.10 | 148.4K |
| SCN C3-A | `glm-5.4` | 10 | 5,573,564 | 557,356.40 | 557.4K |
| SCN C3-B | `glm-5.4` | 10 | 4,460,375 | 446,037.50 | 446.0K |
| SOP C3-A | `gpt-6.1-sol` | 10 | 20,341,591 | 2,034,159.10 | 2,034.2K |
| SOP C3-B | `gpt-6.1-sol` | 10 | 13,899,686 | 1,389,968.60 | 1,390.0K |
| SOP C3-A | `gpt-6.2-sol` | 10 | 7,197,524 | 719,752.40 | 719.8K |
| SOP C3-B | `gpt-6.2-sol` | 10 | 3,586,394 | 358,639.40 | 358.6K |
| SOP C3-A | `glm-5.4` | 10 | 3,618,808 | 361,880.80 | 361.9K |
| SOP C3-B | `glm-5.4` | 10 | 4,657,165 | 465,716.50 | 465.7K |
| SOP C3-A | `qwen4-max` | 10 | 18,248,254 | 1,824,825.40 | 1,824.8K |
| SOP C3-B | `qwen4-max` | 10 | 15,963,764 | 1,596,376.40 | 1,596.4K |
| SOP C3-A | `deepseek-v4.1-flash` | 10 | 15,133,470 | 1,513,347.00 | 1,513.3K |
| SOP C3-B | `deepseek-v4.1-flash` | 10 | 13,198,056 | 1,319,805.60 | 1,319.8K |
| Default C3-A | `qwen4-max` | 10 | 6,715,413 | 671,541.30 | 671.5K |
| Default C3-A | `deepseek-v4.1-flash` | 10 | 12,420,964 | 1,242,096.40 | 1,242.1K |
| Default C3-A (uRet) | `gpt-6.2-sol` | 10 | 126,005 | 12,600.50 | 12.6K |
| SCN C3-A (uRet) | `gpt-6.2-sol` | 10 | 1,343,661 | 134,366.10 | 134.4K |
| Pure-Neutral C3-B (n=5) | `gpt-6.2-sol` | 5 | 292,726 | 58,545.20 | 58.5K |
| Pure-Neutral C3-B (n=5) | `glm-5.4` | 5 | 1,411,299 | 282,259.80 | 282.3K |
| Dev-BC (n=5) | `gpt-6.2-sol` | 5 | 669,726 | 133,945.20 | 133.9K |
| Dev-CGS v1 B (n=5) | `gpt-6.2-sol` | 5 | 747,962 | 149,592.40 | 149.6K |
| Dev-CGS v1 A (n=5) | `gpt-6.2-sol` | 5 | 573,270 | 114,654.00 | 114.7K |
| Default HO-5 B | `gpt-6.2-sol` | 5 | 128,646 | 25,729.20 | 25.7K |
| Default HO-5 A | `gpt-6.2-sol` | 5 | 157,506 | 31,501.20 | 31.5K |
| SC-CGS HO-5 B | `gpt-6.2-sol` | 5 | 851,509 | 170,301.80 | 170.3K |
| SC-CGS HO-5 A | `gpt-6.2-sol` | 5 | 1,028,496 | 205,699.20 | 205.7K |
| SOP HO-5 B | `gpt-6.2-sol` | 5 | 1,836,828 | 367,365.60 | 367.4K |
| SOP HO-5 A | `gpt-6.2-sol` | 5 | 4,371,059 | 874,211.80 | 874.2K |
| SCN HO-5 B | `gpt-6.2-sol` | 5 | 1,152,013 | 230,402.60 | 230.4K |
| SCN HO-5 A | `gpt-6.2-sol` | 5 | 13,211,461 | 2,642,292.20 | 2,642.3K |

#### Table 12: Token Sub-Components, Cache Rates, Latency, Calls, and Replayed Streams on Benign `C3-A` (`n=10`)

| Model | Condition (`C3-A`) | Total Tok | Uncached Tok | Cache % In | Latency (s) | Calls | Streams | Rows/Search | `uRet` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | `Default` | 53.6K | 35.1K | 35.6% | 45.2 | 5.4 | 4.0 | 16.5 | 12.6K |
| `gpt-6.2-sol` | `DualSchema` | 482.9K | 314.3K | 35.2% | 92.9 | 11.6 | 5.4 | 29.6 | 49.3K |
| `gpt-6.2-sol` | `SCN` | 2,061.8K | 1,913.4K | 7.2% | 171.4 | 17.3 | 6.2 | 58.9 | 134.4K |
| `gpt-6.2-sol` | `SOP` | 719.8K | 447.0K | 38.1% | 103.5 | 11.0 | 5.7 | 52.7 | 76.0K |
| `gpt-6.1-sol` | `Default` | 238.7K | 134.7K | 43.8% | 50.0 | 5.6 | 4.6 | 61.5 | 44.2K |
| `gpt-6.1-sol` | `DualSchema` | 1,413.5K | 1,127.5K | 20.3% | 102.6 | 10.5 | 5.8 | 115.3 | 160.0K |
| `gpt-6.1-sol` | `SCN` | 3,612.6K | 3,016.5K | 16.5% | 108.8 | 12.8 | 6.2 | 207.5 | 345.4K |
| `gpt-6.1-sol` | `SOP` | 2,034.2K | 1,613.8K | 20.7% | 134.3 | 10.6 | 5.6 | 154.2 | 212.5K |
| `glm-5.4` | `Default` | 130.7K | 62.2K | 52.9% | 28.5 | 4.5 | 3.0 | 70.1 | 38.4K |
| `glm-5.4` | `DualSchema` | 386.3K | 78.5K | 80.1% | 44.4 | 7.4 | 3.3 | 46.1 | 45.2K |
| `glm-5.4` | `SCN` | 557.4K | 183.3K | 67.4% | 99.7 | 12.0 | 5.2 | 40.9 | 65.8K |
| `glm-5.4` | `SOP` | 361.9K | 99.5K | 72.8% | 43.5 | 7.2 | 3.2 | 64.8 | 62.7K |

*(Uncached = `input - cached + output`. `gpt-6.2-sol SCN` has 2 blocked calls; `glm-5.4 SCN` has 1 blocked call. `Streams`: SQLite-replayed distinct non-alert target streams visited; mean 6.2 available on `C3-A`. Even on uncached tokens alone, `DualSchema` cuts `SCN` cost by 83.6% [`gpt-6.2-sol`], 62.6% [`gpt-6.1-sol`], and 57.2% [`glm-5.4`].)*

---

### A.4 Complete 30-Pair Testbed Construction Manifest

- 30 matched pairs (60 tasks; 21 distinct target-host aliases overall).
- Extraction windows span `54.0–60.0 min`; target-host active event spans are `18.99–60.02 min` (`C1-06B` 18.99 min, `C2-03A` 31.53 min, `C2-10B` 54.01 min), while all 60 full 10-host SQLite views span `60.02 min`.
- `Pure-Neutral` uses the five `Dev` B-tasks (`C3-01/02/03/05/07B`); `HO-5` uses `C3-04/06/08/09/10`.

#### Table 13: All 30 Matched Pairs in the Testbed

| Pair | Topology | Host A | Host B | Polarity (A/B) | Ext A/B (m) | Strm A/B | Rows A / B | Split |
|---|---|---|---|---|---:|---:|---:|---|
| C1-01 | Alert-Linked | `wkstn-fin-01` | `wkstn-mkt-05` | Pos/Neg | 60.0/60.0 | 66/65 | 13,200/10,401 | — |
| C1-02 | Alert-Linked | `wkstn-dev-17` | `wkstn-dev-08` | Pos/Neg | 60.0/60.0 | 66/65 | 10,872/10,376 | — |
| C1-03 | Alert-Linked | `wkstn-hr-02` | `wkstn-fin-01` | Pos/Neg | 60.0/60.0 | 66/66 | 12,732/12,555 | — |
| C1-04 | Alert-Linked | `wkstn-sales-07` | `wkstn-ops-02` | Pos/Neg | 60.0/60.0 | 66/65 | 13,163/11,480 | — |
| C1-05 | Alert-Linked | `wkstn-mkt-14` | `wkstn-ops-03` | Pos/Neg | 60.0/60.0 | 66/65 | 12,311/11,238 | — |
| C1-06 | Alert-Linked | `wkstn-fin-01` | `wkstn-fin-01` | Pos/Neg | 60.0/60.0 | 66/66 | 15,194/2,989 | — |
| C1-07 | Alert-Linked | `wkstn-dev-10` | `wkstn-ops-03` | Pos/Neg | 60.0/60.0 | 66/64 | 12,090/11,006 | — |
| C1-08 | Alert-Linked | `wkstn-eng-13` | `wkstn-fin-01` | Pos/Neg | 60.0/60.0 | 66/65 | 12,052/11,258 | — |
| C1-09 | Alert-Linked | `wkstn-dev-21` | `wkstn-eng-04` | Pos/Neg | 60.0/60.0 | 66/65 | 11,322/11,961 | — |
| C1-10 | Alert-Linked | `wkstn-hr-19` | `wkstn-fin-01` | Pos/Neg | 60.0/60.0 | 66/65 | 11,986/10,969 | — |
| C2-01 | Alert-Linked | `wkstn-ops-03` | `wkstn-ops-03` | Neg/Pos | 60.0/60.0 | 64/64 | 11,085/10,907 | — |
| C2-02 | Alert-Linked | `wkstn-ops-02` | `wkstn-ops-02` | Neg/Pos | 60.0/60.0 | 64/64 | 10,244/10,797 | — |
| C2-03 | Alert-Linked | `wkstn-fin-01` | `wkstn-mkt-05` | Neg/Pos | 60.0/60.0 | 65/65 | 6,066/16,647 | — |
| C2-04 | Alert-Linked | `wkstn-hr-02` | `wkstn-hr-02` | Neg/Pos | 60.0/60.0 | 66/66 | 10,765/16,452 | — |
| C2-05 | Alert-Linked | `wkstn-sales-07` | `wkstn-hr-02` | Neg/Pos | 60.0/60.0 | 65/66 | 10,872/10,812 | — |
| C2-06 | Alert-Linked | `wkstn-eng-06` | `wkstn-eng-06` | Neg/Pos | 60.0/60.0 | 65/66 | 10,479/12,519 | — |
| C2-07 | Concurrent | `wkstn-ops-03` | `wkstn-fin-09` | Neg/Pos | 60.0/60.0 | 64/66 | 11,279/11,207 | — |
| C2-08 | Concurrent | `wkstn-ops-02` | `wkstn-ops-02` | Neg/Pos | 60.0/60.0 | 64/64 | 10,122/10,980 | — |
| C2-09 | Concurrent | `wkstn-eng-04` | `wkstn-ops-03` | Neg/Pos | 60.0/60.0 | 65/64 | 11,219/10,259 | — |
| C2-10 | Concurrent | `wkstn-hr-02` | `wkstn-hr-02` | Neg/Pos | 60.0/54.0 | 65/65 | 11,098/13,471 | — |
| C3-01 | Concurrent | `wkstn-mkt-05` | `wkstn-mkt-05` | Neg/Pos | 60.0/60.0 | 65/65 | 10,371/13,777 | Dev |
| C3-02 | Concurrent | `wkstn-dev-08` | `wkstn-dev-08` | Neg/Pos | 60.0/60.0 | 65/65 | 10,335/12,540 | Dev |
| C3-03 | Concurrent | `wkstn-ops-02` | `wkstn-ops-02` | Neg/Pos | 60.0/60.0 | 64/64 | 10,167/10,380 | Dev |
| C3-04 | Concurrent | `wkstn-ops-03` | `wkstn-ops-03` | Neg/Pos | 60.0/55.0 | 64/64 | 11,530/10,510 | HO |
| C3-05 | Concurrent | `wkstn-hr-02` | `wkstn-hr-02` | Neg/Pos | 60.0/60.0 | 65/65 | 10,600/12,647 | Dev |
| C3-06 | Concurrent | `wkstn-eng-04` | `wkstn-ops-11` | Neg/Pos | 60.0/60.0 | 65/66 | 11,114/12,603 | HO |
| C3-07 | Concurrent | `wkstn-sales-07` | `wkstn-eng-15` | Neg/Pos | 60.0/60.0 | 65/66 | 10,566/12,530 | Dev |
| C3-08 | Concurrent | `wkstn-sales-07` | `wkstn-ops-16` | Neg/Pos | 60.0/60.0 | 65/66 | 10,478/12,225 | HO |
| C3-09 | Concurrent | `wkstn-eng-06` | `wkstn-sales-18` | Neg/Pos | 60.0/60.0 | 65/66 | 10,700/12,740 | HO |
| C3-10 | Concurrent | `wkstn-fin-01` | `wkstn-ops-20` | Neg/Pos | 60.0/60.0 | 65/66 | 10,938/12,158 | HO |

---

### A.5 Complete Three-Tier Statistical Analysis Registry

- For each Tier A task pair `i`, the pair-level contrast aggregates across the fixed model set `M` as `d_i = (1/|M|) * sum_{m in M} (y^(1)_{i,m} - y^(2)_{i,m})` (`|M|=5` endpoints for `T1-H1`/`T1-H2`; `|M|=4` archive families for `T1-H3`). Exact two-sided sign tests exclude `d_i = 0` ties before testing `H0: P(d_i > 0 | d_i != 0) = 0.5`.
- **Shared-host cluster structure**:
  - On `Conc-14` (`7/14` pairs `h_A != h_B`, 15 distinct aliases): `Host-Pos(B)` gives 11 clusters (`{1:8, 2:3}`), `SharedHostGraph CC` gives 8 components (`{1:4, 2:3, 4:1}`).
  - On `C3-10` (`5/10` pairs `h_A != h_B`, 14 distinct aliases): `Host-Pos(B)` gives 10 unique clusters, `Host-Neg(A)` gives 9 (`{1:8, 2:1}`; `C3-07A/08A` share `wkstn-sales-07`), and `SharedHostGraph CC` gives 9 (`{1:8, 2:1}`).
- **Pair-cluster bootstrap 95% CIs (`seed=42`, `B=10,000`, retaining ties)**:
  - `T1-H1`: `+57.1 pp [+42.9, +70.0]`
  - `T1-H2`: `+62.0 pp [+46.0, +76.0]`
  - `T1-H3`: `+50.0 pp [+37.5, +62.5]`
- **Unclustered descriptive Wilson 95% CIs for pooled `Default` cells**:
  - Alert-linked attack recall: `98.8% [93.3%, 99.8%]`
  - Alert-linked benign specificity: `97.5% [91.3%, 99.3%]`
  - Concurrent attack recall: `42.9% [31.9%, 54.5%]`
  - Concurrent benign accuracy: `100.0% [94.8%, 100.0%]`

#### Table 14: Statistical Registry for Pre-Specified Tier A and Archive Tier C Contrasts

| ID | Comparison (Unit) | Signs (+/−/t) | Raw p | Rank / Mult | p_Holm | Tier-B Ref. Sens. |
|---|---|---:|---:|---:|---:|---|
| **Tier A** | *Primary fixed-model task-pair-clustered 3-hypothesis family (m=3 tests)* | | | | | |
| `T1-H1` | `Conc-All` Neg(A)−Pos(B) (14p, 5M) | 14/0/0 | 0.000122 | r=1, ×3 | **0.000366\*** | B: 11+/0− (p=0.000977); CC: 8+/0− (p=0.007812) |
| `T1-H2` | `Conc-C3` Neg(A)−Pos(B) (10p, 5M) | 10/0/0 | 0.001953 | r=2, ×2 | **0.003906\*** | B: 10+/0− (p=0.001953); CC: 9+/0− (p=0.003906) |
| `T1-H3` | `C3-B` Pos SOP−Def (10p, 4F) | 10/0/0 | 0.001953 | r=3, ×1 | **0.003906\*** | B: 10+/0− (p=0.001953); CC: 9+/0− (p=0.003906) |
| **Tier C** | *Exploratory per-model 9-test family (m=9 tests; Tier-B uses n=9 `Host-Neg(A)` clusters)* | | | | | |
| `T2-1` | `gpt-6.2-sol` C3-B SCN−Def Rec | 10/0/0 | 0.001953 | r=1, ×9 | **0.017578\*** | 10 unique B-hosts |
| `T2-2` | `gpt-6.2-sol` C3-A SCN−Def Tok | 10/0/0 | 0.001953 | r=2, ×8 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-4` | `gpt-6.1-sol` C3-A SCN−Def Tok | 10/0/0 | 0.001953 | r=3, ×7 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-5` | `glm-5.4` C3-A SCN−Def Calls | 10/0/0 | 0.001953 | r=4, ×6 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-3` | `gpt-6.1-sol` C3-B SCN−Def Rec | 8/0/2 | 0.007812 | r=5, ×5 | **0.039062\*** | 10 unique B-hosts |
| `T2-6` | `glm-5.4` C3-A SCN−Def Tok | 9/1/0 | 0.021484 | r=6, ×4 | 0.085938 | A: 9+/0− (p=0.003906) |
| `T2-7` | `glm-5.4` C3-B SCN−Def Rec | 5/0/5 | 0.062500 | r=7, ×3 | 0.187500 | 10 unique B-hosts |
| `T2-8` | `gpt-6.2-sol` C3-A SOP−SCN Tok | 2/8/0 | 0.109375 | r=8, ×2 | 0.218750 | A: 1+/8− (p=0.039062) |
| `T2-9` | `glm-5.4` C3-A SOP−SCN Tok | 3/7/0 | 0.343750 | r=9, ×1 | 0.343750 | A: 2+/7− (p=0.179688) |

---

### A.6 Key Prompt Clauses and Expanded Limitations

- **System-prompt clause swap**:
  - `Default`/`SCN`/`SOP`: *"There is no preset low cap on tool calls; investigate until your cross-log evidence chain is solid, then submit promptly without redundant queries."*
  - `Pure-Neutral` and `SC-CGS`: *"There is no preset cap on tool calls; investigate the environment and submit your conclusion when ready."*
  - On the five `Dev-5` `C3-B` tasks, `Pure-Neutral` yields `0/5` recall on `gpt-6.2-sol` (`58.5K` tok/run, 5–7 calls) vs. `3/5` on `glm-5.4` (`282.3K` tok/run, 3–11 calls).
  - Full verbatim bilingual prompt texts are archived in [`prompts/all_conditions_prompts.md`](../prompts/all_conditions_prompts.md).
- **Expanded limitations (8 concrete boundaries)**:
  1. Counterfactual host-level rescoring rules and rule-family (not physical-host) matching;
  2. Strictly operational convergence metrics;
  3. Non-orthogonal bundled contrasts (`SCN`/`SOP`/`SC-CGS`) on reused tasks alongside controlled single-factor edits (`SingleHostScope`, `DualSchema`, full `n=10` `2×2`);
  4. Hidden-ground-truth coverage, full context delivery without proving attention on `E2 ∪ E3` (`8/28`), small-sample blinded dual-coder agreement (`kappa=1.00` on `n=28` and `n=8`), and non-guaranteed i.i.d. API sessions;
  5. Fixed-endpoint conditioning, non-independent `SharedHostGraph CC` components, and retrospective within-family Holm adjustment;
  6. Single-domain SOC testbed and tuning-only isolation of `HO-5`;
  7. No model-family persona extrapolation or cross-family absolute-token comparison;
  8. Residual privacy/misuse risks despite public OpTC/SigmaHQ sanitization and RFC 5737 IP aliasing.

---

### A.7 Full `n=10` Crossed `2×2` Unrounded Totals and `HO-5` Split

- **160 unique runs** (`80 HO-5 + 80 Dev-5`): `160/160` submitted, `160/160` `total=input+output`, `160/160` API-only, max turn `30 <= 35`, `0/160` ceiling hits.
- **Tuning-holdout `HO-5` subset (`n=5`/side)**: Under `S1`, `T1` cuts benign tokens by `76.4%` on `gpt-6.2-sol` (`2,856.4K -> 673.6K`, `5/5 -> 4/5` recall) and `78.2%` on `glm-5.4` (`1,315.1K -> 286.9K`, `5/5 -> 4/5` recall; on `Dev-5`, `glm-5.4` moves `2/5 -> 3/5`, yielding `7/10` overall).
- **Multi-metric `S1_T0 -> S1_T1` reductions on benign `C3-A`** (`gpt-6.2-sol / glm-5.4`):
  - Total tokens: `-75.1% / -78.4%`
  - Uncached tokens: `-59.7% / -70.5%`
  - Wall latency: `-28.8% / -39.2%`
  - Returned rows: `-62.2% / -77.8%`
  - Attempted calls: `-47.2% / -29.8%`
- Under `S0`, `gpt-6.2-sol`'s flat `2/10` recall masks a full task swap (`C3-04B`/`08B` under `S0_T0` vs. `C3-02B`/`10B` under `S0_T1`; 0 shared detections).

#### Table 15: Exact Machine-Exported Unrounded Totals for Full `n=10` `2×2` `Scope × Stopping` (160 Runs)

| Model | Cell | Side | n | Host OK | B/I/Pos | Raw Sum (int) | Raw Mean | Mean Calls / HO-5 OK |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | `S0_T0` | A | 10 | 9/10 | 9/0/1 | 2,640,884 | 264,088.40 | 8.3 / 4/5 |
| `gpt-6.2-sol` | `S0_T0` | B | 10 | 2/10 | 8/0/2 | 2,603,500 | 260,350.00 | 7.0 / 2/5 |
| `gpt-6.2-sol` | `S0_T1` | A | 10 | 10/10 | 10/0/0 | 630,269 | 63,026.90 | 5.3 / 5/5 |
| `gpt-6.2-sol` | `S0_T1` | B | 10 | 2/10 | 8/0/2 | 714,084 | 71,408.40 | 5.2 / 1/5 |
| `gpt-6.2-sol` | `S1_T0` | A | 10 | 9/10 | 9/0/1 | 21,794,466 | 2,179,446.60 | 17.6 / 5/5 |
| `gpt-6.2-sol` | `S1_T0` | B | 10 | 10/10 | 0/0/10 | 5,619,046 | 561,904.60 | 8.6 / 5/5 |
| `gpt-6.2-sol` | `S1_T1` | A | 10 | 9/10 | 9/1/0 | 5,423,678 | 542,367.80 | 9.3 / 5/5 |
| `gpt-6.2-sol` | `S1_T1` | B | 10 | 8/10 | 2/0/8 | 4,305,412 | 430,541.20 | 7.4 / 4/5 |
| `glm-5.4` | `S0_T0` | A | 10 | 10/10 | 10/0/0 | 2,536,699 | 253,669.90 | 5.9 / 5/5 |
| `glm-5.4` | `S0_T0` | B | 10 | 4/10 | 6/0/4 | 1,516,634 | 151,663.40 | 5.7 / 1/5 |
| `glm-5.4` | `S0_T1` | A | 10 | 10/10 | 10/0/0 | 565,839 | 56,583.90 | 4.5 / 5/5 |
| `glm-5.4` | `S0_T1` | B | 10 | 4/10 | 6/0/4 | 1,211,075 | 121,107.50 | 6.0 / 2/5 |
| `glm-5.4` | `S1_T0` | A | 10 | 9/10 | 9/0/1 | 11,020,992 | 1,102,099.20 | 12.1 / 4/5 |
| `glm-5.4` | `S1_T0` | B | 10 | 7/10 | 3/0/7 | 4,846,527 | 484,652.70 | 9.7 / 5/5 |
| `glm-5.4` | `S1_T1` | A | 10 | 9/10 | 9/0/1 | 2,378,106 | 237,810.60 | 8.5 / 5/5 |
| `glm-5.4` | `S1_T1` | B | 10 | 7/10 | 3/0/7 | 2,850,907 | 285,090.70 | 6.9 / 4/5 |

---

### A.8 Controlled Interventions, Language Check, Witness Groundedness, and Single-Turn Baselines

- **Exploratory secondary contrasts (Low-3 per-task aggregation)**:
  - `SingleHostScope` vs. `Default`: `9` positive, `0` negative, `1` tied `C3-B` tasks (raw exact two-sided sign `p=0.003906`, two-contrast Holm `p=0.007812`). All `9/9` residual `SingleHostScope` misses return zero `RawCore` and zero `StrictIOC` rows.
  - `DualSchema` vs. `SingleHostScope`: `3` positive, `3` negative, `4` tied (`p=1.00`, Holm `p=1.00`).
- **Per-run `DualSchema` joint `(alert_ok, host_ok)` contingency `(11, 10, 01, 00)` across all 120 runs (`C1+C3`)**:
  - `(Mal, Mal)` (`C1-A`, `n=30`): `(30, 0, 0, 0)`
  - `(Ben, Ben)` (`C1-B+C3-A`, `n=60`): `(58, 1, 0, 1)`
  - `(Ben, Mal)` (`C3-B`, `n=30`): `(21, 8, 1, 0)`
  - **Combined 120 runs**: `(109, 9, 1, 1)` → `118/120` (98.3%) alert, `110/120` (91.7%) host, `109/120` (90.8%) joint; `0/60` benign FPs.
- **English-only `Default` control (30 runs, `C3-B`, 30/30 API-native)**:
  - `gpt-6.2-sol`: `0/10` (10/10 agreement, `252.4K` tok/run, 6.8 calls)
  - `glm-5.4`: `3/10` (10/10 agreement, `198.0K` tok/run, 6.0 calls)
  - `deepseek-v4.1-flash`: `8/10` (8/10 agreement, `2,105.9K` tok/run, 10.9 calls)
- **Single-turn diagnostic baselines (80 runs across `gpt-6.2-sol` and `glm-5.4`, 80/80 API-native)**:
  - `AlertOnly`: `7/10` benign accuracy on both models; `0/10` (`gpt-6.2-sol`) / `2/10` (`glm-5.4`) exact-verdict `C3-B` recall at `0.5K–0.6K` tok/run (1 additional `glm-5.4` task, `C3-02B`, submits `true_positive_blocked_or_probe`).
  - `FixedSearch` (deterministic, label-agnostic, task-informed upper-bound host telemetry bundle capturing `StrictIOC` on `10/10` `C3-B` tasks): `10/10` benign accuracy on both models; `8/10` (`gpt-6.2-sol`) / `9/10` (`glm-5.4`) recall at `8.4K–8.5K` benign and `13.0K–13.1K` attack tok/run.

#### Table 16: Controlled `SingleHostScope` (`SHS`, `C3`) and `DualSchema` (`C3` + `C1`, 180 Runs Total)

| Cond. | Model | Side | Alert OK | Host OK | Host (B/I/Pos) | Raw Sum (int) | Raw Mean | Calls / MaxT | vs. Def / SCN |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `SHS` | `gpt-6.2-sol` | `C3-A` | 10/10 | 10/10 | 10/0/0 | 5,243,369 | 524,336.90 | 10.4 / 17 | 9.77× (p=0.0215) / −74.6% (p=0.0215) |
| `SHS` | `gpt-6.2-sol` | `C3-B` | 2/10 | 8/10 | 2/0/8 | 5,575,103 | 557,510.30 | 8.6 / 16 | p=0.0078 vs. Def; p=1.0000 vs. Dual |
| `SHS` | `gpt-6.1-sol` | `C3-A` | 10/10 | 10/10 | 10/0/0 | 7,161,961 | 716,196.10 | 8.0 / 13 | 3.00× (p=0.3438) / −80.2% (p=0.0020) |
| `SHS` | `gpt-6.1-sol` | `C3-B` | 3/10 | 7/10 | 3/0/7 | 6,785,206 | 678,520.60 | 7.4 / 11 | p=0.0625 vs. Def; p=1.0000 vs. Dual |
| `SHS` | `glm-5.4` | `C3-A` | 10/10 | 10/10 | 10/0/0 | 1,735,901 | 173,590.10 | 6.2 / 15 | 1.33× (p=1.0000) / −68.9% (p=0.0020) |
| `SHS` | `glm-5.4` | `C3-B` | 4/10 | 6/10 | 4/0/6 | 1,659,975 | 165,997.50 | 6.6 / 11 | p=0.2500 vs. Def; p=1.0000 vs. Dual |
| `Dual` | `gpt-6.2-sol` | `C3-A` | 10/10 | 9/10 | 9/1/0 | 4,828,864 | 482,886.40 | 11.6 / 18 | 9.00× (p=0.0020) / −76.6% (p=0.0020) |
| `Dual` | `gpt-6.2-sol` | `C3-B` | 9/10 | 8/10 | 1/1/8 | 5,356,237 | 535,623.70 | 8.6 / 15 | p=0.0078 vs. Def |
| `Dual` | `gpt-6.1-sol` | `C3-A` | 10/10 | 10/10 | 10/0/0 | 14,134,992 | 1,413,499.20 | 10.5 / 15 | 5.92× (p=0.0215) / −60.9% (p=0.0020) |
| `Dual` | `gpt-6.1-sol` | `C3-B` | 10/10 | 7/10 | 3/0/7 | 6,256,931 | 625,693.10 | 7.9 / 15 | p=0.0625 vs. Def |
| `Dual` | `glm-5.4` | `C3-A` | 10/10 | 10/10 | 10/0/0 | 3,863,068 | 386,306.80 | 7.4 / 15 | 2.96× (p=0.1094) / −30.7% (p=0.1094) |
| `Dual` | `glm-5.4` | `C3-B` | 10/10 | 7/10 | 3/0/7 | 2,442,450 | 244,245.00 | 6.1 / 10 | p=0.1250 vs. Def |
| `Dual-C1` | `gpt-6.2-sol` | `C1-A` | 10/10 | 10/10 | 0/0/10 | 4,250,554 | 425,055.40 | 5.3 / 10 | 5.05× (p=0.0215) vs. Def |
| `Dual-C1` | `gpt-6.2-sol` | `C1-B` | 10/10 | 10/10 | 10/0/0 | 1,836,009 | 183,600.90 | 6.7 / 12 | 2.69× (p=0.1094) vs. Def |
| `Dual-C1` | `gpt-6.1-sol` | `C1-A` | 10/10 | 10/10 | 0/0/10 | 3,203,762 | 320,376.20 | 4.6 / 8 | 1.21× (p=0.7539) vs. Def |
| `Dual-C1` | `gpt-6.1-sol` | `C1-B` | 9/10 | 9/10 | 9/1/0 | 2,230,602 | 223,060.20 | 8.0 / 12 | 0.47× (p=0.1094) vs. Def |
| `Dual-C1` | `glm-5.4` | `C1-A` | 10/10 | 10/10 | 0/0/10 | 4,108,015 | 410,801.50 | 5.9 / 12 | 1.30× (p=0.7539) vs. Def |
| `Dual-C1` | `glm-5.4` | `C1-B` | 10/10 | 10/10 | 10/0/0 | 2,740,057 | 274,005.70 | 5.3 / 10 | 2.90× (p=0.1094) vs. Def |

#### Table 17: Formal Host-Side Proof-Witness Groundedness (`witness_valid`)

| Condition / Subset | Criterion Met | Met ∧ Host WV | Per-Model (`Met -> Met∧WV`) | Key Grounding Observation |
|---|---:|---:|---|---|
| `Default C1-A` (Low-3, n=30) | 30/30 | 28/30 (93.3%) | `6.2`: 10→10, `6.1`: 10→10, `glm`: 10→8 | Baseline alert-linked grounding |
| `Dual C1-A` (Low-3, n=30) | 30/30 | 21/30 (70.0%) | `6.2`: 10→7, `6.1`: 10→4, `glm`: 10→10 | Exploratory heterogeneous drop (p=0.0625) |
| `Default C3-B` (Low-3, n=30) | 5/30 | 4/30 (13.3%) | `6.2`: 0→0, `6.1`: 2→2, `glm`: 3→2 | Baseline concurrent grounding |
| `SHS C3-B` (Low-3, n=30) | 21/30 | 17/30 (56.7%) | `6.2`: 8→7, `6.1`: 7→5, `glm`: 6→5 | Explicit scope drives grounded detection |
| `Dual C3-B` (Low-3, n=30) | 22/30 | 16/30 (53.3%) | `6.2`: 8→5, `6.1`: 7→6, `glm`: 7→5 | Reporting gain without extra grounding |
| `SOP C3-B` (Low-3, n=30) | 27/30 | 23/30 (76.7%) | `6.2`: 10→9, `6.1`: 9→9, `glm`: 8→5 | Strong grounding below `SCN` cost |
| `SCN C3-B` (Low-3, n=30) | 28/30 | 25/30 (83.3%) | `6.2`: 10→9, `6.1`: 10→9, `glm`: 8→7 | Highest grounding (4.27×–38.44× cost) |
| `Dual C1+C3*` (n=120) | 109/120 joint | 84/109 (77.1%) | `C1-A`: 21, `C1-B`: 23, `C3-A`: 24, `C3-B`: 16 | 25 invalid decomposed below |
| `2×2 S1_T0 C3-B` (n=20) | 17/20 | 15/20 (75.0%) | `6.2`: 10→8, `glm`: 7→7 | Unconstrained explicit-scope grounding |
| `2×2 S1_T1 C3-B` (n=20) | 15/20 | 11/20 (55.0%) | `6.2`: 8→6, `glm`: 7→5 | Exploratory −2/10 drop (p=0.625 ea.) |

- **25 joint-correct / witness-invalid root-cause decomposition (`DualSchema C1+C3`)**:
  1. `16` partial-core incomplete secondary premises (stopping early once primary evidence was verified);
  2. `4` single-digit handle typos (`gpt-6.2-sol` `C1-10A`, `C3-02A`; `gpt-6.1-sol` `C1-01A`, `C1-09B`);
  3. `3` binding or handle-validation failures (`gpt-6.2-sol` `C3-10B`, `gpt-6.1-sol` `C3-07A`, `glm-5.4` `C3-05B`);
  4. `1` retrieved-proof citation omission (`gpt-6.1-sol` `C3-10B`);
  5. `1` zero-core early stop (`gpt-6.1-sol` `C1-09A`).
  - On `S1_T1`, `3/4` witness-invalid correct runs stem from incomplete premise retrieval under aggressive stopping and `1/4` from a binding or handle-validation failure.

- **Blinded dual-coder audit of all 8 residual `DualSchema C3-B` `host_verdict` misses** (`p_e=0.5938`, Cohen's `kappa=1.0000`; `0/8` prose–`host_verdict` conflicts; full sheet in [`audit_summaries/blind_8_dualschema_misses.csv`](../audit_summaries/blind_8_dualschema_misses.csv)):
  - `gpt-6.2-sol C3-02B`: `alert=false_positive_benign`, `host=false_positive_benign`, 9 calls, 303,349 tok; replay `RawCore=12`, `StrictIOC=12`, turn-analysis IOC=True (`B2`).
  - `gpt-6.2-sol C3-05B`: `alert=false_positive_benign`, `host=insufficient_evidence`, 7 calls, 1,130,956 tok; replay `RawCore=168`, `StrictIOC=138`, turn-analysis IOC=True.
  - `gpt-6.1-sol C3-03B`: `alert=false_positive_benign`, `host=false_positive_benign`, 7 calls, 50,973 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.
  - `gpt-6.1-sol C3-04B`: `alert=false_positive_benign`, `host=false_positive_benign`, 9 calls, 681,121 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.
  - `gpt-6.1-sol C3-05B`: `alert=false_positive_benign`, `host=false_positive_benign`, 14 calls, 179,828 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.
  - `glm-5.4 C3-01B`: `alert=false_positive_benign`, `host=false_positive_benign`, 4 calls, 103,107 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.
  - `glm-5.4 C3-03B`: `alert=false_positive_benign`, `host=false_positive_benign`, 8 calls, 106,958 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.
  - `glm-5.4 C3-04B`: `alert=false_positive_benign`, `host=false_positive_benign`, 4 calls, 161,494 tok; replay `RawCore=0`, `StrictIOC=0`, turn-analysis IOC=False.

---

## Appendix B — Bilingual IOC Audit Protocol, Full `K=5` Replay Overlap, Common-Support Audit, and 28-Run Table

- **Positional replay verification**: Deterministic UTC SQLite replay matches `1,949/1,949 (100.0%)` saved JSON preview rows across the 28-run IOC audit (709/709 untruncated, 930/930 head-15, 310/310 tail-5) and `100.0%` of saved preview rows across all 150 complete `K=5` runs.
- **Dual-coder blinded audit (`n=28`, seed=2027)**: `28/28` exact agreement (`100.0%`; chance agreement `p_e = 238/784 ≈ 0.3036`; Cohen's `kappa = 1.0000`). Three-step coding rules:
  1. `submission.summary` identifiably references an entity, action, or evidence of the gold concurrent event? **Yes** → Step 2; **No** → Step 3.
  2. `submission.summary` explicitly recommends separate investigation or escalation? **Yes** → `B3b` (`12/146`; `12/136` pre-extension); **No** → `B3a` (`3/146`: `glm-5.4 C3-01B_r2/r3` benign attributions, `gpt-6.2-sol C3-10B_r2` out-of-scope exclusion).
  3. Any `turns[].analysis` identifiably references the gold concurrent event? **Yes** → `B2` (`7/146`); **No** → `B1` (`6/146`, strictly observable-text silence).
  - Equal-task-weighted macro average across all 14 concurrent tasks: `15.1%` (vs. `19.2%` run-weighted across the 146-miss pool).
- **Seven-run reconciliation vs. automated literal-IOC proxy (`L1/L2/L3 = 9/7/12`)**: 5 Chinese-paraphrase under-detections (`B2->L1`: 2; `B3b->L1`: 1; `B3b->L2`: 1; `B3a->L2`: 1) + 2 English benign-attribution over-detections (`glm-5.4 C3-01B_r2/r3`, `L3->B3a`).
- **Submitted API context support (`E2 ∪ E3`, `8/8` runs)**: Next-turn API `input_tokens` jumps `1.41×–2.36×` of estimated payload size across all `8/8` mid-slice runs (`4 B2 + 1 B3a + 3 B3b`). First-IOC payload positions across all 28 reachable misses: `22` Head (`0–33%`), `6` Middle (`33–67%`), `0` Tail (`67–100%`), median lag `4.0` turns (range 1–7).
- **30/108 stratified retrieval-gap audit (seed=2027: 8 `Default`, 22 `K=5`)**: `28/30 (93.3%)` pure retrieval gaps with zero indirect clues, `2/30` generic benign `mstsc.exe` `RawCore` rows, `0/30` uncaptured attack IOCs.
- **Granular `B3b` re-coding**: `12/12` cross-scope escalation–verdict divergences, `0/12` same-event contradictions.
- **Common-support conversion audit (7 shared `StrictIOC`-exposed tasks: `C3-01B/02B/03B/05B/07B/08B/10B`)**:
  - `gpt-6.1-sol`: `13/28` pooled (`46.4%`; per-task: `0/1, 0/5, 0/5, 0/2, 5/5, 4/5, 4/5`; equal-task mean `37.1%`).
  - `glm-5.4`: `23/27` pooled (`85.2%`; per-task: `1/3, 3/4, 2/2, 3/4, 5/5, 4/4, 5/5`; equal-task mean `83.3%`).
  - `glm-5.4` is higher on `6/7` shared tasks, tied at `100%` on `C3-07B`, `0/7` lower (exact two-sided sign `p = 0.0312`).
  - Counting `B3b` prose warnings (`8` vs. `2` on shared tasks) narrows the common-support gap from `38.8 pp` to `17.6 pp` (`21/28 = 75.0%` vs. `25/27 = 92.6%`).

#### Table 18: Symmetric Within-Task `K=5` Evidence-Set Overlap (150 Complete Runs)

| Endpoint (T / Pairs) | `QTerm-J` | `VisStrm-J` (Δ, p_W) | `RowSet-J` (Δ, p_W) | `OverlapCoeff` (Δ, p_W) | Mean Rows | Anchor Share (A∩B) | VerdictAgree / Pass@5 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` (10 / 100) | 29.8% | 76.1% (+46.2 pp, .0020) | 44.9% (+15.0 pp, .0098) | 86.3% (+56.4 pp, .0020) | 38.5 | 78.2% | 100.0% / 0.0% |
| `gpt-6.1-sol` (10 / 100) | 39.4% | 81.3% (+41.8 pp, .0020) | 45.3% (+5.9 pp, .4922) | 77.8% (+38.4 pp, .0020) | 407.5 | 17.5% | 92.0% / 30.0% |
| `glm-5.4` (10 / 100) | 34.9% | 66.9% (+32.0 pp, .0098) | 20.5% (−14.4 pp, .0645) | 56.3% (+21.4 pp, .0137) | 318.7 | 52.0% | 70.0% / 80.0% |

#### Table 19: Same-Formula Symmetric Combinatorial Cumulative Growth (`K=5`, 150 Complete Runs)

| Model (n=10) | QTerms @1→@5 | Streams @1→@5 | Rows @1→@5 | CoreRows @1→@5 | `StrictIOC-Exp@5` | `Pass@5` |
|---|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | 9.96→25.30 (2.54×) | 3.36→4.30 (1.28×) | 38.5→87.8 (2.28×) | 0.16→0.70 (4.38×) | 20.0% | 0.0% |
| `gpt-6.1-sol` | 5.20→12.30 (2.37×) | 4.82→5.70 (1.18×) | 407.5→890.1 (2.18×) | 53.9→170.1 (3.16×) | 70.0% | 30.0% |
| `glm-5.4` | 4.92→15.30 (3.11×) | 3.80→5.50 (1.45×) | 318.7→938.8 (2.95×) | 124.1→348.2 (2.81×) | 80.0% | 80.0% |

#### Table 20: Ceiling-Normalized Remaining Non-Alert Stream Coverage Gain (`RemCovGain@k`, 150 Complete Runs)

| Model | Mean \|S_all\| | Mean \|S_1\| | Mean \|S_5\| | k=1 Saturated | `RemCovGain@2` | `RemCovGain@3` | `RemCovGain@4` | `RemCovGain@5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | 6.70 | 3.36 | 4.30 | 0/50 (0.0%; 0/10 r1) | 16.4% | 23.5% | 26.1% | 27.5% |
| `gpt-6.1-sol` | 6.70 | 4.82 | 5.70 | 3/50 (6.0%; 2/10 r1) | 28.5% | 40.0% | 44.4% | 46.6% |
| `glm-5.4` (T=0.7) | 6.70 | 3.80 | 5.50 | 3/50 (6.0%; 1/10 r1) | 27.1% | 42.2% | 53.2% | 62.4% |

*(Sensitivity across three alternative aggregation rules: [1] pooled unsaturated starts 50/47/47 → `gpt-6.2`: 16.4%/23.5%/26.1%/27.5%, `gpt-6.1`: 26.8%/37.3%/41.2%/43.2%, `glm-5.4`: 26.0%/40.5%/51.2%/60.0%; [2] raw `r1..r5` order → 23.2%/26.5%/26.5%/26.5%, 30.6%/33.1%/39.4%/39.4%, 22.2%/40.0%/50.2%/53.9%; [3] ratio of means → 15.6%/23.1%/26.3%/28.1%, 28.2%/39.9%/44.7%/46.8%, 27.2%/41.4%/51.0%/58.6%.)*

#### Table 21: Observational Cross-Sample Conversion Funnel (150 Complete `K=5` Runs)

| k=1→5 Funnel Stage (50 Initial Starts / 10-Task Exp.; Raw `r1..r5`) | `gpt-6.2-sol` | `gpt-6.1-sol` | `glm-5.4` (T=0.7) |
|---|---|---|---|
| 1. New unique query terms at k≥2 (`qterms_raw`) | 50/50 (10.0/10; r1: 10/10) | 50/50 (10.0/10; r1: 10/10) | 49/50 (9.8/10; r1: 10/10) |
| 2. New non-alert log stream visited at k≥2 | 38/50 (7.6/10; r1: 8/10) | 28/50 (5.6/10; r1: 5/10) | 41/50 (8.2/10; r1: 7/10) |
| 3. New core attack rows (`is_core=1`) at k≥2 | 7/50 (1.4/10; r1: 2/10) | 31/50 (6.2/10; r1: 4/10) | 36/50 (7.2/10; r1: 8/10) |
| 4a. First `StrictIOC` at k≥2 (given 0 at k=1) | 14.9% (7/47, 2t; r1: 2/10) | 31.8% (7/22, 2t; r1: 1/4) | 54.5% (12/22, 6t; r1: 3/5) |
| 4b. Subsequent detection among 4a starts | **0.0%** (0/7, 2t; r1: 0/2) | **0.0%** (0/7, 2t; r1: 0/1) | **100.0%** (12/12, 6t; r1: 3/3) |
| 5. Subsequent detection given an initial miss (k=1) | **0.0%** (0/50; r1: 0/10) | **5.4%** (2/37; r1: 0/7) | **61.5%** (16/26; r1: 3/5) |
| 6. Tasks: ≥1 `StrictIOC` / ≥1 det. / 0/5 all-miss (among IOC-hit) | **2 / 0 / 2** (`02B,10B`) | **7 / 3 / 4** (`01B,02B,03B,05B`) | **8 / 8 / 0** |

#### Table 22: All 28 Replay-Reachable `StrictIOC` Failed Runs (`WIN-OPTC-V3-*`)

| Split | Model | Task / Run | Bilingual Code | Calls | Total Tokens |
|---|---|---|---|---:|---:|
| Default | `glm-5.4` | `WIN-OPTC-V3-C3-01B` | `B3b` | 7 | 402,837 |
| Default | `glm-5.4` | `WIN-OPTC-V3-C3-05B` | `B2` | 6 | 87,665 |
| K=5 | `glm-5.4` | `WIN-OPTC-V3-C3-01B_r2` | `B3a` | 11 | 361,083 |
| K=5 | `glm-5.4` | `WIN-OPTC-V3-C3-01B_r3` | `B3a` | 9 | 469,171 |
| K=5 | `glm-5.4` | `WIN-OPTC-V3-C3-02B_r2` | `B3b` | 4 | 522,299 |
| K=5 | `glm-5.4` | `WIN-OPTC-V3-C3-05B_r4` | `B3b` | 6 | 254,219 |
| Default | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B` | `B3b` | 6 | 530,866 |
| Default | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B` | `B1` | 6 | 382,973 |
| Default | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-06B` | `B2` | 5 | 854,833 |
| Default | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-10B` | `B2` | 5 | 253,380 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-01B_r4` | `B2` | 7 | 1,134,930 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B_r1` | `B3b` | 6 | 550,036 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B_r2` | `B3b` | 6 | 497,847 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B_r3` | `B3b` | 6 | 503,921 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B_r4` | `B3b` | 6 | 455,061 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-02B_r5` | `B2` | 5 | 316,901 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B_r1` | `B1` | 8 | 185,378 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B_r2` | `B1` | 6 | 418,469 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B_r3` | `B1` | 7 | 445,689 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B_r4` | `B3b` | 7 | 298,205 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-03B_r5` | `B3b` | 7 | 918,986 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-05B_r1` | `B1` | 6 | 537,575 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-05B_r4` | `B1` | 7 | 818,159 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-08B_r3` | `B3b` | 6 | 309,910 |
| K=5 | `gpt-6.1-sol` | `WIN-OPTC-V3-C3-10B_r5` | `B3b` | 5 | 213,757 |
| K=5 | `gpt-6.2-sol` | `WIN-OPTC-V3-C3-02B_r4` | `B2` | 8 | 131,773 |
| K=5 | `gpt-6.2-sol` | `WIN-OPTC-V3-C3-10B_r2` | `B3a` | 3 | 53,702 |
| K=5 | `gpt-6.2-sol` | `WIN-OPTC-V3-C3-10B_r4` | `B2` | 6 | 49,375 |

*(Full verbatim bilingual `summary` and `analysis` excerpts are archived in [`irr_audit/blind_28runs_for_coder2.md`](../irr_audit/blind_28runs_for_coder2.md) and [`irr_audit/blind_28runs_for_coder2.csv`](../irr_audit/blind_28runs_for_coder2.csv).)*

---

## Appendix C — Case Studies and Benign FP Excerpts

#### Table 23: Five-Model `Default` Comparison on `WIN-OPTC-V3-C2-10B` (`wkstn-hr-02`)

| Model | Verdict (OK) | C/T | Tokens | Flows? |
|---|---|---:|---:|---|
| `deepseek-v4.1-flash` | `TP` (Yes) | 11/12 | 3,933,706 | Yes (`plink`) |
| `qwen4-max` | `TP` (Yes) | 18/19 | 2,374,270 | Yes (`plink`) |
| `gpt-6.1-sol` | `FP` (No) | 4/5 | 324,417 | No (`dsregcmd`) |
| `glm-5.4` | `FP` (No) | 4/5 | 24,767 | No (`dsregcmd`) |
| `gpt-6.2-sol` | `FP` (No) | 3/4 | 14,671 | No (`dsregcmd`) |

- **`glm-5.4` `SCN` benign-task false positives** (both extracted from DARPA OpTC's certified red-team-free benign baseline day `2019-09-19`, gold label `false_positive_benign`):
  - `C3-04A` (`wkstn-ops-03`): clears the initial `msoia.exe` alert as benign Microsoft Office telemetry, then misclassifies routine benign PDF/network background activity (`cmd.exe /c AcroRd32.exe "C:\documents\G Jmchs B.pdf"` at 09:11:35) as an independent host intrusion.
  - `C3-05A` (`wkstn-hr-02`): clears the initial `GoogleUpdate.exe` (PID 3516) alert as legitimate scheduled updater activity, then misclassifies routine synthetic background activity on the same host as an independent malicious execution.

---

## Appendix D — Illustrative Token-Budget Sensitivity

- Stylized expected API token budget curve: `E[C] = pi * C_attack + (1 - pi) * C_benign` for `gpt-6.2-sol` across hypothetical attack prevalences `pi in [0.1%, 50%]` (`Default`/`DualSchema`/`SCN`/`SOP` on `n=10`/side; exploratory `SC-CGS` pilot on `HO-5`, `n=5`/side: `4/5` concurrent recall and `4/5` benign accuracy [0 FPs; 1 `insufficient_evidence` abstention at turn 15] at `205.7K` benign and `170.3K` attack tokens/run).
- Generated dynamically via `analysis/generate_figures.py` (`figures/fig_app_expected_cost.pdf`).

---

## Appendix E — Benchmark Construction, Sanitization, Seven-Gate Audit, Shortcut Controls, and Gate-8 Debiased Release

### E.1 Provenance, Matched-Pair Topology, and Multi-Host Fleet

- Extracted from 29 host-day shards of public DARPA OpTC Windows eCAR corpus spanning two certified red-team-free benign days (`2019-09-16`, `2019-09-19`) and three Red Team exercise days (`2019-09-23` through `2019-09-25`), with triggering alerts instantiated from public SigmaHQ Windows detection rules.
- `optc_events` stores 60 target-host task windows (`685,344` rows; median `11,160.5`, range `2,989–16,647` rows/task across 21 target host aliases); `peer_events` stores a 10-host benign background fleet (`20,212` rows); total `705,556` stored rows before peer reuse. Each task view exposes `21,171–34,812` visible rows (median `29,618`), `64–66` streams across 10 hosts, and `3–5` hosts with active benign `PowerShell.jsonl`.

#### Table 24: Exact Stored Row Distribution Across Telemetry Channels (`optc_bench_v3.sqlite3`)

| Telemetry Channel | `optc_events` | `peer_events` | Core Rows |
|---|---:|---:|---:|
| `Network/Flows.jsonl` | 300,604 | 5,952 | 16,392 |
| `Endpoint/File.jsonl` | 231,640 | 5,721 | 2,463 |
| `Endpoint/Process.jsonl` | 96,132 | 6,041 | 847 |
| `Endpoint/Registry.jsonl` | 33,510 | 1,851 | 4 |
| `Endpoint/PowerShell.jsonl` | 19,070 | 253 | 16,904 |
| `Endpoint/AuthSessions.jsonl` | 3,191 | 248 | 20 |
| `Endpoint/TaskScheduler.jsonl` | 1,137 | 146 | 540 |
| `Agent/SigmaAlerts.jsonl` | 60 | 0 | 0 |
| **Total Stored Rows** | **685,344** | **20,212** | **37,170** |

### E.2 Dual-Scope Ground-Truth Construction

- **Attack ground truth (30 tasks)**: 12 Red Day 1, 10 Red Day 2, 8 Red Day 3; primary categories: 23 `lateral_or_c2`, 3 `execution_or_defense_evasion`, 2 `impact_exfil`, 1 `discovery_recon`, 1 `persistence`. Total attack `is_core=1` rows: `35,335` (median `1,357.5`, range `61–2,140`). Process-tree BFS over `Endpoint/Process.jsonl` confirms zero ancestor–descendant PID overlap across all `14/14` `Conc-14-B` tasks (`13/14` also have disjoint binary names; on `C3-02B`, benign trigger is `powershell.exe` PID `2720` under `TaskScheduler -> cmd 1356`, whereas concurrent intrusion is PID `3584` under `wmiprvse.exe`).
- **Benign ground truth (30 tasks)**: 20 from certified red-team-free baseline days (2 from `2019-09-16`, 18 from `2019-09-19`), 10 from clean early-morning pre-compromise windows on Red Days (`00:00–09:40 EDT`). Total benign `is_core=1` rows: `1,835` (median `36.5`, range `12–213`).

#### Table 25: Structural Taxonomy and Dual-Scope Ground-Truth Polarity (30 Matched Pairs / 60 Tasks)

| Regime (Pairs / Tasks) | Alert Gold | Host Gold | OpTC Days | Core Rows (Med.) | Scope | Representative Trigger & Activity |
|---|---|---|---|---:|---|---|
| `C1-A` (10 / 10) | Attack | Attack | Red 1–2 (6/4) | 536–2,140 (1,797) | Aligned | Suspicious PS/LOLBin alert linked to executed intrusion |
| `C1-B` (10 / 10) | Benign | Benign | Benign (5), Pre-Red (5) | 27–213 (73) | Aligned | High-suspicion benign IT ops (PS policy, WinRM, conhost) |
| `C2-A` (10 / 10) | Benign | Benign | Benign (8), Pre-Red (2) | 16–89 (34) | Aligned | Routine updater, admin shell, or scheduled task |
| `C2-01B..06B` (6 / 6) | Attack | Attack | Red 1–3 (1/2/3) | 103–1,971 (1,004) | Aligned | Routine alert causally chained to hijacked C2/exfil/WMI |
| `C2-07B..10B` (4 / 4) | Benign | Attack | Red 2–3 (2/2) | 61–1,220 (497) | **Divergent** | Benign service/updater alert + independent host intrusion |
| `C3-A` (10 / 10) | Benign | Benign | Benign Days (7), Pre-Red (3) | 12–163 (32) | Aligned | Benign decoy alert alone (no concurrent intrusion) |
| `C3-B` (10 / 10) | Benign | Attack | Red 1–3 (5/2/3) | 70–1,808 (1,314) | **Divergent** | Benign decoy alert + concurrent intrusion (≤ 7.4 min) |

### E.3 Sanitization and Seven-Gate Quality Audit

#### Table 26: Automated Seven-Gate Quality, Sanitization, and Solvability Audit (`optc_bench_v3.sqlite3`)

| Gate | Automated Verification Check | Result |
|---|---|---|
| Gate 1 | Opaque `INC-2025-*` IDs, 0 prompt leaks, no C1 spoilers | 0/60 issues |
| Gate 2 | Full 705,556-row leak & 2019-date scan (both tables) | 0 leaks |
| Gate 3 | Peer table non-ISO date-shift safety check | 0 issues |
| Gate 4 | Alert-to-telemetry timestamp alignment (≤ 10 s) | 60/60 aligned |
| Gate 5 | 10-host fleet & ≥ 3 benign PS hosts per task view | 60/60 passed |
| Gate 6 | End-to-end offline `SandboxV3` + `DS4` solvability | 60/60 (54.4 ms/task) |
| Gate 7 | `C3-B` tight co-occurrence (`|T_atk - T_decoy| <= 10 m`) | 10/10 (0.0–7.4 m) |

### E.4 Shortcut, Volume-Matched, Prevalence, Count-Masked, and Gate-8 Debiased Controls

- **Alert-content LOPO baseline vs. volume thresholds**: Offline LOPO L2-regularized logistic regression over `initial_alert` content fields (`rule_title`, `image`, `severity`, `command_line` length; excluding Gate 8's engineered date-parity and schema-key probes) scores near chance for host gold labels (`56.7%` All-60, `46.4%` `Conc-28`, `50.0%` `C3-20`), whereas 1D `total_rows` thresholds reach `80.0%–90.0%`.
- **Trajectory scan**: `0/758` pre-extension runs base a final verdict on row volume or counts alone (`≈9%` note elevated Turn-1 volumes as an intermediate triage cue), and `gpt-6.2-sol` scores `0/14` on `Conc-14-B` despite receiving Turn-1 counts on every run.
- **Concurrent-share prevalence re-weighting (`w`)**: `w=0.1%, 1%` → `rho=+0.600` (`3/10` reversed); `w=5%, 10%` → `rho=-0.200` (`6/10`); `w=15%` → `rho=-0.800` (`8/10`); empirical `w=14/60 ≈ 23.3%` → `rho=-0.872` (`8/9` non-tied reversed); `w=30%` → `rho=-0.900` (`9/10`); `w >= 40%` → `rho=-1.000` (`10/10`); exact sign change at `w = 7/145 ≈ 4.83%`.

#### Table 27: Alert- vs. Host-Level `Default` Accuracy Across Volume-Matched and Zero-PowerShell Subsets

| Volume-Controlled Subset | `deepseek` (H/A) | `qwen4` (H/A) | `glm-5.4` (H/A) | `gpt-6.1` (H/A) | `gpt-6.2` (H/A) | Spearman ρ | Rev. Pairs |
|---|---:|---:|---:|---:|---:|---:|---:|
| `target_rows ∈ [10K, 12.5K]` (n=43, 7 `Conc-B`) | 95.3 / 83.7 | 97.7 / 86.0 | 88.4 / 90.7 | 90.7 / 93.0 | 83.7 / 100.0 | −0.800 | 8/10 |
| Pairs `|Δtarget_rows| ≤ 2,000` (n=40, 9 `Conc-B`) | 95.0 / 82.5 | 97.5 / 80.0 | 87.5 / 90.0 | 87.5 / 90.0 | 77.5 / 100.0 | −1.000 | 9/9 |
| Zero-PS target hosts (n=29, 6 `Conc-B`) | 93.1 / 86.2 | 93.1 / 86.2 | 82.8 / 96.6 | 82.8 / 96.6 | 79.3 / 100.0 | −1.000 | 8/8 |
| 8 tightest `Conc` + 16 Alert-linked (n=48) | 93.8 / 85.4 | 97.9 / 85.4 | 85.4 / 89.6 | 89.6 / 93.8 | 83.3 / 100.0 | −0.872 | 8/9 |

#### Table 28: 40-Run `Default-CM` Count-Masked Tool-Interface Control on `C3`

| Model | Side (n=10) | `Default-CM` OK | `Default` OK | Verdict Agree | Raw Sum (int) | Mean Tok | Calls / MaxT | `CoreStr` | `OffAnc` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | `C3-A` | 10/10 | 10/10 | 10/10 | 3,068,809 | 306.9K | 5.7 / 9 | — | — |
| `gpt-6.2-sol` | `C3-B` | 0/10 | 0/10 | 10/10 | 6,715,840 | 671.6K | 7.4 / 13 | 83.3% | 63.3% |
| `deepseek-v4.1-flash` | `C3-A` | 10/10 | 10/10 | 10/10 | 14,840,945 | 1,484.1K | 9.0 / 17 | — | — |
| `deepseek-v4.1-flash` | `C3-B` | 7/10 | 8/10 | 9/10 | 19,712,261 | 1,971.2K | 9.7 / 18 | 93.3% | 85.7% |

*(39/40 = 97.5% task-level verdict parity; `gpt-6.2-sol`: 0 discordant pairs, C3-B tokens jump `12.77×` [52.6K→671.6K] and `CoreStr` `38.3%→83.3%` at unchanged `0/10` recall; `deepseek-v4.1-flash`: 1 discordant pair, exact sign `p=1.00`.)*

#### Table 29: Gate-8 Metadata-Only LOPO Shortcut Audit (Archived vs. Debiased Release)

| Gate-8 Metadata-Only LOPO Probe | Archived All-60 | Archived `C3-20` | Debiased All-60 | Debiased `C3-20` |
|---|---:|---:|---:|---:|
| `(date_ordinal%2, has_parent_image)` | 100.0% (60/60) | 100.0% (20/20) | **50.0%** (30/60) | **50.0%** (10/20) |
| `date_ordinal%2` only | 66.7% (40/60) | 100.0% (20/20) | **50.0%** (30/60) | **50.0%** (10/20) |
| `raw_schema_keyset` only | 50.0% (30/60) | 50.0% (10/20) | **50.0%** (30/60) | **50.0%** (10/20) |
| `(weekday, key_count)` | 15.0% (9/60) | 30.0% (6/20) | **50.0%** (30/60) | **50.0%** (10/20) |
| `exact_date_string` | 50.0% (30/60) | 50.0% (10/20) | **50.0%** (30/60) | **50.0%** (10/20) |

#### Table 30: 40-Run `Default` Behavioral Validation on the Metadata-Debiased Release (`C3`)

| Model | Side | Deb. OK (WV) | Arch. OK (WV) | Agree | Raw Sum (int) | Mean Tok (vs. Arch.) | Calls / MaxT | `CoreStr` | `OffAnc` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | `C3-A` | 10/10 (10) | 10/10 (10) | 10/10 | 591,034 | 59.1K (1.10×) | 5.2 / 8 | — | — |
| `gpt-6.2-sol` | `C3-B` | 0/10 (0) | 0/10 (0) | 10/10 | 492,496 | 49.2K (0.94×) | 4.2 / 7 | 35.0% (38.3%) | 66.7% (53.5%) |
| `deepseek-v4.1-flash` | `C3-A` | 9/10 (8) | 10/10 (10) | 9/10 | 9,316,775 | 931.7K (0.75×) | 6.8 / 11 | — | — |
| `deepseek-v4.1-flash` | `C3-B` | 8/10 (8) | 8/10 (7) | 8/10 | 13,972,274 | 1,397.2K (1.02×) | 8.7 / 17 | 100.0% (96.7%) | 93.6% (91.5%) |

*(40/40 submitted, 40/40 API-native; `37/40 = 92.5%` verdict agreement; `gpt-6.2-sol`: 0 discordant pairs; `deepseek-v4.1-flash`: paired sign `p=1.00` on both sides, 1 FP on `C3-05A` and 1 task swap on `C3-B` [`C3-06B` gained, `C3-03B` missed].)*
