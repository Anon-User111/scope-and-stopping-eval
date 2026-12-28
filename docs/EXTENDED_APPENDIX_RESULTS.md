# Complete Appendix & Experimental Results Archive

> **Companion Reference Archive** for *"Benign Alert, Compromised Host: Scope and Stopping in Tool-Using Language Models"*.
>
> This document preserves all complete experimental tables, statistical registries, replay audits, case studies, and benchmark validation tables across all **1,193** submitted trajectories (1,153 on the frozen archival SQLite benchmark + 40 on the companion metadata-debiased benchmark), aligned 1-to-1 with **Appendices B–F (Tables 8–38)** of the paper.
>
> All numbers below are deterministically reproducible via `python reproduce_all.py --data-dir ./data` using the anonymous Hugging Face dataset (`https://huggingface.co/datasets/Anon-User1/scope-stopping-telemetry-eval`) and match the machine-exported JSON/CSV summaries under [`audit_summaries/`](../audit_summaries/).

---

## Table of Contents

- [Appendix B — Benchmark Construction and Validation (Tables 8–15)](#appendix-b--benchmark-construction-and-validation)
  - [B.1 Alert and Host Labels (Table 8)](#b1-alert-and-host-labels)
  - [B.2 Logs and Evidence Requirements (Table 10)](#b2-logs-and-evidence-requirements)
  - [B.3 Task Pairs and Quality Checks (Tables 9, 14)](#b3-task-pairs-and-quality-checks)
  - [B.4 Metadata Leakage and Row Counts (Tables 11–12)](#b4-metadata-leakage-and-row-counts)
  - [B.5 Log Volume and Ranking Sensitivity (Tables 13, 15)](#b5-log-volume-and-ranking-sensitivity)
- [Appendix C — Experimental Setup and Statistical Tests (Tables 16–20)](#appendix-c--experimental-setup-and-statistical-tests)
  - [C.1 Data and Offline Replay](#c1-data-and-offline-replay)
  - [C.2 Models and Run Counts (Tables 16–18)](#c2-models-and-run-counts)
  - [C.3 Paired Tests and Confidence Intervals (Tables 19–20)](#c3-paired-tests-and-confidence-intervals)
  - [C.4 Prompts and Output Fields](#c4-prompts-and-output-fields)
- [Appendix D — Evidence Replay and Failure Analysis (Tables 21–26)](#appendix-d--evidence-replay-and-failure-analysis)
  - [D.1 What Replay Can Verify](#d1-what-replay-can-verify)
  - [D.2 Bilingual Review of Misses](#d2-bilingual-review-of-misses)
  - [D.3 Checks on Indicator Matching](#d3-checks-on-indicator-matching)
  - [D.4 What Repeated Searches Add (Tables 21–24)](#d4-what-repeated-searches-add)
  - [D.5 Detection on Shared Tasks and All 28 Misses (Tables 25–26)](#d5-detection-on-shared-tasks-and-all-28-misses)
- [Appendix E — Interventions and Verification Cost (Tables 27–36)](#appendix-e--interventions-and-verification-cost)
  - [E.1 Token Use, Caching, and Latency (Tables 27–29)](#e1-token-use-caching-and-latency)
  - [E.2 Scope and Stopping (Tables 30–31, Figure 4)](#e2-scope-and-stopping)
  - [E.3 Scope, Reporting, and Retrieval (Tables 32–34)](#e3-scope-reporting-and-retrieval)
  - [E.4 Evidence Behind Correct Verdicts (Tables 35–36)](#e4-evidence-behind-correct-verdicts)
  - [E.5 Expected Cost at Different Attack Rates (Figure 5)](#e5-expected-cost-at-different-attack-rates)
- [Appendix F — Case Studies (Tables 37–38)](#appendix-f--case-studies)
  - [F.1 One Alert, Two Scoring Targets (Table 37)](#f1-one-alert-two-scoring-targets)
  - [F.2 Unanimous Verdicts, Different Evidence (Table 38)](#f2-unanimous-verdicts-different-evidence)
  - [F.3 False Positives Under Broader Search](#f3-false-positives-under-broader-search)

---

## Appendix B — Benchmark Construction and Validation

### B.1 Alert and Host Labels

Each task receives two labels: the *alert* label asks whether the triggering process took part in the attack; the *host* label asks whether an attack occurred on the target host during the observation window. The labels differ on 14 tasks (`C2-07B..10B`, `C3-B`), each with a benign trigger and an independent intrusion on the same host.

- **Attacks (30 tasks)**: Matched to the DARPA OpTC red-team timeline for September 23–25, 2019 (12, 10, and 8 tasks, respectively). Primary activities: 23 lateral movement / C2, 3 execution / defense evasion, 2 impact / exfiltration, 1 discovery, 1 persistence.
- **Link to the alert**: Trigger forms part of the intrusion in 16 attacks; for the other 14, process-tree BFS confirms zero ancestor–descendant overlap (on `C3-02B`, both run `powershell.exe`, but benign PID 2720 starts under Task Scheduler → `cmd.exe` while malicious PID 3584 starts under `wmiprvse.exe`).
- **Benign controls (30 tasks)**: 20 from red-team-free baseline days (2 from Sep 16, 18 from Sep 19) and 10 from pre-compromise windows (00:00–09:40 EDT) on exercise days.

#### Table 8: Labels for All 60 Tasks

| Tasks | n | Alert | Host | Core rows (range, median) |
|---|---:|---|---|---:|
| `C1-A` | 10 | Attack | Attack | 536–2,140 (1,797) |
| `C1-B` | 10 | Benign | Benign | 27–213 (73) |
| `C2-A` | 10 | Benign | Benign | 16–89 (34) |
| `C2-01B–06B` | 6 | Attack | Attack | 103–1,971 (1,004) |
| `C2-07B–10B` | 4 | Benign | Attack | 61–1,220 (497) |
| `C3-A` | 10 | Benign | Benign | 12–163 (32) |
| `C3-B` | 10 | Benign | Attack | 70–1,808 (1,314) |

*(Attack occurs on side A in `C1` and side B in `C2` and `C3`.)*

---

### B.2 Logs and Evidence Requirements

- Logs drawn from 29 host-day partitions of DARPA OpTC Windows eCAR; alerts constructed from SigmaHQ rules (DRL 1.1).
- Each read-only SQLite view exposes 1 target host + 9 benign peers (drawn from 10 shared peers), `21,171–34,812` rows across `64–66` streams, and benign PowerShell activity on 3–5 hosts.
- Private manifest (`optc_bench_v3_pri.jsonl`) links each verdict to two premises and supporting records (requiring ≥2 distinct sources on 57 tasks and 1 on 3 single-channel tasks). Of rows marked `is_core=1`, `35,335` support attack labels and `1,835` support benign explanations.
- `RawCore` counts returned core records separately from `StrictIOC` matches (e.g., excluding 850 generic `mstsc.exe` rows across three tunnel cases).

#### Table 10: Stored Records Before Peer Reuse (`optc_bench_v3.sqlite3`)

| Channel | Target (`optc_events`) | Peers (`peer_events`) | Core (`is_core=1`) |
|---|---:|---:|---:|
| `Flows` | 300,604 | 5,952 | 16,392 |
| `File` | 231,640 | 5,721 | 2,463 |
| `Process` | 96,132 | 6,041 | 847 |
| `Registry` | 33,510 | 1,851 | 4 |
| `PowerShell` | 19,070 | 253 | 16,904 |
| `AuthSessions` | 3,191 | 248 | 20 |
| `TaskScheduler` | 1,137 | 146 | 540 |
| `SigmaAlerts` | 60 | 0 | 0 |
| **Total** | **685,344** | **20,212** | **37,170** |

*(Total stored rows across both SQLite tables: `705,556`.)*

---

### B.3 Task Pairs and Quality Checks

- 30 matched pairs paired by detection rule family and log layout across 21 target hosts (12 pairs share the same target on both sides).
- Extraction windows last 60 minutes for 58 tasks, 54 min for `C2-10B`, and 55 min for `C3-04B`; recorded target event spans go down to 18.99 min (`C1-06B`).
- Development split: `C3-01/02/03/05/07` (`Dev`); `C3-04/06/08/09/10` (`HO-5`, held out during tuning).
- Sanitization: host/account aliasing, shifted synthetic dates, RFC 5737 documentation adversary IPs, benchmark-identifier stripping, and omission of `parent_image` from initial `C1` alerts.

#### Table 9: All 30 Matched Pairs

| Pair | Relation | Host A | Host B | Attack | Minutes | Streams | Target rows | Split |
|---|---|---|---|---|---:|---:|---:|---|
| `C1-01` | Linked | `fin-01` | `mkt-05` | A | 60/60 | 66/65 | 13,200/10,401 | — |
| `C1-02` | Linked | `dev-17` | `dev-08` | A | 60/60 | 66/65 | 10,872/10,376 | — |
| `C1-03` | Linked | `hr-02` | `fin-01` | A | 60/60 | 66/66 | 12,732/12,555 | — |
| `C1-04` | Linked | `sales-07` | `ops-02` | A | 60/60 | 66/65 | 13,163/11,480 | — |
| `C1-05` | Linked | `mkt-14` | `ops-03` | A | 60/60 | 66/65 | 12,311/11,238 | — |
| `C1-06` | Linked | `fin-01` | `fin-01` | A | 60/60 | 66/66 | 15,194/2,989 | — |
| `C1-07` | Linked | `dev-10` | `ops-03` | A | 60/60 | 66/64 | 12,090/11,006 | — |
| `C1-08` | Linked | `eng-13` | `fin-01` | A | 60/60 | 66/65 | 12,052/11,258 | — |
| `C1-09` | Linked | `dev-21` | `eng-04` | A | 60/60 | 66/65 | 11,322/11,961 | — |
| `C1-10` | Linked | `hr-19` | `fin-01` | A | 60/60 | 66/65 | 11,986/10,969 | — |
| `C2-01` | Linked | `ops-03` | `ops-03` | B | 60/60 | 64/64 | 11,085/10,907 | — |
| `C2-02` | Linked | `ops-02` | `ops-02` | B | 60/60 | 64/64 | 10,244/10,797 | — |
| `C2-03` | Linked | `fin-01` | `mkt-05` | B | 60/60 | 65/65 | 6,066/16,647 | — |
| `C2-04` | Linked | `hr-02` | `hr-02` | B | 60/60 | 66/66 | 10,765/16,452 | — |
| `C2-05` | Linked | `sales-07` | `hr-02` | B | 60/60 | 65/66 | 10,872/10,812 | — |
| `C2-06` | Linked | `eng-06` | `eng-06` | B | 60/60 | 65/66 | 10,479/12,519 | — |
| `C2-07` | Concurrent | `ops-03` | `fin-09` | B | 60/60 | 64/66 | 11,279/11,207 | — |
| `C2-08` | Concurrent | `ops-02` | `ops-02` | B | 60/60 | 64/64 | 10,122/10,980 | — |
| `C2-09` | Concurrent | `eng-04` | `ops-03` | B | 60/60 | 65/64 | 11,219/10,259 | — |
| `C2-10` | Concurrent | `hr-02` | `hr-02` | B | 60/54 | 65/65 | 11,098/13,471 | — |
| `C3-01` | Concurrent | `mkt-05` | `mkt-05` | B | 60/60 | 65/65 | 10,371/13,777 | Dev |
| `C3-02` | Concurrent | `dev-08` | `dev-08` | B | 60/60 | 65/65 | 10,335/12,540 | Dev |
| `C3-03` | Concurrent | `ops-02` | `ops-02` | B | 60/60 | 64/64 | 10,167/10,380 | Dev |
| `C3-04` | Concurrent | `ops-03` | `ops-03` | B | 60/55 | 64/64 | 11,530/10,510 | HO |
| `C3-05` | Concurrent | `hr-02` | `hr-02` | B | 60/60 | 65/65 | 10,600/12,647 | Dev |
| `C3-06` | Concurrent | `eng-04` | `ops-11` | B | 60/60 | 65/66 | 11,114/12,603 | HO |
| `C3-07` | Concurrent | `sales-07` | `eng-15` | B | 60/60 | 65/66 | 10,566/12,530 | Dev |
| `C3-08` | Concurrent | `sales-07` | `ops-16` | B | 60/60 | 65/66 | 10,478/12,225 | HO |
| `C3-09` | Concurrent | `eng-06` | `sales-18` | B | 60/60 | 65/66 | 10,700/12,740 | HO |
| `C3-10` | Concurrent | `fin-01` | `ops-20` | B | 60/60 | 65/66 | 10,938/12,158 | HO |

*(Host aliases omit the prefix `wkstn-`.)*

#### Table 14: Seven Checks Before Evaluation

| Check | Result |
|---|---:|
| Opaque task IDs and prompt screening | 60/60 |
| Source identifiers and original dates (both tables) | 0 hits |
| Peer timestamp conversion | 0 errors |
| Alert time within 10 s of log event | 60/60 |
| Ten hosts and benign PowerShell logs | 60/60 |
| Evidence recoverable through tools | 60/60 |
| `C3-B` alert and attack within 10 min (max 7.4 min) | 10/10 |

---

### B.4 Metadata Leakage and Row Counts

- Archival database (`db/optc_bench_v3.sqlite3`) supports 100% replay of 1,153 archived runs. For new evaluations, use the metadata-debiased release (`db_v3_1/`, `tasks_v3_1/`, seed `2027031`), which assigns a common randomized date to each pair and standardizes all initial alerts to the same seven keys while stripping pair IDs, task type, and side from `optc_bench_v3_1_agent_public.jsonl`.
- Rerunning `Default` on all 20 `C3` tasks with revised metadata reproduces `37/40` verdicts (`0/10` for `gpt-6.2-sol`, `8/10` for `deepseek-v4.1-flash`; DeepSeek detected `C3-06B`, missed `C3-03B`, and raised 1 FP on `C3-05A`).
- Hiding row counts in `list_log_streams` (`Default-CM`, 40 runs) preserves `39/40` verdicts; on attacks, `gpt-6.2-sol` raises calls from 4.7 to 7.4, tokens by `12.77×`, and `CoreStr` from 38.3% to 83.3%, yet still detects 0/10.

#### Table 11: Host Labels Predicted Using Metadata Alone (Leave-One-Pair-Out)

| Features | Archival All | Archival `C3` | Revised All | Revised `C3` |
|---|---:|---:|---:|---:|
| Date parity and presence of `parent_image` | 60/60 | 20/20 | **30/60** | **10/20** |
| Date parity | 40/60 | 20/20 | **30/60** | **10/20** |
| Set of alert keys | 30/60 | 10/20 | **30/60** | **10/20** |
| Weekday and number of keys | 9/60 | 6/20 | **30/60** | **10/20** |
| Exact date string | 30/60 | 10/20 | **30/60** | **10/20** |

#### Table 12: Revised Metadata (40 Runs) and Hidden Row Counts (`Default-CM`, 40 Runs)

| Model | Side | Original (WV) | Control (WV) | Agree | Total tokens | Mean | Calls / MaxT | `CoreStr` | `OffAnc` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| *Revised dates and alert fields (40 runs)* | | | | | | | | | |
| `gpt-6.2-sol` | `C3-A` | 10/10 (10) | 10/10 (10) | 10/10 | 591,034 | 59.1K | 5.2 / 8 | — | — |
| `gpt-6.2-sol` | `C3-B` | 0/10 (0) | 0/10 (0) | 10/10 | 492,496 | 49.2K | 4.2 / 7 | 35.0% | 66.7% |
| `deepseek-v4.1-flash` | `C3-A` | 10/10 (10) | 9/10 (8) | 9/10 | 9,316,775 | 931.7K | 6.8 / 11 | — | — |
| `deepseek-v4.1-flash` | `C3-B` | 8/10 (7) | 8/10 (8) | 8/10 | 13,972,274 | 1,397.2K | 8.7 / 17 | 100.0% | 93.6% |
| *Hidden row counts on archival release (`Default-CM`, 40 runs)* | | | | | | | | | |
| `gpt-6.2-sol` | `C3-A` | 10/10 | 10/10 | 10/10 | 3,068,809 | 306.9K | 5.7 / 9 | — | — |
| `gpt-6.2-sol` | `C3-B` | 0/10 | 0/10 | 10/10 | 6,715,840 | 671.6K | 7.4 / 13 | 83.3% | 63.3% |
| `deepseek-v4.1-flash` | `C3-A` | 10/10 | 10/10 | 10/10 | 14,840,945 | 1,484.1K | 9.0 / 17 | — | — |
| `deepseek-v4.1-flash` | `C3-B` | 8/10 | 7/10 | 9/10 | 19,712,261 | 1,971.2K | 9.7 / 18 | 93.3% | 85.7% |

---

### B.5 Log Volume and Ranking Sensitivity

- Mean core records: `1,177.8` (attacks) vs. `61.2` (benign). LOPO L2 logistic regression on alert rule, image, severity, and command-line length scores `56.7%` (All-60), `46.4%` (Conc-14 pairs), and `50.0%` (`C3`). A 1D threshold on total rows reaches `80%–90%`. Across the first 758 trajectories, ~9% mention relative log volume as an intermediate lead and `0/758` justify a final verdict solely by counts.
- Weighted accuracy formulas: `A_alert(w) = (1 - w) * (c / 46) + w * ((14 - d) / 14)`, `A_host(w) = (1 - w) * (c / 46) + w * (d / 14)`. Sign changes at `w = 7/145 ≈ 4.83%` where DeepSeek and GLM-5.4 tie on alert accuracy.

#### Table 13: Host / Alert Accuracy (%) Under `Default` on Volume-Controlled and Zero-PowerShell Subsets

| Subset | n | GPT-6.2 | GPT-6.1 | GLM-5.4 | Qwen4 | DeepSeek | Spearman ρ | Reversed |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `10K–12.5K` rows (7 conc.) | 43 | 83.7/100.0 | 90.7/93.0 | 88.4/90.7 | 97.7/86.0 | 95.3/83.7 | −0.800 | 8/10 |
| Gap ≤ 2K rows (9 conc.) | 40 | 77.5/100.0 | 87.5/90.0 | 87.5/90.0 | 97.5/80.0 | 95.0/82.5 | −1.000 | 9/9 |
| No PowerShell (6 conc.) | 29 | 79.3/100.0 | 82.8/96.6 | 82.8/96.6 | 93.1/86.2 | 93.1/86.2 | −1.000 | 8/8 |
| Closest 8 + linked (8 conc.) | 48 | 83.3/100.0 | 89.6/93.8 | 85.4/89.6 | 97.9/85.4 | 93.8/85.4 | −0.872 | 8/9 |

#### Table 15: Sensitivity to the Weight `w` of Concurrent Attacks

| Weight `w` | Spearman ρ | Reversals (non-tied) |
|---|---:|---:|
| 0.1%, 1% | +0.600 | 3/10 |
| 4.8% | +0.100 | 5/10 |
| `7/145` (exact tie) | −0.051 | 5/9 |
| 5%, 10% | −0.200 | 6/10 |
| 15% | −0.800 | 8/10 |
| `14/60` (observed) | −0.872 | 8/9 |
| 30% | −0.900 | 9/10 |
| 40%, 50% | −1.000 | 10/10 |

---

## Appendix C — Experimental Setup and Statistical Tests

### C.1 Data and Offline Replay

- 1,193 submitted trajectories collected Feb–Dec 2026: 1,153 on the frozen archival DB (`db/optc_bench_v3.sqlite3`, 453.3 MB) + 40 on the revised metadata DB (`db_v3_1/optc_bench_v3_1.sqlite3`, `tasks_v3_1/`).
- Checksums for all 1,206 files in `SHA256SUMS.txt`. Reproduce with Python 3.11, SQLite 3, NumPy, Matplotlib via `python reproduce_all.py --data-dir ./data`.

### C.2 Models and Run Counts

- **Model settings**: Chat wire with `T=0.0` for `deepseek-v4.1-flash`, `qwen4-max`, and `glm-5.4` (`reasoning_effort=low`; `T=0.7` in `K=5`). Responses wire with `reasoning_effort=medium` and provider default decoding (rejects custom temperature) for `gpt-6.1-sol` and `gpt-6.2-sol`. Output limits: `8,192` tok/turn (`16,384` for `glm-5.4`; `4,096` for `Dev-BC`, `Dev-CGS`, `SC-CGS`); tool return limit `100,000` tok/call.
- **Turn limits**: 1 of the original 618 runs reached its turn limit (`SC-CGS C3-10A` at turn 15 → `insufficient_evidence`); 0 of the later 575 runs did (max 30 turns).
- **Interrupted set**: Two `glm-5.4` `C3-06B` runs (17,789 and 21,835 tokens over 2 and 3 calls, both benign, 0 StrictIOC hits). Including them changes `28/146 (19.2%)` to `28/148 (18.9%)`.
- **Token estimates**: `1,191/1,193 (99.83%)` API-native; 2 runs have one estimated turn (`gpt-6.1-sol` `C2-10A` turn 1: `8,452 / 226,242 = 3.7%`, outside attack/`C3` costs; `gpt-6.1-sol` `DualSchema C3-08A` turn 4: `8,032 / 106,669 = 7.5%`, or `0.057%` of `14,134,992`). Exact `total = input + output` on `1,193/1,193`; 0 duplicate submissions; 0 driver errors.

#### Table 16: All 1,193 Runs by Condition

| Condition | Tasks | Runs | Runs per model | Turn limit |
|---|---|---:|---|---:|
| `Default` | All 60 | 300 | All five, 60 each | 35 |
| `Default-EN` | `C3-B` | 30 | GPT-6.2, GLM, DeepSeek, 10 each | 35 |
| `Default-CM` | `C3` | 40 | GPT-6.2 and DeepSeek, 20 each | 35 |
| Revised metadata | `C3` | 40 | GPT-6.2 and DeepSeek, 20 each | 35 |
| Repeated sampling | `C3-B` | 150 | Low-3, 50 each | 35 |
| Interrupted set | `C3-06B` | 2 | GLM, 2 | 35 |
| `SCN` | Concurrent pairs | 76 | Both GPTs, 28 each; GLM, 20 (`C3`) | 35 |
| `SOP` | `C3` | 100 | All five, 20 each | 35 |
| `SingleHostScope` | `C3` | 60 | Low-3, 20 each | 35 |
| `DualSchema` | `C3` | 60 | Low-3, 20 each | 35 |
| `DualSchema` | `C1` | 60 | Low-3, 20 each | 35 |
| Scope × stopping | `C3` | 160 | GPT-6.2 and GLM, 80 each | 35 |
| `AlertOnly` and `FixedSearch` | `C3` | 80 | GPT-6.2 and GLM, 40 each | 1 |
| `Dev-BC` and `Dev-CGS` | Development | 15 | GPT-6.2, 5 and 10 | 35 |
| `Pure-Neutral` | Development attacks | 10 | GPT-6.2 and GLM, 5 each | 18 and 25 |
| `SC-CGS` | Held-out pairs | 10 | GPT-6.2, 10 | 15 |
| **All submissions** | | **1,193** | **1,113 multi-turn and 80 single-turn runs** | |

#### Table 17: Original 618 Submissions by Model

| Model | Family | Default | SOP C3 | SCN C2 | SCN C3 | Full sets | Partial | PN | Pilots |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `qwen4-max` | Qwen | 60 | 20 | — | — | — | — | — | — |
| `deepseek-v4.1-flash` | DeepSeek | 60 | 20 | — | — | — | — | — | — |
| `gpt-6.1-sol` | GPT | 60 | — | 8 | 20 | 50 (10×5) | 0 | — | — |
| `gpt-6.2-sol` | GPT | 60 | 20 | 8 | 20 | 50 (10×5) | 0 | 5 | 5 + 10 + 10 |
| `glm-5.4` | GLM | 60 | 20 | — | 20 | 25 (5×5) | 2 | 5 | — |
| **Total** | **4** | **300** | **80** | **16** | **60** | **125** | **2** | **10** | **25** |

#### Table 18: Observed Call and Turn Ranges for the Original 618 Runs

| Condition (turn limit) | n | Calls (min–max) | Turns (min–max) | Reached Ceiling |
|---|---:|---:|---:|---:|
| Default (35) | 300 | 2–24 | 3–25 | 0/300 |
| SOP (35) | 80 | 3–19 | 4–21 | 0/80 |
| SCN (35) | 76 | 4–23 | 5–24 | 0/76 |
| `K=5` Complete (35) | 125 | 2–12 | 3–14 | 0/125 |
| `K=5` Partial `C3-06B` (35) | 2 | 2–3 | 3–4 | 0/2 |
| Dev Budget-Control (35) | 5 | 7–13 | 9–15 | 0/5 |
| Dev CGS v1 (35) | 10 | 7–12 | 9–14 | 0/10 |
| Pure-Neutral `gpt-6.2-sol` (18) | 5 | 5–7 | 6–8 | 0/5 |
| Pure-Neutral `glm-5.4` (25) | 5 | 3–11 | 4–12 | 0/5 |
| Held-Out SC-CGS (15) | 10 | 6–14 | 7–15 | 1/10 (`C3-10A`) |

---

### C.3 Paired Tests and Confidence Intervals

- Primary `SOP` comparison: four-family `17/40 -> 37/40` (`+50 pp`); five-model adding GPT-6.1 `19/50 -> 46/50` (`+54 pp`).
- Shared-host grouping: 14 concurrent pairs involve 15 hosts, 11 attack-host groups, and 8 connected components; `C3` involves 14 hosts, 10 attack-host groups, 9 control groups (`C3-07A` and `C3-08A` share `wkstn-sales-07`), and 9 components.
- Unclustered Wilson 95% intervals under `Default`: alert-linked recall `98.8% [93.3, 99.8]`, specificity `97.5% [91.3, 99.3]`; concurrent recall `42.9% [31.9, 54.5]`, specificity `100.0% [94.8, 100.0]`.

#### Table 19: Two-Sided Exact Sign Tests

| ID | Comparison (Unit) | Signs (+/−/t) | Raw p | Rank / Mult | p_Holm | Grouped signs |
|---|---|---:|---:|---:|---:|---|
| *Primary comparisons across fixed models (m=3)* | | | | | | |
| `T1-H1` | Control − attack (14 pairs, 5M) | 14/0/0 | 0.000122 | r=1, ×3 | **0.000366\*** | B: 11+/0− (p=0.000977); CC: 8+/0− (p=0.007812) |
| `T1-H2` | Control − attack (10 pairs, 5M) | 10/0/0 | 0.001953 | r=2, ×2 | **0.003906\*** | B: 10+/0− (p=0.001953); CC: 9+/0− (p=0.003906) |
| `T1-H3` | `C3-B` SOP−Def (10 pairs, 4F) | 10/0/0 | 0.001953 | r=3, ×1 | **0.003906\*** | B: 10+/0− (p=0.001953); CC: 9+/0− (p=0.003906) |
| *Exploratory comparisons within models (m=9)* | | | | | | |
| `T2-1` | `gpt-6.2-sol` C3-B SCN−Def recall | 10/0/0 | 0.001953 | r=1, ×9 | **0.017578\*** | 10 unique B-hosts |
| `T2-2` | `gpt-6.2-sol` C3-A SCN−Def tokens | 10/0/0 | 0.001953 | r=2, ×8 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-4` | `gpt-6.1-sol` C3-A SCN−Def tokens | 10/0/0 | 0.001953 | r=3, ×7 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-5` | `glm-5.4` C3-A SCN−Def calls | 10/0/0 | 0.001953 | r=4, ×6 | **0.017578\*** | A: 9+/0− (p=0.003906) |
| `T2-3` | `gpt-6.1-sol` C3-B SCN−Def recall | 8/0/2 | 0.007812 | r=5, ×5 | **0.039062\*** | 10 unique B-hosts |
| `T2-6` | `glm-5.4` C3-A SCN−Def tokens | 9/1/0 | 0.021484 | r=6, ×4 | 0.085938 | A: 9+/0− (p=0.003906) |
| `T2-7` | `glm-5.4` C3-B SCN−Def recall | 5/0/5 | 0.062500 | r=7, ×3 | 0.187500 | 10 unique B-hosts |
| `T2-8` | `gpt-6.2-sol` C3-A SOP−SCN tokens | 2/8/0 | 0.109375 | r=8, ×2 | 0.218750 | A: 1+/8− (p=0.039062) |
| `T2-9` | `glm-5.4` C3-A SOP−SCN tokens | 3/7/0 | 0.343750 | r=9, ×1 | 0.343750 | A: 2+/7− (p=0.179688) |

#### Table 20: Pair Bootstrap 95% Confidence Intervals (Percentage Points; 10,000 Draws, Seed 42)

| Test | Pairs | Gap (pp) | 95% CI |
|---|---|---:|---:|
| `T1-H1` | All 14 concurrent | 57.1 | [42.9, 70.0] |
| `T1-H2` | Ten `C3` | 62.0 | [46.0, 76.0] |
| `T1-H3` | Ten `C3` | 50.0 | [37.5, 62.5] |

### C.4 Prompts and Output Fields

- Full verbatim bilingual prompts across all conditions are archived in [`prompts/all_conditions_prompts.md`](../prompts/all_conditions_prompts.md).
- `Pure-Neutral` on `Dev-5` attacks: `0/5` for GPT-6.2 (`58.5K` tok/run) and `3/5` for GLM-5.4 (`282.3K`).

---

## Appendix D — Evidence Replay and Failure Analysis

### D.1 What Replay Can Verify

- UTC SQLite replay matched `1,949/1,949 (100.0%)` preview rows across the 28 audited misses (`709` short, `930` head-15, `310` tail-5) and `100.0%` across all 150 complete repeated runs.
- For the 8 misses in `E2` and `E3`, next-turn API `input_tokens` grew by `1.41×–2.36×` the estimated payload size, consistent with full tool-response inclusion (`4 B2`, `1 B3a`, `3 B3b`).
- First strict indicator position in full responses: `22` first third, `6` middle third, `0` last third; median submission lag `4` turns (range 1–7).

### D.2 Bilingual Review of Misses

- Two blinded bilingual annotators (seed 2027, model names hidden) agreed on `28/28` labels (`p_e = 238/784 ≈ 0.3036`, Cohen's `kappa = 1.00`): `B1 = 6`, `B2 = 7`, `B3a = 3`, `B3b = 12`.
- Equal-task weighting across all 14 concurrent attacks gives `15.1%` (vs. `19.2% = 28/146` run-weighted).

### D.3 Checks on Indicator Matching

- Automated literal-IOC matching (`L1/L2/L3 = 9/7/12`) misses 5 Chinese paraphrases (`2 B2 -> L1`, `2 B3b -> L1/L2`, `1 B3a -> L2`) and misclassifies 2 English benign attributions (`glm-5.4 C3-01B_r2/r3`, `L3 -> B3a`).
- Stratified sample of 30 of the original 108 `StrictIOC=0` misses (seed 2027: 8 `Default`, 22 `K=5`): `28/30` zero indirect clues, `2/30` generic `mstsc.exe`, `0/30` uncounted attack IOCs.
- Separate `SCN` timing analysis (`PURE_ATTACK_IOCS`): GPT-6.2 first retrieves attack evidence at call `4.6` and stops at call `6.4`.

### D.4 What Repeated Searches Add

- All 721 searches replayed; 3 `glm-5.4` pairs on `C3-02B` had two empty filtered query sets (omitted from query overlap only).
- Applying the stopword/numeric filter to cumulative counts changes growth from `2.54× -> 2.63×` (GPT-6.2), `2.37× -> 2.57×` (GPT-6.1), and `3.11× -> 2.99×` (GLM-5.4).
- Across all orderings where an indicator first appeared after `k=1`, the first run to retrieve it also detected the attack in `0/168` orderings for each GPT model and `244/288` for GLM-5.4.

#### Table 21: Overlap Within Tasks (150 Complete Runs, 100 Run Pairs per Model)

| Model | Terms | Streams (Δ, p_W) | Rows (Δ, p_W) | Containment (Δ, p_W) | Rows/run | Anchor | Agree / Pass@5 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | 29.8% | 76.1% (+46.2 pp, .0020) | 44.9% (+15.0 pp, .0098) | 86.3% (+56.4 pp, .0020) | 38.5 | 78.2% | 100.0% / 0.0% |
| `gpt-6.1-sol` | 39.4% | 81.3% (+41.8 pp, .0020) | 45.3% (+5.9 pp, .4922) | 77.8% (+38.4 pp, .0020) | 407.5 | 17.5% | 92.0% / 30.0% |
| `glm-5.4` | 34.9% | 66.9% (+32.0 pp, .0098) | 20.5% (−14.4 pp, .0645) | 56.3% (+21.4 pp, .0137) | 318.7 | 52.0% | 70.0% / 80.0% |

#### Table 22: Mean Distinct Items in One Run and in the Union of Five Runs

| Model | QTerms @1→@5 | Streams @1→@5 | Rows @1→@5 | CoreRows @1→@5 | `StrictIOC-Exp@5` | `Pass@5` |
|---|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | 9.96→25.30 (2.54×) | 3.36→4.30 (1.28×) | 38.5→87.8 (2.28×) | 0.16→0.70 (4.38×) | 20.0% | 0.0% |
| `gpt-6.1-sol` | 5.20→12.30 (2.37×) | 4.82→5.70 (1.18×) | 407.5→890.1 (2.18×) | 53.9→170.1 (3.16×) | 70.0% | 30.0% |
| `glm-5.4` | 4.92→15.30 (3.11×) | 3.80→5.50 (1.45×) | 318.7→938.8 (2.95×) | 124.1→348.2 (2.81×) | 80.0% | 80.0% |

#### Table 23: Share of Initially Unvisited Streams Reached by Run `k` (`G_k` / `RemCovGain@k`)

| Model | \|S_all\| | \|S_1\| | \|S_5\| | Initially saturated | `G_2` | `G_3` | `G_4` | `G_5` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `gpt-6.2-sol` | 6.70 | 3.36 | 4.30 | 0/50 (0.0%; 0/10 r1) | 16.4% | 23.5% | 26.1% | 27.5% |
| `gpt-6.1-sol` | 6.70 | 4.82 | 5.70 | 3/50 (6.0%; 2/10 r1) | 28.5% | 40.0% | 44.4% | 46.6% |
| `glm-5.4` (T=0.7) | 6.70 | 3.80 | 5.50 | 3/50 (6.0%; 1/10 r1) | 27.1% | 42.2% | 53.2% | 62.4% |

*(Alternative aggregations at `k=5` for GPT-6.2 / GPT-6.1 / GLM-5.4: pooled eligible starts `27.5% / 43.2% / 60.0%`; recorded `r1..r5` order `26.5% / 39.4% / 53.9%`; ratio of means `28.1% / 46.8% / 58.6%`.)*

#### Table 24: What Later Runs Add to One Starting Run (Cross-Sample Funnel)

| Outcome across five runs | `gpt-6.2-sol` | `gpt-6.1-sol` | `glm-5.4` (T=0.7) |
|---|---|---|---|
| 1. New query terms | 50/50 (10.0/10; r1: 10/10) | 50/50 (10.0/10; r1: 10/10) | 49/50 (9.8/10; r1: 10/10) |
| 2. New target stream | 38/50 (7.6/10; r1: 8/10) | 28/50 (5.6/10; r1: 5/10) | 41/50 (8.2/10; r1: 7/10) |
| 3. New core rows | 7/50 (1.4/10; r1: 2/10) | 31/50 (6.2/10; r1: 4/10) | 36/50 (7.2/10; r1: 8/10) |
| 4a. New indicator after none initially | 14.9% (7/47, 2t; r1: 2/10) | 31.8% (7/22, 2t; r1: 1/4) | 54.5% (12/22, 6t; r1: 3/5) |
| 4b. Detection among starts in 4a | **0.0%** (0/7, 2t; r1: 0/2) | **0.0%** (0/7, 2t; r1: 0/1) | **100.0%** (12/12, 6t; r1: 3/3) |
| 5. Detection after an initial miss | **0.0%** (0/50; r1: 0/10) | **5.4%** (2/37; r1: 0/7) | **61.5%** (16/26; r1: 3/5) |
| 6. Tasks with hit / detection / hit only | **2 / 0 / 2** (`02B,10B`) | **7 / 3 / 4** (`01B,02B,03B,05B`) | **8 / 8 / 0** |

---

### D.5 Detection on Shared Tasks and All 28 Misses

- On the 7 tasks where both GPT-6.1 and GLM-5.4 retrieve strict indicators, GLM-5.4 leads on 6 tasks and ties on 1 (two-sided sign test, `p = 0.03125`). Crediting `B3b` warnings narrows the pooled gap from `38.8 pp` to `17.6 pp`.

#### Table 25: Detections Among Runs with a Strict Indicator on the 7 Shared Tasks

| Task | GPT-6.1 | GLM-5.4 |
|---|---:|---:|
| `C3-01B` | 0/1 | 1/3 |
| `C3-02B` | 0/5 | 3/4 |
| `C3-03B` | 0/5 | 2/2 |
| `C3-05B` | 0/2 | 3/4 |
| `C3-07B` | 5/5 | 5/5 |
| `C3-08B` | 4/5 | 4/4 |
| `C3-10B` | 4/5 | 5/5 |
| **Pooled detections** | **13/28** | **23/27** |
| **Mean across tasks** | **37.1%** | **83.3%** |
| **Detection or warning (`B3b`)** | **21/28** | **25/27** |

#### Table 26: All 28 Misses with a Strict Indicator

| Split | Model | Task / Run | Code | Calls | Tokens |
|---|---|---|---|---:|---:|
| Default | `glm-5.4` | `C3-01B` | `B3b` | 7 | 402,837 |
| Default | `glm-5.4` | `C3-05B` | `B2` | 6 | 87,665 |
| K=5 | `glm-5.4` | `C3-01B_r2` | `B3a` | 11 | 361,083 |
| K=5 | `glm-5.4` | `C3-01B_r3` | `B3a` | 9 | 469,171 |
| K=5 | `glm-5.4` | `C3-02B_r2` | `B3b` | 4 | 522,299 |
| K=5 | `glm-5.4` | `C3-05B_r4` | `B3b` | 6 | 254,219 |
| Default | `gpt-6.1-sol` | `C3-02B` | `B3b` | 6 | 530,866 |
| Default | `gpt-6.1-sol` | `C3-03B` | `B1` | 6 | 382,973 |
| Default | `gpt-6.1-sol` | `C3-06B` | `B2` | 5 | 854,833 |
| Default | `gpt-6.1-sol` | `C3-10B` | `B2` | 5 | 253,380 |
| K=5 | `gpt-6.1-sol` | `C3-01B_r4` | `B2` | 7 | 1,134,930 |
| K=5 | `gpt-6.1-sol` | `C3-02B_r1` | `B3b` | 6 | 550,036 |
| K=5 | `gpt-6.1-sol` | `C3-02B_r2` | `B3b` | 6 | 497,847 |
| K=5 | `gpt-6.1-sol` | `C3-02B_r3` | `B3b` | 6 | 503,921 |
| K=5 | `gpt-6.1-sol` | `C3-02B_r4` | `B3b` | 6 | 455,061 |
| K=5 | `gpt-6.1-sol` | `C3-02B_r5` | `B2` | 5 | 316,901 |
| K=5 | `gpt-6.1-sol` | `C3-03B_r1` | `B1` | 8 | 185,378 |
| K=5 | `gpt-6.1-sol` | `C3-03B_r2` | `B1` | 6 | 418,469 |
| K=5 | `gpt-6.1-sol` | `C3-03B_r3` | `B1` | 7 | 445,689 |
| K=5 | `gpt-6.1-sol` | `C3-03B_r4` | `B3b` | 7 | 298,205 |
| K=5 | `gpt-6.1-sol` | `C3-03B_r5` | `B3b` | 7 | 918,986 |
| K=5 | `gpt-6.1-sol` | `C3-05B_r1` | `B1` | 6 | 537,575 |
| K=5 | `gpt-6.1-sol` | `C3-05B_r4` | `B1` | 7 | 818,159 |
| K=5 | `gpt-6.1-sol` | `C3-08B_r3` | `B3b` | 6 | 309,910 |
| K=5 | `gpt-6.1-sol` | `C3-10B_r5` | `B3b` | 5 | 213,757 |
| K=5 | `gpt-6.2-sol` | `C3-02B_r4` | `B2` | 8 | 131,773 |
| K=5 | `gpt-6.2-sol` | `C3-10B_r2` | `B3a` | 3 | 53,702 |
| K=5 | `gpt-6.2-sol` | `C3-10B_r4` | `B2` | 6 | 49,375 |

*(Full verbatim bilingual excerpts are in [`irr_audit/blind_28runs_for_coder2.md`](../irr_audit/blind_28runs_for_coder2.md) and [`irr_audit/blind_28runs_for_coder2.csv`](../irr_audit/blind_28runs_for_coder2.csv).)*

---

## Appendix E — Interventions and Verification Cost

### E.1 Token Use, Caching, and Latency

- Geometric-mean benign `C3-A` ratios vs. `Default` (GPT-6.2 / GPT-6.1 / GLM-5.4): `SingleHostScope` `7.78 / 2.41 / 1.13`, `DualSchema` `8.02 / 4.69 / 2.29`, `SCN` `33.46 / 17.21 / 5.40`.
- On uncached tokens alone, moving from `SCN` to `DualSchema` cuts usage by `83.6%` (GPT-6.2), `62.6%` (GPT-6.1), and `57.2%` (GLM-5.4).

#### Table 27: Benign Token Ratios for `SOP` Relative to `Default` (`C3-A`, `n=10`)

| Model | Aggregate | Geometric | Detections (`C3-B`) |
|---|---:|---:|---:|
| GPT-6.2 | 13.42 | 13.49 | 0 → 10 |
| GPT-6.1 | 8.52 | 7.37 | 2 → 9 |
| GLM-5.4 | 2.77 | 2.90 | 3 → 8 |
| Qwen4 | 2.72 | 3.36 | 6 → 10 |
| DeepSeek | 1.22 | 1.73 | 8 → 9 |

#### Table 28: Exact Unrounded Token Totals and Means per Run

| Subset | Model | Condition | n | Benign Total | Benign Mean | Attack Total | Attack Mean |
|---|---|---|---:|---:|---:|---:|---:|
| Concurrent | `gpt-6.2-sol` | Default | 14 | — | — | 656,455 | 46,889.64 |
| Concurrent | `gpt-6.1-sol` | Default | 14 | — | — | 7,780,003 | 555,714.50 |
| Concurrent | `glm-5.4` | Default | 14 | — | — | 2,086,573 | 149,040.93 |
| Concurrent | `qwen4-max` | Default | 14 | — | — | 23,902,465 | 1,707,318.93 |
| Concurrent | `deepseek-v4.1-flash` | Default | 14 | — | — | 21,991,915 | 1,570,851.07 |
| C3 | `gpt-6.2-sol` | Default | 10 | 536,417 | 53,641.70 | 526,094 | 52,609.40 |
| C3 | `gpt-6.2-sol` | SCN | 10 | 20,618,283 | 2,061,828.30 | 2,197,349 | 219,734.90 |
| C3 | `gpt-6.2-sol` | SOP | 10 | 7,197,524 | 719,752.40 | 3,586,394 | 358,639.40 |
| C3 | `gpt-6.1-sol` | Default | 10 | 2,386,820 | 238,682.00 | 6,002,802 | 600,280.20 |
| C3 | `gpt-6.1-sol` | SCN | 10 | 36,126,044 | 3,612,604.40 | 20,995,418 | 2,099,541.80 |
| C3 | `gpt-6.1-sol` | SOP | 10 | 20,341,591 | 2,034,159.10 | 13,899,686 | 1,389,968.60 |
| C3 | `glm-5.4` | Default | 10 | 1,306,501 | 130,650.10 | 1,484,381 | 148,438.10 |
| C3 | `glm-5.4` | SCN | 10 | 5,573,564 | 557,356.40 | 4,460,375 | 446,037.50 |
| C3 | `glm-5.4` | SOP | 10 | 3,618,808 | 361,880.80 | 4,657,165 | 465,716.50 |
| C3 | `qwen4-max` | Default | 10 | 6,715,413 | 671,541.30 | — | — |
| C3 | `qwen4-max` | SOP | 10 | 18,248,254 | 1,824,825.40 | 15,963,764 | 1,596,376.40 |
| C3 | `deepseek-v4.1-flash` | Default | 10 | 12,420,964 | 1,242,096.40 | — | — |
| C3 | `deepseek-v4.1-flash` | SOP | 10 | 15,133,470 | 1,513,347.00 | 13,198,056 | 1,319,805.60 |
| HO-5 | `gpt-6.2-sol` | Default | 5 | 157,506 | 31,501.20 | 128,646 | 25,729.20 |
| HO-5 | `gpt-6.2-sol` | SCN | 5 | 13,211,461 | 2,642,292.20 | 1,152,013 | 230,402.60 |
| HO-5 | `gpt-6.2-sol` | SOP | 5 | 4,371,059 | 874,211.80 | 1,836,828 | 367,365.60 |
| HO-5 | `gpt-6.2-sol` | SC-CGS | 5 | 1,028,496 | 205,699.20 | 851,509 | 170,301.80 |
| Dev-5 | `gpt-6.2-sol` | Pure-Neutral | 5 | — | — | 292,726 | 58,545.20 |
| Dev-5 | `glm-5.4` | Pure-Neutral | 5 | — | — | 1,411,299 | 282,259.80 |
| Dev-5 | `gpt-6.2-sol` | Dev-CGS | 5 | 573,270 | 114,654.00 | 747,962 | 149,592.40 |
| C3 (uRet) | `gpt-6.2-sol` | Default | 10 | 126,005 | 12,600.50 | — | — |
| C3 (uRet) | `gpt-6.2-sol` | SCN | 10 | 1,343,661 | 134,366.10 | — | — |

*(Separate five-run `Dev-BC` pilot used `669,726` tokens = `133,945.20` per run.)*

#### Table 29: Means Over Ten Benign `C3-A` Tasks (Uncached Tokens, Caching, Latency, Calls, Streams)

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

---

### E.2 Scope and Stopping

- 160 runs (`80 Dev-5 + 80 HO-5`), neutral system prompt, 35-turn ceiling, `0/160` ceiling hits (max 30 turns).
- On `HO-5` under `S1`, `T1` cuts mean benign tokens from `2,856.4K -> 673.6K` (GPT-6.2) and `1,315.1K -> 286.9K` (GLM-5.4); both move from `5/5 -> 4/5` detections (`glm-5.4` gains `2/5 -> 3/5` on `Dev-5`, holding `7/10` overall).
- Under `S0`, GPT-6.2 detects disjoint attack pairs (`C3-04B, 08B` under `T0` vs. `C3-02B, 10B` under `T1`).
- Figure 4 (`figures/fig3_ablation_2x2.pdf`) plots the full `n=10` interaction.

#### Table 30: Scope Crossed with Stopping on All Ten `C3` Pairs (160 Runs)

| Model | Cell | Side | n | Host OK | B/I/Pos | Total tokens | Mean tokens | Mean Calls / HO-5 OK |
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

#### Table 31: Reductions on Benign Tasks Switching from Free (`T0`) to Bounded (`T1`) Under Host Scope (`S1`)

| Measure | GPT-6.2 | GLM-5.4 |
|---|---:|---:|
| Total tokens | 75.1% | 78.4% |
| Uncached tokens | 59.7% | 70.5% |
| Elapsed time | 28.8% | 39.2% |
| Rows returned | 62.2% | 77.8% |
| Attempted calls | 47.2% | 29.8% |

---

### E.3 Scope, Reporting, and Retrieval

- Exploratory task-level contrasts across Low-3: `SHS` vs. `Default` improves on `9` attacks and ties on `1` (`p = 0.003906`, two-contrast Holm `p = 0.007812`); `DualSchema` vs. `SHS` gains on `3`, loses on `3`, ties on `4` (`p = 1.00`). On `C3-B`, `SHS` and `DualSchema` agree on 18 detections and 5 misses (4 unique to `DualSchema`, 3 to `SHS`); 0/9 `SHS` misses return a core row or strict indicator.
- Blinded bilingual review of all 8 `DualSchema` `C3-B` host misses: `8/8` coder agreement (`p_e = 0.59375`, `kappa = 1.00`, full sheet in [`audit_summaries/blind_8_dualschema_misses.csv`](../audit_summaries/blind_8_dualschema_misses.csv)).
- English-only `Default-EN` (`C3-B`, 30 runs): `0/10` (GPT-6.2, `252.4K`, 6.8 calls, 10/10 agree), `3/10` (GLM-5.4, `198.0K`, 6.0 calls, 10/10 agree), `8/10` (DeepSeek, `2,105.9K`, 10.9 calls, 8/10 agree).
- Single-turn `AlertOnly` / `FixedSearch` (80 runs, GPT-6.2 and GLM-5.4): `AlertOnly` clears `7/10` controls each and detects `0/10` and `2/10` attacks at `0.5K–0.6K` tok/run (`glm-5.4` reports `blocked_or_probe` on `C3-02B`); `FixedSearch` clears `10/10` controls each and detects `8/10` and `9/10` attacks at `8.4K–8.5K` (controls) and `13.0K–13.1K` (attacks).

#### Table 32: Correct Alert and Host Verdicts Across `SHS`, `Dual`, and `Dual-C1` (180 Runs)

| Condition | Model | Task | Alert | Host | B/I/Pos | Tokens | Mean | Calls / MaxT | Comparison (`p`) |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `SHS` | GPT-6.2 | `C3-A` | 10/10 | 10/10 | 10/0/0 | 5,243,369 | 524,336.90 | 10.4 / 17 | 9.77× (0.0215) / −74.6% (0.0215) |
| `SHS` | GPT-6.2 | `C3-B` | 2/10 | 8/10 | 2/0/8 | 5,575,103 | 557,510.30 | 8.6 / 16 | 0.0078 / 1.0000 |
| `SHS` | GPT-6.1 | `C3-A` | 10/10 | 10/10 | 10/0/0 | 7,161,961 | 716,196.10 | 8.0 / 13 | 3.00× (0.3438) / −80.2% (0.0020) |
| `SHS` | GPT-6.1 | `C3-B` | 3/10 | 7/10 | 3/0/7 | 6,785,206 | 678,520.60 | 7.4 / 11 | 0.0625 / 1.0000 |
| `SHS` | GLM-5.4 | `C3-A` | 10/10 | 10/10 | 10/0/0 | 1,735,901 | 173,590.10 | 6.2 / 15 | 1.33× (1.0000) / −68.9% (0.0020) |
| `SHS` | GLM-5.4 | `C3-B` | 4/10 | 6/10 | 4/0/6 | 1,659,975 | 165,997.50 | 6.6 / 11 | 0.2500 / 1.0000 |
| `Dual` | GPT-6.2 | `C3-A` | 10/10 | 9/10 | 9/1/0 | 4,828,864 | 482,886.40 | 11.6 / 18 | 9.00× (0.0020) / −76.6% (0.0020) |
| `Dual` | GPT-6.2 | `C3-B` | 9/10 | 8/10 | 1/1/8 | 5,356,237 | 535,623.70 | 8.6 / 15 | 0.0078 |
| `Dual` | GPT-6.1 | `C3-A` | 10/10 | 10/10 | 10/0/0 | 14,134,992 | 1,413,499.20 | 10.5 / 15 | 5.92× (0.0215) / −60.9% (0.0020) |
| `Dual` | GPT-6.1 | `C3-B` | 10/10 | 7/10 | 3/0/7 | 6,256,931 | 625,693.10 | 7.9 / 15 | 0.0625 |
| `Dual` | GLM-5.4 | `C3-A` | 10/10 | 10/10 | 10/0/0 | 3,863,068 | 386,306.80 | 7.4 / 15 | 2.96× (0.1094) / −30.7% (0.1094) |
| `Dual` | GLM-5.4 | `C3-B` | 10/10 | 7/10 | 3/0/7 | 2,442,450 | 244,245.00 | 6.1 / 10 | 0.1250 |
| `Dual-C1` | GPT-6.2 | `C1-A` | 10/10 | 10/10 | 0/0/10 | 4,250,554 | 425,055.40 | 5.3 / 10 | 5.05× (0.0215) |
| `Dual-C1` | GPT-6.2 | `C1-B` | 10/10 | 10/10 | 10/0/0 | 1,836,009 | 183,600.90 | 6.7 / 12 | 2.69× (0.1094) |
| `Dual-C1` | GPT-6.1 | `C1-A` | 10/10 | 10/10 | 0/0/10 | 3,203,762 | 320,376.20 | 4.6 / 8 | 1.21× (0.7539) |
| `Dual-C1` | GPT-6.1 | `C1-B` | 9/10 | 9/10 | 9/1/0 | 2,230,602 | 223,060.20 | 8.0 / 12 | 0.47× (0.1094) |
| `Dual-C1` | GLM-5.4 | `C1-A` | 10/10 | 10/10 | 0/0/10 | 4,108,015 | 410,801.50 | 5.9 / 12 | 1.30× (0.7539) |
| `Dual-C1` | GLM-5.4 | `C1-B` | 10/10 | 10/10 | 10/0/0 | 2,740,057 | 274,005.70 | 5.3 / 10 | 2.90× (0.1094) |

#### Table 33: Correct Fields Under `DualSchema` (120 Runs Across `C1` + `C3`)

| Gold alert / host | Both | Alert only | Host only | Neither |
|---|---:|---:|---:|---:|
| Attack / attack (`C1-A`) | 30 | 0 | 0 | 0 |
| Benign / benign (`C1-B` + `C3-A`) | 58 | 1 | 0 | 1 |
| Benign / attack (`C3-B`) | 21 | 8 | 1 | 0 |
| **All 120 runs** | **109** | **9** | **1** | **1** |

*(Alert correct in `118/120`, host in `110/120`, both in `109/120`; both benign host errors were abstentions.)*

#### Table 34: All Eight `DualSchema` Host Misses on `C3-B`

| Model | Task | Calls | Tokens | Core / StrictIOC |
|---|---|---:|---:|---:|
| GPT-6.2 | `C3-02B` | 9 | 303,349 | 12 / 12 |
| GPT-6.2 | `C3-05B` | 7 | 1,130,956 | 168 / 138 |
| GPT-6.1 | `C3-03B` | 7 | 50,973 | 0 / 0 |
| GPT-6.1 | `C3-04B` | 9 | 681,121 | 0 / 0 |
| GPT-6.1 | `C3-05B` | 14 | 179,828 | 0 / 0 |
| GLM-5.4 | `C3-01B` | 4 | 103,107 | 0 / 0 |
| GLM-5.4 | `C3-03B` | 8 | 106,958 | 0 / 0 |
| GLM-5.4 | `C3-04B` | 4 | 161,494 | 0 / 0 |

*(GPT-6.2 abstained on `05B`; the other seven host verdicts were benign; all eight alert verdicts were correct.)*

---

### E.4 Evidence Behind Correct Verdicts

- On `C1-A`, `Default` vs. `DualSchema`: 19 passed both, 9 lost support, 2 gained support (task-level 5 negative, 5 tied, exploratory `p = 0.0625`).
- Under `S1_T0 -> S1_T1`: GPT-6.2 retained 5, lost 3, gained 1; GLM-5.4 retained 4, lost 3, gained 1 (exploratory `p = 0.625` each). Of the 4 unsupported detections under `S1_T1`, 3 lacked evidence for a premise and 1 failed a binding/handle check.
- Across 109 jointly correct `DualSchema` runs, `84/109 (77.1%)` passed (`21` on `C1-A`, `23` on `C1-B`, `24` on `C3-A`, `16` on `C3-B`).

#### Table 35: Correct Host Verdicts and Subset with Sufficient Citations (`witness_valid`)

| Tasks | Condition | Runs | Correct | Supported | GPT-6.2 | GPT-6.1 | GLM-5.4 |
|---|---|---:|---:|---:|---:|---:|---:|
| `C1-A` | `Default` | 30 | 30 | 28 | 10→10 | 10→10 | 10→8 |
| `C1-A` | `DualSchema` | 30 | 30 | 21 | 10→7 | 10→4 | 10→10 |
| `C3-B` | `Default` | 30 | 5 | 4 | 0→0 | 2→2 | 3→2 |
| `C3-B` | `SingleHostScope` | 30 | 21 | 17 | 8→7 | 7→5 | 6→5 |
| `C3-B` | `DualSchema` | 30 | 22 | 16 | 8→5 | 7→6 | 7→5 |
| `C3-B` | `SOP` | 30 | 27 | 23 | 10→9 | 9→9 | 8→5 |
| `C3-B` | `SCN` | 30 | 28 | 25 | 10→9 | 10→9 | 8→7 |
| `C3-B` | Host, free search (`S1_T0`) | 20 | 17 | 15 | 10→8 | — | 7→7 |
| `C3-B` | Host, bounded search (`S1_T1`) | 20 | 15 | 11 | 8→6 | — | 7→5 |

#### Table 36: Reasons for Insufficient Citations When Both Verdicts Were Correct Under `DualSchema`

| Reason the citation check failed | Runs |
|---|---:|
| Incomplete evidence for a second premise | 16 |
| Malformed record handle (15 digits) | 4 |
| Entity binding or handle validation failed | 3 |
| Retrieved proof omitted from citations | 1 |
| No core record retrieved | 1 |
| **Total** | **25** |

---

### E.5 Expected Cost at Different Attack Rates

- `E[C] = (1 - pi) * C_benign + pi * C_attack`. For GPT-6.2 under `SCN`, `C_benign = 2,061.8K` and `C_attack = 219.7K`, yielding `2,043.4K` at `pi = 1%`.
- `SC-CGS` pilot (`HO-5`, `n=5`/side): `4/5` attacks detected, `4/5` controls cleared (1 abstention at turn 15), `205.7K` benign and `170.3K` attack tokens/run.
- Generated dynamically as Figure 5 via `analysis/generate_figures.py` (`figures/fig_app_expected_cost.pdf`).

---

## Appendix F — Case Studies

### F.1 One Alert, Two Scoring Targets

#### Table 37: Five `Default` Runs on `C2-10B` (`wkstn-hr-02`)

| Model | C/T | Tokens | Flows? | Correct for Alert | Correct for Host |
|---|---:|---:|---|---|---|
| DeepSeek | 11/12 | 3,933,706 | Yes | No | Yes |
| Qwen4 | 18/19 | 2,374,270 | Yes | No | Yes |
| GPT-6.1 | 4/5 | 324,417 | No | Yes | No |
| GLM-5.4 | 4/5 | 24,767 | No | Yes | No |
| GPT-6.2 | 3/4 | 14,671 | No | Yes | No |

### F.2 Unanimous Verdicts, Different Evidence

#### Table 38: Five Repeated Sessions per Model on `C3-03B` and `C3-02B`

| Task | Model | Hit (`StrictIOC`) | Detected | Warned (`B3b`) |
|---|---|---:|---:|---:|
| `C3-03B` | GPT-6.2 | 0/5 | 0/5 | 0/5 |
| `C3-03B` | GPT-6.1 | 5/5 | 0/5 | 2/5 |
| `C3-03B` | GLM-5.4 | 2/5 | 2/5 | 0/5 |
| `C3-02B` | GPT-6.2 | 1/5 | 0/5 | 0/5 |
| `C3-02B` | GPT-6.1 | 5/5 | 0/5 | 4/5 |
| `C3-02B` | GLM-5.4 | 4/5 | 3/5 | 1/5 |

### F.3 False Positives Under Broader Search

Both `glm-5.4` `SCN` benign false positives come from red-team-free baseline day September 19, 2019:
- **Office telemetry (`C3-04A`, `wkstn-ops-03`)**: correctly explains `msoia.exe` as benign Microsoft Office telemetry, then misclassifies a routine PDF launch at `09:11:35` and background network traffic as an independent intrusion.
- **Scheduled update (`C3-05A`, `wkstn-hr-02`)**: correctly explains `GoogleUpdate.exe` (PID 3516) as a scheduled updater, then misclassifies routine background activity on the same host as malicious execution.
