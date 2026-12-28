#!/usr/bin/env python3
"""One-command deterministic reproduction of all paper tables, statistical tests, IRR audit, and figures."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
ANALYSIS = REPO_ROOT / "analysis"

STEPS = [
    ("1/10 Strict replay & failure-mode closure (Table 5, Sec 5.2)", ANALYSIS / "acl2027_strict_closure_v2.py"),
    ("2/10 Search-space coverage & correlations (Table 3, Sec 4.2)", ANALYSIS / "analyze_search_space_coverage.py"),
    ("3/10 Master archive metric & statistical closure (App C & E)", ANALYSIS / "acl2027_complete_metric_closure.py"),
    ("4/10 K=5 evidence-overlap, RemCovGain & funnel replay (Tables 4 & 21-24, Sec 5.1, App D)", ANALYSIS / "analyze_k5_evidence_overlap.py"),
    ("5/10 HO-5 2x2 ablation analysis (App E.2)", ANALYSIS / "analyze_ablation_2x2.py"),
    ("6/10 DualSchema C3 control analysis (Table 6, Sec 6.1)", ANALYSIS / "analyze_dual_schema.py"),
    ("7/10 Export consolidated paper data JSON", ANALYSIS / "export_paper_data.py"),
    ("8/10 Dual-perspective alert/host rescoring (Table 3, Sec 4.1)", ANALYSIS / "export_dual_verdict_rescore.py"),
    ("9/10 Unified 1,193-run end-to-end closure, witness audit & Gate-8 check", ANALYSIS / "reproduce_full_closure.py"),
    ("10/10 Inter-rater reliability audit (Cohen's kappa = 1.00) & Figures 2-5", None),
]


def run_step(script: Path, env: dict[str, str]) -> None:
    t0 = time.time()
    proc = subprocess.run([sys.executable, str(script)], cwd=str(REPO_ROOT), env=env)
    if proc.returncode != 0:
        raise SystemExit(f"FAILED ({proc.returncode}): {script.name}")
    print(f"    -> OK in {time.time() - t0:.1f}s\n", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Reproduce all paper metrics, tests, and figures from frozen trajectories.")
    ap.add_argument(
        "--data-dir",
        default="",
        help="Path to downloaded Hugging Face dataset directory (default: $SCOPE_STOPPING_DATA_DIR or ./data).",
    )
    args = ap.parse_args()

    env = os.environ.copy()
    if args.data_dir:
        env["SCOPE_STOPPING_DATA_DIR"] = str(Path(args.data_dir).expanduser().resolve())
    elif "SCOPE_STOPPING_DATA_DIR" not in env:
        env["SCOPE_STOPPING_DATA_DIR"] = str((REPO_ROOT / "data").resolve())

    data_dir = Path(env["SCOPE_STOPPING_DATA_DIR"])
    db_file = data_dir / "db" / "optc_bench_v3.sqlite3"
    if not db_file.exists() and not (data_dir / "optc_bench_v3.sqlite3").exists():
        raise SystemExit(
            f"Database not found under {data_dir}. Run `python download_data.py --repo-id Anon-User1/scope-stopping-telemetry-eval` first."
        )

    (REPO_ROOT / "outputs").mkdir(exist_ok=True)
    (REPO_ROOT / "figures").mkdir(exist_ok=True)

    print(f"=== Reproducing all paper artifacts using DATA_DIR={data_dir} ===\n", flush=True)
    for label, script in STEPS:
        print(f"[Step {label}]", flush=True)
        if script is not None:
            run_step(script, env)
        else:
            run_step(ANALYSIS / "compute_irr_kappa.py", env)
            run_step(ANALYSIS / "generate_figures.py", env)

    print("=== ALL REPRODUCTION STEPS SUCCEEDED ===")
    print(f"  Reports & JSONs : {REPO_ROOT / 'outputs'}")
    print(f"  Vector Figures  : {REPO_ROOT / 'figures'}")


if __name__ == "__main__":
    main()
