#!/usr/bin/env python3
"""Read-only exact closure for the orthogonal 2x2 Scope x Stopping ablation (bench_v3_ablation_2x2)."""
from __future__ import annotations

import json
import math
import statistics
from collections import Counter
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()
ROOT = get_traj_dir("bench_v3_ablation_2x2")
OUT = OUT_DIR / "ablation_2x2_summary.json"

CELLS = ["S0_T0", "S0_T1", "S1_T0", "S1_T1"]
HO5_A = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in (4, 6, 8, 9, 10)]
HO5_B = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in (4, 6, 8, 9, 10)]


def summarize_side(fps: list[Path]) -> dict:
    recs = [json.loads(fp.read_text(encoding="utf-8")) for fp in fps]
    n = len(recs)
    sub_ok = sum(1 for r in recs if r.get("submission_status") == "submitted")
    verdicts = Counter((r.get("submission") or {}).get("verdict") for r in recs)
    toks = [int(r["metrics"]["total_tokens"]) for r in recs]
    calls = [len(r.get("call_log") or []) for r in recs]
    turns = [len(r.get("turns") or []) for r in recs]
    sum_tok = sum(toks)
    mean_tok = sum_tok / n if n else 0.0
    assert n == 0 or abs(sum_tok / n - mean_tok) < 1e-6
    host_ok = sum(1 for r in recs if r["score"]["verdict_correct"])
    # On C3-A and C3-B, alert-level gold is ALWAYS false_positive_benign
    alert_ok = verdicts["false_positive_benign"]
    # Internal token sum check
    int_ok = sum(
        1 for r in recs
        if r["metrics"]["total_tokens"] == r["metrics"]["total_input_tokens"] + r["metrics"]["total_output_tokens"]
    )
    api_only = sum(
        1 for r in recs
        if all((t.get("usage") or {}).get("source", "api") == "api" for t in (r.get("turns") or []))
    )
    max_turn = max(turns) if turns else 0
    return {
        "n": n, "submitted": sub_ok, "int_sum_ok": int_ok, "api_only": api_only,
        "host_ok": host_ok, "alert_ok": alert_ok,
        "tp_exec": verdicts["true_positive_executed"],
        "tp_blk": verdicts["true_positive_blocked_or_probe"],
        "fp_ben": verdicts["false_positive_benign"],
        "insuff": verdicts["insufficient_evidence"],
        "raw_sum": sum_tok, "raw_mean": round(mean_tok, 2), "mean_k": round(mean_tok / 1000.0, 1),
        "sum_m": round(sum_tok / 1e6, 2),
        "mean_calls": round(sum(calls) / n, 2) if n else 0.0,
        "mean_turns": round(sum(turns) / n, 2) if n else 0.0,
        "max_turn": max_turn,
    }


def main() -> None:
    out = {}
    for m in ["gpt-6.2-sol", "glm-5.4"]:
        out[m] = {}
        print(f"\n================ {m} ================")
        for cell in CELLS:
            fps_a = [ROOT / m / cell / f"{t}.json" for t in HO5_A if (ROOT / m / cell / f"{t}.json").is_file()]
            fps_b = [ROOT / m / cell / f"{t}.json" for t in HO5_B if (ROOT / m / cell / f"{t}.json").is_file()]
            sa = summarize_side(fps_a)
            sb = summarize_side(fps_b)
            out[m][cell] = {"A": sa, "B": sb}
            print(
                f"  {cell}: B Rec={sb['host_ok']}/{sb['n']} (mean {sb['mean_k']:6.1f}K, sum {sb['sum_m']:5.2f}M, calls={sb['mean_calls']:.1f}) | "
                f"A B/I/FP={sa['fp_ben']}/{sa['insuff']}/{sa['tp_exec']} (mean {sa['mean_k']:6.1f}K, sum {sa['sum_m']:5.2f}M, calls={sa['mean_calls']:.1f}) | "
                f"maxT={max(sa['max_turn'], sb['max_turn'])} sub={sa['submitted']+sb['submitted']}/{sa['n']+sb['n']}"
            )
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved {OUT}")


if __name__ == "__main__":
    main()
