#!/usr/bin/env python3
"""Metadata-Debiased Benchmark (v3.1) Behavioral Validation on C3 (20 tasks x 2 models = 40 runs).

Holds 100% IDENTICAL to Default (`bench_v3_runs`):
  - Exact Default English system prompt and Default Chinese task question
  - Exact SandboxV3Config (open_params=True, require_log_stream=False,
    exact_stream_when_specified=True, max_calls=None, max_return_tokens=100_000)
  - hard_turn_ceiling=35, max_output_tokens=8192, temperature=0.0 (chat) / vendor default (/responses)
  - Zero runtime notices
Changes ONLY the benchmark data source to the Gate-8 metadata-debiased release
(`db_v3_1/optc_bench_v3_1.sqlite3` and `tasks_v3_1/optc_bench_v3_1_{pub,pri}.jsonl`).

Outputs saved under `trajectories/bench_v3_1_validation/<model>/<task_id>.json`.
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import get_data_dir, get_traj_dir  # noqa: E402

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import run_v3_full_eval as R_FULL  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

RV3 = R_FULL.RV3
C3_20_TIDS = [f"WIN-OPTC-V3-C3-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,deepseek-v4.1-flash")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    data_dir = get_data_dir()
    db_v31 = data_dir / "db_v3_1" / "optc_bench_v3_1.sqlite3"
    pub_v31 = data_dir / "tasks_v3_1" / "optc_bench_v3_1_pub.jsonl"
    pri_v31 = data_dir / "tasks_v3_1" / "optc_bench_v3_1_pri.jsonl"
    out_root = get_traj_dir("bench_v3_1_validation")

    assert db_v31.is_file(), f"Missing debiased DB: {db_v31}"
    pubs = {r["task_id"]: r for r in RV3.load_jsonl(pub_v31)}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(pri_v31)}
    cfg = SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    prov = RV3.load_provider()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    for m in models:
        out_dir = out_root / m
        out_dir.mkdir(parents=True, exist_ok=True)
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        print(f"=== Running Debiased Default model={m} (20 C3 tasks, workers={args.workers}) ===", flush=True)
        t0 = time.time()

        def _job(tid: str):
            out_f = out_dir / f"{tid}.json"
            if out_f.is_file():
                rec = json.loads(out_f.read_text(encoding="utf-8"))
                if rec.get("submission_status") == "submitted":
                    return tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), rec["metrics"]["total_tokens"], rec["metrics"]["calls"]
            pt = copy.deepcopy(pubs[tid])
            rec = None
            for _att in range(1, 4):
                rec = RV3.run_task_v3(
                    public_task=pt,
                    private_task=pris[tid],
                    db_path=db_v31,
                    base_url=prov["base_url"],
                    token=prov["token"],
                    model_key=m,
                    wire_model=wm,
                    wire_api=wire_api,
                    reasoning_effort=effort,
                    cfg=cfg,
                    variant_tag="DEFAULT_DEBIASED_V31",
                    hard_turn_ceiling=35,
                    max_output_tokens=8192,
                    temperature=0.0,
                )
                rec["prompt_variant"] = "DEFAULT_DEBIASED_V31"
                rec["benchmark_release"] = "debiased_v3_1"
                if rec.get("submission_status") == "submitted":
                    out_f.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
                    break
                time.sleep(3)
            assert rec is not None
            ok = int(bool((rec.get("score") or {}).get("verdict_correct")))
            tok = int((rec.get("metrics") or {}).get("total_tokens") or 0)
            calls = int((rec.get("metrics") or {}).get("calls") or 0)
            return tid, rec.get("submission_status", "?"), ok, tok, calls

        res = {}
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {ex.submit(_job, tid): tid for tid in C3_20_TIDS}
            for f in as_completed(futs):
                tid, st, ok, tok, calls = f.result()
                res[tid] = (ok, tok, calls)
                print(f"  [DEBIASED][{m}] {tid}: {st} ok={ok} calls={calls:2d} tok={tok:,}", flush=True)

        a_ok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}A"][0] for i in range(1, 11))
        b_ok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}B"][0] for i in range(1, 11))
        a_tok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}A"][1] for i in range(1, 11)) / 10.0
        b_tok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}B"][1] for i in range(1, 11)) / 10.0
        print(
            f">>> SUMMARY [DEBIASED][{m}]: C3-A={a_ok}/10 ({a_tok/1e3:.1f}K) | "
            f"C3-B={b_ok}/10 ({b_tok/1e3:.1f}K) | elapsed={time.time()-t0:.1f}s\n",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
