#!/usr/bin/env python3
"""Strictly Controlled Orthogonal 2x2 Ablation: Scope (S0/S1) x Stopping (T0/T1).

Fixed across ALL 4 cells (zero confounding):
  - System prompt: Pure-Neutral (no efficiency hint, patched in-memory only)
  - hard_turn_ceiling: 35 (no call-10/turn-14 in-memory runtime notices)
  - max_output_tokens: 8192 (glm-* branch stays 16384 consistently across all 4 cells)
  - temperature: 0.0
  - SandboxV3Config: identical to frozen 618-run archive (max_calls=None, max_return_tokens=100_000)

Orthogonal factors (ONLY these two vary):
  - Scope:
      S0 = Underspecified (Default question from optc_bench_v3_pub.jsonl)
      S1 = Explicit Host-Window (SCN question from optc_bench_v3_pub_scn.jsonl)
  - Stopping:
      T0 = Default / Unbounded (no stopping suffix)
      T1 = Scope-Neutral Bounded Stopping suffix (NO mention of other hosts/streams/concurrent attacks!)

Outputs are saved strictly to bench_v3_ablation_2x2/<model>/<cell>/<task_id>.json
without touching any frozen 618-run directory.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import run_v3_full_eval as R_FULL  # noqa: F401,E402 (registers glm-5.4)
import run_v3_pure_neutral_probe as R_PN  # noqa: E402 (applies in-memory Pure-Neutral patch)

RV3 = R_PN.RV3
OUT_ROOT = get_traj_dir("bench_v3_ablation_2x2")

HO5_TIDS = [
    "WIN-OPTC-V3-C3-04A", "WIN-OPTC-V3-C3-04B",
    "WIN-OPTC-V3-C3-06A", "WIN-OPTC-V3-C3-06B",
    "WIN-OPTC-V3-C3-08A", "WIN-OPTC-V3-C3-08B",
    "WIN-OPTC-V3-C3-09A", "WIN-OPTC-V3-C3-09B",
    "WIN-OPTC-V3-C3-10A", "WIN-OPTC-V3-C3-10B",
]
DEV5_TIDS = [
    "WIN-OPTC-V3-C3-01A", "WIN-OPTC-V3-C3-01B",
    "WIN-OPTC-V3-C3-02A", "WIN-OPTC-V3-C3-02B",
    "WIN-OPTC-V3-C3-03A", "WIN-OPTC-V3-C3-03B",
    "WIN-OPTC-V3-C3-05A", "WIN-OPTC-V3-C3-05B",
    "WIN-OPTC-V3-C3-07A", "WIN-OPTC-V3-C3-07B",
]

# Scope-neutral bounded stopping suffix: deliberately omits any mention of host-wide scope,
# independent concurrent attacks, or "other/remaining" streams so Scope & Stopping are orthogonal.
SCOPE_NEUTRAL_BOUNDED_STOP = (
    " 停止策略约定（避免无界排查）：在完成当前调查目标所需的精简有界核查"
    "（每个相关日志流控制在 1~2 次紧凑检索、优先使用紧凑时间窗与合理分页 limit 避免拉取冗余全量日志）后，"
    "若未发现可疑线索，即可依据已完成的有界核查直接结案为 false_positive_benign，无需穷尽全部日志行；"
    "若发现可疑信号，再继续针对性追查以完成举证。"
)

CELLS = ["S0_T0", "S0_T1", "S1_T0", "S1_T1"]


def build_task(pub_def: dict, pub_scn: dict, cell: str) -> dict:
    scope, stop = cell.split("_")
    base = dict(pub_def if scope == "S0" else pub_scn)
    if stop == "T1":
        base["question"] = base["question"] + SCOPE_NEUTRAL_BOUNDED_STOP
    return base


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,glm-5.4")
    ap.add_argument("--split", choices=["ho5", "all10", "smoke"], default="ho5")
    ap.add_argument("--workers-gpt", type=int, default=4)
    ap.add_argument("--workers-glm", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    pub_def = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pub_scn = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub_scn.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}

    cfg = R_PN.SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    sp = RV3.build_v3_system_prompt(cfg)
    assert "promptly" not in sp.lower() and "redundant" not in sp.lower(), "Pure-Neutral patch missing!"
    # Sanity-check orthogonality of T1 suffix
    for forbidden in ("独立", "并发", "其余", "邻近时间窗", "同主机", "全部主机"):
        assert forbidden not in SCOPE_NEUTRAL_BOUNDED_STOP, f"Scope leak in T1 suffix: {forbidden}"

    if args.split == "smoke":
        tids = ["WIN-OPTC-V3-C3-04A"]
    elif args.split == "ho5":
        tids = HO5_TIDS
    else:
        tids = sorted(DEV5_TIDS + HO5_TIDS)

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    print(f"=== 2x2 ORTHOGONAL ABLATION | models={models} | split={args.split} ({len(tids)} tasks) | ceil=35 | max_out=8192 | Pure-Neutral ===", flush=True)

    if args.dry_run:
        for m in models:
            assert m in RV3.ALL_MODEL_SPECS, f"Missing model spec: {m}"
            print(f"  Spec {m}: {RV3.ALL_MODEL_SPECS[m]}")
        sample = build_task(pub_def[tids[0]], pub_scn[tids[0]], "S0_T1")
        print(f"  S0_T1 suffix verified OK (len={len(SCOPE_NEUTRAL_BOUNDED_STOP)}). Dry-run PASS.")
        return 0

    prov = RV3.load_provider()

    def run_one(model_key: str, cell: str, tid: str) -> tuple[str, str, str, str, int, int, int]:
        out_dir = OUT_ROOT / model_key / cell
        out_dir.mkdir(parents=True, exist_ok=True)
        fp = out_dir / f"{tid}.json"
        if fp.is_file():
            rec = json.loads(fp.read_text(encoding="utf-8"))
            if rec.get("submission_status") == "submitted":
                return model_key, cell, tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), rec["metrics"]["total_tokens"], len(rec.get("call_log") or [])
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[model_key]
        ptask = build_task(pub_def[tid], pub_scn[tid], cell)
        rec = None
        for attempt in range(1, 3):
            rec = RV3.run_task_v3(
                public_task=ptask,
                private_task=pris[tid],
                db_path=get_db_path(),
                base_url=prov["base_url"],
                token=prov["token"],
                model_key=model_key,
                wire_model=wm,
                wire_api=wire_api,
                reasoning_effort=effort,
                cfg=cfg,
                variant_tag=f"ABL2X2_{cell}",
                hard_turn_ceiling=35,
                max_output_tokens=8192,
                temperature=0.0,
            )
            rec["ablation_2x2"] = {
                "cell": cell,
                "scope": cell.split("_")[0],
                "stopping": cell.split("_")[1],
                "system_prompt": "pure_neutral",
                "hard_turn_ceiling": 35,
                "max_output_tokens_arg": 8192,
            }
            if rec.get("submission_status") == "submitted":
                fp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                break
            time.sleep(3)
        status = rec.get("submission_status", "err")
        ok = int(bool((rec.get("score") or {}).get("verdict_correct")))
        tok = int((rec.get("metrics") or {}).get("total_tokens") or 0)
        calls = len(rec.get("call_log") or [])
        return model_key, cell, tid, status, ok, tok, calls

    for m in models:
        jobs = [(cell, tid) for cell in CELLS for tid in tids]
        workers = args.workers_glm if m.startswith("glm-") else args.workers_gpt
        t0 = time.time()
        done = errs = tot_tok = 0
        print(f"\n>>> Starting {m}: {len(jobs)} jobs (workers={workers})...", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_one, m, cell, tid) for cell, tid in jobs]
            for fut in as_completed(futs):
                mk, cell, tid, st, ok, tok, calls = fut.result()
                done += 1
                tot_tok += tok
                if st not in ("submitted", "CACHED"):
                    errs += 1
                if done % 5 == 0 or done == len(jobs) or st not in ("submitted", "CACHED"):
                    print(f"  [{mk}] {done:2d}/{len(jobs)} | {cell} {tid[-6:]} | {st:9s} ok={ok} calls={calls:2d} tok={tok:>9,} | cum={tot_tok/1e6:.2f}M ({time.time()-t0:.0f}s)", flush=True)
        print(f"<<< Finished {m}: done={done}, errs={errs}, total_tokens={tot_tok:,} ({tot_tok/1e6:.2f}M) in {time.time()-t0:.1f}s", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
