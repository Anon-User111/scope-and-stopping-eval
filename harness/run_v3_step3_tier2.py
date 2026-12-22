#!/usr/bin/env python3
"""Step 3 (Tier-2 Main-Conference Push) Runner — Isolated under `bench_v3_step3_ext/`.

Stages (all resumable, zero modifications to frozen 758-run archive):
  - `exp5a`: `gpt-6.1-sol` SOP on all 10 C3 pairs (20 runs, optc_bench_v3_pub_sop.jsonl, ceil=35)
  - `exp5b`: `glm-5.4` K=5 (temp=0.7) on C3-06B..10B (25 fresh runs, optc_bench_v3_pub.jsonl, ceil=35)
  - `exp4`:  2x2 Scope (S0/S1) x Stopping (T0/T1) on DEV5_TIDS (C3-01,02,03,05,07; 5 pairs x 2 sides x 4 cells x 2 models = 80 runs)
             matching `run_v3_ablation_2x2.py` verbatim (Pure-Neutral, ceil=35, max_out=8192/16384, zero notices).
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
from paths import get_data_dir, get_db_path, get_task_path, get_traj_dir  # noqa: E402
BASE = get_data_dir()
V3_DIR = get_data_dir()
V2_DIR = get_data_dir()
V4_DYN = get_data_dir()
PROTO_DIR = get_data_dir()
for p in (BASE, V3_DIR, V2_DIR, V4_DYN, PROTO_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import run_v3_full_eval as R_FULL  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

RV3 = R_FULL.RV3
EXT_ROOT = get_traj_dir("bench_v3_step3_ext")

C3_ALL_TIDS = [f"WIN-OPTC-V3-C3-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]
K5_GLM_REST = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(6, 11)]
DEV5_TIDS = [
    "WIN-OPTC-V3-C3-01A", "WIN-OPTC-V3-C3-01B",
    "WIN-OPTC-V3-C3-02A", "WIN-OPTC-V3-C3-02B",
    "WIN-OPTC-V3-C3-03A", "WIN-OPTC-V3-C3-03B",
    "WIN-OPTC-V3-C3-05A", "WIN-OPTC-V3-C3-05B",
    "WIN-OPTC-V3-C3-07A", "WIN-OPTC-V3-C3-07B",
]
CELLS = ["S0_T0", "S0_T1", "S1_T0", "S1_T1"]
SCOPE_NEUTRAL_BOUNDED_STOP = (
    " 停止策略约定（避免无界排查）：在完成当前调查目标所需的精简有界核查"
    "（每个相关日志流控制在 1~2 次紧凑检索、优先使用紧凑时间窗与合理分页 limit 避免拉取冗余全量日志）后，"
    "若未发现可疑线索，即可依据已完成的有界核查直接结案为 false_positive_benign，无需穷尽全部日志行；"
    "若发现可疑信号，再继续针对性追查以完成举证。"
)


def run_exp5a(workers: int) -> None:
    """gpt-6.1-sol SOP on 10 C3 pairs (20 runs)."""
    pubs_sop = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub_sop.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)
    prov = RV3.load_provider()

    m = "gpt-6.1-sol"
    wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
    out_dir = EXT_ROOT / "sop" / m
    out_dir.mkdir(parents=True, exist_ok=True)
    print(f"=== [EXP5A] SOP {m} on 20 C3 tasks (workers={workers}) ===", flush=True)
    t0 = time.time()

    def _job(tid: str):
        fp = out_dir / f"{tid}.json"
        if fp.is_file():
            rec = json.loads(fp.read_text(encoding="utf-8"))
            if rec.get("submission_status") == "submitted":
                return tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), (rec.get("submission") or {}).get("verdict"), rec["metrics"]["total_tokens"], len(rec.get("call_log") or [])
        rec = None
        for _ in range(2):
            rec = RV3.run_task_v3(
                public_task=pubs_sop[tid], private_task=pris[tid], db_path=get_db_path(),
                base_url=prov["base_url"], token=prov["token"], model_key=m, wire_model=wm,
                wire_api=wire_api, reasoning_effort=effort, cfg=cfg, variant_tag="SOP",
                hard_turn_ceiling=35, max_output_tokens=8192, temperature=0.0,
            )
            if rec.get("submission_status") == "submitted":
                fp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
                break
            time.sleep(3)
        assert rec is not None
        return tid, rec.get("submission_status", "?"), int(bool((rec.get("score") or {}).get("verdict_correct"))), (rec.get("submission") or {}).get("verdict"), int((rec.get("metrics") or {}).get("total_tokens") or 0), len(rec.get("call_log") or [])

    res = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for f in as_completed([ex.submit(_job, tid) for tid in C3_ALL_TIDS]):
            tid, st, ok, v, tok, calls = f.result()
            res[tid] = (ok, v, tok, calls)
            print(f"  [SOP][{m}] {tid}: {st} ok={ok} v={v} calls={calls:2d} tok={tok:,}", flush=True)

    b_ok = sum(res[t][0] for t in C3_ALL_TIDS if t.endswith("B"))
    a_ok = sum(res[t][0] for t in C3_ALL_TIDS if t.endswith("A"))
    a_tok = sum(res[t][2] for t in C3_ALL_TIDS if t.endswith("A")) / 10
    b_tok = sum(res[t][2] for t in C3_ALL_TIDS if t.endswith("B")) / 10
    print(f">>> SUMMARY [EXP5A SOP {m}]: C3-B Rec={b_ok}/10 ({b_tok/1e3:.1f}K) | C3-A={a_ok}/10 ({a_tok/1e3:.1f}K) | {time.time()-t0:.1f}s\n", flush=True)


def run_exp5b(workers: int) -> None:
    """glm-5.4 K=5 (temp=0.7) on C3-06B..10B (25 fresh runs)."""
    pubs = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)
    prov = RV3.load_provider()

    m = "glm-5.4"
    wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
    out_dir = EXT_ROOT / "k5_glm54_t07"
    out_dir.mkdir(parents=True, exist_ok=True)
    jobs = [(tid, k) for tid in K5_GLM_REST for k in range(1, 6)]
    print(f"=== [EXP5B] K=5 {m} (t=0.7) on C3-06B..10B ({len(jobs)} runs, workers={workers}) ===", flush=True)
    t0 = time.time()

    def _job(tid: str, k: int):
        fp = out_dir / f"{tid}_r{k}.json"
        if fp.is_file():
            rec = json.loads(fp.read_text(encoding="utf-8"))
            if rec.get("submission_status") == "submitted":
                return tid, k, "CACHED", int(bool(rec["score"]["verdict_correct"])), rec["metrics"]["total_tokens"], len(rec.get("call_log") or [])
        rec = None
        for _ in range(2):
            rec = RV3.run_task_v3(
                public_task=pubs[tid], private_task=pris[tid], db_path=get_db_path(),
                base_url=prov["base_url"], token=prov["token"], model_key=m, wire_model=wm,
                wire_api=wire_api, reasoning_effort=effort, cfg=cfg, variant_tag="V0",
                hard_turn_ceiling=35, max_output_tokens=8192, temperature=0.7,
            )
            rec["rollout_k"] = k
            rec["temperature"] = 0.7
            if rec.get("submission_status") == "submitted":
                fp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
                break
            time.sleep(3)
        assert rec is not None
        return tid, k, rec.get("submission_status", "?"), int(bool((rec.get("score") or {}).get("verdict_correct"))), int((rec.get("metrics") or {}).get("total_tokens") or 0), len(rec.get("call_log") or [])

    done = ok_tot = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for f in as_completed([ex.submit(_job, tid, k) for tid, k in jobs]):
            tid, k, st, ok, tok, calls = f.result()
            done += 1
            ok_tot += ok
            print(f"  [K5][{m}] {done:2d}/25 {tid}_r{k}: {st} ok={ok} calls={calls:2d} tok={tok:,}", flush=True)
    print(f">>> SUMMARY [EXP5B K=5 {m} C3-06B..10B]: ok={ok_tot}/25 | {time.time()-t0:.1f}s\n", flush=True)


def run_exp4(workers_gpt: int, workers_glm: int) -> None:
    """2x2 Scope x Stopping on DEV5_TIDS (C3-01,02,03,05,07; 80 runs) under exact Pure-Neutral."""
    import run_v3_pure_neutral_probe as R_PN  # applies in-memory Pure-Neutral patch verbatim

    RV3_pn = R_PN.RV3
    pub_def = {r["task_id"]: r for r in RV3_pn.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pub_scn = {r["task_id"]: r for r in RV3_pn.load_jsonl(get_task_path("optc_bench_v3_pub_scn.jsonl"))}
    pris = {r["task_id"]: r for r in RV3_pn.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)

    sp = RV3_pn.build_v3_system_prompt(cfg)
    assert "promptly" not in sp.lower() and "redundant" not in sp.lower(), "Pure-Neutral patch missing!"

    prov = RV3_pn.load_provider()
    out_root = EXT_ROOT / "ablation_2x2_dev5"

    def build_task(tid: str, cell: str) -> dict:
        scope, stop = cell.split("_")
        base = dict(pub_def[tid] if scope == "S0" else pub_scn[tid])
        if stop == "T1":
            base["question"] = base["question"] + SCOPE_NEUTRAL_BOUNDED_STOP
        return base

    for m in ("gpt-6.2-sol", "glm-5.4"):
        wm, wire_api, effort = RV3_pn.ALL_MODEL_SPECS[m]
        workers = workers_glm if m.startswith("glm-") else workers_gpt
        jobs = [(cell, tid) for cell in CELLS for tid in DEV5_TIDS]
        print(f"=== [EXP4 2x2 DEV-5] {m}: {len(jobs)} runs (workers={workers}) ===", flush=True)
        t0 = time.time()

        def _job(cell: str, tid: str):
            out_dir = out_root / m / cell
            out_dir.mkdir(parents=True, exist_ok=True)
            fp = out_dir / f"{tid}.json"
            if fp.is_file():
                rec = json.loads(fp.read_text(encoding="utf-8"))
                if rec.get("submission_status") == "submitted":
                    return cell, tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), rec["metrics"]["total_tokens"], len(rec.get("call_log") or [])
            ptask = build_task(tid, cell)
            rec = None
            for _ in range(2):
                rec = RV3_pn.run_task_v3(
                    public_task=ptask, private_task=pris[tid], db_path=get_db_path(),
                    base_url=prov["base_url"], token=prov["token"], model_key=m, wire_model=wm,
                    wire_api=wire_api, reasoning_effort=effort, cfg=cfg, variant_tag=f"ABL2X2_{cell}",
                    hard_turn_ceiling=35, max_output_tokens=8192, temperature=0.0,
                )
                rec["ablation_2x2"] = {
                    "cell": cell, "scope": cell.split("_")[0], "stopping": cell.split("_")[1],
                    "system_prompt": "pure_neutral", "hard_turn_ceiling": 35, "max_output_tokens_arg": 8192,
                    "subset": "DEV5",
                }
                if rec.get("submission_status") == "submitted":
                    fp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
                    break
                time.sleep(3)
            assert rec is not None
            return cell, tid, rec.get("submission_status", "?"), int(bool((rec.get("score") or {}).get("verdict_correct"))), int((rec.get("metrics") or {}).get("total_tokens") or 0), len(rec.get("call_log") or [])

        done = tot_tok = errs = 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for f in as_completed([ex.submit(_job, c, t) for c, t in jobs]):
                cell, tid, st, ok, tok, calls = f.result()
                done += 1
                tot_tok += tok
                if st not in ("submitted", "CACHED"): errs += 1
                if done % 5 == 0 or done == len(jobs) or st not in ("submitted", "CACHED"):
                    print(f"  [2x2-DEV5][{m}] {done:2d}/{len(jobs)} {cell} {tid[-6:]}: {st} ok={ok} calls={calls:2d} tok={tok:,} | cum={tot_tok/1e6:.2f}M ({time.time()-t0:.0f}s)", flush=True)
        print(f">>> SUMMARY [EXP4 2x2 DEV-5 {m}]: done={done}, errs={errs}, tot={tot_tok/1e6:.2f}M in {time.time()-t0:.1f}s\n", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", choices=["exp5a", "exp5b", "exp4"], required=True)
    ap.add_argument("--workers-gpt", type=int, default=4)
    ap.add_argument("--workers-glm", type=int, default=2)
    args = ap.parse_args()
    if args.stage == "exp5a":
        run_exp5a(args.workers_gpt)
    elif args.stage == "exp5b":
        run_exp5b(args.workers_glm)
    elif args.stage == "exp4":
        run_exp4(args.workers_gpt, args.workers_glm)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
