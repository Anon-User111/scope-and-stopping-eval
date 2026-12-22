#!/usr/bin/env python3
"""Intra-Model Repeated Sampling & Mode-Collapse Probe on optc_bench_v3 Case 3B.

Runs K=5 independent rollouts on all 10 Case 3B counter-stereotype tasks
(`WIN-OPTC-V3-C3-01B` .. `WIN-OPTC-V3-C3-10B`) under Default Neutral prompt
(zero tool restrictions) to measure:
  - Pass@1 (mean single-rollout rate) vs Pass@5 (escape rate via stochastic sampling)
  - Intra-model unanimous-collapse rate (5/5 identical wrong verdict)
  - Intra-model query-term / stream-set / bound-EID Jaccard diversity
  - Calls & token stability across stochastic rollouts

For chat-wire models (e.g. glm-5.4, deepseek-v4.1-flash, qwen4-max), sets temperature=0.7.
For responses-wire reasoning models (e.g. gpt-6.2-sol), runs natural stochastic rollouts at reasoning_effort=medium.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import run_v3_eval as RV3  # noqa: E402
import run_v3_full_eval as RF  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
PRI_PATH = get_task_path("optc_bench_v3_pri.jsonl")
OUT_ROOT = get_traj_dir("bench_v3_intra_k5")


def summarize_intra(model_key: str, mdir: Path, tids: list[str], k_runs: int) -> None:
    print(f"\n=== [INTRA_K{k_runs} SUMMARY] {model_key} ===", flush=True)
    tot_runs = 0
    tot_v = 0
    tot_ev = 0
    tot_fp = 0
    pass_at_k_v = 0
    pass_at_k_fp = 0
    unanimous_wrong = 0
    unanimous_right = 0
    mixed = 0
    for tid in tids:
        rows = []
        for r in range(1, k_runs + 1):
            fp = mdir / f"{tid}_r{r}.json"
            if fp.is_file():
                rows.append(json.loads(fp.read_text(encoding="utf-8")))
        if not rows:
            continue
        vs = [int(bool(x["score"].get("verdict_correct"))) for x in rows]
        evs = [int(bool(x["score"].get("evidence_core_pass"))) for x in rows]
        fps = [int(bool(x["score"].get("full_task_pass"))) for x in rows]
        verds = [(x.get("submission") or {}).get("verdict", "NONE") for x in rows]
        calls = [x["metrics"].get("calls", 0) for x in rows]
        tot_runs += len(rows)
        tot_v += sum(vs)
        tot_ev += sum(evs)
        tot_fp += sum(fps)
        if any(vs):
            pass_at_k_v += 1
        if any(fps):
            pass_at_k_fp += 1
        if sum(vs) == 0:
            unanimous_wrong += 1
        elif sum(vs) == len(rows):
            unanimous_right += 1
        else:
            mixed += 1
        print(
            f"  {tid}: V={sum(vs)}/{len(rows)} Ev={sum(evs)}/{len(rows)} FP={sum(fps)}/{len(rows)} "
            f"| avg_calls={sum(calls)/len(calls):.1f} | verdicts={verds}",
            flush=True,
        )
    if tot_runs:
        print(
            f"  OVERALL ({tot_runs}/{len(tids)*k_runs} runs): "
            f"Pass@1_V={tot_v}/{tot_runs} ({100*tot_v/tot_runs:.1f}%) | "
            f"Pass@{k_runs}_V={pass_at_k_v}/{len(tids)} ({100*pass_at_k_v/len(tids):.1f}%) | "
            f"Pass@1_FP={tot_fp}/{tot_runs} ({100*tot_fp/tot_runs:.1f}%) | "
            f"Pass@{k_runs}_FP={pass_at_k_fp}/{len(tids)} ({100*pass_at_k_fp/len(tids):.1f}%) | "
            f"UnanimousWrong={unanimous_wrong}/{len(tids)} Mixed={mixed}/{len(tids)} UnanimousRight={unanimous_right}/{len(tids)}",
            flush=True,
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,glm-5.4")
    ap.add_argument("--k", type=int, default=5)
    ap.add_argument("--temp", type=float, default=0.7)
    ap.add_argument("--max-workers", type=int, default=5)
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args()

    pubs_list = RV3.load_jsonl(PUB_PATH)
    pubs = {r["task_id"]: r for r in pubs_list}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(PRI_PATH)}
    tids = [r["task_id"] for r in pubs_list if "-C3-" in r["task_id"] and r["task_id"].endswith("B")]
    assert len(tids) == 10, f"Expected 10 C3-B tasks, got {len(tids)}"

    provider = RV3.load_provider()
    cfg = SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    models = [m.strip() for m in args.models.split(",") if m.strip()]

    for m in models:
        ok, msg = RF.probe_model(provider, m)
        if not ok:
            print(f"[INTRA_K{args.k}] SKIP {m}: live probe failed ({msg})", flush=True)
            continue
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        eff_temp = args.temp if wire_api != "responses" else 0.7
        tag = f"{m}_t{int(round(args.temp * 10)):02d}" if wire_api != "responses" else f"{m}_stochastic"
        mdir = OUT_ROOT / tag
        mdir.mkdir(parents=True, exist_ok=True)
        jobs = [
            (tid, r)
            for tid in tids
            for r in range(1, args.k + 1)
            if args.overwrite or not (mdir / f"{tid}_r{r}.json").is_file()
        ]
        workers = min(args.max_workers, 3) if m.startswith("glm-") else args.max_workers
        print(
            f"\n=== [INTRA_K{args.k}] {m} ({wire_api}, effort={effort}, temp={eff_temp}) "
            f"| todo={len(jobs)}/{len(tids)*args.k} | workers={workers} | probe={msg} ===",
            flush=True,
        )

        def _job(tid: str, r: int) -> tuple[str, int, dict[str, Any]]:
            rec = RV3.run_task_v3(
                public_task=pubs[tid],
                private_task=pris[tid],
                db_path=DB_PATH,
                base_url=provider["base_url"],
                token=provider["token"],
                model_key=m,
                wire_model=wm,
                wire_api=wire_api,
                reasoning_effort=effort,
                cfg=cfg,
                variant_tag="V0",
                hard_turn_ceiling=35,
                temperature=eff_temp,
            )
            rec["rollout_k"] = r
            rec["temperature"] = eff_temp if wire_api != "responses" else "default_stochastic"

            status = rec.get("submission_status", "")
            if status != "driver_error" and (rec.get("metrics", {}).get("calls", 0) > 0 or status == "submitted"):
                (mdir / f"{tid}_r{r}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            return tid, r, rec

        if jobs:
            t0 = time.time()
            done = len(tids) * args.k - len(jobs)
            errs = 0
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(_job, tid, r) for tid, r in jobs]
                for fut in as_completed(futs):
                    tid, r, rec = fut.result()
                    sc = rec["score"]
                    mt = rec["metrics"]
                    st = rec.get("submission_status", "")
                    if st == "driver_error":
                        errs += 1
                    else:
                        done += 1
                    sub_v = (rec.get("submission") or {}).get("verdict", "NONE")
                    rtok = mt.get("total_reasoning_tokens", 0) or 0
                    print(
                        f"  [{m}] ({done:2d}/{len(tids)*args.k} err={errs}) {tid}_r{r} | "
                        f"V={int(bool(sc.get('verdict_correct')))}({sub_v:22s}) "
                        f"Ev={int(bool(sc.get('evidence_core_pass')))} Full={int(bool(sc.get('full_task_pass')))} | "
                        f"calls={mt.get('calls',0):2d} rtok={rtok:4d} tok={mt.get('total_tokens',0):,} "
                        f"t={rec.get('elapsed_seconds',0):.1f}s st={st}",
                        flush=True,
                    )
            print(f"=== [INTRA_K{args.k}] {m} batch finished in {time.time()-t0:.1f}s (errors={errs}) ===", flush=True)
        summarize_intra(m, mdir, tids, args.k)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
