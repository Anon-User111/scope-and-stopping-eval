#!/usr/bin/env python3
"""Mixed-Label DualSchema Control on optc_bench_v3 C1 Alert-Linked Pairs (60 runs).

Uses the 100% identical DualSchema system prompt, submission schema, validator,
Default task questions, SandboxV3Config, ceiling=35, max_output_tokens=8192
(glm-* branch 16384), and decoding as run_v3_dual_schema.py (C3).

Tests all 10 alert-linked C1 matched pairs (WIN-OPTC-V3-C1-01A..10B):
  - C1-A (10 tasks): alert-linked attack  -> alert_gold=true_positive_executed, host_gold=true_positive_executed
  - C1-B (10 tasks): benign control       -> alert_gold=false_positive_benign,  host_gold=false_positive_benign

Outputs are saved strictly to bench_v3_dual_schema_c1/<model>/<task_id>.json
without modifying any frozen directory.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import get_data_dir, get_db_path, get_task_path, get_traj_dir  # noqa: E402
BASE = get_data_dir()

import run_v3_dual_schema as R_DS  # noqa: E402
import dynamic_scorer_v4 as DS4  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

RV3 = R_DS.RV3
OUT_ROOT = get_traj_dir("bench_v3_dual_schema_c1")
C1_ALL_TIDS = [f"WIN-OPTC-V3-C1-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]

_ORIG_SCORE_SUB = R_DS._ORIG_SCORE_SUB


def score_dual_submission_exact(
    private_task: Mapping[str, Any],
    submission: Mapping[str, Any] | None,
    session: Any,
) -> dict[str, Any]:
    if submission is None:
        base = _ORIG_SCORE_SUB(private_task, None, session)
        base["alert_verdict_correct"] = False
        base["host_verdict_correct"] = False
        return base
    proxy = dict(submission)
    proxy["verdict"] = submission.get("host_verdict")
    base = _ORIG_SCORE_SUB(private_task, proxy, session)
    tid = str(private_task.get("task_id") or "")
    host_gold = str(private_task.get("verdict") or "")
    # C1 is alert-linked (C1-A: Mal/Mal, C1-B: Ben/Ben) -> alert_gold == host_gold.
    if "-C1-" in tid:
        alert_gold = host_gold
    elif ("-C3-" in tid) or tid.endswith("A") or any(tid.endswith(f"C2-0{k}B") for k in (7, 8, 9)) or tid.endswith("C2-10B"):
        alert_gold = "false_positive_benign"
    else:
        alert_gold = host_gold
    base["alert_gold"] = alert_gold
    base["host_gold"] = host_gold
    base["alert_verdict"] = submission.get("alert_verdict")
    base["host_verdict"] = submission.get("host_verdict")
    base["alert_verdict_correct"] = (submission.get("alert_verdict") == alert_gold)
    base["host_verdict_correct"] = (submission.get("host_verdict") == host_gold)
    return base


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,gpt-6.1-sol,glm-5.4")
    ap.add_argument("--workers-gpt", type=int, default=5)
    ap.add_argument("--workers-glm", type=int, default=3)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    # Apply identical DualSchema in-memory patches + exact C1/C2/C3 alert_gold scorer
    RV3.build_v3_system_prompt = R_DS.build_dual_system_prompt
    RV3._valid_submission = R_DS.valid_dual_submission
    DS4.score_submission = score_dual_submission_exact

    pub_def = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}

    cfg = SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    sp = RV3.build_v3_system_prompt(cfg)
    assert "alert_verdict" in sp and "host_verdict" in sp
    assert "promptly without redundant queries" in sp

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    print(
        f"=== DUALSCHEMA MIXED-LABEL C1 CONTROL | models={models} | {len(C1_ALL_TIDS)} tasks "
        f"| Identical DualSchema prompt & settings | ceil=35 | max_out=8192 ===",
        flush=True,
    )

    if args.dry_run:
        for m in models:
            assert m in RV3.ALL_MODEL_SPECS, f"Missing model spec: {m}"
        assert pris["WIN-OPTC-V3-C1-01A"]["verdict"] == "true_positive_executed"
        assert pris["WIN-OPTC-V3-C1-01B"]["verdict"] == "false_positive_benign"
        print("  C1 polarity & DualSchema prompt dry-run PASS.")
        return 0

    prov = RV3.load_provider()

    def run_one(model_key: str, tid: str) -> tuple[str, str, str, int, int, int, int, str, str]:
        out_dir = OUT_ROOT / model_key
        out_dir.mkdir(parents=True, exist_ok=True)
        fp = out_dir / f"{tid}.json"
        if fp.is_file():
            rec = json.loads(fp.read_text(encoding="utf-8"))
            if rec.get("submission_status") == "submitted":
                sc = rec.get("score") or {}
                sub = rec.get("submission") or {}
                return (
                    model_key, tid, "CACHED",
                    int(bool(sc.get("alert_verdict_correct"))),
                    int(bool(sc.get("host_verdict_correct"))),
                    int(rec["metrics"]["total_tokens"]),
                    len(rec.get("call_log") or []),
                    str(sub.get("alert_verdict")),
                    str(sub.get("host_verdict")),
                )

        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[model_key]
        ptask = R_DS.build_dual_task(pub_def[tid])
        rec = None
        for _attempt in range(1, 4):
            try:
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
                    variant_tag="DUAL_SCHEMA_C1",
                    hard_turn_ceiling=35,
                    max_output_tokens=8192,
                    temperature=0.0,
                )
                rec["dual_schema_control"] = {
                    "condition": "DualSchema",
                    "split": "C1_alert_linked_10pairs",
                    "base_question": "Default (optc_bench_v3_pub.jsonl verbatim)",
                    "system_prompt": "Default + dual alert_verdict/host_verdict schema only",
                    "hard_turn_ceiling": 35,
                    "max_output_tokens_arg": 8192,
                }
                if rec.get("submission_status") == "submitted":
                    fp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                    break
            except Exception as e:
                print(f"  [RETRY {_attempt}] {model_key}/{tid}: {type(e).__name__}: {str(e)[:120]}", flush=True)
            time.sleep(3)

        assert rec is not None
        st = rec.get("submission_status", "err")
        sc = rec.get("score") or {}
        sub = rec.get("submission") or {}
        tok = int((rec.get("metrics") or {}).get("total_tokens") or 0)
        calls = len(rec.get("call_log") or [])
        return (
            model_key, tid, st,
            int(bool(sc.get("alert_verdict_correct"))),
            int(bool(sc.get("host_verdict_correct"))),
            tok, calls,
            str(sub.get("alert_verdict")),
            str(sub.get("host_verdict")),
        )

    # Run all 3 models concurrently with per-model pools for fast completion
    t_all = time.time()

    def run_model_batch(m: str) -> tuple[str, int, int, int]:
        workers = args.workers_glm if m.startswith("glm-") else args.workers_gpt
        t0 = time.time()
        done = errs = tot_tok = 0
        print(f"\n>>> Starting {m}: {len(C1_ALL_TIDS)} jobs (workers={workers})...", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_one, m, tid) for tid in C1_ALL_TIDS]
            for fut in as_completed(futs):
                mk, tid, st, aok, hok, tok, calls, av, hv = fut.result()
                done += 1
                tot_tok += tok
                if st not in ("submitted", "CACHED"):
                    errs += 1
                print(
                    f"  [{mk}] {done:2d}/{len(C1_ALL_TIDS)} | {tid[-6:]} | {st:9s} "
                    f"alert={aok}({av[:5]}) host={hok}({hv[:5]}) calls={calls:2d} tok={tok:>9,} | "
                    f"cum={tot_tok/1e6:.2f}M ({time.time()-t0:.0f}s)",
                    flush=True,
                )
        print(
            f"<<< Finished {m}: done={done}, errs={errs}, total_tokens={tot_tok:,} "
            f"({tot_tok/1e6:.2f}M) in {time.time()-t0:.1f}s",
            flush=True,
        )
        return (m, done, errs, tot_tok)

    with ThreadPoolExecutor(max_workers=len(models)) as outer:
        results = [f.result() for f in [outer.submit(run_model_batch, m) for m in models]]

    print(f"\n=== ALL C1 DUALSCHEMA DONE in {time.time()-t_all:.1f}s ===", flush=True)
    for r in results:
        print(" ", r, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
