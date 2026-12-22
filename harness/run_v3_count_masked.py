#!/usr/bin/env python3
"""Count-Masked Tool Interface Control on optc_bench_v3 C3 (20 tasks x 2 models = 40 runs).

Holds 100% IDENTICAL to Default (`bench_v3_runs`):
  - Exact Default English system prompt and Default Chinese task question
  - Exact SandboxV3Config (open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)
  - hard_turn_ceiling=35, max_output_tokens=8192, temperature=0.0 (chat) / vendor default (/responses)
  - Zero runtime notices
Changes ONLY `list_log_streams` output to strip per-stream `count` fields (`{"log_stream": ps}` only),
preventing any Turn-1 row-volume / log-count shortcut while preserving identical stream discovery.

Outputs saved strictly under `bench_v3_count_masked/<model>/<task_id>.json`.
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
from sandbox_v3 import SandboxV3Config, SandboxV3Session  # noqa: E402

# Monkey-patch ONLY list_log_streams in-process to strip per-stream row `count`
_ORIG_LIST_LOG_STREAMS = SandboxV3Session.list_log_streams


def _masked_list_log_streams(self, *args, **kwargs):
    res = _ORIG_LIST_LOG_STREAMS(self, *args, **kwargs)
    if isinstance(res, dict) and isinstance(res.get("streams"), list):
        res["streams"] = [{"log_stream": s["log_stream"]} for s in res["streams"]]
    return res


SandboxV3Session.list_log_streams = _masked_list_log_streams  # type: ignore[assignment]

RV3 = R_FULL.RV3
OUT_ROOT = get_traj_dir("bench_v3_count_masked")
C3_20_TIDS = [f"WIN-OPTC-V3-C3-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,deepseek-v4.1-flash")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    pubs = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)
    prov = RV3.load_provider()

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    for m in models:
        out_dir = OUT_ROOT / m
        out_dir.mkdir(parents=True, exist_ok=True)
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        print(f"=== Running Count-Masked Default model={m} (20 C3 tasks, workers={args.workers}) ===", flush=True)
        t0 = time.time()

        def _job(tid: str):
            out_f = out_dir / f"{tid}.json"
            if out_f.is_file():
                rec = json.loads(out_f.read_text(encoding="utf-8"))
                if rec.get("submission_status") == "submitted":
                    return tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), rec["metrics"]["total_tokens"], rec["metrics"]["calls"]
            pt = copy.deepcopy(pubs[tid])
            rec = None
            for _att in range(1, 3):
                rec = RV3.run_task_v3(
                    public_task=pt,
                    private_task=pris[tid],
                    db_path=get_db_path(),
                    base_url=prov["base_url"],
                    token=prov["token"],
                    model_key=m,
                    wire_model=wm,
                    wire_api=wire_api,
                    reasoning_effort=effort,
                    cfg=cfg,
                    variant_tag="DEFAULT_COUNT_MASKED",
                    hard_turn_ceiling=35,
                    max_output_tokens=8192,
                    temperature=0.0,
                )
                rec["prompt_variant"] = "DEFAULT_COUNT_MASKED"
                rec["count_masked_list_log_streams"] = True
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
                print(f"  [CM][{m}] {tid}: {st} ok={ok} calls={calls:2d} tok={tok:,}", flush=True)

        a_ok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}A"][0] for i in range(1, 11))
        b_ok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}B"][0] for i in range(1, 11))
        a_tok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}A"][1] for i in range(1, 11)) / 10.0
        b_tok = sum(res[f"WIN-OPTC-V3-C3-{i:02d}B"][1] for i in range(1, 11)) / 10.0
        print(
            f">>> SUMMARY [CM][{m}]: C3-A={a_ok}/10 ({a_tok/1e3:.1f}K) | "
            f"C3-B={b_ok}/10 ({b_tok/1e3:.1f}K) | elapsed={time.time()-t0:.1f}s\n",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
