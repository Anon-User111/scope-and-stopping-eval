#!/usr/bin/env python3
"""Experiment 1: SingleHostScope Single-Factor Ablation of DualSchema on optc_bench_v3 C3 pairs.

Isolates output format (single `verdict` vs. dual `alert_verdict`/`host_verdict`) while holding
EVERYTHING ELSE 100% IDENTICAL to `run_v3_dual_schema.py`:
  - Exact Default Chinese task `question` from optc_bench_v3_pub.jsonl
  - Exact Default system prompt & promptness clause ("submit promptly without redundant queries")
  - Exact host-scope definition from DualSchema ("disposition of the target host within the observed
    time window (reflecting whether any executed intrusion occurs on the target host, whether linked
    to or independent of the initial alert)")
  - Exact SandboxV3Config, ceiling=35, max_output_tokens=8192 (glm-* 16384), decoding, zero notices
  - Changes ONLY the structured output schema back to a single `verdict` field.

Outputs saved strictly under `bench_v3_single_host_scope/<model>/<task_id>.json`.
"""
from __future__ import annotations

import argparse
import copy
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
V3_DIR = get_data_dir()
V2_DIR = get_data_dir()
V4_DYN = get_data_dir()
PROTO_DIR = get_data_dir()
for p in (BASE, V3_DIR, V2_DIR, V4_DYN, PROTO_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import run_v3_full_eval as R_FULL  # noqa: E402
import dynamic_scorer_v4 as DS4  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

RV3 = R_FULL.RV3
OUT_ROOT = get_traj_dir("bench_v3_single_host_scope")
C3_ALL_TIDS = [f"WIN-OPTC-V3-C3-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]

_ORIG_BUILD_PROMPT = RV3.build_v3_system_prompt


def build_single_host_scope_system_prompt(cfg: SandboxV3Config) -> str:
    sp = _ORIG_BUILD_PROMPT(cfg)
    old_verdict_hdr = "3. VERDICT & ENTITY DEFINITIONS:\n"
    new_verdict_hdr = (
        "3. HOST-SCOPE VERDICT & ENTITY DEFINITIONS:\n"
        "You must submit a single structured `verdict` using the four-class label set below:\n"
        "- `verdict`: disposition of the target host within the observed time window "
        "(reflecting whether any executed intrusion occurs on the target host, whether linked to or independent of the initial alert).\n"
    )
    assert old_verdict_hdr in sp, "Expected section 3 header in Default system prompt"
    return sp.replace(old_verdict_hdr, new_verdict_hdr, 1)


def build_single_host_task(pub_def: Mapping[str, Any]) -> dict[str, Any]:
    task = copy.deepcopy(dict(pub_def))
    old_schema = dict(task.get("submission_schema") or {})
    verdict_enum = (old_schema.get("verdict") or {}).get("enum") or sorted(DS4.VALID_VERDICTS)
    new_schema: dict[str, Any] = {
        "verdict": {
            "enum": verdict_enum,
            "description": "disposition of the target host within the observed time window (any intrusion on the host, linked to or independent of the initial alert)",
        }
    }
    for k, v in old_schema.items():
        if k != "verdict":
            new_schema[k] = v
    task["submission_schema"] = new_schema
    return task


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,gpt-6.1-sol,glm-5.4")
    ap.add_argument("--workers-gpt", type=int, default=4)
    ap.add_argument("--workers-glm", type=int, default=2)
    args = ap.parse_args()

    RV3.build_v3_system_prompt = build_single_host_scope_system_prompt

    pubs = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pub.jsonl"))}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(get_task_path("optc_bench_v3_pri.jsonl"))}
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)

    sp = RV3.build_v3_system_prompt(cfg)
    assert "whether linked to or independent of the initial alert" in sp
    assert "promptly without redundant queries" in sp
    assert "alert_verdict" not in sp and "host_verdict" not in sp

    prov = RV3.load_provider()
    models = [m.strip() for m in args.models.split(",") if m.strip()]

    for m in models:
        out_dir = OUT_ROOT / m
        out_dir.mkdir(parents=True, exist_ok=True)
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        workers = args.workers_glm if m.startswith("glm-") else args.workers_gpt
        print(f"=== Running Exp1 [SingleHostScope] model={m} (20 C3 tasks, workers={workers}) ===", flush=True)
        t0 = time.time()

        def _job(tid: str):
            out_f = out_dir / f"{tid}.json"
            if out_f.is_file():
                rec = json.loads(out_f.read_text(encoding="utf-8"))
                if rec.get("submission_status") == "submitted":
                    v = (rec.get("submission") or {}).get("verdict")
                    return tid, "CACHED", int(bool(rec["score"]["verdict_correct"])), v, rec["metrics"]["total_tokens"], rec["metrics"]["calls"]
            pt = build_single_host_task(pubs[tid])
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
                    variant_tag="SINGLE_HOST_SCOPE",
                    hard_turn_ceiling=35,
                    max_output_tokens=8192,
                    temperature=0.0,
                )
                rec["prompt_variant"] = "SINGLE_HOST_SCOPE"
                rec["single_host_scope_control"] = {
                    "system_prompt": "Default + single host-scoped verdict definition (exact DualSchema scope wording, single field)",
                    "hard_turn_ceiling": 35,
                    "max_output_tokens_arg": 8192,
                    "notices": "none",
                }
                if rec.get("submission_status") == "submitted":
                    out_f.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
                    break
                time.sleep(3)
            assert rec is not None
            ok = int(bool((rec.get("score") or {}).get("verdict_correct")))
            v = (rec.get("submission") or {}).get("verdict")
            tok = int((rec.get("metrics") or {}).get("total_tokens") or 0)
            calls = int(len(rec.get("call_log") or []))
            return tid, rec.get("submission_status", "?"), ok, v, tok, calls

        res = {}
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(_job, tid): tid for tid in C3_ALL_TIDS}
            for f in as_completed(futs):
                tid, st, ok, v, tok, calls = f.result()
                res[tid] = (ok, v, tok, calls)
                print(f"  [SHS][{m}] {tid}: {st} ok={ok} v={v} calls={calls:2d} tok={tok:,}", flush=True)

        a_ok = sum(res[t][0] for t in C3_ALL_TIDS if t.endswith("A"))
        b_ok = sum(res[t][0] for t in C3_ALL_TIDS if t.endswith("B"))
        a_tok = sum(res[t][2] for t in C3_ALL_TIDS if t.endswith("A")) / 10
        b_tok = sum(res[t][2] for t in C3_ALL_TIDS if t.endswith("B")) / 10
        a_b = sum(1 for t in C3_ALL_TIDS if t.endswith("A") and res[t][1] == "false_positive_benign")
        a_i = sum(1 for t in C3_ALL_TIDS if t.endswith("A") and res[t][1] == "insufficient_evidence")
        a_fp = sum(1 for t in C3_ALL_TIDS if t.endswith("A") and res[t][1] in ("true_positive_executed", "true_positive_blocked_or_probe"))
        print(f">>> SUMMARY [SHS][{m}]: C3-B Rec={b_ok}/10 ({b_tok/1e3:.1f}K) | C3-A (B/I/FP)={a_b}/{a_i}/{a_fp} ({a_tok/1e3:.1f}K) | elapsed={time.time()-t0:.1f}s\n", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
