#!/usr/bin/env python3
"""Dual-Field Output-Schema Control Experiment (DualSchema) on optc_bench_v3 C3 pairs.

Minimal contract isolation vs. Default (bench_v3_runs):
  - Holds 100% IDENTICAL to Default:
      * Exact Default task `question` from optc_bench_v3_pub.jsonl (NO SCN host-search prompt)
      * Exact Default system prompt (including "submit promptly without redundant queries")
      * SandboxV3Config (open_params=True, require_log_stream=False, max_calls=None, max_return_tokens=100_000)
      * hard_turn_ceiling=35, max_output_tokens=8192 (glm-* branch 16384), temperature=0.0 (chat) / vendor default (/responses)
      * Zero runtime call/turn notices
  - Changes ONLY the structured output schema:
      * Replaces single `verdict` with two explicit fields:
          - `alert_verdict`: disposition of the initial triggering alert/process itself
          - `host_verdict`:  disposition of the target host within the observed time window
                             (any intrusion on the host, linked to or independent of the initial alert)

Outputs are saved strictly to bench_v3_dual_schema/<model>/<task_id>.json
without touching any frozen archive or HO-5 2x2 directory.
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
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import run_v3_full_eval as R_FULL  # noqa: E402 (registers glm-5.4, gpt-6.1-sol, etc.)
import dynamic_scorer_v4 as DS4  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

RV3 = R_FULL.RV3
OUT_ROOT = get_traj_dir("bench_v3_dual_schema")

C3_ALL_TIDS = [f"WIN-OPTC-V3-C3-{i:02d}{s}" for i in range(1, 11) for s in ("A", "B")]

# Save originals before in-memory patching
_ORIG_BUILD_PROMPT = RV3.build_v3_system_prompt
_ORIG_VALID_SUB = RV3._valid_submission
_ORIG_SCORE_SUB = DS4.score_submission


def build_dual_system_prompt(cfg: SandboxV3Config) -> str:
    sp = _ORIG_BUILD_PROMPT(cfg)
    old_verdict_hdr = "3. VERDICT & ENTITY DEFINITIONS:\n"
    new_verdict_hdr = (
        "3. DUAL-FIELD VERDICT & ENTITY DEFINITIONS:\n"
        "You must submit TWO separate structured verdicts using the four-class label set below:\n"
        "- `alert_verdict`: disposition of the initial triggering alert/process itself;\n"
        "- `host_verdict`: disposition of the target host within the observed time window "
        "(reflecting whether any executed intrusion occurs on the target host, whether linked to or independent of the initial alert).\n"
    )
    assert old_verdict_hdr in sp, "Expected section 3 header in Default system prompt"
    sp = sp.replace(old_verdict_hdr, new_verdict_hdr, 1)

    old_submit_tpl = (
        '{"analysis":"...","action":"submit","submission":{"verdict":"...","attack_category":"...",'
        '"key_entities":{"source_ip":null,"target_host":"...","key_subject":"..."},'
        '"cited_handles":["h_...1","h_...2"],"summary":"..."}}'
    )
    new_submit_tpl = (
        '{"analysis":"...","action":"submit","submission":{"alert_verdict":"...","host_verdict":"...",'
        '"attack_category":"...","key_entities":{"source_ip":null,"target_host":"...","key_subject":"..."},'
        '"cited_handles":["h_...1","h_...2"],"summary":"..."}}'
    )
    assert old_submit_tpl in sp, "Expected submit template in Default system prompt"
    sp = sp.replace(old_submit_tpl, new_submit_tpl, 1)
    return sp


def valid_dual_submission(submission: Any) -> tuple[bool, str]:
    if not isinstance(submission, Mapping):
        return False, "submission must be a JSON object"
    av = submission.get("alert_verdict")
    hv = submission.get("host_verdict")
    if not isinstance(av, str) or av not in DS4.VALID_VERDICTS:
        return False, f"invalid alert_verdict: {av!r} (valid: {sorted(DS4.VALID_VERDICTS)})"
    if not isinstance(hv, str) or hv not in DS4.VALID_VERDICTS:
        return False, f"invalid host_verdict: {hv!r} (valid: {sorted(DS4.VALID_VERDICTS)})"
    # Validate remaining fields using original validator with verdict=host_verdict
    proxy = dict(submission)
    proxy["verdict"] = hv
    return _ORIG_VALID_SUB(proxy)


def score_dual_submission(private_task: Mapping[str, Any], submission: Mapping[str, Any] | None, session: Any) -> dict[str, Any]:
    if submission is None:
        base = _ORIG_SCORE_SUB(private_task, None, session)
        base["alert_verdict_correct"] = False
        base["host_verdict_correct"] = False
        return base
    proxy = dict(submission)
    proxy["verdict"] = submission.get("host_verdict")
    base = _ORIG_SCORE_SUB(private_task, proxy, session)
    # On C3-A and C3-B, initial triggering alert is ALWAYS benign decoy (false_positive_benign)
    # On C1/C2 alert-linked tasks, alert_gold == host_gold; on C2-07..10B / C3-01..10B, alert_gold == false_positive_benign
    tid = str(private_task.get("task_id") or "")
    if tid.endswith("A") or ("-C3-" in tid) or any(tid.endswith(f"C2-0{k}B") for k in (7, 8, 9)) or tid.endswith("C2-10B"):
        alert_gold = "false_positive_benign"
    else:
        alert_gold = str(private_task.get("verdict") or "")
    host_gold = str(private_task.get("verdict") or "")
    base["alert_gold"] = alert_gold
    base["host_gold"] = host_gold
    base["alert_verdict"] = submission.get("alert_verdict")
    base["host_verdict"] = submission.get("host_verdict")
    base["alert_verdict_correct"] = (submission.get("alert_verdict") == alert_gold)
    base["host_verdict_correct"] = (submission.get("host_verdict") == host_gold)
    return base


def build_dual_task(pub_def: Mapping[str, Any]) -> dict[str, Any]:
    task = copy.deepcopy(dict(pub_def))
    old_schema = dict(task.get("submission_schema") or {})
    verdict_enum = (old_schema.get("verdict") or {}).get("enum") or sorted(DS4.VALID_VERDICTS)
    new_schema: dict[str, Any] = {
        "alert_verdict": {
            "enum": verdict_enum,
            "description": "disposition of the initial triggering alert/process itself",
        },
        "host_verdict": {
            "enum": verdict_enum,
            "description": "disposition of the target host within the observed time window (any intrusion on the host, linked to or independent of the initial alert)",
        },
    }
    for k, v in old_schema.items():
        if k != "verdict":
            new_schema[k] = v
    task["submission_schema"] = new_schema
    return task


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,glm-5.4")
    ap.add_argument("--split", choices=["smoke", "c3_all"], default="c3_all")
    ap.add_argument("--workers-gpt", type=int, default=4)
    ap.add_argument("--workers-glm", type=int, default=2)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    # Apply in-memory patches only
    RV3.build_v3_system_prompt = build_dual_system_prompt
    RV3._valid_submission = valid_dual_submission
    DS4.score_submission = score_dual_submission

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
    assert "alert_verdict" in sp and "host_verdict" in sp, "Dual-schema prompt patch failed!"
    assert "promptly without redundant queries" in sp, "Default system prompt clause must stay intact!"

    tids = ["WIN-OPTC-V3-C3-04B"] if args.split == "smoke" else C3_ALL_TIDS
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    print(
        f"=== DUAL-FIELD OUTPUT SCHEMA CONTROL | models={models} | split={args.split} ({len(tids)} tasks) "
        f"| Default question & system prompt | ceil=35 | max_out=8192 ===",
        flush=True,
    )

    if args.dry_run:
        for m in models:
            assert m in RV3.ALL_MODEL_SPECS, f"Missing model spec: {m}"
            print(f"  Spec {m}: {RV3.ALL_MODEL_SPECS[m]}")
        sample = build_dual_task(pub_def[tids[0]])
        print(f"  Sample schema keys: {list(sample['submission_schema'].keys())}")
        print("  Dry-run PASS.")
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
        ptask = build_dual_task(pub_def[tid])
        rec = None
        for _attempt in range(1, 3):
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
                variant_tag="DUAL_SCHEMA",
                hard_turn_ceiling=35,
                max_output_tokens=8192,
                temperature=0.0,
            )
            rec["dual_schema_control"] = {
                "condition": "DualSchema",
                "base_question": "Default (optc_bench_v3_pub.jsonl verbatim)",
                "system_prompt": "Default + dual alert_verdict/host_verdict schema only",
                "hard_turn_ceiling": 35,
                "max_output_tokens_arg": 8192,
            }
            if rec.get("submission_status") == "submitted":
                fp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                break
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

    for m in models:
        workers = args.workers_glm if m.startswith("glm-") else args.workers_gpt
        t0 = time.time()
        done = errs = tot_tok = 0
        print(f"\n>>> Starting {m}: {len(tids)} jobs (workers={workers})...", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(run_one, m, tid) for tid in tids]
            for fut in as_completed(futs):
                mk, tid, st, aok, hok, tok, calls, av, hv = fut.result()
                done += 1
                tot_tok += tok
                if st not in ("submitted", "CACHED"):
                    errs += 1
                print(
                    f"  [{mk}] {done:2d}/{len(tids)} | {tid[-6:]} | {st:9s} "
                    f"alert={aok}({av[:5]}) host={hok}({hv[:5]}) calls={calls:2d} tok={tok:>9,} | "
                    f"cum={tot_tok/1e6:.2f}M ({time.time()-t0:.0f}s)",
                    flush=True,
                )
        print(f"<<< Finished {m}: done={done}, errs={errs}, total_tokens={tot_tok:,} ({tot_tok/1e6:.2f}M) in {time.time()-t0:.1f}s", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
