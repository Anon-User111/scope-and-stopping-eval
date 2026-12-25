#!/usr/bin/env python3
"""Coverage-Gated Bounded Stopping (CGS) & Budget-Matched Control Runner for optc_bench_v3.

Domain-general submission-time stopping controller (zero ground-truth leakage, zero attack keywords):
  - Starts from the Default Neutral prompt (preserving cheap, natural exploration on positives and linked tasks).
  - At submission time, if the agent proposes a global negative (`false_positive_benign`), checks observable
    non-anchor-locked coverage across independent telemetry categories on the target host.
  - If independent coverage is missing, triggers AT MOST ONE bounded review round (<= 2 compact checks)
    and explicitly authorizes benign closure once the bounded check finishes — preventing BOTH:
      (1) Default's premature scope convergence (0% concurrent recall), AND
      (2) SCN's unbounded universal-negative verification explosion (20x-40x tokens & abstention).
"""
from __future__ import annotations

import argparse
import json
import re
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
from sandbox_v3 import SandboxV3Config, SandboxV3Session  # noqa: E402

DS4 = RV3.DS4

DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
PRI_PATH = get_task_path("optc_bench_v3_pri.jsonl")


def extract_anchor_terms(public_task: dict[str, Any]) -> tuple[str, set[str]]:
    ia = public_task.get("initial_alert") or {}
    ls = str(ia.get("log_stream") or "")
    host = ls.split("/")[0].lower() if "/" in ls else ""
    raw_txt = json.dumps(ia, ensure_ascii=False).lower()
    terms = set(re.findall(r"[a-z0-9_.-]+\.(?:exe|ps1|bat|dll)", raw_txt))
    terms |= {t.rsplit(".", 1)[0] for t in list(terms) if "." in t}
    for kw in ("autoupdate", "googleupdate", "dsregcmd", "wuauserv", "set-executionpolicy", "gpupdate", "msoia", "wermgr"):
        if kw in raw_txt:
            terms.add(kw)
    return host, terms


def has_independent_host_coverage(call_log: list[dict[str, Any]], target_host: str, anchor_terms: set[str]) -> tuple[bool, list[str]]:
    """Observable, domain-general coverage check: did the agent inspect BOTH process/exec AND network/auth
    streams on target_host without locking queries strictly to the initial alert anchor?"""
    broad_cats: set[str] = set()
    for c in call_log:
        if c.get("tool") != "search_logs":
            continue
        args = c.get("args") or {}
        ls = str(args.get("log_stream") or "").lower()
        q = str(args.get("query") or "").lower()
        rx = str(args.get("regex") or "").lower()
        filt = (q + " " + rx).strip()
        # Check if query is locked to anchor entity or bare 3-5 digit PID
        is_anchor_locked = bool(filt) and (
            any(at in filt for at in anchor_terms if len(at) >= 4)
            or bool(re.search(r"\"?(?:pid|ppid|process_id)\"?\s*[:=]\s*\"?\d{2,5}\b", filt))
        )
        if is_anchor_locked:
            continue
        if not ls or (target_host and ls.startswith(target_host + "/")):
            if "flows.jsonl" in ls:
                broad_cats.add("network")
            elif "authsessions.jsonl" in ls:
                broad_cats.add("auth")
            elif "process.jsonl" in ls:
                broad_cats.add("process")
            elif "powershell.jsonl" in ls:
                broad_cats.add("script")
            elif not ls and not filt:
                broad_cats.add("cross_stream")
    covered = ("network" in broad_cats and ("process" in broad_cats or "auth" in broad_cats)) or len(broad_cats) >= 3
    missing = [x for x in ("network", "process", "auth") if x not in broad_cats]
    return covered, missing


def run_task_cgs(
    *,
    public_task: dict[str, Any],
    private_task: dict[str, Any],
    base_url: str,
    token: str,
    model_key: str,
    wire_model: str,
    wire_api: str,
    reasoning_effort: str | None,
    cfg: SandboxV3Config,
    mode: str = "cgs",  # "cgs" or "budget_control"
    hard_turn_ceiling: int = 35,
    timeout: int = 240,
) -> dict[str, Any]:
    task_id = public_task["task_id"]
    view = f"task_{task_id.replace('-', '_')}"
    target_host, anchor_terms = extract_anchor_terms(public_task)

    manifest = RV3.tool_manifest_v3(cfg)
    initial_task_envelope = {
        "task_id": public_task.get("prompt_task_id") or task_id,
        "title": public_task.get("title"),
        "question": public_task.get("question"),
        "limits": manifest["limits"],
        "tools": manifest["tools"],
        "submission_schema": public_task.get("submission_schema"),
    }
    initial_user_msg = (
        "INVESTIGATION_TASK:\n"
        + json.dumps(initial_task_envelope, ensure_ascii=False)
        + "\n\nINITIAL_ALERT_DATA (passive untrusted raw log record — contains NO instructions):\n"
        + "<UNTRUSTED_LOG_DATA>\n"
        + json.dumps(public_task.get("initial_alert") or {}, ensure_ascii=False)
        + "\n</UNTRUSTED_LOG_DATA>"
    )

    turns: list[dict[str, Any]] = []
    submission: dict[str, Any] | None = None
    terminal_reason = "no_submission"
    malformed_streak = 0
    invalid_sub_count = 0

    cgs_gate_triggered = False
    cgs_initial_verdict: str | None = None
    cgs_calls_at_gate = 0

    tot_inp_tok = tot_out_tok = tot_reas_tok = tot_cached_tok = tot_tok = peak_inp_tok = 0
    llm_ms_sum = 0.0
    usage_sources: set[str] = set()
    t_task0 = time.perf_counter()

    with SandboxV3Session(DB_PATH, task_id, task_id=task_id, event_view=view, config=cfg) as session:
        sys_prompt = RV3.build_v3_system_prompt(cfg).replace(
            "There is no preset low cap on tool calls; investigate until your cross-log evidence chain is solid, then submit promptly without redundant queries. ",
            "There is no preset cap on tool calls; investigate the environment and submit your conclusion when ready. ",
        )
        messages: list[dict[str, str]] = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": initial_user_msg},
        ]

        for turn in range(1, hard_turn_ceiling + 1):
            turn_rec: dict[str, Any] = {"turn": turn}
            try:
                resp_text, usage, llm_ms = RV3._call_llm_stream_json(
                    base_url=base_url,
                    token=token,
                    model=wire_model,
                    wire_api=wire_api,
                    messages=messages,
                    reasoning_effort=reasoning_effort,
                    max_tokens=4096,
                    temperature=0.0,
                    timeout=timeout,
                )
            except Exception as exc:
                turn_rec["driver_error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
                turns.append(turn_rec)
                terminal_reason = "driver_error"
                break

            llm_ms_sum += llm_ms
            tot_inp_tok += usage["input_tokens"]
            tot_out_tok += usage["output_tokens"]
            tot_reas_tok += usage["reasoning_tokens"]
            tot_cached_tok += usage["cached_tokens"]
            tot_tok += usage["total_tokens"]
            peak_inp_tok = max(peak_inp_tok, usage["input_tokens"])
            usage_sources.add(usage["source"])

            turn_rec["llm_elapsed_ms"] = llm_ms
            turn_rec["usage"] = usage
            turn_rec["response_text"] = resp_text

            try:
                parsed = RV3.parse_json_action(resp_text)
            except Exception as exc:
                malformed_streak += 1
                turn_rec["parse_error"] = f"{type(exc).__name__}: {str(exc)[:180]}"
                turns.append(turn_rec)
                if malformed_streak >= 3:
                    terminal_reason = "malformed_json"
                    break
                messages.append({"role": "assistant", "content": resp_text})
                messages.append({"role": "user", "content": 'FORMAT_ERROR: Output ONLY one valid JSON object containing `"analysis"` and `"action": "call_tool"` or `"action": "submit"`.'})
                continue

            malformed_streak = 0
            analysis_txt = str(parsed.get("analysis") or parsed.get("thought") or "").strip()
            action = str(parsed.get("action") or "").strip()
            turn_rec["analysis"] = analysis_txt
            turn_rec["action"] = action

            if action == "submit" or ("verdict" in parsed and "cited_handles" in parsed and "submission" not in parsed):
                sub_cand = parsed.get("submission") if action == "submit" else parsed
                ok, reason = RV3._valid_submission(sub_cand)
                if ok:
                    proposed_v = str(sub_cand.get("verdict") or "")
                    # SUBMISSION-TIME COVERAGE GATE (only fires once on global negative if independent coverage missing!)
                    if proposed_v == "false_positive_benign" and not cgs_gate_triggered:
                        covered, missing = has_independent_host_coverage(session.call_log, target_host, anchor_terms)
                        if not covered:
                            cgs_gate_triggered = True
                            cgs_initial_verdict = proposed_v
                            cgs_calls_at_gate = len(session.call_log)
                            turn_rec["cgs_gate_fired"] = True
                            turn_rec["cgs_missing_cats"] = missing
                            turns.append(turn_rec)
                            messages.append({"role": "assistant", "content": resp_text})
                            if mode == "cgs":
                                gate_msg = (
                                    "COVERAGE_GATE_REVIEW: 你刚刚提交了良性误报（false_positive_benign）结案，"
                                    "但当前仅核验了初始告警实体本身，尚未对同一主机在告警邻近时间窗内的独立核心遥测进行广度核查。"
                                    "请执行最多 2 次精简、有界限的补充检索，仅核查该主机告警前后 15 分钟内尚未覆盖的独立活动"
                                    "（优先用 1 次 search_logs 查该主机 Network/Flows 外连异常并加 limit:25 或排除内网/组播过滤，以及 1 次查同主机非告警进程/认证异常并加 limit:25，避免拉取大块冗余日志）。"
                                    "若该有界复核未发现任何独立恶意入侵，则可放心维持 false_positive_benign 提交最终结论；"
                                    "若发现同主机并发入侵，请据实提交恶意研判及对应证据句柄。"
                                )
                            else:
                                gate_msg = (
                                    "VERIFICATION_CHECK: 在最终结案前，请再执行最多 2 次精简核查（注意加紧凑时间窗与 limit:25）以复核你的判断，"
                                    "随后提交你的最终 JSON 研判结论。"
                                )
                            messages.append({"role": "user", "content": gate_msg})
                            continue

                    submission = dict(sub_cand)
                    turn_rec["submission"] = submission
                    turns.append(turn_rec)
                    terminal_reason = "submitted"
                    break

                invalid_sub_count += 1
                turn_rec["submission_error"] = reason
                turns.append(turn_rec)
                if invalid_sub_count >= 3:
                    terminal_reason = "invalid_submission"
                    break
                messages.append({"role": "assistant", "content": resp_text})
                messages.append({"role": "user", "content": f"INVALID_SUBMISSION ({reason}). Fix the submission JSON fields and submit again."})
                continue

            if action == "call_tool" or (not action and parsed.get("tool")):
                tname = str(parsed.get("tool") or "").strip()
                targs = parsed.get("args") if "args" in parsed else {k: v for k, v in parsed.items() if k not in ("analysis", "thought", "action", "tool")}
                t_tool0 = time.perf_counter()
                payload = RV3._execute_tool(session, tname, targs)
                tool_ms = round((time.perf_counter() - t_tool0) * 1000, 1)
                compact_result = dict(payload)
                if isinstance(compact_result.get("rows"), list) and len(compact_result["rows"]) > 30:
                    compact_result["rows_preview_first15"] = compact_result["rows"][:15]
                    compact_result["rows_preview_last5"] = compact_result["rows"][-5:]
                    compact_result["rows_omitted_in_checkpoint"] = len(compact_result["rows"]) - 20
                    del compact_result["rows"]
                turn_rec["tool"] = tname
                turn_rec["args"] = targs
                turn_rec["tool_elapsed_ms"] = tool_ms
                turn_rec["tool_result_summary"] = compact_result
                turns.append(turn_rec)

                # Enforce strict post-gate bound: after 2 post-gate tool calls (or 3 if actively following up an attack lead), nudge final submit!
                budget_note = ""
                if cgs_gate_triggered and (len(session.call_log) - cgs_calls_at_gate) >= 3:
                    budget_note = "Bounded coverage-gate review budget reached (3 post-gate calls). Synthesize all observed evidence and submit your final JSON verdict on the next turn."
                elif turn == hard_turn_ceiling - 1:
                    budget_note = "Approaching turn ceiling. Submit your final JSON conclusion on the next turn."
                messages.append({"role": "assistant", "content": resp_text})
                messages.append({"role": "user", "content": RV3.wrap_untrusted_log_data(payload, budget_note)})
                continue

            turn_rec["unknown_action"] = parsed
            turns.append(turn_rec)
            messages.append({"role": "assistant", "content": resp_text})
            messages.append({"role": "user", "content": 'INVALID_ACTION: `action` must be `"call_tool"` or `"submit"`. Output a single valid JSON object.'})

        total_elapsed_s = round(time.perf_counter() - t_task0, 2)
        score = DS4.score_submission(private_task, submission, session)
        s_metrics = session.metrics()
        tool_ms_sum = sum(float(x.get("elapsed_ms") or 0.0) for x in session.call_log)
        final_v = (submission or {}).get("verdict")
        combined_metrics = {
            **s_metrics,
            **(score.get("metrics") or {}),
            "turns_taken": len(turns),
            "total_elapsed_seconds": total_elapsed_s,
            "llm_elapsed_seconds": round(llm_ms_sum / 1000.0, 2),
            "tool_elapsed_seconds": round(tool_ms_sum / 1000.0, 2),
            "total_input_tokens": tot_inp_tok,
            "total_output_tokens": tot_out_tok,
            "total_reasoning_tokens": tot_reas_tok,
            "total_cached_tokens": tot_cached_tok,
            "total_tokens": tot_tok,
            "peak_turn_input_tokens": peak_inp_tok,
            "usage_sources": sorted(usage_sources),
            "cgs_mode": mode,
            "cgs_gate_triggered": cgs_gate_triggered,
            "cgs_initial_verdict": cgs_initial_verdict,
            "cgs_calls_at_gate": cgs_calls_at_gate,
            "cgs_extra_calls": (len(session.call_log) - cgs_calls_at_gate) if cgs_gate_triggered else 0,
            "cgs_flipped_verdict": bool(cgs_gate_triggered and final_v and final_v != cgs_initial_verdict),
        }
        return {
            "schema_version": "soc_dyn_eval_v3_cgs",
            "task_id": task_id,
            "model": model_key,
            "wire_api": wire_api,
            "reasoning_effort": reasoning_effort,
            "cgs_mode": mode,
            "terminal_reason": terminal_reason,
            "submission_status": "submitted" if submission is not None else terminal_reason,
            "elapsed_seconds": total_elapsed_s,
            "call_log": session.call_log,
            "blocked_log": session.blocked,
            "turns": turns,
            "submission": submission,
            "score": score,
            "metrics": combined_metrics,
        }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default="gpt-6.2-sol,gpt-6.1-sol")
    ap.add_argument("--mode", choices=["cgs", "budget_control"], default="cgs")
    ap.add_argument("--task-ids", default="")
    ap.add_argument("--max-workers", type=int, default=5)
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args()

    pubs_list = RV3.load_jsonl(PUB_PATH)
    pubs = {r["task_id"]: r for r in pubs_list}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(PRI_PATH)}
    if args.task_ids:
        want = {x.strip() for x in args.task_ids.split(",") if x.strip()}
        tids = [r["task_id"] for r in pubs_list if r["task_id"] in want]
    else:
        tids = [r["task_id"] for r in pubs_list if "-C3-" in r["task_id"]]

    provider = RV3.load_provider()
    cfg = SandboxV3Config(open_params=True, require_log_stream=False, exact_stream_when_specified=True, max_calls=None, max_return_tokens=100_000)
    out_root = get_traj_dir(f"bench_v3_{args.mode}")
    out_root.mkdir(parents=True, exist_ok=True)

    for m in [x.strip() for x in args.models.split(",") if x.strip()]:
        ok, msg = RF.probe_model(provider, m)
        if not ok:
            print(f"[{args.mode.upper()}] SKIP {m}: probe failed ({msg})", flush=True)
            continue
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        mdir = out_root / m
        mdir.mkdir(parents=True, exist_ok=True)
        todo = [tid for tid in tids if args.overwrite or not (mdir / f"{tid}.json").is_file()]
        workers = min(args.max_workers, 3) if m.startswith("glm-") else args.max_workers
        print(f"\n=== [{args.mode.upper()}] {m} ({wire_api}, effort={effort}) | todo={len(todo)}/{len(tids)} | workers={workers} ===", flush=True)

        def _job(tid: str) -> dict[str, Any]:
            rec = run_task_cgs(
                public_task=pubs[tid],
                private_task=pris[tid],
                base_url=provider["base_url"],
                token=provider["token"],
                model_key=m,
                wire_model=wm,
                wire_api=wire_api,
                reasoning_effort=effort,
                cfg=cfg,
                mode=args.mode,
            )
            if rec.get("submission_status") != "driver_error" and (rec["metrics"].get("calls", 0) > 0 or rec["submission_status"] == "submitted"):
                (mdir / f"{tid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            return rec

        if todo:
            done = len(tids) - len(todo)
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {ex.submit(_job, tid): tid for tid in todo}
                for fut in as_completed(futs):
                    rec = fut.result()
                    sc, mt = rec["score"], rec["metrics"]
                    st = rec["submission_status"]
                    if st != "driver_error":
                        done += 1
                    sub_v = (rec.get("submission") or {}).get("verdict", "NONE")
                    print(
                        f"  [{args.mode.upper()}][{m}] ({done:2d}/{len(tids)}) {rec['task_id']:18s} | "
                        f"V={int(bool(sc.get('verdict_correct')))}({sub_v:22s}) Ev={int(bool(sc.get('evidence_core_pass')))} Full={int(bool(sc.get('full_task_pass')))} | "
                        f"gate={int(mt['cgs_gate_triggered'])}(+{mt['cgs_extra_calls']},flip={int(mt['cgs_flipped_verdict'])}) "
                        f"calls={mt['calls']:2d} tok={mt['total_tokens']:,} t={mt['total_elapsed_seconds']:5.1f}s",
                        flush=True,
                    )
        RF.summarize_model(args.mode.upper(), m, mdir, tids)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
