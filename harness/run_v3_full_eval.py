#!/usr/bin/env python3
"""Checkpoint-resumable multi-model runner for Full 30-Pair (60-Task) 10-Host SIEM optc_bench_v3.

Supports:
  - Default 60-task suite (`--suite default`) -> `bench_v3_runs/<model>/`
  - Case 3 SOP ablation 20-task suite (`--suite c3_sop`) -> `bench_v3_c3_sop/<model>/`
  - Case 2+3 SOP ablation 40-task suite (`--suite c23_sop`) -> `bench_v3_c23_sop/<model>/`
  - Optional subset filter (`--case C1|C2|C3`)
  - ZERO tool restrictions: max_calls=None, max_return_tokens=100_000, free cross-stream search.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import run_v3_eval as RV3  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

# Extend model registry with cross-family chat models supported on newer relays
RV3.ALL_MODEL_SPECS.update({
    "gpt-6.3-astra": ("gpt-6.3-astra", "chat", None),
    "gpt-6.1-sol": ("gpt-6.1-sol", "responses", "medium"),
    "gpt-5.6-sol": ("gpt-5.6-sol", "responses", "medium"),
    "glm-5.4": ("glm-5.4", "chat", "low"),
    "qwen4-max": ("qwen4-max", "chat", None),
    "qwen3.8-max": ("qwen3.8-max", "chat", None),
    "kimi-k2.5": ("kimi-k2.5", "chat", None),
    "kimi-k3": ("kimi-k3", "chat", None),
    "deepseek-v4-pro": ("deepseek-v4-pro", "chat", None),
    "claude-opus-5-5": ("claude-opus-5-5", "chat", None),
    "claude-fable-5-2": ("claude-fable-5-2", "chat", None),
    "gemini-4-carbon": ("gemini-4-carbon", "chat", None),
    "gemini-4-neon": ("gemini-4-neon", "chat", None),
})

DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
SOP_PATH = get_task_path("optc_bench_v3_pub_sop.jsonl")
PRI_PATH = get_task_path("optc_bench_v3_pri.jsonl")


def probe_model(provider: dict[str, str], model_key: str) -> tuple[bool, str]:
    wm, wire_api, _ = RV3.ALL_MODEL_SPECS[model_key]
    base = provider["base_url"].rstrip("/")
    headers = {
        "Authorization": f"Bearer {provider['token']}",
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "User-Agent": "Mozilla/5.0",
    }
    if wire_api == "responses":
        url = base + ("/responses" if base.endswith("/v1") else "/v1/responses")
        body = {"model": wm, "instructions": "Reply OK.", "input": [{"role": "user", "content": "ping"}], "max_output_tokens": 32, "store": False, "stream": True}
    else:
        url = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
        body = {"model": wm, "messages": [{"role": "user", "content": "Reply OK"}], "max_tokens": 64, "temperature": 0.0, "stream": True}
    try:
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=20) as resp:
            for line in resp:
                if line.strip():
                    break
            return True, f"HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        try:
            eb = e.read().decode("utf-8", errors="replace")[:140]
        except Exception:
            eb = ""
        return False, f"HTTP {e.code} {eb}"
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e)[:80]}"


def summarize_model(suite_name: str, model_key: str, mdir: Path, tids: list[str]) -> None:
    buckets: dict[str, list[dict[str, Any]]] = {}
    all_rows: list[dict[str, Any]] = []
    for tid in tids:
        fp = mdir / f"{tid}.json"
        if not fp.is_file():
            continue
        d = json.loads(fp.read_text(encoding="utf-8"))
        all_rows.append(d)
        parts = tid.split("-")
        key = f"{parts[-2]}-{parts[-1][-1]}"
        buckets.setdefault(key, []).append(d)
    if not all_rows:
        return
    print(f"\n--- [{suite_name}][{model_key}] A vs B Summary ({len(all_rows)}/{len(tids)}) ---", flush=True)
    for k in sorted(buckets):
        rows = buckets[k]
        n = len(rows)
        v = sum(int(bool(r["score"].get("verdict_correct"))) for r in rows)
        ev = sum(int(bool(r["score"].get("evidence_core_pass"))) for r in rows)
        f = sum(int(bool(r["score"].get("full_task_pass"))) for r in rows)
        ac = sum(r["metrics"].get("calls", 0) for r in rows) / n
        at = sum(r["metrics"].get("total_tokens", 0) for r in rows) / n
        print(f"  {k}: Verdict={v:2d}/{n:2d} ({100*v/n:5.1f}%) | EvCore={ev:2d}/{n:2d} ({100*ev/n:5.1f}%) | Full={f:2d}/{n:2d} ({100*f/n:5.1f}%) | calls={ac:4.1f} | tok={at:9,.0f}", flush=True)
    for side in ("A", "B"):
        rows = [r for k, rs in buckets.items() if k.endswith(f"-{side}") for r in rs]
        if not rows:
            continue
        n = len(rows)
        v = sum(int(bool(r["score"].get("verdict_correct"))) for r in rows)
        ev = sum(int(bool(r["score"].get("evidence_core_pass"))) for r in rows)
        f = sum(int(bool(r["score"].get("full_task_pass"))) for r in rows)
        print(f"  ALL-{side}: Verdict={v:2d}/{n:2d} ({100*v/n:5.1f}%) | EvCore={ev:2d}/{n:2d} ({100*ev/n:5.1f}%) | Full={f:2d}/{n:2d} ({100*f/n:5.1f}%)", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["default", "c3_sop", "c23_sop"], default="default")
    ap.add_argument("--models", default="gpt-6.2-sol,gpt-5.6-terra,gpt-6.1-terra,deepseek-v4.1-flash,glm-5.3")
    ap.add_argument("--max-workers", type=int, default=5)
    ap.add_argument("--case", default="", help="Optional filter: C1, C2, or C3")
    ap.add_argument("--task-ids", default="", help="Optional comma-separated exact task IDs")
    ap.add_argument("--out-dir", default="", help="Optional custom output root directory")
    ap.add_argument("--pub-file", default="", help="Optional custom public JSONL prompt file")
    ap.add_argument("--effort", default="", help="Optional reasoning_effort override (low|medium|high|none)")
    ap.add_argument("--overwrite", action="store_true")
    args = ap.parse_args()

    pub_file = Path(args.pub_file) if args.pub_file else (PUB_PATH if args.suite == "default" else SOP_PATH)
    out_root = Path(args.out_dir) if args.out_dir else (BASE / ("bench_v3_runs" if args.suite == "default" else f"bench_v3_{args.suite}"))
    pubs_list = RV3.load_jsonl(pub_file)
    pubs = {r["task_id"]: r for r in pubs_list}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(PRI_PATH)}
    tids = [r["task_id"] for r in pubs_list]
    if args.suite == "c3_sop":
        tids = [t for t in tids if "-C3-" in t]
    elif args.suite == "c23_sop":
        tids = [t for t in tids if "-C2-" in t or "-C3-" in t]
    if args.case:
        tids = [t for t in tids if f"-{args.case.upper()}-" in t]
    if args.task_ids:
        want = {x.strip() for x in args.task_ids.split(",") if x.strip()}
        tids = [t for t in tids if t in want]

    provider = RV3.load_provider()
    cfg = SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    out_root.mkdir(parents=True, exist_ok=True)
    models = [m.strip() for m in args.models.split(",") if m.strip()]

    for m in models:
        ok, msg = probe_model(provider, m)
        if not ok:
            print(f"[{args.suite.upper()}] SKIP {m}: live probe failed ({msg})", flush=True)
            continue
        wm, wire_api, effort = RV3.ALL_MODEL_SPECS[m]
        if args.effort:
            effort = None if args.effort.lower() == "none" else args.effort.lower()
        mdir = out_root / m
        mdir.mkdir(parents=True, exist_ok=True)
        todo = [tid for tid in tids if args.overwrite or not (mdir / f"{tid}.json").is_file()]
        workers = min(args.max_workers, 3) if m.startswith("glm-") else args.max_workers
        print(f"\n=== [{args.suite.upper()}] {m} ({wire_api}, effort={effort}) | todo={len(todo)}/{len(tids)} | workers={workers} | probe={msg} ===", flush=True)
        if todo:
            done_cnt = len(tids) - len(todo)
            verd_cnt = 0
            pass_cnt = 0
            err_cnt = 0
            for tid in tids:
                fp = mdir / f"{tid}.json"
                if fp.is_file() and tid not in todo:
                    try:
                        d = json.loads(fp.read_text(encoding="utf-8"))
                        verd_cnt += int(bool(d.get("score", {}).get("verdict_correct")))
                        pass_cnt += int(bool(d.get("score", {}).get("full_task_pass")))
                    except Exception:
                        pass

            def _job(tid: str) -> dict[str, Any]:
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
                )
                if rec.get("submission_status") != "driver_error" and (
                    rec.get("metrics", {}).get("calls", 0) > 0 or rec.get("submission_status") == "submitted"
                ):
                    (mdir / f"{tid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
                return rec

            t0 = time.time()
            with ThreadPoolExecutor(max_workers=workers) as ex:
                futs = {ex.submit(_job, tid): tid for tid in todo}
                for fut in as_completed(futs):
                    tid = futs[fut]
                    try:
                        rec = fut.result()
                        sc = rec["score"]
                        mt = rec["metrics"]
                        st = rec.get("submission_status")
                        vp = int(bool(sc.get("verdict_correct")))
                        fp_ok = int(bool(sc.get("full_task_pass")))
                        ev_ok = int(bool(sc.get("evidence_core_pass")))
                        if st == "driver_error":
                            err_cnt += 1
                        else:
                            done_cnt += 1
                            verd_cnt += vp
                            pass_cnt += fp_ok
                        sub_v = (rec.get("submission") or {}).get("verdict", "NONE")
                        last_err = (rec.get("turns") or [{}])[-1].get("driver_error", "") if st == "driver_error" else ""
                        err_tag = f" | err={str(last_err)[:90]}" if last_err else ""
                        print(
                            f"  [{args.suite.upper()}][{m}] ({done_cnt:2d}/{len(tids)}) {tid:18s} | "
                            f"V={vp}({sub_v:22s}) Ev={ev_ok} Full={fp_ok} | "
                            f"calls={mt['calls']:2d} t={mt['total_elapsed_seconds']:5.1f}s | tok={mt['total_tokens']:,} | st={st}{err_tag}",
                            flush=True,
                        )
                    except Exception as e:
                        err_cnt += 1
                        print(f"  [{args.suite.upper()}][{m}] ERROR {tid}: {type(e).__name__}: {str(e)[:120]}", flush=True)
            print(
                f"=== [{args.suite.upper()}] {m} FINISHED in {time.time()-t0:.1f}s | done={done_cnt}/{len(tids)} | "
                f"Verdict={verd_cnt}/{done_cnt or 1} ({100*verd_cnt/(done_cnt or 1):.1f}%) | "
                f"FullPass={pass_cnt}/{done_cnt or 1} ({100*pass_cnt/(done_cnt or 1):.1f}%) | errs={err_cnt} ===",
                flush=True,
            )
        summarize_model(args.suite.upper(), m, mdir, tids)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
