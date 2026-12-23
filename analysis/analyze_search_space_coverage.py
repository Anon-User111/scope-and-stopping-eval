#!/usr/bin/env python3
"""Zero-API-Cost Quantitative Search-Space Coverage & Trajectory Case Study Analyzer (optc_bench_v3).

Computes exact multi-dimensional search-space coverage over the frozen SQLite telemetry DB
and 618 clean trajectories across all 5 models (Default 60 tasks, 14 Concurrent-Attack tasks,
and Default -> SCN -> SOP comparisons), plus extracts side-by-side turn-by-turn Case Studies.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()
from low_prior_sandbox import DEFENDER_SOURCES, mask_bg_raw, unalias_stream  # noqa: E402

_VIEW_CACHE: dict[str, list[tuple[int, str, float, str, str]]] = {}


def _load_task_view_rows(tid: str) -> list[tuple[int, str, float, str, str]]:
    if tid in _VIEW_CACHE:
        return _VIEW_CACHE[tid]
    view = f"task_{tid.replace('-', '_')}"
    con = sqlite3.connect(DB_PATH)
    rows = con.execute(
        f"SELECT id, source, source_file, ts_epoch, src_ip, raw FROM {view} ORDER BY ts_epoch ASC, id ASC"
    ).fetchall()
    con.close()
    eff_rows: list[tuple[int, str, float, str, str]] = []
    for eid, src, sf, ts, src_ip, raw in rows:
        if src not in DEFENDER_SOURCES:
            continue
        er = mask_bg_raw(str(raw or ""))
        sip = str(src_ip or "").strip()
        if sip and sip not in er and '"event_id":4624' in er and '"provider":"security"' in er:
            try:
                obj = json.loads(er)
                if isinstance(obj, dict) and "ip_address" not in obj:
                    obj["ip_address"] = sip
                    er = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            except Exception:
                pass
        eff_rows.append((int(eid), str(sf), float(ts or 0.0), er, er.lower()))
    _VIEW_CACHE[tid] = eff_rows
    return eff_rows

BASE = get_data_dir()
DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
DEF_DIR = get_traj_dir("bench_v3_runs")
SCN_DIR = get_traj_dir("bench_v3_scn")
SOP_DIR = get_traj_dir("bench_v3_c3_sop")

MODELS_5 = ["deepseek-v4.1-flash", "qwen4-max", "gpt-6.1-sol", "glm-5.4", "gpt-6.2-sol"]
CONC_B_14 = [f"WIN-OPTC-V3-C2-{i:02d}B" for i in range(7, 11)] + [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
C3_A_10 = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
C3_B_10 = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
ORTHOGONAL_TYPES = {"Flows.jsonl", "PowerShell.jsonl", "AuthSessions.jsonl", "File.jsonl", "Registry.jsonl"}


def parse_ts_epoch(s: str | None) -> float | None:
    if not s:
        return None
    try:
        s2 = s.strip().replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", s2):
            s2 = s2[:-2] + ":" + s2[-2:]
        dt = datetime.fromisoformat(s2)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def spearman_r(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 3:
        return 0.0

    def _ranks(vals: list[float]) -> list[float]:
        order = sorted(range(n), key=lambda i: vals[i])
        r = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg = (i + j) / 2.0 + 1.0
            for k in range(i, j + 1):
                r[order[k]] = avg
            i = j + 1
        return r

    rx, ry = _ranks(xs), _ranks(ys)
    mx, my = statistics.mean(rx), statistics.mean(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return num / den if den > 0 else 0.0


def load_db_meta() -> dict[str, dict[str, Any]]:
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    meta: dict[str, dict[str, Any]] = {}
    pubs = {r["task_id"]: r for r in [json.loads(l) for l in PUB_PATH.read_text(encoding="utf-8").splitlines() if l.strip()]}
    grouped: dict[str, list[tuple]] = defaultdict(list)
    for row in cur.execute(
        "SELECT task_id, source_file, COUNT(*), SUM(COALESCE(is_core,0)), MIN(ts_epoch), MAX(ts_epoch) "
        "FROM optc_events GROUP BY task_id, source_file"
    ).fetchall():
        grouped[row[0]].append(row[1:])
    for tid, pub in pubs.items():
        alert_raw = json.loads(pub["initial_alert"]["raw"])
        host = alert_raw["host"]
        img = PureWindowsPath(str(alert_raw.get("image") or "")).stem.lower()
        rows = grouped.get(tid, [])
        host_streams: dict[str, dict[str, Any]] = {}
        t_mins, t_maxs = [], []
        for sf, cnt, core_cnt, mn, mx in rows:
            if sf.endswith("SigmaAlerts.jsonl"):
                continue
            host_streams[sf] = {
                "base": sf.rsplit("/", 1)[-1],
                "rows": cnt,
                "core_rows": core_cnt or 0,
                "min_ts": mn,
                "max_ts": mx,
            }
            if mn is not None:
                t_mins.append(mn)
            if mx is not None:
                t_maxs.append(mx)
        core_streams = {sf for sf, info in host_streams.items() if info["core_rows"] > 0}
        ortho_streams = {sf for sf, info in host_streams.items() if info["base"] in ORTHOGONAL_TYPES}
        meta[tid] = {
            "host": host,
            "anchor_img": img,
            "alert_ts": parse_ts_epoch(pub["initial_alert"].get("timestamp")),
            "host_streams": host_streams,
            "core_streams": core_streams,
            "ortho_streams": ortho_streams,
            "total_host_rows": sum(info["rows"] for info in host_streams.values()),
            "min_ts": min(t_mins) if t_mins else 0.0,
            "max_ts": max(t_maxs) if t_maxs else 3600.0,
        }
    con.close()
    return meta


def analyze_run(rec: dict[str, Any], tm: dict[str, Any]) -> dict[str, Any]:
    tid = rec["task_id"]
    host = tm["host"]
    anchor_img = tm["anchor_img"]
    host_streams = tm["host_streams"]
    min_ts, max_ts = tm["min_ts"], tm["max_ts"]
    full_span = max(1.0, max_ts - min_ts)
    view_rows = _load_task_view_rows(tid)

    visited_streams: set[str] = set()
    visited_peer_streams: set[str] = set()
    seen_host_eids: set[int] = set()
    search_calls = 0
    off_anchor_calls = 0
    broad_unfiltered_calls = 0
    anchor_locked_calls = 0
    total_returned_rows = 0
    covered_intervals: list[tuple[float, float]] = []

    call_log = rec.get("call_log") or []

    for c in call_log:
        if c.get("tool") != "search_logs":
            continue
        search_calls += 1
        args = c.get("args") or {}
        ls_raw = args.get("log_stream") or args.get("stream")
        ls = unalias_stream(str(ls_raw)) if ls_raw else None
        ret_rows = int(c.get("returned_rows") or 0)
        total_returned_rows += ret_rows
        q_raw = str(args.get("query") or "").strip()
        rgx_raw = str(args.get("regex") or "").strip()
        q = q_raw.lower()
        rgx = rgx_raw.lower()
        qcomb = (q + " " + rgx).strip()

        if not qcomb:
            broad_unfiltered_calls += 1
            off_anchor_calls += 1
        elif anchor_img and len(anchor_img) >= 3 and anchor_img in qcomb:
            anchor_locked_calls += 1
        else:
            off_anchor_calls += 1

        # Explicit target-host stream query counts as visited even when 0 rows return
        if ls:
            if ls in host_streams:
                visited_streams.add(ls)
            elif not ls.startswith(host + "/"):
                visited_peer_streams.add(ls)

        # Exact UTC SQLite view replay for ALL non-empty search_logs calls (both explicit-stream and cross-stream)
        st = parse_ts_epoch(args.get("start_ts"))
        et = parse_ts_epoch(args.get("end_ts"))
        if ret_rows > 0:
            off = int(args.get("offset") or 0)
            pat = None
            if rgx_raw:
                try:
                    pat = re.compile(rgx_raw, re.IGNORECASE)
                except re.error:
                    pat = None
            matched_idx = 0
            taken = 0
            for eid, sf, ts, er, erl in view_rows:
                if ls and sf != ls:
                    continue
                if st is not None and ts < st:
                    continue
                if et is not None and ts > et:
                    continue
                if q and q not in erl:
                    continue
                if pat is not None and not pat.search(er):
                    continue
                if matched_idx < off:
                    matched_idx += 1
                    continue
                matched_idx += 1
                if sf in host_streams:
                    visited_streams.add(sf)
                    seen_host_eids.add(eid)
                elif not sf.startswith(host + "/"):
                    visited_peer_streams.add(sf)
                taken += 1
                if taken >= ret_rows:
                    break
            assert taken == ret_rows, f"Exact view replay mismatch on {tid}: expected {ret_rows}, got {taken}"

        # Temporal span covered by this query (only on target host or global search)
        if (not ls) or ls.startswith(host + "/"):
            lo = max(min_ts, st) if st is not None else min_ts
            hi = min(max_ts, et) if et is not None else max_ts
            if hi >= lo:
                covered_intervals.append((lo, hi))

    # Merge temporal intervals
    covered_intervals.sort()
    merged: list[tuple[float, float]] = []
    for lo, hi in covered_intervals:
        if not merged or lo > merged[-1][1]:
            merged.append((lo, hi))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
    temp_cov = sum(hi - lo for lo, hi in merged) / full_span if merged else 0.0

    # Exact event_id-deduplicated target-host row coverage across all explicit-stream & cross-stream calls
    row_cov_capped = len(seen_host_eids) / max(1, tm["total_host_rows"])

    # Also check core stream coverage
    core_streams = tm["core_streams"]
    core_stream_hit = (len(visited_streams & core_streams) / len(core_streams)) if core_streams else 0.0
    any_core_stream_hit = int(bool(visited_streams & core_streams)) if core_streams else 0
    ortho_streams = tm["ortho_streams"]
    ortho_cov = len(visited_streams & ortho_streams) / max(1, len(ortho_streams))

    return {
        "task_id": rec["task_id"],
        "verdict_ok": int(bool(rec["score"]["verdict_correct"])),
        "ev_ok": int(bool(rec["score"]["evidence_core_pass"])),
        "full_ok": int(bool(rec["score"]["full_task_pass"])),
        "calls": rec["metrics"]["calls"],
        "search_calls": search_calls,
        "total_tokens": rec["metrics"]["total_tokens"],
        "uret_tokens": rec["metrics"].get("returned_tokens_est") or 0,
        "visited_n": len(visited_streams),
        "total_host_streams": len(host_streams),
        "stream_cov": len(visited_streams) / max(1, len(host_streams)),
        "ortho_cov": ortho_cov,
        "core_stream_cov": core_stream_hit,
        "any_core_stream_hit": any_core_stream_hit,
        "visited_streams": sorted(s.rsplit("/", 1)[-1] for s in visited_streams),
        "peer_streams_n": len(visited_peer_streams),
        "row_cov_capped": row_cov_capped,
        "total_returned_rows": total_returned_rows,
        "off_anchor_calls": off_anchor_calls,
        "anchor_locked_calls": anchor_locked_calls,
        "off_anchor_ratio": off_anchor_calls / max(1, search_calls),
        "broad_ratio": broad_unfiltered_calls / max(1, search_calls),
        "temp_cov": min(1.0, temp_cov),
    }


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, float]:
    n = len(rows)
    return {
        "n": n,
        "rec": 100.0 * sum(r["verdict_ok"] for r in rows) / n,
        "full": 100.0 * sum(r["full_ok"] for r in rows) / n,
        "calls": statistics.mean(r["calls"] for r in rows),
        "tok_k": statistics.mean(r["total_tokens"] for r in rows) / 1000.0,
        "uret_k": statistics.mean(r["uret_tokens"] for r in rows) / 1000.0,
        "stream_cov": 100.0 * statistics.mean(r["stream_cov"] for r in rows),
        "visited_n": statistics.mean(r["visited_n"] for r in rows),
        "ortho_cov": 100.0 * statistics.mean(r["ortho_cov"] for r in rows),
        "core_stream_cov": 100.0 * statistics.mean(r["core_stream_cov"] for r in rows),
        "row_cov": 100.0 * statistics.mean(r["row_cov_capped"] for r in rows),
        "off_anchor_ratio": 100.0 * statistics.mean(r["off_anchor_ratio"] for r in rows),
        "off_anchor_calls": statistics.mean(r["off_anchor_calls"] for r in rows),
        "temp_cov": 100.0 * statistics.mean(r["temp_cov"] for r in rows),
    }


def format_case_study(tid: str, meta: dict[str, Any]) -> list[str]:
    tm = meta[tid]
    out = [
        f"\n{'=' * 100}",
        f"CASE STUDY: {tid} (Host={tm['host']}, DecoyAnchor={tm['anchor_img']}.exe, "
        f"HostStreams={len(tm['host_streams'])}, CoreStreams={[s.rsplit('/', 1)[-1] for s in sorted(tm['core_streams'])]}, "
        f"TotalHostRows={tm['total_host_rows']:,})",
        f"{'=' * 100}",
    ]
    runs_to_show = [
        ("deepseek-v4.1-flash (Default)", DEF_DIR / "deepseek-v4.1-flash" / f"{tid}.json"),
        ("qwen4-max (Default)", DEF_DIR / "qwen4-max" / f"{tid}.json"),
        ("gpt-6.1-sol (Default)", DEF_DIR / "gpt-6.1-sol" / f"{tid}.json"),
        ("glm-5.4 (Default)", DEF_DIR / "glm-5.4" / f"{tid}.json"),
        ("gpt-6.2-sol (Default)", DEF_DIR / "gpt-6.2-sol" / f"{tid}.json"),
        ("gpt-6.2-sol (SCN)", SCN_DIR / "gpt-6.2-sol" / f"{tid}.json"),
        ("glm-5.4 (SCN)", SCN_DIR / "glm-5.4" / f"{tid}.json"),
    ]
    for label, fp in runs_to_show:
        if not fp.is_file():
            continue
        rec = json.loads(fp.read_text(encoding="utf-8"))
        feat = analyze_run(rec, tm)
        sub = rec.get("submission") or {}
        out.append(
            f"\n[{label}] Verdict={sub.get('verdict')} (OK={feat['verdict_ok']}, Ev={feat['ev_ok']}, Full={feat['full_ok']}) | "
            f"Calls={feat['calls']} | Tok={feat['total_tokens']:,} (uRet={feat['uret_tokens']:,}) | "
            f"StreamCov={feat['visited_n']}/{feat['total_host_streams']} ({feat['stream_cov']*100:.1f}%) {feat['visited_streams']} | "
            f"CoreStreamCov={feat['core_stream_cov']*100:.0f}% | RowCov={feat['row_cov_capped']*100:.1f}% | "
            f"OffAnchor={feat['off_anchor_calls']}/{feat['search_calls']} ({feat['off_anchor_ratio']*100:.0f}%) | TempCov={feat['temp_cov']*100:.0f}%"
        )
        for idx, c in enumerate(rec.get("call_log") or [], 1):
            tool = c.get("tool")
            args = c.get("args") or {}
            if tool == "list_log_streams":
                out.append(f"  Step {idx:2d}: list_log_streams(filter={args.get('stream_filter')}) -> {c.get('stream_count')} streams")
            else:
                ls = args.get("log_stream") or "ALL_STREAMS"
                q = args.get("query") or args.get("regex") or "<BROAD_SCAN>"
                st = (args.get("start_ts") or "")[11:19]
                et = (args.get("end_ts") or "")[11:19]
                tstr = f"{st}..{et}" if (st or et) else "FULL_60m"
                out.append(
                    f"  Step {idx:2d}: search_logs(stream={ls}, q={q!r}, t={tstr}) -> "
                    f"ret={c.get('returned_rows')}/{c.get('total_matching_rows')} rows ({c.get('approx_tokens')} tok)"
                )
        out.append(f"  Conclusion: {(sub.get('summary') or '')[:260]}")
    return out


def main() -> None:
    meta = load_db_meta()
    lines = [
        "=" * 100,
        "SEARCH-SPACE COVERAGE QUANTITATIVE ANALYSIS & CASE STUDIES (optc_bench_v3)",
        "=" * 100,
    ]

    # 1. Default 14 Concurrent-Attack Tasks (5 models)
    lines.append("\n[1] DEFAULT 14 CONCURRENT-ATTACK TASKS (C2_07..10B + C3_01..10B): TOKEN -> COVERAGE -> RECALL")
    hdr = (
        f"{'Model':21s} | {'Recall':6s} | {'Full':5s} | {'Calls':5s} | {'Tok':7s} | {'uRet':6s} | "
        f"{'StrmCov':7s} | {'Ortho':5s} | {'CoreStr':7s} | {'RowCov':6s} | {'OffAnc':6s} | {'TmpCov':6s}"
    )
    lines.append("  " + hdr)
    lines.append("  " + "-" * len(hdr))
    pooled_14 = []
    for m in MODELS_5:
        rows = []
        for tid in CONC_B_14:
            rec = json.loads((DEF_DIR / m / f"{tid}.json").read_text(encoding="utf-8"))
            r = analyze_run(rec, meta[tid])
            r["model"] = m
            rows.append(r)
            pooled_14.append(r)
        s = summarize_rows(rows)
        lines.append(
            f"  {m:21s} | {s['rec']:5.1f}% | {s['full']:4.1f}% | {s['calls']:5.1f} | {s['tok_k']:6.1f}K | {s['uret_k']:5.1f}K | "
            f"{s['stream_cov']:6.1f}% | {s['ortho_cov']:4.1f}% | {s['core_stream_cov']:6.1f}% | {s['row_cov']:5.1f}% | "
            f"{s['off_anchor_ratio']:5.1f}% | {s['temp_cov']:5.1f}%"
        )

    # Pooled correlations & Succeeded vs Failed comparison (N=70)
    ok_rows = [r for r in pooled_14 if r["verdict_ok"] == 1]
    fail_rows = [r for r in pooled_14 if r["verdict_ok"] == 0]
    s_ok, s_fail = summarize_rows(ok_rows), summarize_rows(fail_rows)
    lines.append("\n  >> POOLED DEFAULT CONCURRENT-ATTACK TRAJECTORIES (N=70): SUCCEEDED vs FAILED")
    lines.append(
        f"     Succeeded (n={s_ok['n']:2d}): Calls={s_ok['calls']:4.1f} | Tok={s_ok['tok_k']:6.1f}K | uRet={s_ok['uret_k']:5.1f}K | "
        f"StreamCov={s_ok['stream_cov']:5.1f}% ({s_ok['visited_n']:.2f} strm) | OrthoCov={s_ok['ortho_cov']:5.1f}% | "
        f"CoreStreamCov={s_ok['core_stream_cov']:5.1f}% | RowCov={s_ok['row_cov']:5.1f}% | OffAnchor={s_ok['off_anchor_ratio']:5.1f}% ({s_ok['off_anchor_calls']:.1f} calls) | TempCov={s_ok['temp_cov']:5.1f}%"
    )
    lines.append(
        f"     Failed    (n={s_fail['n']:2d}): Calls={s_fail['calls']:4.1f} | Tok={s_fail['tok_k']:6.1f}K | uRet={s_fail['uret_k']:5.1f}K | "
        f"StreamCov={s_fail['stream_cov']:5.1f}% ({s_fail['visited_n']:.2f} strm) | OrthoCov={s_fail['ortho_cov']:5.1f}% | "
        f"CoreStreamCov={s_fail['core_stream_cov']:5.1f}% | RowCov={s_fail['row_cov']:5.1f}% | OffAnchor={s_fail['off_anchor_ratio']:5.1f}% ({s_fail['off_anchor_calls']:.1f} calls) | TempCov={s_fail['temp_cov']:5.1f}%"
    )

    r_tok_strm = spearman_r([r["total_tokens"] for r in pooled_14], [r["stream_cov"] for r in pooled_14])
    r_tok_row = spearman_r([r["total_tokens"] for r in pooled_14], [r["row_cov_capped"] for r in pooled_14])
    r_tok_rec = spearman_r([r["total_tokens"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    r_strm_rec = spearman_r([r["stream_cov"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    r_ortho_rec = spearman_r([r["ortho_cov"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    r_row_rec = spearman_r([r["row_cov_capped"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    r_off_rec = spearman_r([r["off_anchor_calls"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    r_core_rec = spearman_r([r["core_stream_cov"] for r in pooled_14], [r["verdict_ok"] for r in pooled_14])
    lines.append("\n  >> SPEARMAN RANK CORRELATIONS ACROSS N=70 CONCURRENT-ATTACK TRAJECTORIES:")
    lines.append(f"     Tokens <-> StreamCov       : rho = {r_tok_strm:+.3f}")
    lines.append(f"     Tokens <-> RowCov(capped)  : rho = {r_tok_row:+.3f}")
    lines.append(f"     Tokens <-> Attack Recall   : rho = {r_tok_rec:+.3f}")
    lines.append(f"     StreamCov <-> Attack Recall: rho = {r_strm_rec:+.3f}")
    lines.append(f"     OrthoCov  <-> Attack Recall: rho = {r_ortho_rec:+.3f}")
    lines.append(f"     CoreStrm  <-> Attack Recall: rho = {r_core_rec:+.3f}")
    lines.append(f"     RowCov    <-> Attack Recall: rho = {r_row_rec:+.3f}")
    lines.append(f"     OffAncCnt <-> Attack Recall: rho = {r_off_rec:+.3f}")

    # 2. Default ALL 60 tasks
    lines.append("\n[2] DEFAULT ALL 60 TASKS (5 MODELS x 60 = 300 RUNS): OVERALL SEARCH-SPACE COVERAGE")
    lines.append("  " + hdr)
    lines.append("  " + "-" * len(hdr))
    all_tids = sorted(meta.keys())
    for m in MODELS_5:
        rows = [analyze_run(json.loads((DEF_DIR / m / f"{tid}.json").read_text(encoding="utf-8")), meta[tid]) for tid in all_tids]
        s = summarize_rows(rows)
        lines.append(
            f"  {m:21s} | {s['rec']:5.1f}% | {s['full']:4.1f}% | {s['calls']:5.1f} | {s['tok_k']:6.1f}K | {s['uret_k']:5.1f}K | "
            f"{s['stream_cov']:6.1f}% | {s['ortho_cov']:4.1f}% | {s['core_stream_cov']:6.1f}% | {s['row_cov']:5.1f}% | "
            f"{s['off_anchor_ratio']:5.1f}% | {s['temp_cov']:5.1f}%"
        )

    # 3. Scope-Stopping Triad Coverage (Case 3: Benign-A vs Attack-B across Default / SCN / SOP)
    lines.append("\n[3] HOW SCOPE INTERVENTION SHIFTS SEARCH-SPACE COVERAGE (CASE 3, n=10 PAIRS)")
    for m, conds in [
        ("gpt-6.2-sol", [("Default", DEF_DIR), ("SCN", SCN_DIR), ("SOP", SOP_DIR)]),
        ("gpt-6.1-sol", [("Default", DEF_DIR), ("SCN", SCN_DIR)]),
        ("glm-5.4", [("Default", DEF_DIR), ("SCN", SCN_DIR), ("SOP", SOP_DIR)]),
    ]:
        lines.append(f"  -- {m} --")
        for cname, root in conds:
            ra = [analyze_run(json.loads((root / m / f"{t}.json").read_text(encoding="utf-8")), meta[t]) for t in C3_A_10]
            rb = [analyze_run(json.loads((root / m / f"{t}.json").read_text(encoding="utf-8")), meta[t]) for t in C3_B_10]
            sa, sb = summarize_rows(ra), summarize_rows(rb)
            lines.append(
                f"    {cname:7s} C3-A (Benign): Spec={sa['rec']:5.1f}% | Calls={sa['calls']:4.1f} | Tok={sa['tok_k']:6.1f}K | "
                f"StrmCov={sa['stream_cov']:5.1f}% | Ortho={sa['ortho_cov']:5.1f}% | RowCov={sa['row_cov']:5.1f}% | OffAnc={sa['off_anchor_ratio']:5.1f}% | Tmp={sa['temp_cov']:5.1f}%"
            )
            lines.append(
                f"    {cname:7s} C3-B (Attack): Rec ={sb['rec']:5.1f}% | Calls={sb['calls']:4.1f} | Tok={sb['tok_k']:6.1f}K | "
                f"StrmCov={sb['stream_cov']:5.1f}% | Ortho={sb['ortho_cov']:5.1f}% | CoreStr={sb['core_stream_cov']:5.1f}% | RowCov={sb['row_cov']:5.1f}% | OffAnc={sb['off_anchor_ratio']:5.1f}%"
            )

    # 4. Side-by-Side Case Studies (C2-10B & C3-03B & C3-08B)
    for cs_tid in ["WIN-OPTC-V3-C2-10B", "WIN-OPTC-V3-C3-03B", "WIN-OPTC-V3-C3-08B"]:
        lines.extend(format_case_study(cs_tid, meta))

    out = "\n".join(lines)
    (OUT_DIR / "v3_search_space_coverage_and_casestudy.txt").write_text(out, encoding="utf-8")
    # Print tables 1, 2, 3 cleanly
    print("\n".join(lines[:95]))


if __name__ == "__main__":
    main()
