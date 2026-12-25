#!/usr/bin/env python3
"""Offline 0-API-Cost Deterministic SQLite Replay Evidence-Set Overlap Analysis on K=5 Trajectories.

Analyzes the full symmetric 150 complete K=5 repeated-sampling trajectories (30 task cells, 300 rollout pairs):
  - gpt-6.2-sol (`bench_v3_intra_k5/gpt-6.2-sol_stochastic`): 10 tasks x 5 = 50 runs (100 pairs)
  - gpt-6.1-sol (`bench_v3_intra_k5/gpt-6.1-sol_stochastic`): 10 tasks x 5 = 50 runs (100 pairs)
  - glm-5.4     (`bench_v3_intra_k5/glm-5.4_t07` C3-01B..05B + `bench_v3_step3_ext/k5_glm54_t07` C3-06B..10B):
                                                              10 tasks x 5 = 50 runs (100 pairs;
                                                              explicitly excludes 2 interrupted partial C3-06B archive runs)

Computes within-task pairwise overlap across K=5 rollouts (C(5,2)=10 pairs/task) to compare:
  1. Lexical query diversity (`QTerm-Jaccard`, exact parity with `acl2027_complete_metric_closure.py`).
  2. Visited & returned target-stream overlap (`StreamSet-Jaccard`: both replay-grounded non-alert target
     streams matching `StreamCov` in `analyze_search_space_coverage.py` AND raw `log_stream` call-arg
     strings matching `_sstreams` in `acl2027_complete_metric_closure.py`).
  3. Returned target-row evidence overlap (`RowSet-Jaccard` and `RowSet-OverlapCoeff` = |A & B|/min(|A|,|B|))
     via deterministic UTC SQLite 10-host view replay, plus Alert-vs-NonAlert, Anchor-vs-OffAnchor, and
     Process/Scheduler-vs-Orthogonal decompositions with explicit empty-set accounting.
  4. Paired task-level gap statistics (`StreamSet - QTerm`, `RowSet - QTerm`, `RowOverlapCoeff - QTerm`)
     with exact combinatorial Wilcoxon signed-rank and exact binomial sign-test p-values.

Strictly read-only: opens `optc_bench_v3.sqlite3` in immutable read-only URI mode and writes ONLY
`k5_evidence_overlap.json` alongside stdout summary tables.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import statistics
import sys
from datetime import datetime, timezone
from itertools import combinations, permutations
from pathlib import Path, PureWindowsPath
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

from low_prior_sandbox import DEFENDER_SOURCES, mask_bg_raw, unalias_stream  # noqa: E402
import acl2027_strict_closure_v2 as SC2  # noqa: E402

DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
K5_DIR = get_traj_dir("bench_v3_intra_k5")
K5_EXT_GLM_DIR = get_traj_dir("bench_v3_step3_ext") / "k5_glm54_t07"
OUT_JSON = OUT_DIR / "k5_evidence_overlap.json"

C3_B_10 = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
ORTHOGONAL_TYPES = {"Flows.jsonl", "PowerShell.jsonl", "AuthSessions.jsonl", "File.jsonl", "Registry.jsonl"}

# Exact stopword set from `acl2027_complete_metric_closure.py` (Section 4b)
STOP_Q = {
    "exe", "jsonl", "endpoint", "network", "agent", "process", "flows",
    "file", "registry", "authsessions", "taskscheduler", "sigmaalerts",
    "powershell", "pid", "ppid", "object", "action", "message", "true", "false",
}

ENDPOINT_SPECS = [
    ("gpt-6.2-sol", "gpt-6.2-sol_stochastic", 10),
    ("gpt-6.1-sol", "gpt-6.1-sol_stochastic", 10),
    ("glm-5.4", "glm-5.4_t07", 10),
]
GLM_EXT_TIDS = {f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(6, 11)}


def parse_ts_utc(s: str | None) -> float | None:
    if not s:
        return None
    try:
        s2 = str(s).strip().replace("Z", "+00:00")
        if re.search(r"[+-]\d{4}$", s2):
            s2 = s2[:-2] + ":" + s2[-2:]
        dt = datetime.fromisoformat(s2)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def unbiased_pass_at_k(n: int, c: int, k: int) -> float:
    if n - c < k:
        return 1.0
    return 1.0 - math.comb(n - c, k) / math.comb(n, k)


def extract_qterms_nostop(rec: dict[str, Any]) -> set[str]:
    """Exact `_qterms_nostop` from `acl2027_complete_metric_closure.py`."""
    ts: set[str] = set()
    for c in rec.get("call_log") or []:
        if c.get("tool") != "search_logs":
            continue
        args = c.get("args") or {}
        s = f"{args.get('query') or ''} {args.get('regex') or ''}".lower()
        for tok in re.findall(r"[a-z0-9_.\-]{3,}", s):
            if tok not in STOP_Q and not tok.isdigit():
                ts.add(tok)
    return ts


def extract_qterms_raw(rec: dict[str, Any]) -> set[str]:
    """Exact `extract_qterms` (unfiltered) used for `CumUniqueQTerms@k` in `acl2027_complete_metric_closure.py`."""
    terms: set[str] = set()
    for c in rec.get("call_log") or []:
        if c.get("tool") == "search_logs":
            a = c.get("args") or {}
            q = (str(a.get("query") or "") + " " + str(a.get("regex") or "")).lower()
            terms.update(re.findall(r"[a-z0-9_.-]{3,}", q))
    return terms


def extract_raw_arg_streams(rec: dict[str, Any]) -> set[str]:
    """Exact `_sstreams` from `acl2027_complete_metric_closure.py`."""
    return {
        str((c.get("args") or {}).get("log_stream") or "<ALL>")
        for c in rec.get("call_log") or []
        if c.get("tool") == "search_logs"
    }


def exact_sign_test(diffs: list[float], eps: float = 1e-12) -> dict[str, Any]:
    """Exact binomial sign test excluding exact zero ties."""
    n_pos = sum(1 for d in diffs if d > eps)
    n_neg = sum(1 for d in diffs if d < -eps)
    n_zero = len(diffs) - n_pos - n_neg
    n_eff = n_pos + n_neg
    if n_eff == 0:
        return {
            "n_pos": 0, "n_neg": 0, "n_zero": n_zero, "n_eff": 0,
            "p_greater": 1.0, "p_less": 1.0, "p_two_sided": 1.0,
        }
    denom = 2.0 ** n_eff
    p_greater = sum(math.comb(n_eff, k) for k in range(n_pos, n_eff + 1)) / denom
    p_less = sum(math.comb(n_eff, k) for k in range(0, n_pos + 1)) / denom
    k_min = min(n_pos, n_neg)
    p_two = min(1.0, 2.0 * sum(math.comb(n_eff, k) for k in range(0, k_min + 1)) / denom)
    return {
        "n_pos": n_pos,
        "n_neg": n_neg,
        "n_zero": n_zero,
        "n_eff": n_eff,
        "p_greater": round(p_greater, 8),
        "p_less": round(p_less, 8),
        "p_two_sided": round(p_two, 8),
    }


def exact_wilcoxon_signed_rank(diffs: list[float], eps: float = 1e-12) -> dict[str, Any]:
    """Exact combinatorial Wilcoxon signed-rank test (zero-discard / Wilcoxon convention).

    Uses doubled average ranks (integers) so ties in |d_i| are handled with zero floating-point drift,
    and cross-verifies against `scipy.stats.wilcoxon` when available and tie-free.
    """
    nz = [d for d in diffs if abs(d) > eps]
    m = len(nz)
    if m == 0:
        return {
            "n_nonzero": 0, "w_plus": 0.0, "w_minus": 0.0,
            "p_greater": 1.0, "p_less": 1.0, "p_two_sided": 1.0,
        }
    abs_vals = [abs(d) for d in nz]
    order = sorted(range(m), key=lambda i: abs_vals[i])
    doubled_ranks = [0] * m
    has_ties = False
    i = 0
    while i < m:
        j = i
        while j + 1 < m and abs(abs_vals[order[j + 1]] - abs_vals[order[i]]) <= eps:
            j += 1
        if j > i:
            has_ties = True
        # average rank = (i + j)/2 + 1  -> doubled rank = i + j + 2 (always an exact integer)
        dr = i + j + 2
        for k in range(i, j + 1):
            doubled_ranks[order[k]] = dr
        i = j + 1

    dw_plus = sum(doubled_ranks[idx] for idx in range(m) if nz[idx] > 0)
    dw_total = sum(doubled_ranks)
    dw_minus = dw_total - dw_plus

    # Exact subset-sum count DP over 2^m sign assignments
    dp = [0] * (dw_total + 1)
    dp[0] = 1
    cur_max = 0
    for dr in doubled_ranks:
        for s in range(cur_max, -1, -1):
            if dp[s]:
                dp[s + dr] += dp[s]
        cur_max += dr
    denom = float(1 << m)
    assert sum(dp) == (1 << m)

    p_greater = sum(dp[s] for s in range(dw_plus, dw_total + 1)) / denom
    p_less = sum(dp[s] for s in range(0, dw_plus + 1)) / denom
    min_dw = min(dw_plus, dw_minus)
    p_two = sum(dp[s] for s in range(dw_total + 1) if min(s, dw_total - s) <= min_dw) / denom
    p_two = min(1.0, p_two)

    if not has_ties:
        try:
            from scipy.stats import wilcoxon as _sp_wilcoxon  # type: ignore
            sp_gt = float(_sp_wilcoxon(nz, alternative="greater", method="exact").pvalue)
            sp_tw = float(_sp_wilcoxon(nz, alternative="two-sided", method="exact").pvalue)
            assert abs(sp_gt - p_greater) < 1e-10, (sp_gt, p_greater)
            assert abs(sp_tw - p_two) < 1e-10, (sp_tw, p_two)
        except ImportError:
            pass

    return {
        "n_nonzero": m,
        "has_abs_ties": has_ties,
        "w_plus": dw_plus / 2.0,
        "w_minus": dw_minus / 2.0,
        "p_greater": round(p_greater, 8),
        "p_less": round(p_less, 8),
        "p_two_sided": round(p_two, 8),
    }


def load_c3b_db_bundle() -> tuple[dict[str, dict[str, Any]], dict[str, list[tuple]]]:
    """Read-only load of C3-01B..10B target metadata and 10-host SQLite view rows."""
    uri = f"file:{DB_PATH.resolve().as_posix()}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    con.execute("PRAGMA query_only = ON")

    pubs = {
        r["task_id"]: r
        for r in (json.loads(line) for line in PUB_PATH.read_text(encoding="utf-8").splitlines() if line.strip())
    }
    core_map = {
        int(r[0]): int(r[1] or 0)
        for r in con.execute(
            "SELECT id, is_core FROM optc_events WHERE task_id LIKE 'WIN-OPTC-V3-C3-%B'"
        ).fetchall()
    }

    meta: dict[str, dict[str, Any]] = {}
    view_rows: dict[str, list[tuple]] = {}

    for tid in C3_B_10:
        pub = pubs[tid]
        alert_raw = json.loads(pub["initial_alert"]["raw"])
        host = str(alert_raw["host"])
        anchor_img = PureWindowsPath(str(alert_raw.get("image") or "")).stem.lower()
        alert_stream = f"{host}/Agent/SigmaAlerts.jsonl"

        host_streams: dict[str, dict[str, Any]] = {}
        alert_stream_rows = 0
        for sf, cnt, core_cnt in con.execute(
            "SELECT source_file, COUNT(*), SUM(COALESCE(is_core, 0)) "
            "FROM optc_events WHERE task_id = ? GROUP BY source_file",
            (tid,),
        ).fetchall():
            sf_s = str(sf)
            if sf_s.endswith("SigmaAlerts.jsonl"):
                alert_stream_rows += int(cnt)
                continue
            host_streams[sf_s] = {
                "base": sf_s.rsplit("/", 1)[-1],
                "rows": int(cnt),
                "core_rows": int(core_cnt or 0),
                "is_ortho": sf_s.rsplit("/", 1)[-1] in ORTHOGONAL_TYPES,
            }

        meta[tid] = {
            "task_id": tid,
            "host": host,
            "anchor_img": anchor_img,
            "alert_stream": alert_stream,
            "alert_stream_total_rows": alert_stream_rows,
            "host_streams": host_streams,
            "core_streams": {sf for sf, info in host_streams.items() if info["core_rows"] > 0},
            "ortho_streams": {sf for sf, info in host_streams.items() if info["is_ortho"]},
            "proc_sched_streams": {sf for sf, info in host_streams.items() if not info["is_ortho"]},
            "total_nonalert_target_rows": sum(info["rows"] for info in host_streams.values()),
        }

        view_name = f"task_{tid.replace('-', '_')}"
        iocs = SC2.STRICT_MALICIOUS_IOCS[tid]
        trows: list[tuple] = []
        for eid, src, sf, ts, src_ip, raw in con.execute(
            f"SELECT id, source, source_file, ts_epoch, src_ip, raw FROM {view_name} ORDER BY ts_epoch ASC, id ASC"
        ).fetchall():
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
            er_l = er.lower()
            is_core = core_map.get(int(eid), 0)
            is_discrim = int(bool(is_core) and any(k in er_l for k in iocs))
            trows.append((int(eid), str(sf), float(ts or 0.0), er, er_l, is_core, is_discrim))
        view_rows[tid] = trows

    con.close()
    return meta, view_rows


def replay_rollout(
    rec: dict[str, Any],
    tm: dict[str, Any],
    trows: list[tuple],
) -> dict[str, Any]:
    """Deterministic UTC SQLite replay of a single rollout with saved-preview verification."""
    tid = rec["task_id"]
    host = tm["host"]
    anchor_img = tm["anchor_img"]
    host_streams = tm["host_streams"]
    alert_stream = tm["alert_stream"]

    vis_nonalert_streams: set[str] = set()
    ret_nonalert_streams: set[str] = set()
    vis_all_target_streams: set[str] = set()
    vis_ortho_streams: set[str] = set()
    vis_proc_streams: set[str] = set()

    nonalert_target_rows: set[int] = set()
    alert_target_rows: set[int] = set()
    all_target_rows: set[int] = set()
    peer_rows: set[int] = set()
    all_returned_rows: set[int] = set()

    anchor_entity_rows: set[int] = set()
    offanchor_entity_rows: set[int] = set()
    anchor_call_rows: set[int] = set()
    offanchor_call_rows: set[int] = set()
    ortho_stream_rows: set[int] = set()
    proc_stream_rows: set[int] = set()
    raw_core_rows: set[int] = set()
    strict_ioc_rows: set[int] = set()

    search_turns = [
        t0 for t0 in (rec.get("turns") or [])
        if isinstance(t0.get("tool_result_summary"), dict)
        and t0["tool_result_summary"].get("tool") == "search_logs"
    ]
    search_calls = [c for c in (rec.get("call_log") or []) if c.get("tool") == "search_logs"]
    assert len(search_turns) == len(search_calls), f"search turn/call count mismatch on {tid}"

    n_search_calls = 0
    n_anchor_calls = 0
    n_offanchor_calls = 0
    total_call_returned_rows = 0
    preview_checked = 0
    preview_matched = 0

    for t0, c in zip(search_turns, search_calls):
        n_search_calls += 1
        args = c.get("args") or {}
        ls_raw = args.get("log_stream") or args.get("stream")
        ls = unalias_stream(str(ls_raw)) if ls_raw else None
        ret_n = int(c.get("returned_rows") or 0)
        total_call_returned_rows += ret_n

        q_raw = str(args.get("query") or "").strip()
        rgx_raw = str(args.get("regex") or "").strip()
        q_l = q_raw.lower() if q_raw else None
        qcomb = f"{q_raw} {rgx_raw}".strip().lower()

        # Exact `COV.analyze_run` anchor-locked vs off-anchor call rule
        if qcomb and anchor_img and len(anchor_img) >= 3 and anchor_img in qcomb:
            is_anchor_call = True
            n_anchor_calls += 1
        else:
            is_anchor_call = False
            n_offanchor_calls += 1

        # Explicit target-host stream query counts as visited even when 0 rows return (`COV.analyze_run` L207)
        if ls:
            if ls in host_streams:
                vis_nonalert_streams.add(ls)
                vis_all_target_streams.add(ls)
                if host_streams[ls]["is_ortho"]:
                    vis_ortho_streams.add(ls)
                else:
                    vis_proc_streams.add(ls)
            elif ls == alert_stream:
                vis_all_target_streams.add(ls)

        if ret_n > 0:
            st = parse_ts_utc(args.get("start_ts"))
            et = parse_ts_utc(args.get("end_ts"))
            off = int(args.get("offset") or 0)
            pat = re.compile(rgx_raw, re.IGNORECASE) if rgx_raw else None
            matched_idx = 0
            taken_raws: list[str] = []

            for eid, sf, ts, raw_full, raw_l, is_core, is_discrim in trows:
                if ls and sf != ls:
                    continue
                if st is not None and ts < st:
                    continue
                if et is not None and ts > et:
                    continue
                if q_l and q_l not in raw_l:
                    continue
                if pat is not None and not pat.search(raw_full):
                    continue
                if matched_idx >= off:
                    taken_raws.append(raw_full)
                    all_returned_rows.add(eid)
                    if is_core:
                        raw_core_rows.add(eid)
                    if is_discrim:
                        strict_ioc_rows.add(eid)

                    if sf in host_streams:
                        vis_nonalert_streams.add(sf)
                        ret_nonalert_streams.add(sf)
                        vis_all_target_streams.add(sf)
                        nonalert_target_rows.add(eid)
                        all_target_rows.add(eid)

                        if host_streams[sf]["is_ortho"]:
                            vis_ortho_streams.add(sf)
                            ortho_stream_rows.add(eid)
                        else:
                            vis_proc_streams.add(sf)
                            proc_stream_rows.add(eid)

                        if anchor_img and anchor_img in raw_l:
                            anchor_entity_rows.add(eid)
                        else:
                            offanchor_entity_rows.add(eid)

                        if is_anchor_call:
                            anchor_call_rows.add(eid)
                        else:
                            offanchor_call_rows.add(eid)
                    elif sf == alert_stream:
                        vis_all_target_streams.add(sf)
                        alert_target_rows.add(eid)
                        all_target_rows.add(eid)
                    else:
                        assert not sf.startswith(host + "/"), f"Unexpected target stream {sf}"
                        peer_rows.add(eid)

                    if len(taken_raws) >= ret_n:
                        break
                matched_idx += 1

            assert len(taken_raws) == ret_n, (
                f"Replay row-count mismatch on {tid}: expected {ret_n}, got {len(taken_raws)}"
            )

            # Positional verification against saved preview slices (`rows`, `rows_preview_first15`, `rows_preview_last5`)
            trs = t0["tool_result_summary"]
            for rk in ("rows", "rows_preview_first15", "rows_preview_last5"):
                saved_list = trs.get(rk) or []
                if not saved_list:
                    continue
                if rk == "rows":
                    ref_slice = taken_raws
                elif rk == "rows_preview_first15":
                    ref_slice = taken_raws[: len(saved_list)]
                else:
                    ref_slice = taken_raws[-len(saved_list) :]
                for rr, ref_raw in zip(saved_list, ref_slice):
                    raw_s = str(rr.get("raw") or "") if isinstance(rr, dict) else str(rr)
                    preview_checked += 1
                    idx_b = raw_s.find("{")
                    frag = (raw_s[idx_b:] if idx_b >= 0 else raw_s).rstrip(".").strip()
                    if frag in ref_raw:
                        preview_matched += 1

    assert preview_checked == preview_matched, (
        f"Positional preview mismatch on {tid}: {preview_matched}/{preview_checked}"
    )

    return {
        "verdict": str((rec.get("submission") or {}).get("verdict") or "NONE"),
        "verdict_correct": bool(rec["score"]["verdict_correct"]),
        "calls": int(rec["metrics"]["calls"]),
        "search_calls": n_search_calls,
        "anchor_calls": n_anchor_calls,
        "offanchor_calls": n_offanchor_calls,
        "total_tokens": int(rec["metrics"]["total_tokens"]),
        "total_call_returned_rows": total_call_returned_rows,
        "preview_checked": preview_checked,
        "preview_matched": preview_matched,
        "qterms_nostop": extract_qterms_nostop(rec),
        "qterms_raw": extract_qterms_raw(rec),
        "raw_arg_streams": extract_raw_arg_streams(rec),
        "vis_nonalert_streams": vis_nonalert_streams,
        "ret_nonalert_streams": ret_nonalert_streams,
        "vis_all_target_streams": vis_all_target_streams,
        "vis_ortho_streams": vis_ortho_streams,
        "vis_proc_streams": vis_proc_streams,
        "nonalert_target_rows": nonalert_target_rows,
        "alert_target_rows": alert_target_rows,
        "all_target_rows": all_target_rows,
        "peer_rows": peer_rows,
        "all_returned_rows": all_returned_rows,
        "anchor_entity_rows": anchor_entity_rows,
        "offanchor_entity_rows": offanchor_entity_rows,
        "anchor_call_rows": anchor_call_rows,
        "offanchor_call_rows": offanchor_call_rows,
        "ortho_stream_rows": ortho_stream_rows,
        "proc_stream_rows": proc_stream_rows,
        "raw_core_rows": raw_core_rows,
        "strict_ioc_rows": strict_ioc_rows,
    }


def summarize_set_family(sets_by_task: list[list[set[Any]]]) -> dict[str, Any]:
    """Compute pairwise Jaccard & OverlapCoeff across K=5 rollouts with explicit empty-set rules.

    Three transparent empty-set conventions:
      1. `incl_empty`:      J(empty, empty) = 1.0, J(empty, non-empty) = 0.0;
                            OC(empty, empty) = 1.0, OC(empty, non-empty) = 0.0.
      2. `excl_empty_both`: excludes (empty, empty) pairs (exact rule used in the paper for `QTerm-Jaccard`!).
      3. `both_nonempty`:   conditions strictly on pairs with |A| > 0 and |B| > 0 (well-defined min(|A|,|B|) > 0).
    """
    n_tasks = len(sets_by_task)
    n_runs = sum(len(x) for x in sets_by_task)
    empty_runs = sum(1 for task_sets in sets_by_task for s in task_sets if not s)

    ee_pairs = 0
    oe_pairs = 0
    bne_pairs = 0

    task_j_incl: list[float] = []
    task_j_excl_ee: list[float] = []
    task_j_bne: list[float] = []

    pool_j_incl: list[float] = []
    pool_j_excl_ee: list[float] = []
    pool_j_bne: list[float] = []

    task_oc_incl: list[float] = []
    task_oc_excl_ee: list[float] = []
    task_oc_bne: list[float] = []

    pool_oc_incl: list[float] = []
    pool_oc_excl_ee: list[float] = []
    pool_oc_bne: list[float] = []

    per_task_j_excl_ee_or_none: list[float | None] = []
    per_task_oc_bne_or_none: list[float | None] = []

    for task_sets in sets_by_task:
        tj_i, tj_e, tj_b = [], [], []
        toc_i, toc_e, toc_b = [], [], []
        for a, b in combinations(task_sets, 2):
            if not a and not b:
                ee_pairs += 1
                jv, ocv = 1.0, 1.0
                tj_i.append(jv)
                pool_j_incl.append(jv)
                toc_i.append(ocv)
                pool_oc_incl.append(ocv)
            elif not a or not b:
                oe_pairs += 1
                jv, ocv = 0.0, 0.0
                tj_i.append(jv)
                tj_e.append(jv)
                pool_j_incl.append(jv)
                pool_j_excl_ee.append(jv)
                toc_i.append(ocv)
                toc_e.append(ocv)
                pool_oc_incl.append(ocv)
                pool_oc_excl_ee.append(ocv)
            else:
                bne_pairs += 1
                inter = len(a & b)
                jv = inter / len(a | b)
                ocv = inter / min(len(a), len(b))
                tj_i.append(jv)
                tj_e.append(jv)
                tj_b.append(jv)
                pool_j_incl.append(jv)
                pool_j_excl_ee.append(jv)
                pool_j_bne.append(jv)
                toc_i.append(ocv)
                toc_e.append(ocv)
                toc_b.append(ocv)
                pool_oc_incl.append(ocv)
                pool_oc_excl_ee.append(ocv)
                pool_oc_bne.append(ocv)

        task_j_incl.append(statistics.mean(tj_i))
        task_oc_incl.append(statistics.mean(toc_i))
        if tj_e:
            m_je = statistics.mean(tj_e)
            task_j_excl_ee.append(m_je)
            per_task_j_excl_ee_or_none.append(m_je)
            task_oc_excl_ee.append(statistics.mean(toc_e))
        else:
            per_task_j_excl_ee_or_none.append(None)
        if tj_b:
            m_jb = statistics.mean(tj_b)
            m_ocb = statistics.mean(toc_b)
            task_j_bne.append(m_jb)
            task_oc_bne.append(m_ocb)
            per_task_oc_bne_or_none.append(m_ocb)
        else:
            per_task_oc_bne_or_none.append(None)

    def _pct(vals: list[float]) -> float | None:
        return round(100.0 * statistics.mean(vals), 4) if vals else None

    return {
        "n_tasks": n_tasks,
        "n_runs": n_runs,
        "empty_runs": empty_runs,
        "total_pairs": ee_pairs + oe_pairs + bne_pairs,
        "empty_empty_pairs": ee_pairs,
        "one_empty_pairs": oe_pairs,
        "both_nonempty_pairs": bne_pairs,
        "valid_tasks_excl_ee": len(task_j_excl_ee),
        "valid_tasks_both_ne": len(task_j_bne),
        "jaccard_per_task_incl_empty_pct": _pct(task_j_incl),
        "jaccard_pooled_incl_empty_pct": _pct(pool_j_incl),
        "jaccard_per_task_excl_ee_pct": _pct(task_j_excl_ee),
        "jaccard_pooled_excl_ee_pct": _pct(pool_j_excl_ee),
        "jaccard_per_task_both_ne_pct": _pct(task_j_bne),
        "jaccard_pooled_both_ne_pct": _pct(pool_j_bne),
        "overlap_coeff_per_task_incl_empty_pct": _pct(task_oc_incl),
        "overlap_coeff_pooled_incl_empty_pct": _pct(pool_oc_incl),
        "overlap_coeff_per_task_excl_ee_pct": _pct(task_oc_excl_ee),
        "overlap_coeff_pooled_excl_ee_pct": _pct(pool_oc_excl_ee),
        "overlap_coeff_per_task_both_ne_pct": _pct(task_oc_bne),
        "overlap_coeff_pooled_both_ne_pct": _pct(pool_oc_bne),
        "_per_task_j_excl_ee": per_task_j_excl_ee_or_none,
        "_per_task_oc_bne": per_task_oc_bne_or_none,
    }


def summarize_paired_gap(vec_a: list[float], vec_b: list[float]) -> dict[str, Any]:
    """Summarize per-task differences d_t = (A_t - B_t) in percentage points (0..100 scale)."""
    assert len(vec_a) == len(vec_b) and len(vec_a) > 0
    diffs_pp = [100.0 * (a - b) for a, b in zip(vec_a, vec_b)]
    return {
        "n_tasks": len(diffs_pp),
        "mean_gap_pp": round(statistics.mean(diffs_pp), 4),
        "min_gap_pp": round(min(diffs_pp), 4),
        "median_gap_pp": round(statistics.median(diffs_pp), 4),
        "max_gap_pp": round(max(diffs_pp), 4),
        "per_task_gaps_pp": [round(d, 4) for d in diffs_pp],
        "sign_test": exact_sign_test(diffs_pp),
        "wilcoxon": exact_wilcoxon_signed_rank(diffs_pp),
    }


def main() -> None:
    meta, view_rows = load_c3b_db_bundle()

    # Audit complete vs partial K=5 files across archived + Step-3 extension cohorts
    all_k5_files = sorted(K5_DIR.rglob("*.json"))
    partial_files = [p for p in all_k5_files if "glm-5.4_t07" in str(p) and "C3-06B" in p.name]
    complete_archive_files = [p for p in all_k5_files if p not in set(partial_files)]
    ext_glm_files = sorted(K5_EXT_GLM_DIR.glob("WIN-OPTC-V3-C3-*.json"))
    assert len(all_k5_files) == 127, len(all_k5_files)
    assert len(partial_files) == 2, len(partial_files)
    assert len(complete_archive_files) == 125, len(complete_archive_files)
    assert len(ext_glm_files) == 25, len(ext_glm_files)
    canonical_150_manifest: list[str] = []

    endpoints_out: dict[str, Any] = {}
    all_cells_qterm: list[float] = []
    all_cells_stream_vis: list[float] = []
    all_cells_stream_ret: list[float] = []
    all_cells_stream_arg: list[float] = []
    all_cells_row_na: list[float] = []
    all_cells_row_oc: list[float] = []

    gpt_cells_qterm: list[float] = []
    gpt_cells_stream_vis: list[float] = []
    gpt_cells_row_na: list[float] = []
    gpt_cells_row_oc: list[float] = []

    total_search_calls_replayed = 0
    total_rows_replayed = 0
    total_preview_checked = 0
    total_preview_matched = 0

    per_endpoint_task_map: dict[str, dict[str, dict[str, Any]]] = {}

    for model_name, subdir, n_tasks in ENDPOINT_SPECS:
        tids = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, n_tasks + 1)]
        per_endpoint_task_map[model_name] = {}

        set_families: dict[str, list[list[set[Any]]]] = {
            k: []
            for k in (
                "qterms_nostop",
                "qterms_raw",
                "vis_nonalert_streams",
                "ret_nonalert_streams",
                "vis_all_target_streams",
                "raw_arg_streams",
                "vis_proc_streams",
                "vis_ortho_streams",
                "nonalert_target_rows",
                "all_target_rows",
                "alert_target_rows",
                "all_returned_rows",
                "anchor_entity_rows",
                "offanchor_entity_rows",
                "anchor_call_rows",
                "offanchor_call_rows",
                "proc_stream_rows",
                "ortho_stream_rows",
                "raw_core_rows",
                "strict_ioc_rows",
            )
        }

        verdict_agrees: list[float] = []
        verdict_entropies: list[float] = []
        unan_wrong = 0
        pass_1_list, pass_5_list = [], []
        sexp_1_list, sexp_5_list = [], []
        cum_q1_list, cum_q5_list = [], []
        pass_k_lists: dict[int, list[float]] = {k: [] for k in range(1, 6)}
        sexp_k_lists: dict[int, list[float]] = {k: [] for k in range(1, 6)}
        cum_qk_lists: dict[int, list[float]] = {k: [] for k in range(1, 6)}
        cum_fams: dict[str, dict[int, list[float]]] = {
            fk: {k: [] for k in range(1, 6)}
            for fk in ("qterms_raw", "qterms_nostop", "vis_nonalert_streams", "nonalert_target_rows", "raw_core_rows", "strict_ioc_rows")
        }
        rollout_na_row_counts: list[int] = []
        rollout_anc_row_shares: list[float] = []
        rollout_ortho_row_shares: list[float] = []
        rollout_offanc_call_ratios: list[float] = []
        pair_inter_anc_shares_by_task: list[float] = []
        empty_qterm_run_ids: list[str] = []
        remcov_by_task: dict[int, list[float]] = {k: [] for k in range(2, 6)}
        k1_saturated_starts = 0
        funnel_counts: dict[str, int] = {
            "new_qterm": 0, "new_stream": 0, "new_core": 0,
            "first_ioc_num": 0, "first_ioc_den": 0, "subseq_det_among_4a": 0,
            "subseq_det_after_miss_num": 0, "subseq_det_after_miss_den": 0,
            "tasks_ioc": 0, "tasks_det": 0, "tasks_all_miss_among_ioc": 0,
        }

        per_task_records: list[dict[str, Any]] = []

        for tid in tids:
            use_ext = (model_name == "glm-5.4" and tid in GLM_EXT_TIDS)
            src_dir = K5_EXT_GLM_DIR if use_ext else (K5_DIR / subdir)
            run_paths = [src_dir / f"{tid}_r{r}.json" for r in range(1, 6)]
            for rp in run_paths:
                assert rp.is_file(), f"Missing canonical K=5 trajectory: {rp}"
                assert rp not in set(partial_files), f"Refusing partial run: {rp}"
                canonical_150_manifest.append(rp.relative_to(get_traj_root()).as_posix())
            recs = [json.loads(rp.read_text(encoding="utf-8")) for rp in run_paths]
            reps = [replay_rollout(rec, meta[tid], view_rows[tid]) for rec in recs]

            for idx_r, rep in enumerate(reps, 1):
                total_search_calls_replayed += rep["search_calls"]
                total_rows_replayed += rep["total_call_returned_rows"]
                total_preview_checked += rep["preview_checked"]
                total_preview_matched += rep["preview_matched"]
                if not rep["qterms_nostop"]:
                    empty_qterm_run_ids.append(f"{tid}_r{idx_r}")

                n_na = len(rep["nonalert_target_rows"])
                assert n_na > 0, f"Unexpected 0 non-alert target rows on {subdir}/{tid}_r{idx_r}"
                rollout_na_row_counts.append(n_na)
                rollout_anc_row_shares.append(len(rep["anchor_entity_rows"]) / n_na)
                rollout_ortho_row_shares.append(len(rep["ortho_stream_rows"]) / n_na)
                rollout_offanc_call_ratios.append(rep["offanchor_calls"] / max(1, rep["search_calls"]))

            for fk in set_families:
                set_families[fk].append([rep[fk] for rep in reps])

            # Verdict concentration & Pass@k / StrictIOC-Exp@k
            vs = [rep["verdict"] for rep in reps]
            va = sum(1 for a, b in combinations(vs, 2) if a == b) / 10.0
            vc_counts: dict[str, int] = {}
            for v in vs:
                vc_counts[v] = vc_counts.get(v, 0) + 1
            ent = -sum((cnt / 5.0) * math.log2(cnt / 5.0) for cnt in vc_counts.values())
            verdict_agrees.append(va)
            verdict_entropies.append(ent)

            c_pass = sum(1 for rep in reps if rep["verdict_correct"])
            c_sexp = sum(1 for rep in reps if len(rep["strict_ioc_rows"]) > 0)
            if c_pass == 0:
                unan_wrong += 1
            if c_sexp > 0:
                funnel_counts["tasks_ioc"] += 1
                if c_pass == 0:
                    funnel_counts["tasks_all_miss_among_ioc"] += 1
            if c_pass > 0:
                funnel_counts["tasks_det"] += 1

            # Ceiling-normalized RemCovGain@2..5 over unsaturated starts (exact 5!=120 perms)
            s_all = len(meta[tid]["host_streams"])
            k1_saturated_starts += sum(1 for rep in reps if len(rep["vis_nonalert_streams"]) >= s_all)
            unsat_vals: dict[int, list[float]] = {k_val: [] for k_val in range(2, 6)}
            for perm in permutations(range(5)):
                s1 = reps[perm[0]]["vis_nonalert_streams"]
                if len(s1) >= s_all:
                    continue
                cur_s = set(s1)
                denom_s = float(s_all - len(s1))
                for k_val in range(2, 6):
                    cur_s |= reps[perm[k_val - 1]]["vis_nonalert_streams"]
                    unsat_vals[k_val].append((len(cur_s) - len(s1)) / denom_s)
            for k_val in range(2, 6):
                if unsat_vals[k_val]:
                    remcov_by_task[k_val].append(statistics.mean(unsat_vals[k_val]))

            # 50-start observational conversion funnel (Tables 4 & 21)
            for r0 in range(5):
                others = [r for r in range(5) if r != r0]
                if set().union(*(reps[r]["qterms_raw"] for r in others)) - reps[r0]["qterms_raw"]:
                    funnel_counts["new_qterm"] += 1
                if set().union(*(reps[r]["vis_nonalert_streams"] for r in others)) - reps[r0]["vis_nonalert_streams"]:
                    funnel_counts["new_stream"] += 1
                if set().union(*(reps[r]["raw_core_rows"] for r in others)) - reps[r0]["raw_core_rows"]:
                    funnel_counts["new_core"] += 1
                if len(reps[r0]["strict_ioc_rows"]) == 0:
                    funnel_counts["first_ioc_den"] += 1
                    if any(len(reps[r]["strict_ioc_rows"]) > 0 for r in others):
                        funnel_counts["first_ioc_num"] += 1
                        if any(reps[r]["verdict_correct"] for r in others):
                            funnel_counts["subseq_det_among_4a"] += 1
                if not reps[r0]["verdict_correct"]:
                    funnel_counts["subseq_det_after_miss_den"] += 1
                    if any(reps[r]["verdict_correct"] for r in others):
                        funnel_counts["subseq_det_after_miss_num"] += 1
            pass_1_list.append(unbiased_pass_at_k(5, c_pass, 1))
            pass_5_list.append(unbiased_pass_at_k(5, c_pass, 5))
            sexp_1_list.append(unbiased_pass_at_k(5, c_sexp, 1))
            sexp_5_list.append(unbiased_pass_at_k(5, c_sexp, 5))
            for k_val in range(1, 6):
                pass_k_lists[k_val].append(unbiased_pass_at_k(5, c_pass, k_val))
                sexp_k_lists[k_val].append(unbiased_pass_at_k(5, c_sexp, k_val))

            raw_qsets = [rep["qterms_raw"] for rep in reps]
            cum_q1_list.append(statistics.mean(len(s) for s in raw_qsets))
            cum_q5_list.append(float(len(set().union(*raw_qsets))))
            for k_val in range(1, 6):
                combs = list(combinations(raw_qsets, k_val))
                cum_qk_lists[k_val].append(statistics.mean(len(set().union(*c)) for c in combs))
            for fk in cum_fams:
                fsets = [rep[fk] for rep in reps]
                for k_val in range(1, 6):
                    combs = list(combinations(fsets, k_val))
                    cum_fams[fk][k_val].append(statistics.mean(len(set().union(*c)) for c in combs))

            # Anchor share inside pairwise non-alert row intersections
            pair_anc_sh = []
            for r_a, r_b in combinations(reps, 2):
                inter_na = r_a["nonalert_target_rows"] & r_b["nonalert_target_rows"]
                if inter_na:
                    inter_anc = r_a["anchor_entity_rows"] & r_b["anchor_entity_rows"]
                    pair_anc_sh.append(len(inter_anc) / len(inter_na))
            mean_inter_anc_sh = statistics.mean(pair_anc_sh) if pair_anc_sh else 0.0
            pair_inter_anc_shares_by_task.append(mean_inter_anc_sh)

            # Task-level primary overlaps
            q_ne = [
                len(a & b) / len(a | b)
                for a, b in combinations([rep["qterms_nostop"] for rep in reps], 2)
                if (a or b)
            ]
            assert len(q_ne) > 0
            t_qj = statistics.mean(q_ne)
            t_sj_vis = statistics.mean(
                len(a & b) / len(a | b)
                for a, b in combinations([rep["vis_nonalert_streams"] for rep in reps], 2)
            )
            t_sj_ret = statistics.mean(
                len(a & b) / len(a | b)
                for a, b in combinations([rep["ret_nonalert_streams"] for rep in reps], 2)
            )
            t_sj_arg = statistics.mean(
                len(a & b) / len(a | b)
                for a, b in combinations([rep["raw_arg_streams"] for rep in reps], 2)
            )
            t_rj_na = statistics.mean(
                len(a & b) / len(a | b)
                for a, b in combinations([rep["nonalert_target_rows"] for rep in reps], 2)
            )
            t_rj_all = statistics.mean(
                len(a & b) / len(a | b)
                for a, b in combinations([rep["all_target_rows"] for rep in reps], 2)
            )
            t_oc_na = statistics.mean(
                len(a & b) / min(len(a), len(b))
                for a, b in combinations([rep["nonalert_target_rows"] for rep in reps], 2)
            )
            t_oc_all = statistics.mean(
                len(a & b) / min(len(a), len(b))
                for a, b in combinations([rep["all_target_rows"] for rep in reps], 2)
            )

            t_rec = {
                "task_id": tid,
                "host": meta[tid]["host"],
                "anchor_img": meta[tid]["anchor_img"],
                "n_correct_of_5": c_pass,
                "n_strict_ioc_exposed_of_5": c_sexp,
                "verdict_agree_pct": round(100.0 * va, 4),
                "qterm_jaccard_excl_ee_pct": round(100.0 * t_qj, 4),
                "qterm_nonempty_pairs": len(q_ne),
                "target_stream_visited_jaccard_pct": round(100.0 * t_sj_vis, 4),
                "target_stream_returned_jaccard_pct": round(100.0 * t_sj_ret, 4),
                "raw_arg_stream_jaccard_pct": round(100.0 * t_sj_arg, 4),
                "target_row_nonalert_jaccard_pct": round(100.0 * t_rj_na, 4),
                "target_row_all_jaccard_pct": round(100.0 * t_rj_all, 4),
                "target_row_nonalert_overlap_coeff_pct": round(100.0 * t_oc_na, 4),
                "target_row_all_overlap_coeff_pct": round(100.0 * t_oc_all, 4),
                "gap_vis_stream_minus_qterm_pp": round(100.0 * (t_sj_vis - t_qj), 4),
                "gap_raw_arg_stream_minus_qterm_pp": round(100.0 * (t_sj_arg - t_qj), 4),
                "gap_nonalert_row_minus_qterm_pp": round(100.0 * (t_rj_na - t_qj), 4),
                "rollout_nonalert_row_counts": [len(rep["nonalert_target_rows"]) for rep in reps],
                "rollout_alert_row_counts": [len(rep["alert_target_rows"]) for rep in reps],
                "rollout_peer_row_counts": [len(rep["peer_rows"]) for rep in reps],
                "rollout_visited_nonalert_stream_counts": [len(rep["vis_nonalert_streams"]) for rep in reps],
                "mean_anchor_entity_row_share_pct": round(
                    100.0 * statistics.mean(len(rep["anchor_entity_rows"]) / len(rep["nonalert_target_rows"]) for rep in reps),
                    4,
                ),
                "mean_pairwise_intersection_anchor_share_pct": round(100.0 * mean_inter_anc_sh, 4),
                "mean_ortho_row_share_pct": round(
                    100.0 * statistics.mean(len(rep["ortho_stream_rows"]) / len(rep["nonalert_target_rows"]) for rep in reps),
                    4,
                ),
            }
            per_task_records.append(t_rec)
            per_endpoint_task_map[model_name][tid] = t_rec

        fam_summaries = {fk: summarize_set_family(fsets) for fk, fsets in set_families.items()}

        q_vec = [float(x) for x in fam_summaries["qterms_nostop"]["_per_task_j_excl_ee"] if x is not None]
        sv_vec = [float(x) for x in fam_summaries["vis_nonalert_streams"]["_per_task_j_excl_ee"] if x is not None]
        sr_vec = [float(x) for x in fam_summaries["ret_nonalert_streams"]["_per_task_j_excl_ee"] if x is not None]
        sa_vec = [float(x) for x in fam_summaries["raw_arg_streams"]["_per_task_j_excl_ee"] if x is not None]
        rna_vec = [float(x) for x in fam_summaries["nonalert_target_rows"]["_per_task_j_excl_ee"] if x is not None]
        rall_vec = [float(x) for x in fam_summaries["all_target_rows"]["_per_task_j_excl_ee"] if x is not None]
        ocna_vec = [float(x) for x in fam_summaries["nonalert_target_rows"]["_per_task_oc_bne"] if x is not None]

        # Ensure zero empty sets on primary stream and row sets
        assert fam_summaries["vis_nonalert_streams"]["empty_runs"] == 0
        assert fam_summaries["ret_nonalert_streams"]["empty_runs"] == 0
        assert fam_summaries["nonalert_target_rows"]["empty_runs"] == 0
        assert fam_summaries["all_target_rows"]["empty_runs"] == 0

        all_cells_qterm.extend(q_vec)
        all_cells_stream_vis.extend(sv_vec)
        all_cells_stream_ret.extend(sr_vec)
        all_cells_stream_arg.extend(sa_vec)
        all_cells_row_na.extend(rna_vec)
        all_cells_row_oc.extend(ocna_vec)
        if model_name.startswith("gpt-"):
            gpt_cells_qterm.extend(q_vec)
            gpt_cells_stream_vis.extend(sv_vec)
            gpt_cells_row_na.extend(rna_vec)
            gpt_cells_row_oc.extend(ocna_vec)

        clean_fams = {
            fk: {k: v for k, v in fv.items() if not k.startswith("_")}
            for fk, fv in fam_summaries.items()
        }

        qm1 = statistics.mean(cum_q1_list)
        qm5 = statistics.mean(cum_q5_list)

        endpoints_out[model_name] = {
            "subdir": subdir,
            "n_tasks": n_tasks,
            "n_runs": n_tasks * 5,
            "n_pairs": n_tasks * 10,
            "outcomes": {
                "verdict_agree_pct": round(100.0 * statistics.mean(verdict_agrees), 4),
                "verdict_entropy_bits": round(statistics.mean(verdict_entropies), 4),
                "unanimous_wrong_tasks": unan_wrong,
                "pass_at_1_pct": round(100.0 * statistics.mean(pass_1_list), 4),
                "pass_at_5_pct": round(100.0 * statistics.mean(pass_5_list), 4),
                "strict_ioc_exp_at_1_pct": round(100.0 * statistics.mean(sexp_1_list), 4),
                "strict_ioc_exp_at_5_pct": round(100.0 * statistics.mean(sexp_5_list), 4),
                "cum_unique_qterms_at_1": round(qm1, 4),
                "cum_unique_qterms_at_5": round(qm5, 4),
                "cum_unique_qterms_growth_x": round(qm5 / max(1e-9, qm1), 4),
                "pass_at_k_curve": [round(100.0 * statistics.mean(pass_k_lists[k]), 2) for k in range(1, 6)],
                "strict_ioc_exp_at_k_curve": [round(100.0 * statistics.mean(sexp_k_lists[k]), 2) for k in range(1, 6)],
                "cum_unique_qterms_at_k_curve": [round(statistics.mean(cum_qk_lists[k]), 2) for k in range(1, 6)],
                "symmetric_cumulative_growth": {
                    fk: {
                        "curve": [round(statistics.mean(cum_fams[fk][k]), 2) for k in range(1, 6)],
                        "at_1": round(statistics.mean(cum_fams[fk][1]), 2),
                        "at_5": round(statistics.mean(cum_fams[fk][5]), 2),
                        "growth_x": round(statistics.mean(cum_fams[fk][5]) / max(1e-9, statistics.mean(cum_fams[fk][1])), 2),
                    }
                    for fk in cum_fams
                },
                "remcov_gain_pct": {
                    f"at_{k_val}": round(100.0 * statistics.mean(remcov_by_task[k_val]), 2) for k_val in range(2, 6)
                },
                "k1_saturated_starts": k1_saturated_starts,
                "conversion_funnel": funnel_counts,
            },
            "rollout_evidence_profile": {
                "mean_nonalert_target_rows_per_run": round(statistics.mean(rollout_na_row_counts), 2),
                "median_nonalert_target_rows_per_run": round(float(statistics.median(rollout_na_row_counts)), 2),
                "min_nonalert_target_rows_per_run": min(rollout_na_row_counts),
                "max_nonalert_target_rows_per_run": max(rollout_na_row_counts),
                "mean_anchor_entity_share_of_returned_rows_pct": round(100.0 * statistics.mean(rollout_anc_row_shares), 2),
                "mean_anchor_entity_share_of_pairwise_shared_rows_pct": round(
                    100.0 * statistics.mean(pair_inter_anc_shares_by_task), 2
                ),
                "mean_ortho_stream_share_of_returned_rows_pct": round(100.0 * statistics.mean(rollout_ortho_row_shares), 2),
                "mean_offanchor_call_ratio_pct": round(100.0 * statistics.mean(rollout_offanc_call_ratios), 2),
                "empty_qterm_nostop_runs": empty_qterm_run_ids,
            },
            "overlap_families": clean_fams,
            "gap_tests_vs_qterm_excl_ee": {
                "target_stream_visited_minus_qterm": summarize_paired_gap(sv_vec, q_vec),
                "target_stream_returned_minus_qterm": summarize_paired_gap(sr_vec, q_vec),
                "raw_arg_stream_minus_qterm": summarize_paired_gap(sa_vec, q_vec),
                "target_row_nonalert_minus_qterm": summarize_paired_gap(rna_vec, q_vec),
                "target_row_all_minus_qterm": summarize_paired_gap(rall_vec, q_vec),
                "target_row_nonalert_overlap_coeff_minus_qterm": summarize_paired_gap(ocna_vec, q_vec),
            },
            "per_task": per_task_records,
        }

    # Exact parity assertions across all 150 complete runs (30 tasks / 300 rollout pairs)
    assert len(canonical_150_manifest) == 150 and len(set(canonical_150_manifest)) == 150
    assert total_preview_checked == total_preview_matched and total_preview_checked >= 6841
    g62 = endpoints_out["gpt-6.2-sol"]
    g61 = endpoints_out["gpt-6.1-sol"]
    glm = endpoints_out["glm-5.4"]

    assert abs(g62["overlap_families"]["qterms_nostop"]["jaccard_per_task_excl_ee_pct"] - 29.8470) < 0.01
    assert abs(g62["overlap_families"]["qterms_nostop"]["jaccard_pooled_excl_ee_pct"] - 29.8470) < 0.01
    assert abs(g61["overlap_families"]["qterms_nostop"]["jaccard_per_task_excl_ee_pct"] - 39.4239) < 0.01
    assert abs(g61["overlap_families"]["qterms_nostop"]["jaccard_pooled_excl_ee_pct"] - 39.4239) < 0.01

    assert abs(g62["overlap_families"]["raw_arg_streams"]["jaccard_per_task_incl_empty_pct"] - 51.8500) < 0.01
    assert abs(g61["overlap_families"]["raw_arg_streams"]["jaccard_per_task_incl_empty_pct"] - 67.3952) < 0.01

    assert (g62["outcomes"]["verdict_agree_pct"], g62["outcomes"]["pass_at_1_pct"], g62["outcomes"]["pass_at_5_pct"]) == (100.0, 0.0, 0.0)
    assert (g62["outcomes"]["strict_ioc_exp_at_1_pct"], g62["outcomes"]["strict_ioc_exp_at_5_pct"]) == (6.0, 20.0)
    assert (g61["outcomes"]["verdict_agree_pct"], g61["outcomes"]["pass_at_1_pct"], g61["outcomes"]["pass_at_5_pct"]) == (92.0, 26.0, 30.0)
    assert (g61["outcomes"]["strict_ioc_exp_at_1_pct"], g61["outcomes"]["strict_ioc_exp_at_5_pct"]) == (56.0, 70.0)
    assert (glm["outcomes"]["pass_at_1_pct"], glm["outcomes"]["pass_at_5_pct"]) == (48.0, 80.0)
    assert abs(glm["overlap_families"]["qterms_nostop"]["jaccard_per_task_excl_ee_pct"] - 34.88) < 0.05
    assert abs(glm["overlap_families"]["vis_nonalert_streams"]["jaccard_per_task_excl_ee_pct"] - 66.90) < 0.05
    assert abs(glm["overlap_families"]["nonalert_target_rows"]["jaccard_per_task_excl_ee_pct"] - 20.52) < 0.05
    assert abs(glm["overlap_families"]["nonalert_target_rows"]["overlap_coeff_per_task_both_ne_pct"] - 56.27) < 0.05

    # Matched 5-task subset check (C3-01B..05B) across all 3 endpoints to rule out task-subset confounding
    matched_5_tids = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 6)]
    matched_5_summary: dict[str, Any] = {"tasks": matched_5_tids, "by_endpoint": {}}
    for m_name in ("gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4"):
        sub_recs = [per_endpoint_task_map[m_name][t] for t in matched_5_tids]
        matched_5_summary["by_endpoint"][m_name] = {
            "qterm_jaccard_excl_ee_pct": round(statistics.mean(r["qterm_jaccard_excl_ee_pct"] for r in sub_recs), 4),
            "target_stream_visited_jaccard_pct": round(statistics.mean(r["target_stream_visited_jaccard_pct"] for r in sub_recs), 4),
            "raw_arg_stream_jaccard_pct": round(statistics.mean(r["raw_arg_stream_jaccard_pct"] for r in sub_recs), 4),
            "target_row_nonalert_jaccard_pct": round(statistics.mean(r["target_row_nonalert_jaccard_pct"] for r in sub_recs), 4),
            "target_row_nonalert_overlap_coeff_pct": round(
                statistics.mean(r["target_row_nonalert_overlap_coeff_pct"] for r in sub_recs), 4
            ),
        }
    g62_vs_glm_row_j = summarize_paired_gap(
        [per_endpoint_task_map["gpt-6.2-sol"][t]["target_row_nonalert_jaccard_pct"] / 100.0 for t in matched_5_tids],
        [per_endpoint_task_map["glm-5.4"][t]["target_row_nonalert_jaccard_pct"] / 100.0 for t in matched_5_tids],
    )
    g61_vs_glm_row_j = summarize_paired_gap(
        [per_endpoint_task_map["gpt-6.1-sol"][t]["target_row_nonalert_jaccard_pct"] / 100.0 for t in matched_5_tids],
        [per_endpoint_task_map["glm-5.4"][t]["target_row_nonalert_jaccard_pct"] / 100.0 for t in matched_5_tids],
    )
    matched_5_summary["paired_gpt62_minus_glm54_row_jaccard"] = g62_vs_glm_row_j
    matched_5_summary["paired_gpt61_minus_glm54_row_jaccard"] = g61_vs_glm_row_j

    payload = {
        "metadata": {
            "description": "Offline deterministic UTC SQLite replay evidence-set overlap audit on full symmetric 150 complete K=5 runs",
            "total_k5_archive_runs": 127,
            "step3_glm54_extension_runs": 25,
            "complete_k5_runs": 150,
            "excluded_partial_runs": [p.relative_to(get_traj_root()).as_posix() for p in partial_files],
            "canonical_150_manifest": canonical_150_manifest,
            "complete_task_cells": 30,
            "within_task_rollout_pairs": 300,
            "total_search_logs_calls_replayed": total_search_calls_replayed,
            "total_returned_rows_replayed": total_rows_replayed,
            "replay_count_mismatches": 0,
            "positional_saved_preview_rows_checked": total_preview_checked,
            "positional_saved_preview_rows_matched": total_preview_matched,
            "positional_saved_preview_alignment_pct": 100.0,
            "zero_empty_set_confirmation": {
                "vis_nonalert_streams_empty_runs": 0,
                "ret_nonalert_streams_empty_runs": 0,
                "nonalert_target_rows_empty_runs": 0,
                "all_target_rows_empty_runs": 0,
            },
        },
        "parity_assertions_passed": True,
        "endpoints": endpoints_out,
        "matched_c3_01b_to_05b_comparison": matched_5_summary,
        "pooled_task_cells": {
            "all_30_task_cells": {
                "target_stream_visited_minus_qterm": summarize_paired_gap(all_cells_stream_vis, all_cells_qterm),
                "target_stream_returned_minus_qterm": summarize_paired_gap(all_cells_stream_ret, all_cells_qterm),
                "raw_arg_stream_minus_qterm": summarize_paired_gap(all_cells_stream_arg, all_cells_qterm),
                "target_row_nonalert_minus_qterm": summarize_paired_gap(all_cells_row_na, all_cells_qterm),
                "target_row_nonalert_overlap_coeff_minus_qterm": summarize_paired_gap(all_cells_row_oc, all_cells_qterm),
            },
            "gpt_20_task_cells": {
                "target_stream_visited_minus_qterm": summarize_paired_gap(gpt_cells_stream_vis, gpt_cells_qterm),
                "target_row_nonalert_minus_qterm": summarize_paired_gap(gpt_cells_row_na, gpt_cells_qterm),
                "target_row_nonalert_overlap_coeff_minus_qterm": summarize_paired_gap(gpt_cells_row_oc, gpt_cells_qterm),
            },
        },
    }

    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    # Print concise verification report
    print("=" * 116)
    print("OFFLINE K=5 DETERMINISTIC SQLITE REPLAY EVIDENCE-SET OVERLAP AUDIT (150 COMPLETE RUNS / 30 TASKS / 300 PAIRS)")
    print("=" * 116)
    print(
        f"Replay Verification: calls={total_search_calls_replayed} | rows_replayed={total_rows_replayed:,} | "
        f"errors=0 | positional_preview_match={total_preview_matched}/{total_preview_checked} (100.0%)"
    )
    print(
        "Empty-Set Audit (Primary Evidence Sets): 0/150 rollouts have 0 non-alert target rows, "
        "0/150 have 0 all-target rows, 0/150 have 0 visited/returned non-alert target streams."
    )
    print("-" * 116)
    hdr = (
        f"{'Endpoint':12s} | {'T(Pairs)':8s} | {'QTerm-J (pool)':15s} | {'VisStrm-J':9s} | {'RetStrm-J':9s} | "
        f"{'ArgStrm-J':9s} | {'Row-J(NA)':9s} | {'Row-OvC':8s} | {'VAgree':7s} | {'IOC@1->5':10s} | {'Pass@1->5':10s}"
    )
    print(hdr)
    print("-" * 116)
    for m_name, _, _ in ENDPOINT_SPECS:
        ep = endpoints_out[m_name]
        f = ep["overlap_families"]
        o = ep["outcomes"]
        qt_t = f["qterms_nostop"]["jaccard_per_task_excl_ee_pct"]
        qt_p = f["qterms_nostop"]["jaccard_pooled_excl_ee_pct"]
        sv = f["vis_nonalert_streams"]["jaccard_per_task_excl_ee_pct"]
        sr = f["ret_nonalert_streams"]["jaccard_per_task_excl_ee_pct"]
        sa = f["raw_arg_streams"]["jaccard_per_task_excl_ee_pct"]
        rj = f["nonalert_target_rows"]["jaccard_per_task_excl_ee_pct"]
        roc = f["nonalert_target_rows"]["overlap_coeff_per_task_both_ne_pct"]
        print(
            f"{m_name:12s} | {ep['n_tasks']:2d} ({ep['n_pairs']:3d}) | {qt_t:5.2f}% ({qt_p:5.2f}%) | "
            f"{sv:8.2f}% | {sr:8.2f}% | {sa:8.2f}% | {rj:8.2f}% | {roc:7.2f}% | "
            f"{o['verdict_agree_pct']:6.1f}% | {o['strict_ioc_exp_at_1_pct']:4.1f}->{o['strict_ioc_exp_at_5_pct']:4.1f}% | "
            f"{o['pass_at_1_pct']:4.1f}->{o['pass_at_5_pct']:4.1f}%"
        )
    print("-" * 116)
    for m_name, _, _ in ENDPOINT_SPECS:
        ep = endpoints_out[m_name]
        gt = ep["gap_tests_vs_qterm_excl_ee"]
        print(f"\n[{m_name}] Paired Per-Task Gaps vs QTerm-Jaccard (T={ep['n_tasks']}):")
        for gk, glbl in [
            ("target_stream_visited_minus_qterm", "VisTargetStream - QTerm"),
            ("target_stream_returned_minus_qterm", "RetTargetStream - QTerm"),
            ("raw_arg_stream_minus_qterm", "RawArgStream    - QTerm"),
            ("target_row_nonalert_minus_qterm", "NonAlertRowJacc - QTerm"),
            ("target_row_nonalert_overlap_coeff_minus_qterm", "NonAlertRowOvC  - QTerm"),
        ]:
            g = gt[gk]
            st = g["sign_test"]
            wx = g["wilcoxon"]
            print(
                f"  {glbl:25s}: mean={g['mean_gap_pp']:+6.2f}pp "
                f"[min={g['min_gap_pp']:+6.2f}, med={g['median_gap_pp']:+6.2f}, max={g['max_gap_pp']:+6.2f}] | "
                f"sign={st['n_pos']}+/{st['n_neg']}-/{st['n_zero']}t (p_gt={st['p_greater']:.6f}, p_2s={st['p_two_sided']:.6f}) | "
                f"Wilcoxon W+={wx['w_plus']:.1f} (p_gt={wx['p_greater']:.6f}, p_2s={wx['p_two_sided']:.6f})"
            )
    print(f"\nWrote machine-readable JSON: {OUT_JSON} ({OUT_JSON.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
