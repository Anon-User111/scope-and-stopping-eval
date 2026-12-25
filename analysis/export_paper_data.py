#!/usr/bin/env python3
"""Read-only export of verified plot & appendix data directly from frozen 618-run artifacts."""
from __future__ import annotations

import itertools
import json
import math
import sqlite3
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import acl2027_complete_metric_closure as MC
import acl2027_strict_closure_v2 as SC2
import task_specs_v3 as B3

OUT_JSON = OUT_DIR / "paper_data.json"

BILINGUAL_AUDIT_28 = {
    "gpt-6.1-sol/WIN-OPTC-V3-C3-02B.json": "B3b",
    "gpt-6.1-sol/WIN-OPTC-V3-C3-03B.json": "B1",
    "gpt-6.1-sol/WIN-OPTC-V3-C3-06B.json": "B2",
    "gpt-6.1-sol/WIN-OPTC-V3-C3-10B.json": "B2",
    "glm-5.4/WIN-OPTC-V3-C3-01B.json": "B3b",
    "glm-5.4/WIN-OPTC-V3-C3-05B.json": "B2",
    "gpt-6.2-sol_stochastic/WIN-OPTC-V3-C3-02B_r4.json": "B2",
    "gpt-6.2-sol_stochastic/WIN-OPTC-V3-C3-10B_r2.json": "B3a",
    "gpt-6.2-sol_stochastic/WIN-OPTC-V3-C3-10B_r4.json": "B2",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-01B_r4.json": "B2",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-02B_r1.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-02B_r2.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-02B_r3.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-02B_r4.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-02B_r5.json": "B2",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r1.json": "B1",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r2.json": "B1",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r3.json": "B1",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r4.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-03B_r5.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-05B_r1.json": "B1",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-05B_r4.json": "B1",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-08B_r3.json": "B3b",
    "gpt-6.1-sol_stochastic/WIN-OPTC-V3-C3-10B_r5.json": "B3b",
    "glm-5.4_t07/WIN-OPTC-V3-C3-01B_r2.json": "B3a",
    "glm-5.4_t07/WIN-OPTC-V3-C3-01B_r3.json": "B3a",
    "glm-5.4_t07/WIN-OPTC-V3-C3-02B_r2.json": "B3b",
    "glm-5.4_t07/WIN-OPTC-V3-C3-05B_r4.json": "B3b",
}


def load_task_rows_dict():
    con = sqlite3.connect(get_db_path())
    con.row_factory = sqlite3.Row
    task_rows = {}
    for sp in B3.V3_SPECS:
        tid = sp["task_id"]
        vname = f"task_{tid.replace('-', '_')}"
        rows = [dict(r) for r in con.execute(
            f"SELECT id, event_id, ts_epoch, timestamp, source_file, raw, is_core FROM {vname} ORDER BY ts_epoch ASC, id ASC"
        ).fetchall()]
        task_rows[tid] = rows
    con.close()
    return task_rows


def main() -> None:
    print("Loading SQLite task rows via SC2.load_rows()...")
    task_rows = SC2.load_rows()

    # 1. Exact K=5 curves (k=1..5)
    k5_curves = {}
    for mdir, n_tasks_exp in [
        ("gpt-6.2-sol_stochastic", 10),
        ("gpt-6.1-sol_stochastic", 10),
        ("glm-5.4_t07", 10),
    ]:
        by_task = defaultdict(list)
        fps_all = sorted((get_traj_dir("bench_v3_intra_k5") / mdir).glob("*.json"))
        if mdir == "glm-5.4_t07":
            fps_all = [fp for fp in fps_all if "C3-06B" not in fp.name]
            fps_all.extend(sorted((get_traj_dir("bench_v3_step3_ext") / "k5_glm54_t07").glob("*.json")))
        for fp in fps_all:
            rec = json.loads(fp.read_text(encoding="utf-8"))
            by_task[rec["task_id"]].append(rec)
        assert len(by_task) == n_tasks_exp, (mdir, len(by_task))
        pass_k, exp_k, q_k = [], [], []
        for k in range(1, 6):
            p_vals, e_vals, q_vals = [], [], []
            for tid, recs in sorted(by_task.items()):
                assert len(recs) == 5
                c = sum(1 for r in recs if r["score"]["verdict_correct"])
                e = sum(1 for r in recs if SC2.replay_exposure(r, task_rows)[1] > 0)
                p_vals.append(MC.unbiased_pass_at_k(5, c, k))
                e_vals.append(MC.unbiased_pass_at_k(5, e, k))
                qsets = [MC.extract_qterms(r) for r in recs]
                subs = [len(set().union(*comb)) for comb in itertools.combinations(qsets, k)]
                q_vals.append(statistics.mean(subs))
            pass_k.append(round(statistics.mean(p_vals) * 100, 2))
            exp_k.append(round(statistics.mean(e_vals) * 100, 2))
            q_k.append(round(statistics.mean(q_vals), 3))
        k5_curves[mdir] = {"n_tasks": n_tasks_exp, "pass_at_k": pass_k, "strict_exp_at_k": exp_k, "cum_qterms": q_k}
        print(f"K=5 {mdir}: Pass={pass_k} Exp={exp_k} Q={q_k}")

    # 2. Exact C2-10B case study across 5 models (Default)
    c2_10b = {}
    for m in ["deepseek-v4.1-flash", "qwen4-max", "gpt-6.1-sol", "glm-5.4", "gpt-6.2-sol"]:
        rec = json.loads((get_traj_dir("bench_v3_runs") / m / "WIN-OPTC-V3-C2-10B.json").read_text(encoding="utf-8"))
        c2_10b[m] = {
            "correct": bool(rec["score"]["verdict_correct"]),
            "verdict": (rec.get("submission") or {}).get("verdict"),
            "calls": len(rec.get("call_log") or []),
            "turns": len(rec.get("turns") or []),
            "total_tokens": rec["metrics"]["total_tokens"],
            "wall_s": round(rec["metrics"].get("total_elapsed_seconds") or rec.get("elapsed_seconds") or 0, 1),
            "summary": ((rec.get("submission") or {}).get("summary") or "")[:360],
            "call_seq": [
                {
                    "tool": c.get("tool"),
                    "log_stream": (c.get("args") or {}).get("log_stream"),
                    "query": (c.get("args") or {}).get("query"),
                    "regex": (c.get("args") or {}).get("regex"),
                    "returned": c.get("returned_rows"),
                }
                for c in (rec.get("call_log") or [])
            ],
        }

    # 3. Exact C3-10A SC-CGS & 5 held-out task IDs
    ho_tids_b = sorted(p.stem for p in (get_traj_dir("bench_v3_sc_cgs_heldout") / "gpt-6.2-sol").glob("*B.json"))
    ho_tids_a = [t[:-1] + "A" for t in ho_tids_b]
    dev_tids_b = sorted(p.stem for p in (get_traj_dir("bench_v3_cgs") / "gpt-6.2-sol").glob("*B.json"))
    print("Held-out B:", ho_tids_b)
    print("Dev B:", dev_tids_b)

    # 4. Exact raw integer cost sums for Appendix A raw_sum/raw_mean/display table
    raw_costs = []
    def add_cost_row(label, root, model, tids, key="total_tokens"):
        vals = [json.loads((get_traj_dir(root) / model / f"{t}.json").read_text(encoding="utf-8"))["metrics"].get(key) or 0 for t in tids]
        raw_costs.append({
            "label": label, "model": model, "n": len(vals), "key": key,
            "raw_sum": int(sum(vals)), "raw_mean": sum(vals) / len(vals),
        })

    c3_a = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
    c3_b = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
    conc_b = [f"WIN-OPTC-V3-C2-{i:02d}B" for i in range(7, 11)] + c3_b
    for m in ["deepseek-v4.1-flash", "qwen4-max", "gpt-6.1-sol", "glm-5.4", "gpt-6.2-sol"]:
        add_cost_row("Default Conc-14-B", "bench_v3_runs", m, conc_b)
    for m in ["gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4"]:
        add_cost_row("Default C3-A", "bench_v3_runs", m, c3_a)
        add_cost_row("Default C3-B", "bench_v3_runs", m, c3_b)
        add_cost_row("SCN C3-A", "bench_v3_scn", m, c3_a)
        add_cost_row("SCN C3-B", "bench_v3_scn", m, c3_b)
    for m in ["gpt-6.2-sol", "glm-5.4", "qwen4-max", "deepseek-v4.1-flash"]:
        add_cost_row("SOP C3-A", "bench_v3_c3_sop", m, c3_a)
        add_cost_row("SOP C3-B", "bench_v3_c3_sop", m, c3_b)
    for m in ["qwen4-max", "deepseek-v4.1-flash"]:
        add_cost_row("Default C3-A", "bench_v3_runs", m, c3_a)
    add_cost_row("Default C3-A (uRet)", "bench_v3_runs", "gpt-6.2-sol", c3_a, "returned_tokens_est")
    add_cost_row("SCN C3-A (uRet)", "bench_v3_scn", "gpt-6.2-sol", c3_a, "returned_tokens_est")
    pn_tids = sorted(p.stem for p in (get_traj_dir("bench_v3_pure_neutral") / "gpt-6.2-sol").glob("*.json"))
    for m in ["gpt-6.2-sol", "glm-5.4"]:
        add_cost_row("Pure-Neutral C3-B (n=5)", "bench_v3_pure_neutral", m, pn_tids)
    dev_bc_tids = sorted(p.stem for p in (get_traj_dir("bench_v3_budget_control") / "gpt-6.2-sol").glob("*.json"))
    add_cost_row("Dev-BC (n=5)", "bench_v3_budget_control", "gpt-6.2-sol", dev_bc_tids)
    add_cost_row("Dev-CGS v1 B (n=5)", "bench_v3_cgs", "gpt-6.2-sol", dev_tids_b)
    add_cost_row("Dev-CGS v1 A (n=5)", "bench_v3_cgs", "gpt-6.2-sol", [t[:-1]+"A" for t in dev_tids_b])
    for cond_lbl, root in [("Default HO-5", "bench_v3_runs"), ("SC-CGS HO-5", "bench_v3_sc_cgs_heldout"), ("SOP HO-5", "bench_v3_c3_sop"), ("SCN HO-5", "bench_v3_scn")]:
        add_cost_row(f"{cond_lbl} B", root, "gpt-6.2-sol", ho_tids_b)
        add_cost_row(f"{cond_lbl} A", root, "gpt-6.2-sol", ho_tids_a)

    # 5. Per-task C3-A & C3-B tokens for gpt-6.2, gpt-6.1, glm-5.4 (Default vs SCN vs SOP)
    # 6. 30-pair manifest summary
    manifest = json.loads((get_task_path("optc_bench_v3_manifest.json")).read_text(encoding="utf-8"))
    by_tid = {x["task_id"]: x for x in manifest}
    spec_by_tid = {x["task_id"]: x for x in B3.V3_SPECS}
    pairs = []
    con = sqlite3.connect(get_db_path())
    for ci, cpfx in [(1, "C1"), (2, "C2"), (3, "C3")]:
        for idx in range(1, 11):
            ta = f"WIN-OPTC-V3-{cpfx}-{idx:02d}A"
            tb = f"WIN-OPTC-V3-{cpfx}-{idx:02d}B"
            ma, mb = by_tid[ta], by_tid[tb]
            sa, sb = spec_by_tid[ta], spec_by_tid[tb]
            ext_a = round((datetime.fromisoformat(sa["t_end"]) - datetime.fromisoformat(sa["t_start"])).total_seconds() / 60.0, 2)
            ext_b = round((datetime.fromisoformat(sb["t_end"]) - datetime.fromisoformat(sb["t_start"])).total_seconds() / 60.0, 2)
            topo = "Alert-Linked" if (ci == 1 or (ci == 2 and idx <= 6)) else "Concurrent"
            pairs.append({
                "pair": f"{cpfx}-{idx:02d}",
                "case": ci,
                "topo": topo,
                "host_a": ma["target_host"],
                "host_b": mb["target_host"],
                "verdict_a": ma["verdict"],
                "verdict_b": mb["verdict"],
                "ext_a_min": ext_a,
                "ext_b_min": ext_b,
                "streams_a": ma["n_streams"],
                "streams_b": mb["n_streams"],
                "rows_a": ma["target_rows"],
                "rows_b": mb["target_rows"],
                "split": ("HO" if tb in ho_tids_b else ("Dev" if tb in dev_tids_b else "-")),
            })
    con.close()

    # 7. Exact 4-family SOP C3-B recall
    sop_rec = {}
    for m in ["gpt-6.2-sol", "glm-5.4", "qwen4-max", "deepseek-v4.1-flash"]:
        d_rec = sum(1 for t in c3_b if json.loads((get_traj_dir("bench_v3_runs") / m / f"{t}.json").read_text(encoding="utf-8"))["score"]["verdict_correct"])
        s_rec = sum(1 for t in c3_b if json.loads((get_traj_dir("bench_v3_c3_sop") / m / f"{t}.json").read_text(encoding="utf-8"))["score"]["verdict_correct"])
        d_a = sum(1 for t in c3_a if (json.loads((get_traj_dir("bench_v3_runs") / m / f"{t}.json").read_text(encoding="utf-8")).get("submission") or {}).get("verdict") == "false_positive_benign")
        s_a = sum(1 for t in c3_a if (json.loads((get_traj_dir("bench_v3_c3_sop") / m / f"{t}.json").read_text(encoding="utf-8")).get("submission") or {}).get("verdict") == "false_positive_benign")
        sop_rec[m] = {"def_b": d_rec, "sop_b": s_rec, "def_a_ben": d_a, "sop_a_ben": s_a}
    print("SOP recall:", sop_rec)

    # 8. Sample verbatim prompts (C3-01B)
    def get_prompt(fname, tid="WIN-OPTC-V3-C3-01B"):
        for line in get_task_path(fname).read_text(encoding="utf-8").splitlines():
            obj = json.loads(line)
            if obj.get("task_id") == tid or obj.get("internal_task_id") == tid:
                return obj.get("question", "")
        return json.loads(get_task_path(fname).read_text(encoding="utf-8").splitlines()[41])["question"]

    prompts = {
        "default_c3_01b": get_prompt("optc_bench_v3_pub.jsonl"),
        "scn_c3_01b": get_prompt("optc_bench_v3_pub_scn.jsonl"),
        "sop_c3_01b": get_prompt("optc_bench_v3_pub_sop.jsonl"),
    }

    # 9. 28-run audit details (excerpt + proxy)
    audit_28_rows = []
    for rid, bcat in sorted(BILINGUAL_AUDIT_28.items()):
        m, fn = rid.split("/")
        fp = (get_traj_dir("bench_v3_runs") / m / fn) if (get_traj_dir("bench_v3_runs") / m / fn).exists() else (get_traj_dir("bench_v3_intra_k5") / m / fn)
        rec = json.loads(fp.read_text(encoding="utf-8"))
        summ = ((rec.get("submission") or {}).get("summary") or "").replace("\n", " ").strip()
        audit_28_rows.append({
            "run_id": rid,
            "split": "Default" if "bench_v3_runs" in str(fp) else "K=5",
            "model": m,
            "task": rec["task_id"],
            "bcat": bcat,
            "verdict": (rec.get("submission") or {}).get("verdict"),
            "calls": len(rec.get("call_log") or []),
            "tokens": rec["metrics"]["total_tokens"],
            "summary_excerpt": summ[:200],
        })

    # 10. GLM-5.4 SCN C3-04A/05A full excerpts
    glm_fp = {}
    for tid in ["WIN-OPTC-V3-C3-04A", "WIN-OPTC-V3-C3-05A"]:
        rec = json.loads((get_traj_dir("bench_v3_scn") / "glm-5.4" / f"{tid}.json").read_text(encoding="utf-8"))
        glm_fp[tid] = ((rec.get("submission") or {}).get("summary") or "").strip()

    # 11. C3-06B partial runs
    part_rows = []
    for fp in sorted((get_traj_dir("bench_v3_intra_k5") / "glm-5.4_t07").glob("*C3-06B*.json")):
        rec = json.loads(fp.read_text(encoding="utf-8"))
        part_rows.append({
            "file": fp.name,
            "verdict": (rec.get("submission") or {}).get("verdict"),
            "calls": len(rec.get("call_log") or []),
            "turns": len(rec.get("turns") or []),
            "tokens": rec["metrics"]["total_tokens"],
        })

    out = {
        "k5_curves": k5_curves,
        "c2_10b": c2_10b,
        "ho_tids_b": ho_tids_b,
        "dev_tids_b": dev_tids_b,
        "pn_tids": pn_tids,
        "raw_costs": raw_costs,
        "pairs": pairs,
        "sop_rec": sop_rec,
        "prompts": prompts,
        "audit_28": audit_28_rows,
        "glm_fp": glm_fp,
        "partial_c3_06b": part_rows,
    }
    OUT_JSON.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {OUT_JSON} ({OUT_JSON.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
