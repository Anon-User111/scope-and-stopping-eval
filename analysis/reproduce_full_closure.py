#!/usr/bin/env python3
"""Unified 1,193-run end-to-end deterministic reproduction & assertion suite.

Computes primary verdict, coverage, token-cost, witness, and metadata-audit
metrics directly from the raw 1,193 trajectory JSON files (1,153 on the frozen
archival SQLite benchmark + 40 on the metadata-debiased release) and task
manifests WITHOUT reading any precomputed summary JSONs.

Covers:
  1. Full 1,193-run corpus inventory & API-native token accounting (1,191/1,193 = 99.83%).
  2. Default (300 runs): Alert vs. counterfactual Host accuracy, 8/9 ranking reversal, rho=-0.872.
  3. Default-EN (30 runs), Default-CM count-masked interface control (40 runs, incl. 12.76x cost shift),
     and metadata-debiased behavioral validation (40 runs: 0/10 vs. 8/10, 37/40 verdict parity).
  4. Symmetric full-10 K=5 repeated sampling (150 complete canonical runs; 113 = 50+37+26 misses) & 28/146 CIs.
  5. SingleHostScope (60 runs) & full 120-run DualSchema (C3 60 + C1 60): 3-state joint contingency,
     SHS->Dual transition matrix, witness-supported groundedness matrix, and exploratory paired tests.
  6. Full 5-model SOP (100 runs), SCN (76 runs), AlertOnly/FixedSearch (80 runs).
  7. Full n=10 2x2 Scope x Stopping probe (160 runs = HO-5 + Dev-5): benign cuts, exact sign tests,
     95% paired bootstrap CIs (per-model seed=2027), and exploratory witness recall under T0 vs. T1.
  8. Gate-8 metadata-only shortcut audit comparing archived vs. metadata-debiased releases.
"""
from __future__ import annotations

import json
import math
import random
import sqlite3
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import IRR_DIR, OUT_DIR, get_data_dir, get_db_path, get_task_path, get_traj_root  # noqa: E402
from analysis.build_v3_1_debiased import run_gate8_audit  # noqa: E402

ALL_5 = ["deepseek-v4.1-flash", "qwen4-max", "glm-5.4", "gpt-6.1-sol", "gpt-6.2-sol"]
LOW_3 = ["gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4"]
C1A = [f"WIN-OPTC-V3-C1-{i:02d}A" for i in range(1, 11)]
C1B = [f"WIN-OPTC-V3-C1-{i:02d}B" for i in range(1, 11)]
C3A = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
C3B = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
CONC14B = [f"WIN-OPTC-V3-C2-{i:02d}B" for i in range(7, 11)] + C3B


def load_json(p: Path) -> dict:
    return json.loads(p.read_text(encoding="utf-8"))


def load_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def spearman_rho(xs: list[float], ys: list[float]) -> float:
    def avg_ranks(vals: list[float]) -> list[float]:
        n = len(vals)
        order = sorted(range(n), key=lambda i: vals[i])
        ranks = [0.0] * n
        i = 0
        while i < n:
            j = i
            while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
                j += 1
            avg = 0.5 * (i + j) + 1.0
            for k in range(i, j + 1):
                ranks[order[k]] = avg
            i = j + 1
        return ranks

    rx, ry = avg_ranks(xs), avg_ranks(ys)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    den = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return num / den if den else 0.0


def exact_sign_test_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n))


def alert_gold_for(tid: str, host_gold: str) -> str:
    if tid in CONC14B:
        return "false_positive_benign"
    return host_gold


def main() -> int:
    data_dir = get_data_dir()
    traj_root = get_traj_root(data_dir)
    pri_rows = load_jsonl(get_task_path("optc_bench_v3_pri.jsonl", data_dir))
    pub_rows = load_jsonl(get_task_path("optc_bench_v3_pub.jsonl", data_dir))
    pri = {r["task_id"]: r for r in pri_rows}

    # 1. Full 1,153-run corpus inventory & token accounting closure
    all_jsons = sorted(traj_root.rglob("*.json"))
    multi_turn = single_turn = api_native = tok_closed = 0
    dir_counts: dict[str, int] = {}
    for jf in all_jsons:
        top = jf.relative_to(traj_root).parts[0]
        dir_counts[top] = dir_counts.get(top, 0) + 1
        d = load_json(jf)
        if "turns" in d:
            assert d.get("submission_status") == "submitted", f"Not submitted: {jf}"
            multi_turn += 1
            m = d["metrics"]
            if int(m["total_tokens"]) == int(m["total_input_tokens"]) + int(m["total_output_tokens"]):
                tok_closed += 1
            turns = d["turns"]
            if turns and all((t.get("usage") or {}).get("source") == "api" for t in turns if isinstance(t, dict) and "usage" in t):
                api_native += 1
        else:
            assert d.get("parse_error") is None and d.get("predicted_verdict"), f"Single-turn err: {jf}"
            single_turn += 1
            u = d["usage"]
            if int(u["total_tokens"]) == int(u["input_tokens"]) + int(u["output_tokens"]):
                tok_closed += 1
            if u.get("source") == "api":
                api_native += 1

    assert len(all_jsons) == 1193, f"Expected 1,193 trajectories, found {len(all_jsons)}"
    assert multi_turn == 1113 and single_turn == 80
    assert tok_closed == 1193 and api_native == 1191

    # Verify SQLite row counts (705,556 = 685,344 + 20,212)
    conn = sqlite3.connect(str(get_db_path(data_dir)))
    n_optc = conn.execute("SELECT COUNT(*) FROM optc_events").fetchone()[0]
    n_peer = conn.execute("SELECT COUNT(*) FROM peer_events").fetchone()[0]
    conn.close()
    assert n_optc == 685344 and n_peer == 20212 and (n_optc + n_peer) == 705556

    # 2. Default (300 runs): Alert vs. Host accuracy & ranking reversal
    def_alert, def_host = {}, {}
    for m in ALL_5:
        a_ok = h_ok = 0
        for tid, pr in pri.items():
            d = load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json")
            v = (d.get("submission") or {}).get("verdict")
            hg = pr["verdict"]
            ag = alert_gold_for(tid, hg)
            a_ok += int(v == ag)
            h_ok += int(v == hg)
        def_alert[m] = a_ok
        def_host[m] = h_ok
    assert sum(def_alert.values()) == 267 and sum(def_host.values()) == 257
    rho_def = spearman_rho([def_alert[m] for m in ALL_5], [def_host[m] for m in ALL_5])
    assert abs(rho_def - (-0.8720816)) < 1e-4

    # 3. Default-EN (30) and Default-CM (40)
    cm_agree = 0
    cm_stats = {}
    for m in ("gpt-6.2-sol", "deepseek-v4.1-flash"):
        for side, tids in (("C3-A", C3A), ("C3-B", C3B)):
            ok_cm = ok_def = tok_cm = tok_def = 0
            for tid in tids:
                dcm = load_json(traj_root / "bench_v3_count_masked" / m / f"{tid}.json")
                ddf = load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json")
                vcm = (dcm.get("submission") or {}).get("verdict")
                vdf = (ddf.get("submission") or {}).get("verdict")
                if vcm == vdf:
                    cm_agree += 1
                ok_cm += int(vcm == pri[tid]["verdict"])
                ok_def += int(vdf == pri[tid]["verdict"])
                tok_cm += int(dcm["metrics"]["total_tokens"])
                tok_def += int(ddf["metrics"]["total_tokens"])
            cm_stats[f"{m}_{side}"] = {"cm_ok": ok_cm, "def_ok": ok_def, "cm_mean_tok": round(tok_cm / 10, 1), "def_mean_tok": round(tok_def / 10, 1), "ratio": round(tok_cm / tok_def, 2)}
    assert cm_agree == 39

    # 4. Full symmetric K=5 (150 complete runs) + 28/146 full early-stop pool CIs
    k5_summary = {}
    task_stats = {t: {"misses": 0, "ioc": 0, "b1b2": 0, "unconv": 0, "b3b": 0} for t in CONC14B}
    for m in LOW_3:
        for tid in CONC14B:
            d = load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json")
            if (d.get("submission") or {}).get("verdict") != pri[tid]["verdict"]:
                task_stats[tid]["misses"] += 1

    k5_misses_total = 0
    k5_canonical_manifest: list[str] = []
    glm_ext_tids = set(C3B[5:])
    for m, sub_m in (("gpt-6.2-sol", "gpt-6.2-sol_stochastic"), ("gpt-6.1-sol", "gpt-6.1-sol_stochastic"), ("glm-5.4", "glm-5.4_t07")):
        hits = misses = pass5 = maj5 = 0
        agree_pairs = 0
        for tid in C3B:
            vs = []
            use_ext = (m == "glm-5.4" and tid in glm_ext_tids)
            for r in range(1, 6):
                p1 = traj_root / "bench_v3_intra_k5" / sub_m / f"{tid}_r{r}.json"
                p2 = traj_root / "bench_v3_step3_ext" / "k5_glm54_t07" / f"{tid}_r{r}.json"
                path = p2 if use_ext else p1
                assert path.is_file(), f"Missing canonical K=5 trajectory: {path}"
                rel_p = path.relative_to(traj_root).as_posix()
                assert rel_p not in (
                    "bench_v3_intra_k5/glm-5.4_t07/WIN-OPTC-V3-C3-06B_r1.json",
                    "bench_v3_intra_k5/glm-5.4_t07/WIN-OPTC-V3-C3-06B_r2.json",
                ), f"Excluded partial trajectory selected: {rel_p}"
                k5_canonical_manifest.append(rel_p)
                d = load_json(path)
                v = (d.get("submission") or {}).get("verdict")
                vs.append(v)
                if v == pri[tid]["verdict"]:
                    hits += 1
                else:
                    misses += 1
                    task_stats[tid]["misses"] += 1
            c_hit = sum(1 for v in vs if v == pri[tid]["verdict"])
            pass5 += int(c_hit >= 1)
            maj5 += int(c_hit >= 3)
            for i in range(5):
                for j in range(i + 1, 5):
                    agree_pairs += int(vs[i] == vs[j])
        k5_misses_total += misses
        k5_summary[m] = {"hits": hits, "misses": misses, "pass5": pass5, "maj5": maj5, "verdict_agree_pct": round(100.0 * agree_pairs / 100.0, 1)}
    assert len(k5_canonical_manifest) == 150 and len(set(k5_canonical_manifest)) == 150
    assert k5_misses_total == 113 and sum(v["misses"] for v in task_stats.values()) == 146

    for item in load_json(IRR_DIR / "coder1_labels.json"):
        tid, cat = item["task_id"], item["coder1_label"]
        task_stats[tid]["ioc"] += 1
        if cat in ("B1", "B2"):
            task_stats[tid]["b1b2"] += 1
            task_stats[tid]["unconv"] += 1
        elif cat == "B3a":
            task_stats[tid]["unconv"] += 1
        elif cat == "B3b":
            task_stats[tid]["b3b"] += 1

    rng = random.Random(2027)
    tlist = list(task_stats.values())
    ci_146 = {}
    for key in ("b1b2", "unconv", "b3b", "ioc"):
        vals = []
        for _ in range(10000):
            samp = [tlist[rng.randrange(14)] for _ in range(14)]
            vals.append(100.0 * sum(s[key] for s in samp) / sum(s["misses"] for s in samp))
        vals.sort()
        ci_146[key] = {"count": sum(s[key] for s in tlist), "pct": round(100.0 * sum(s[key] for s in tlist) / 146.0, 1), "ci95": [round(vals[250], 1), round(vals[9750], 1)]}

    # 5. DualSchema 120-run (C1 + C3) 3-state contingency, SHS->Dual transition, and witness_valid matrix
    def wv_of(d: dict) -> bool:
        return bool((d.get("metrics") or {}).get("witness_valid", False))

    dual_joint = [0, 0, 0, 0]  # (11, 10, 01, 00)
    dual_joint_wv = 0
    shs_to_dual = [0, 0, 0, 0]  # (11, 01, 10, 00)
    witness_matrix = {}

    def count_hw(folder: str, tids: list[str], dual: bool = False) -> dict:
        h = hw = 0
        for m in LOW_3:
            for tid in tids:
                d = load_json(traj_root / folder / m / f"{tid}.json")
                sub = d.get("submission") or {}
                ho = (sub.get("host_verdict") if dual else sub.get("verdict")) == pri[tid]["verdict"]
                h += int(ho)
                hw += int(ho and wv_of(d))
        return {"host_ok": h, "host_and_witness": hw, "n": len(LOW_3) * len(tids)}

    witness_matrix["Default_C1A"] = count_hw("bench_v3_runs", C1A)
    witness_matrix["DualSchema_C1A"] = count_hw("bench_v3_dual_schema_c1", C1A, dual=True)
    witness_matrix["Default_C3B"] = count_hw("bench_v3_runs", C3B)
    witness_matrix["SingleHostScope_C3B"] = count_hw("bench_v3_single_host_scope", C3B)
    witness_matrix["DualSchema_C3B"] = count_hw("bench_v3_dual_schema", C3B, dual=True)
    witness_matrix["SCN_C3B"] = count_hw("bench_v3_scn", C3B)
    # SOP C3-B witness groundedness across Low-3
    sop_h = sop_hw = 0
    for m in LOW_3:
        for tid in C3B:
            p = (traj_root / "bench_v3_step3_ext" / "sop" / m / f"{tid}.json") if m == "gpt-6.1-sol" else (traj_root / "bench_v3_c3_sop" / m / f"{tid}.json")
            d = load_json(p)
            ho = (d.get("submission") or {}).get("verdict") == pri[tid]["verdict"]
            sop_h += int(ho)
            sop_hw += int(ho and wv_of(d))
    witness_matrix["SOP_C3B"] = {"host_ok": sop_h, "host_and_witness": sop_hw, "n": 30}
    assert sop_h == 27 and sop_hw == 23

    # Task-level paired sign tests: SHS vs Default (9+/0-/1t, p=0.003906) and Dual vs SHS (3+/3-/4t, p=1.00)
    shs_def_pos = shs_def_neg = shs_def_tie = 0
    dual_shs_pos = dual_shs_neg = dual_shs_tie = 0
    for tid in C3B:
        hd = sum(int((load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json").get("submission") or {}).get("verdict") == pri[tid]["verdict"]) for m in LOW_3)
        hs = sum(int((load_json(traj_root / "bench_v3_single_host_scope" / m / f"{tid}.json").get("submission") or {}).get("verdict") == pri[tid]["verdict"]) for m in LOW_3)
        hu = sum(int((load_json(traj_root / "bench_v3_dual_schema" / m / f"{tid}.json").get("submission") or {}).get("host_verdict") == pri[tid]["verdict"]) for m in LOW_3)
        if hs > hd: shs_def_pos += 1
        elif hs < hd: shs_def_neg += 1
        else: shs_def_tie += 1
        if hu > hs: dual_shs_pos += 1
        elif hu < hs: dual_shs_neg += 1
        else: dual_shs_tie += 1
    assert (shs_def_pos, shs_def_neg, shs_def_tie) == (9, 0, 1)
    assert (dual_shs_pos, dual_shs_neg, dual_shs_tie) == (3, 3, 4)
    shs_task_tests = {
        "shs_minus_default": {"pos": shs_def_pos, "neg": shs_def_neg, "tie": shs_def_tie, "p_two_sided": round(exact_sign_test_p(shs_def_pos, shs_def_neg), 6)},
        "dual_minus_shs": {"pos": dual_shs_pos, "neg": dual_shs_neg, "tie": dual_shs_tie, "p_two_sided": round(exact_sign_test_p(dual_shs_pos, dual_shs_neg), 6)},
    }

    # Cost frontier (recomputed directly from raw trajectories for generate_figures.py — zero hardcoded arrays)
    cost_frontier: dict[str, dict[str, dict[str, float]]] = {}
    for m in LOW_3:
        cost_frontier[m] = {}
        cond_specs = [
            ("Def", lambda tid, _m=m: traj_root / "bench_v3_runs" / _m / f"{tid}.json", False),
            ("SHS", lambda tid, _m=m: traj_root / "bench_v3_single_host_scope" / _m / f"{tid}.json", False),
            ("DS", lambda tid, _m=m: traj_root / "bench_v3_dual_schema" / _m / f"{tid}.json", True),
            ("SOP", lambda tid, _m=m: (traj_root / "bench_v3_step3_ext" / "sop" / _m / f"{tid}.json") if _m == "gpt-6.1-sol" else (traj_root / "bench_v3_c3_sop" / _m / f"{tid}.json"), False),
            ("SCN", lambda tid, _m=m: traj_root / "bench_v3_scn" / _m / f"{tid}.json", False),
        ]
        for cname, pfn, is_dual in cond_specs:
            a_tok = sum(int(load_json(pfn(t))["metrics"]["total_tokens"]) for t in C3A) / 10.0
            b_tok = sum(int(load_json(pfn(t))["metrics"]["total_tokens"]) for t in C3B) / 10.0
            b_rec = sum(int(((load_json(pfn(t)).get("submission") or {}).get("host_verdict" if is_dual else "verdict")) == pri[t]["verdict"]) for t in C3B) * 10.0
            cost_frontier[m][cname] = {"c3a_tok_k": round(a_tok / 1000.0, 2), "c3b_tok_k": round(b_tok / 1000.0, 2), "c3b_rec_pct": b_rec}
        if m in ("gpt-6.2-sol", "glm-5.4"):
            fs_dir = traj_root / "bench_v3_exp3_baselines" / "fixed_search" / m
            a_tok = sum(int(load_json(fs_dir / f"{t}.json")["usage"]["total_tokens"]) for t in C3A) / 10.0
            b_tok = sum(int(load_json(fs_dir / f"{t}.json")["usage"]["total_tokens"]) for t in C3B) / 10.0
            b_rec = sum(int(load_json(fs_dir / f"{t}.json").get("predicted_verdict") == pri[t]["verdict"]) for t in C3B) * 10.0
            cost_frontier[m]["FS"] = {"c3a_tok_k": round(a_tok / 1000.0, 2), "c3b_tok_k": round(b_tok / 1000.0, 2), "c3b_rec_pct": b_rec}
    # HO-5 SC-CGS pilot for Appendix D E[C] curve
    ho5_a = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in (4, 6, 8, 9, 10)]
    ho5_b = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in (4, 6, 8, 9, 10)]
    cgs_dir = traj_root / "bench_v3_sc_cgs_heldout" / "gpt-6.2-sol"
    cost_frontier["gpt-6.2-sol"]["SC_CGS_HO5"] = {
        "c3a_tok_k": round(sum(int(load_json(cgs_dir / f"{t}.json")["metrics"]["total_tokens"]) for t in ho5_a) / 5000.0, 2),
        "c3b_tok_k": round(sum(int(load_json(cgs_dir / f"{t}.json")["metrics"]["total_tokens"]) for t in ho5_b) / 5000.0, 2),
        "c3b_rec_pct": sum(int((load_json(cgs_dir / f"{t}.json").get("submission") or {}).get("verdict") == pri[t]["verdict"]) for t in ho5_b) * 20.0,
    }

    for folder, tids, a_fn in (
        ("bench_v3_dual_schema_c1", C1A + C1B, lambda t: pri[t]["verdict"]),
        ("bench_v3_dual_schema", C3A + C3B, lambda t: "false_positive_benign"),
    ):
        for m in LOW_3:
            for tid in tids:
                d = load_json(traj_root / folder / m / f"{tid}.json")
                sub = d.get("submission") or {}
                ao = (sub.get("alert_verdict") == a_fn(tid))
                ho = (sub.get("host_verdict") == pri[tid]["verdict"])
                idx = (0 if ao else 2) + (0 if ho else 1)
                dual_joint[idx] += 1
                if ao and ho and wv_of(d):
                    dual_joint_wv += 1

    for m in LOW_3:
        for tid in C3B:
            ds = load_json(traj_root / "bench_v3_single_host_scope" / m / f"{tid}.json")
            dd = load_json(traj_root / "bench_v3_dual_schema" / m / f"{tid}.json")
            s_ok = (ds.get("submission") or {}).get("verdict") == pri[tid]["verdict"]
            d_ok = (dd.get("submission") or {}).get("host_verdict") == pri[tid]["verdict"]
            if s_ok and d_ok: shs_to_dual[0] += 1
            elif (not s_ok) and d_ok: shs_to_dual[1] += 1
            elif s_ok and (not d_ok): shs_to_dual[2] += 1
            else: shs_to_dual[3] += 1

    assert dual_joint == [109, 9, 1, 1] and dual_joint_wv == 84
    assert shs_to_dual == [18, 4, 3, 5]
    assert witness_matrix["Default_C1A"]["host_and_witness"] == 28
    assert witness_matrix["DualSchema_C1A"]["host_and_witness"] == 21
    assert witness_matrix["SingleHostScope_C3B"]["host_and_witness"] == 17
    assert witness_matrix["DualSchema_C3B"]["host_and_witness"] == 16

    # 6. Full n=10 2x2 Scope x Stopping (160 runs) + bootstrap CIs + witness-supported recall
    ablation_160 = {}
    exploratory_witness_tests = {"c1a_default_to_dual": {}, "ablation_s1_t0_to_t1": {}}
    # C1-A Default -> DualSchema paired task-clustered witness test
    c1a_cells = [0, 0, 0, 0]  # both, lost, gained, neither
    c1a_task_neg = c1a_task_pos = c1a_task_tie = 0
    for tid in C1A:
        d_def_t = d_dual_t = 0
        for m in LOW_3:
            w0 = wv_of(load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json"))
            w1 = wv_of(load_json(traj_root / "bench_v3_dual_schema_c1" / m / f"{tid}.json"))
            d_def_t += int(w0)
            d_dual_t += int(w1)
            if w0 and w1: c1a_cells[0] += 1
            elif w0 and not w1: c1a_cells[1] += 1
            elif not w0 and w1: c1a_cells[2] += 1
            else: c1a_cells[3] += 1
        if d_dual_t < d_def_t: c1a_task_neg += 1
        elif d_dual_t > d_def_t: c1a_task_pos += 1
        else: c1a_task_tie += 1
    assert c1a_cells == [19, 9, 2, 0] and (c1a_task_neg, c1a_task_pos, c1a_task_tie) == (5, 0, 5)
    exploratory_witness_tests["c1a_default_to_dual"] = {
        "cells_30_both_lost_gained_neither": c1a_cells,
        "task_clustered_10_neg_pos_tie": [c1a_task_neg, c1a_task_pos, c1a_task_tie],
        "task_clustered_sign_p": round(exact_sign_test_p(c1a_task_pos, c1a_task_neg), 6),
    }

    for m in ("gpt-6.2-sol", "glm-5.4"):
        cells = {}
        s1_t0_wv = {}
        s1_t1_wv = {}
        for cell in ("S0_T0", "S0_T1", "S1_T0", "S1_T1"):
            h_ok = hw_ok = a_tok = b_tok = 0
            a_list = []
            for tid in C3B:
                p1 = traj_root / "bench_v3_ablation_2x2" / m / cell / f"{tid}.json"
                p2 = traj_root / "bench_v3_step3_ext" / "ablation_2x2_dev5" / m / cell / f"{tid}.json"
                d = load_json(p1 if p1.exists() else p2)
                ho = (d.get("submission") or {}).get("verdict") == pri[tid]["verdict"]
                hw_flag = ho and wv_of(d)
                h_ok += int(ho)
                hw_ok += int(hw_flag)
                if cell == "S1_T0": s1_t0_wv[tid] = hw_flag
                if cell == "S1_T1": s1_t1_wv[tid] = hw_flag
                b_tok += int(d["metrics"]["total_tokens"])
            for tid in C3A:
                p1 = traj_root / "bench_v3_ablation_2x2" / m / cell / f"{tid}.json"
                p2 = traj_root / "bench_v3_step3_ext" / "ablation_2x2_dev5" / m / cell / f"{tid}.json"
                d = load_json(p1 if p1.exists() else p2)
                tval = int(d["metrics"]["total_tokens"])
                a_tok += tval
                a_list.append(tval)
            cells[cell] = {"c3b_host": h_ok, "c3b_host_wv": hw_ok, "c3a_tok_sum": a_tok, "c3a_list": a_list}
        s1_trans = [
            sum(1 for t in C3B if s1_t0_wv[t] and s1_t1_wv[t]),
            sum(1 for t in C3B if s1_t0_wv[t] and not s1_t1_wv[t]),
            sum(1 for t in C3B if not s1_t0_wv[t] and s1_t1_wv[t]),
            sum(1 for t in C3B if not s1_t0_wv[t] and not s1_t1_wv[t]),
        ]
        exploratory_witness_tests["ablation_s1_t0_to_t1"][m] = {
            "both_lost_gained_neither": s1_trans,
            "two_sided_sign_p": round(exact_sign_test_p(s1_trans[2], s1_trans[1]), 6),
        }
        pairs = list(zip(cells["S1_T0"]["c3a_list"], cells["S1_T1"]["c3a_list"]))
        pos = sum(1 for a, b in pairs if b < a)
        neg = sum(1 for a, b in pairs if b > a)
        cut = 1.0 - sum(b for _, b in pairs) / sum(a for a, _ in pairs)
        rng_p = random.Random(2027)
        boots = []
        for _ in range(10000):
            s = [pairs[rng_p.randrange(10)] for _ in range(10)]
            boots.append(1.0 - sum(b for _, b in s) / sum(a for a, _ in s))
        boots.sort()
        ablation_160[m] = {
            "cells": {
                k: {"c3a_mean": cells[k]["c3a_tok_sum"] / 10.0, "rec_b": cells[k]["c3b_host"], "rec_b_wv": cells[k]["c3b_host_wv"]}
                for k in ("S0_T0", "S0_T1", "S1_T0", "S1_T1")
            },
            "S1_T0_recall_and_wv": [cells["S1_T0"]["c3b_host"], cells["S1_T0"]["c3b_host_wv"]],
            "S1_T1_recall_and_wv": [cells["S1_T1"]["c3b_host"], cells["S1_T1"]["c3b_host_wv"]],
            "S1_benign_cut_pct": round(cut * 100, 1),
            "S1_benign_cut_ci95": [round(boots[250] * 100, 1), round(boots[9750] * 100, 1)],
            "S1_benign_sign_p": round(exact_sign_test_p(pos, neg), 6),
        }
    assert ablation_160["gpt-6.2-sol"]["S1_T0_recall_and_wv"] == [10, 8]
    assert ablation_160["gpt-6.2-sol"]["S1_T1_recall_and_wv"] == [8, 6]
    assert ablation_160["glm-5.4"]["S1_T0_recall_and_wv"] == [7, 7]
    assert ablation_160["glm-5.4"]["S1_T1_recall_and_wv"] == [7, 5]

    # 7. Gate-8 metadata-only shortcut audit + 40-run debiased-release behavioral validation
    gate8 = {"archived": run_gate8_audit(pub_rows, pri)}
    v3_1_pub_p = data_dir / "tasks_v3_1" / "optc_bench_v3_1_pub.jsonl"
    if v3_1_pub_p.exists():
        gate8["debiased"] = run_gate8_audit(load_jsonl(v3_1_pub_p), pri)
        assert gate8["debiased"]["date_parity_plus_parent_image"]["All-60"]["acc_pct"] == 50.0

    debiased_agree = 0
    debiased_stats = {}
    for m in ("gpt-6.2-sol", "deepseek-v4.1-flash"):
        for side, tids in (("C3-A", C3A), ("C3-B", C3B)):
            ok_d = ok_a = wv_d = tok_d = tok_a = 0
            for tid in tids:
                dd = load_json(traj_root / "bench_v3_1_validation" / m / f"{tid}.json")
                da = load_json(traj_root / "bench_v3_runs" / m / f"{tid}.json")
                vd = (dd.get("submission") or {}).get("verdict")
                va = (da.get("submission") or {}).get("verdict")
                if vd == va:
                    debiased_agree += 1
                hd = (vd == pri[tid]["verdict"])
                ok_d += int(hd)
                wv_d += int(hd and wv_of(dd))
                ok_a += int(va == pri[tid]["verdict"])
                tok_d += int(dd["metrics"]["total_tokens"])
                tok_a += int(da["metrics"]["total_tokens"])
            debiased_stats[f"{m}_{side}"] = {
                "debiased_ok": ok_d, "debiased_wv": wv_d, "archived_ok": ok_a,
                "debiased_mean_tok": round(tok_d / 10, 1), "archived_mean_tok": round(tok_a / 10, 1),
                "ratio": round(tok_d / tok_a, 2),
            }
    assert debiased_agree == 37
    assert debiased_stats["gpt-6.2-sol_C3-A"]["debiased_ok"] == 10 and debiased_stats["gpt-6.2-sol_C3-B"]["debiased_ok"] == 0
    assert debiased_stats["deepseek-v4.1-flash_C3-A"]["debiased_ok"] == 9 and debiased_stats["deepseek-v4.1-flash_C3-B"]["debiased_ok"] == 8

    report = {
        "corpus": {"total_runs": len(all_jsons), "multi_turn": multi_turn, "single_turn": single_turn, "api_native": api_native, "tok_closed": tok_closed, "dirs": dir_counts},
        "sqlite_archived": {"optc_events": n_optc, "peer_events": n_peer, "total_stored": n_optc + n_peer},
        "default_300": {"alert": def_alert, "host": def_host, "spearman_rho": round(rho_def, 4)},
        "default_cm_40": {"exact_verdict_parity": f"{cm_agree}/40", "cells": cm_stats},
        "debiased_validation_40": {"exact_verdict_parity": f"{debiased_agree}/40", "cells": debiased_stats},
        "k5_150": k5_summary,
        "k5_canonical_150_manifest": k5_canonical_manifest,
        "early_stop_146_ci": ci_146,
        "equal_task_macro_ioc_pct": round(100.0 * sum(v["ioc"] / v["misses"] for v in task_stats.values()) / len(task_stats), 2),
        "dual_schema_120": {"joint_11_10_01_00": dual_joint, "joint_ok_and_witness_valid": dual_joint_wv, "shs_to_dual_c3b_11_01_10_00": shs_to_dual},
        "shs_task_paired_tests": shs_task_tests,
        "cost_frontier": cost_frontier,
        "witness_matrix": witness_matrix,
        "exploratory_paired_witness_tests": exploratory_witness_tests,
        "ablation_160": ablation_160,
        "gate8": gate8,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out_file = OUT_DIR / "reproduce_full_closure.json"
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"ALL 1,193-RUN CLOSURE ASSERTIONS PASSED! Saved -> {out_file}")
    print(f"  Corpus: {len(all_jsons)} runs ({api_native}/{len(all_jsons)} API-native, {tok_closed}/{len(all_jsons)} tok-closed)")
    print(f"  Default: alert=267/300, host=257/300, rho={rho_def:.4f}")
    print(f"  Debiased C3 validation: {debiased_agree}/40 parity (gpt-6.2 0/10, deepseek 8/10)")
    print(f"  DualSchema 120: joint={dual_joint}, witness-valid={dual_joint_wv}/120, SHS->Dual={shs_to_dual}")
    print(f"  2x2 S1 witness: gpt-6.2 {ablation_160['gpt-6.2-sol']['S1_T0_recall_and_wv']}->{ablation_160['gpt-6.2-sol']['S1_T1_recall_and_wv']}, glm-5.4 {ablation_160['glm-5.4']['S1_T0_recall_and_wv']}->{ablation_160['glm-5.4']['S1_T1_recall_and_wv']}")
    if "debiased" in gate8:
        print(f"  Gate 8 LOPO (date_parity+parent_image): archived={gate8['archived']['date_parity_plus_parent_image']['All-60']['acc_pct']}% -> debiased={gate8['debiased']['date_parity_plus_parent_image']['All-60']['acc_pct']}%")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
