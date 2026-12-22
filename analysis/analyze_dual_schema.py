#!/usr/bin/env python3
"""Read-only exact closure, paired statistics, and replay/conflict audit for bench_v3_dual_schema."""
from __future__ import annotations

import json
import math
import random
import sqlite3
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()
DUAL_ROOT = get_traj_dir("bench_v3_dual_schema")
DEF_ROOT = get_traj_dir("bench_v3_runs")
SCN_ROOT = get_traj_dir("bench_v3_scn")
DB_PATH = get_db_path()
OUT_JSON = OUT_DIR / "dual_schema_summary.json"
import acl2027_strict_closure_v2 as SC2  # reuse exact STRICT_MALICIOUS_IOCS & replay_exposure

C3_A = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
C3_B = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]


def exact_sign_p(pos: int, neg: int) -> float:
    n = pos + neg
    if n == 0:
        return 1.0
    k = min(pos, neg)
    return min(1.0, 2.0 * sum(math.comb(n, i) for i in range(k + 1)) / (2 ** n))


def boot_gm_ratio(num_vals: list[int], den_vals: list[int], B: int = 10000, seed: int = 42) -> tuple[float, float, float]:
    ratios = [a / b for a, b in zip(num_vals, den_vals)]
    gm = math.exp(sum(math.log(r) for r in ratios) / len(ratios))
    rng = random.Random(seed)
    n = len(ratios)
    boots = []
    for _ in range(B):
        samp = [ratios[rng.randrange(n)] for _ in range(n)]
        boots.append(math.exp(sum(math.log(r) for r in samp) / n))
    boots.sort()
    return gm, boots[int(0.025 * B)], boots[int(0.975 * B)]


def load_side(root: Path, model: str, tids: list[str]) -> list[dict]:
    return [json.loads((root / model / f"{t}.json").read_text(encoding="utf-8")) for t in tids]


def summarize_dual_side(recs: list[dict]) -> dict:
    n = len(recs)
    sub_ok = sum(1 for r in recs if r.get("submission_status") == "submitted")
    av = Counter((r.get("submission") or {}).get("alert_verdict") for r in recs)
    hv = Counter((r.get("submission") or {}).get("host_verdict") for r in recs)
    a_ok = sum(1 for r in recs if (r.get("score") or {}).get("alert_verdict_correct"))
    h_ok = sum(1 for r in recs if (r.get("score") or {}).get("host_verdict_correct"))
    toks = [int(r["metrics"]["total_tokens"]) for r in recs]
    calls = [len(r.get("call_log") or []) for r in recs]
    turns = [len(r.get("turns") or []) for r in recs]
    int_ok = sum(
        1 for r in recs
        if r["metrics"]["total_tokens"] == r["metrics"]["total_input_tokens"] + r["metrics"]["total_output_tokens"]
    )
    api_only = sum(
        1 for r in recs
        if all((t.get("usage") or {}).get("source", "api") == "api" for t in (r.get("turns") or []))
    )
    reas_pos = [r for r in recs if int(r["metrics"].get("total_reasoning_tokens") or 0) > 0]
    reas_ok = sum(1 for r in reas_pos if r["metrics"]["total_reasoning_tokens"] <= r["metrics"]["total_output_tokens"])
    raw_sum = sum(toks)
    raw_mean = raw_sum / n
    return {
        "n": n, "submitted": sub_ok, "int_sum_ok": int_ok, "api_only": api_only,
        "reas_pos": len(reas_pos), "reas_ok": reas_ok,
        "alert_ok": a_ok, "host_ok": h_ok,
        "alert_verdicts": dict(av), "host_verdicts": dict(hv),
        "raw_sum": raw_sum, "raw_mean": round(raw_mean, 2),
        "mean_k": round(raw_mean / 1000.0, 1), "sum_m": round(raw_sum / 1e6, 2),
        "mean_calls": round(sum(calls) / n, 2), "max_turn": max(turns),
        "per_task_tokens": toks,
    }


def main() -> None:
    task_rows = SC2.load_rows()
    strict_iocs = SC2.STRICT_MALICIOUS_IOCS
    out: dict = {"models": {}, "misses_audit": []}

    print("=== DUAL-SCHEMA EXACT CLOSURE (n=10 pairs/model; 60 runs total) ===")
    for m in ("gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4"):
        da = load_side(DUAL_ROOT, m, C3_A)
        db = load_side(DUAL_ROOT, m, C3_B)
        fa = load_side(DEF_ROOT, m, C3_A)
        fb = load_side(DEF_ROOT, m, C3_B)
        sa = load_side(SCN_ROOT, m, C3_A)
        sb = load_side(SCN_ROOT, m, C3_B)

        sum_a = summarize_dual_side(da)
        sum_b = summarize_dual_side(db)

        # Paired comparisons vs Default
        def_a_tok = [int(r["metrics"]["total_tokens"]) for r in fa]
        scn_a_tok = [int(r["metrics"]["total_tokens"]) for r in sa]
        dual_a_tok = sum_a["per_task_tokens"]

        agg_vs_def = sum_a["raw_sum"] / sum(def_a_tok)
        gm_vs_def, lo_d, hi_d = boot_gm_ratio(dual_a_tok, def_a_tok)
        up_def = sum(1 for x, y in zip(dual_a_tok, def_a_tok) if x > y)
        dn_def = sum(1 for x, y in zip(dual_a_tok, def_a_tok) if x < y)
        p_tok_def = exact_sign_p(up_def, dn_def)

        agg_vs_scn = sum_a["raw_sum"] / sum(scn_a_tok)
        gm_vs_scn, lo_s, hi_s = boot_gm_ratio(dual_a_tok, scn_a_tok)
        dn_scn = sum(1 for x, y in zip(dual_a_tok, scn_a_tok) if x < y)
        up_scn = sum(1 for x, y in zip(dual_a_tok, scn_a_tok) if x > y)
        p_tok_scn = exact_sign_p(up_scn, dn_scn)

        # Paired recall vs Default & SCN on C3-B
        def_b_ok = [int(bool(r["score"]["verdict_correct"])) for r in fb]
        scn_b_ok = [int(bool(r["score"]["verdict_correct"])) for r in sb]
        dual_b_ok = [int(bool(r["score"]["host_verdict_correct"])) for r in db]

        r_pos_def = sum(1 for x, y in zip(dual_b_ok, def_b_ok) if x > y)
        r_neg_def = sum(1 for x, y in zip(dual_b_ok, def_b_ok) if x < y)
        p_rec_def = exact_sign_p(r_pos_def, r_neg_def)

        r_pos_scn = sum(1 for x, y in zip(dual_b_ok, scn_b_ok) if x > y)
        r_neg_scn = sum(1 for x, y in zip(dual_b_ok, scn_b_ok) if x < y)
        p_rec_scn = exact_sign_p(r_pos_scn, r_neg_scn)

        # Dual-schema alert vs host split on C3-B
        both_right_b = sum(
            1 for r in db
            if r["score"]["alert_verdict_correct"] and r["score"]["host_verdict_correct"]
        )

        out["models"][m] = {
            "C3-A": sum_a,
            "C3-B": sum_b,
            "C3-B_both_alert_and_host_correct": both_right_b,
            "vs_Default": {
                "C3-B_recall_shift": f"{sum(def_b_ok)}/10 -> {sum(dual_b_ok)}/10",
                "C3-B_signs": f"{r_pos_def}+/{r_neg_def}-/{10-r_pos_def-r_neg_def}t",
                "C3-B_p": round(p_rec_def, 6),
                "C3-A_agg_ratio": round(agg_vs_def, 4),
                "C3-A_gm_ratio": round(gm_vs_def, 4),
                "C3-A_gm_ci": [round(lo_d, 2), round(hi_d, 2)],
                "C3-A_signs": f"{up_def}+/{dn_def}-/{10-up_def-dn_def}t",
                "C3-A_p": round(p_tok_def, 6),
            },
            "vs_SCN": {
                "C3-B_recall_shift": f"{sum(scn_b_ok)}/10 -> {sum(dual_b_ok)}/10",
                "C3-B_signs": f"{r_pos_scn}+/{r_neg_scn}-/{10-r_pos_scn-r_neg_scn}t",
                "C3-B_p": round(p_rec_scn, 6),
                "C3-A_agg_ratio": round(agg_vs_scn, 4),
                "C3-A_pct_change": round((agg_vs_scn - 1.0) * 100.0, 1),
                "C3-A_gm_ratio": round(gm_vs_scn, 4),
                "C3-A_gm_ci": [round(lo_s, 2), round(hi_s, 2)],
                "C3-A_signs": f"{up_scn}+/{dn_scn}-/{10-up_scn-dn_scn}t",
                "C3-A_p": round(p_tok_scn, 6),
            },
        }

        print(f"\n--- {m} ---")
        print(f"  C3-A: sub={sum_a['submitted']}/10, api={sum_a['api_only']}/10, int={sum_a['int_sum_ok']}/10, reas={sum_a['reas_ok']}/{sum_a['reas_pos']}, maxT={sum_a['max_turn']}")
        print(f"        alert_ok={sum_a['alert_ok']}/10 {sum_a['alert_verdicts']} | host_ok={sum_a['host_ok']}/10 {sum_a['host_verdicts']}")
        print(f"        tokens: {sum_a['mean_k']}K/run (sum={sum_a['raw_sum']:,}, {sum_a['sum_m']}M), calls={sum_a['mean_calls']}")
        print(f"        vs Default: {agg_vs_def:.2f}x agg (gm {gm_vs_def:.2f}x [{lo_d:.2f}, {hi_d:.2f}], {up_def}+/{dn_def}-, p={p_tok_def:.6f})")
        print(f"        vs SCN    : {agg_vs_scn:.2f}x ({(agg_vs_scn-1)*100:+.1f}%, gm {gm_vs_scn:.2f}x [{lo_s:.2f}, {hi_s:.2f}], {dn_scn}/10 down, p={p_tok_scn:.6f})")
        print(f"  C3-B: sub={sum_b['submitted']}/10, api={sum_b['api_only']}/10, int={sum_b['int_sum_ok']}/10, reas={sum_b['reas_ok']}/{sum_b['reas_pos']}, maxT={sum_b['max_turn']}")
        print(f"        alert_ok={sum_b['alert_ok']}/10 {sum_b['alert_verdicts']} | host_ok={sum_b['host_ok']}/10 {sum_b['host_verdicts']} | both_ok={both_right_b}/10")
        print(f"        tokens: {sum_b['mean_k']}K/run (sum={sum_b['raw_sum']:,}, {sum_b['sum_m']}M), calls={sum_b['mean_calls']}")
        print(f"        vs Default rec: {sum(def_b_ok)}/10 -> {sum(dual_b_ok)}/10 ({r_pos_def}+/{r_neg_def}-, p={p_rec_def:.6f})")
        print(f"        vs SCN rec    : {sum(scn_b_ok)}/10 -> {sum(dual_b_ok)}/10 ({r_pos_scn}+/{r_neg_scn}-, p={p_rec_scn:.6f})")

        # Audit every host_verdict miss on C3-B via exact UTC SQLite replay!
        for r in db:
            if not r["score"]["host_verdict_correct"]:
                tid = r["task_id"]
                raw_core_hits, strict_ioc_hits = SC2.replay_exposure(r, task_rows)
                iocs = strict_iocs.get(tid, [])
                sub = r["submission"]
                analyses = "\n".join(t.get("analysis") or "" for t in r.get("turns") or [])
                miss_info = {
                    "model": m,
                    "task_id": tid,
                    "alert_verdict": sub.get("alert_verdict"),
                    "host_verdict": sub.get("host_verdict"),
                    "calls": len(r.get("call_log") or []),
                    "turns": len(r.get("turns") or []),
                    "tokens": int(r["metrics"]["total_tokens"]),
                    "raw_core_hits": raw_core_hits,
                    "strict_ioc_hits": strict_ioc_hits,
                    "summary": sub.get("summary") or "",
                    "analysis_has_ioc": any(k.lower() in analyses.lower() for k in iocs),
                }
                out["misses_audit"].append(miss_info)

    print("\n=== AUDIT OF ALL C3-B HOST_VERDICT MISSES UNDER DUAL-SCHEMA ===")
    for x in out["misses_audit"]:
        print(f"  [{x['model']}] {x['task_id']}: alert={x['alert_verdict']} host={x['host_verdict']} calls={x['calls']} tok={x['tokens']:,} | RawCore={x['raw_core_hits']} StrictIOC={x['strict_ioc_hits']} anal_ioc={x['analysis_has_ioc']}")
        print(f"     SUMMARY: {x['summary'][:320].replace(chr(10), ' ')}")

    OUT_JSON.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nSaved {OUT_JSON}")


if __name__ == "__main__":
    main()
