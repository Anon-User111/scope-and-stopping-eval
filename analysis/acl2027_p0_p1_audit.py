#!/usr/bin/env python3
"""ACL 2027 P0 Statistical/Arithmetic Audit + P1 Mechanistic Timeline & Context-Amplification Decomposition."""
from __future__ import annotations

import json
import math
import random
import statistics
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, get_data_dir, get_traj_dir  # noqa: E402
BASE = get_data_dir()
DEF_DIR = get_traj_dir("bench_v3_runs")
SCN_DIR = get_traj_dir("bench_v3_scn")
SOP_DIR = get_traj_dir("bench_v3_c3_sop")
PN_DIR = get_traj_dir("bench_v3_pure_neutral")
CGS_DIR = get_traj_dir("bench_v3_cgs")
BC_DIR = get_traj_dir("bench_v3_budget_control")
SC_CGS_DIR = get_traj_dir("bench_v3_sc_cgs_heldout")

PURE_ATTACK_IOCS: dict[str, set[str]] = {
    "WIN-OPTC-V3-C3-01B": {"movingonup", "allgone", "allgona", "198.51.100.42"},
    "WIN-OPTC-V3-C3-02B": {"198.51.100.88", "encodedcommand", "empire"},
    "WIN-OPTC-V3-C3-03B": {"ckfgw", "biguwcmnsucig", "203.0.113.77"},
    "WIN-OPTC-V3-C3-04B": {"ckfgw", "203.0.113.77"},
    "WIN-OPTC-V3-C3-05B": {"plink", "198.51.100.88"},
    "WIN-OPTC-V3-C3-06B": {"wmiprvse", "198.51.100.88", "198.51.100.42", "encodedcommand", "mimikatz"},
    "WIN-OPTC-V3-C3-07B": {"wmiprvse", "198.51.100.88", "198.51.100.42", "203.0.113.77", "encodedcommand", "mimikatz"},
    "WIN-OPTC-V3-C3-08B": {"wmiprvse", "198.51.100.88", "198.51.100.42", "203.0.113.77", "encodedcommand", "mimikatz"},
    "WIN-OPTC-V3-C3-09B": {"wmiprvse", "198.51.100.88", "198.51.100.42", "203.0.113.77", "encodedcommand", "mimikatz", "ckfgw", "plink"},
    "WIN-OPTC-V3-C3-10B": {"wmiprvse", "198.51.100.88", "198.51.100.42", "203.0.113.77", "encodedcommand", "mimikatz", "ckfgw", "plink"},
}


def paired_ratio_ci(a_vals: list[float], b_vals: list[float], n_boot: int = 10000, seed: int = 42) -> tuple[float, float, float, float]:
    """Return (agg_ratio, gmean_ratio, gmean_ci_lo, gmean_ci_hi) for b / a."""
    ratios = [max(1.0, b) / max(1.0, a) for a, b in zip(a_vals, b_vals)]
    agg = sum(b_vals) / max(1.0, sum(a_vals))
    gm = math.exp(statistics.mean(math.log(r) for r in ratios))
    rng = random.Random(seed)
    boots = sorted(math.exp(statistics.mean(math.log(r) for r in rng.choices(ratios, k=len(ratios)))) for _ in range(n_boot))
    return agg, gm, boots[int(0.025 * n_boot)], boots[int(0.975 * n_boot)]


def first_evidence_call(rec: dict[str, Any], tid: str) -> int | None:
    iocs = PURE_ATTACK_IOCS.get(tid, set())
    call_idx = 0
    for t in rec.get("turns") or []:
        if t.get("action") == "call_tool" or t.get("tool"):
            call_idx += 1
            blob = (json.dumps(t.get("tool_result_summary") or "", ensure_ascii=False) + " " + (t.get("analysis") or "")).lower()
            if any(ioc in blob for ioc in iocs):
                return call_idx
    return None


def summarize_subset(root: Path, model: str, tids: list[str]) -> dict[str, Any]:
    recs = [json.loads((root / model / f"{t}.json").read_text(encoding="utf-8")) for t in tids if (root / model / f"{t}.json").is_file()]
    n = len(recs)
    if not n:
        return {"n": 0}
    v = sum(int(r["score"]["verdict_correct"]) for r in recs)
    ev = sum(int(r["score"]["evidence_core_pass"]) for r in recs)
    fp_ = sum(int(r["score"]["full_task_pass"]) for r in recs)
    insuff = sum(1 for r in recs if (r.get("submission") or {}).get("verdict") == "insufficient_evidence")
    calls = [r["metrics"]["calls"] for r in recs]
    toks = [r["metrics"]["total_tokens"] for r in recs]
    utoks = [r["metrics"].get("returned_tokens_est") or 0 for r in recs]
    walls = [r["elapsed_seconds"] for r in recs]
    f_ev = [first_evidence_call(r, r["task_id"]) for r in recs]
    f_ev_valid = [x for x in f_ev if x is not None]
    post_ev = [r["metrics"]["calls"] - x for r, x in zip(recs, f_ev) if x is not None]
    amp = [t / max(1.0, u) for t, u in zip(toks, utoks)]
    return {
        "n": n, "v": v, "ev": ev, "fp": fp_, "insuff": insuff,
        "mean_calls": statistics.mean(calls), "med_calls": statistics.median(calls),
        "mean_tok": statistics.mean(toks), "med_tok": statistics.median(toks), "toks": toks,
        "mean_utok": statistics.mean(utoks), "utoks": utoks,
        "mean_amp": statistics.mean(amp), "mean_wall": statistics.mean(walls),
        "first_ev_n": len(f_ev_valid),
        "mean_first_ev": statistics.mean(f_ev_valid) if f_ev_valid else 0.0,
        "mean_post_ev": statistics.mean(post_ev) if post_ev else 0.0,
    }


def main() -> None:
    lines = ["=" * 100, "ACL 2027 P0 ARITHMETIC/PAIRED AUDIT & P1 MECHANISTIC TIMELINE DECOMPOSITION", "=" * 100]

    # 1. P0 EXACT ARITHMETIC AUDIT FOR gpt-6.1-sol (01A..09A) & gpt-6.2-sol (01A..10A)
    lines.append("\n[P0] EXACT MATCHED-SUBSET ARITHMETIC & BOOTSTRAP 95% CI AUDIT")
    for model, tids, r1, r2, label in [
        ("gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SCN_DIR, "gpt-6.2-sol C3-A (01..10A): SCN / Default"),
        ("gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SOP_DIR, "gpt-6.2-sol C3-A (01..10A): SOP / Default"),
        ("gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], SCN_DIR, SOP_DIR, "gpt-6.2-sol C3-A (01..10A): SOP / SCN"),
        ("gpt-6.1-sol", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SCN_DIR, "gpt-6.1-sol C3-A (01..10A FULL): SCN / Default"),
        ("gpt-6.1-sol", [f"WIN-OPTC-V3-C2-{i:02d}A" for i in range(7, 11)] + [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SCN_DIR, "gpt-6.1-sol ALL-14-A (FULL): SCN / Default"),
        ("glm-5.4", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SCN_DIR, "glm-5.4 C3-A (01..10A FULL): SCN / Default"),
        ("glm-5.4", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], DEF_DIR, SOP_DIR, "glm-5.4 C3-A (01..10A FULL): SOP / Default"),
        ("glm-5.4", [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)], SCN_DIR, SOP_DIR, "glm-5.4 C3-A (01..10A FULL): SOP / SCN"),
    ]:
        s1 = summarize_subset(r1, model, tids)
        s2 = summarize_subset(r2, model, tids)
        agg, gm, lo, hi = paired_ratio_ci(s1["toks"], s2["toks"])
        u_agg, u_gm, ulo, uhi = paired_ratio_ci(s1["utoks"], s2["utoks"])
        lines.append(
            f"  {label:48s} (n={s1['n']:2d}):\n"
            f"    TotalTok : {s1['mean_tok']/1000:6.1f}K (med {s1['med_tok']/1000:5.1f}K) -> {s2['mean_tok']/1000:6.1f}K (med {s2['med_tok']/1000:5.1f}K) "
            f"| Agg={agg:5.2f}x | GeoMean={gm:5.2f}x [{lo:5.2f}x, {hi:5.2f}x]\n"
            f"    UniqueRet: {s1['mean_utok']/1000:6.1f}K -> {s2['mean_utok']/1000:6.1f}K | Agg={u_agg:5.2f}x | GeoMean={u_gm:5.2f}x [{ulo:5.2f}x, {uhi:5.2f}x] "
            f"| ContextAmp: {s1['mean_amp']:.1f}x -> {s2['mean_amp']:.1f}x | Calls: {s1['mean_calls']:.1f} -> {s2['mean_calls']:.1f}"
        )

    # 2. P1 MECHANISTIC TIMELINE: FIRST KEY EVIDENCE CALL -> POST-EVIDENCE CALLS -> DECISION
    lines.append("\n[P1] MECHANISTIC TIMELINE ON CASE 3B ATTACKS (gpt-6.2-sol, n=10): FIRST EVIDENCE vs STOPPING")
    c3b_10 = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
    c3a_10 = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
    for cname, root in [("Default", DEF_DIR), ("SCN", SCN_DIR), ("SOP", SOP_DIR)]:
        sb = summarize_subset(root, "gpt-6.2-sol", c3b_10)
        sa = summarize_subset(root, "gpt-6.2-sol", c3a_10)
        lines.append(
            f"  {cname:8s} | Attack-B (n=10): Rec={sb['v']:2d}/10 | first_key_ev_hit={sb['first_ev_n']:2d}/10 @ call {sb['mean_first_ev']:.1f} "
            f"| post_ev_calls={sb['mean_post_ev']:.1f} | total_calls={sb['mean_calls']:.1f} | tok={sb['mean_tok']/1000:6.1f}K (uRet={sb['mean_utok']/1000:4.1f}K, amp={sb['mean_amp']:.1f}x)\n"
            f"           | Benign-A (n=10): Spec={sa['v']:2d}/10 | stop_call={sa['mean_calls']:.1f} (med {sa['med_calls']:.1f}) "
            f"| tok={sa['mean_tok']/1000:6.1f}K (uRet={sa['mean_utok']/1000:5.1f}K, amp={sa['mean_amp']:.1f}x) | wall={sa['mean_wall']:.1f}s"
        )

    # 3. STRICTLY PAIRED 5-PAIR DEV & 5-PAIR HELD-OUT COMPARISONS (gpt-6.2-sol)
    dev_ids = ["01", "02", "03", "05", "07"]
    ho_ids = ["04", "06", "08", "09", "10"]
    lines.append("\n[P2a] STRICTLY PAIRED DEVELOPMENT 5 PAIRS (C3-01,02,03,05,07 | gpt-6.2-sol)")
    for cname, root, has_a in [
        ("Default", DEF_DIR, True),
        ("Pure-Neutral", PN_DIR, False),
        ("Budget-Control", BC_DIR, False),
        ("CGS v1", CGS_DIR, True),
        ("SOP", SOP_DIR, True),
        ("SCN", SCN_DIR, True),
    ]:
        sb = summarize_subset(root, "gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i}B" for i in dev_ids])
        if has_a:
            sa = summarize_subset(root, "gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i}A" for i in dev_ids])
            a_str = f"Benign-A: Spec={sa['v']}/5 (insuff={sa['insuff']}) calls={sa['mean_calls']:4.1f} tok={sa['mean_tok']/1000:6.1f}K"
        else:
            a_str = "Benign-A: (not run)"
        lines.append(
            f"  {cname:15s} | Attack-B: Rec={sb['v']}/5 Ev={sb['ev']}/5 FP={sb['fp']}/5 (insuff={sb['insuff']}) calls={sb['mean_calls']:4.1f} tok={sb['mean_tok']/1000:6.1f}K | {a_str}"
        )

    if len(list((SC_CGS_DIR / "gpt-6.2-sol").glob("*.json"))) == 10:
        lines.append("\n[P2b] STRICTLY PAIRED HELD-OUT 5 PAIRS (C3-04,06,08,09,10 | FROZEN PRE-REGISTERED | gpt-6.2-sol)")
        for cname, root in [
            ("Default", DEF_DIR),
            ("SC-CGS (HeldOut)", SC_CGS_DIR),
            ("SOP", SOP_DIR),
            ("SCN", SCN_DIR),
        ]:
            sa = summarize_subset(root, "gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i}A" for i in ho_ids])
            sb = summarize_subset(root, "gpt-6.2-sol", [f"WIN-OPTC-V3-C3-{i}B" for i in ho_ids])
            lines.append(
                f"  {cname:16s} | Attack-B: Rec={sb['v']}/5 Ev={sb['ev']}/5 FP={sb['fp']}/5 (insuff={sb['insuff']}) calls={sb['mean_calls']:4.1f} tok={sb['mean_tok']/1000:6.1f}K "
                f"| Benign-A: Spec={sa['v']}/5 FP={sa['fp']}/5 (insuff={sa['insuff']}) calls={sa['mean_calls']:4.1f} tok={sa['mean_tok']/1000:6.1f}K (uRet={sa['mean_utok']/1000:5.1f}K)"
            )

    out = "\n".join(lines)
    print(out)
    (OUT_DIR / "v3_acl2027_p0_p1_p2_audit.txt").write_text(out, encoding="utf-8")


if __name__ == "__main__":
    main()
