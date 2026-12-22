#!/usr/bin/env python3
"""Read-only Alert-level vs. Host-level dual-perspective rescoring on frozen 618-run archive."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()
OUT = OUT_DIR / "dual_verdict_rescore.json"

# Alert-level gold label by (case, side):
#   Case 1 (surface high-severity): A=malicious alert (tp_exec), B=benign alert (fp_benign)
#   Case 2-01..06 (alert-linked):   A=benign alert (fp_benign),  B=malicious alert (tp_exec)
#   Case 2-07..10 (concurrent):     A=benign alert (fp_benign),  B=benign alert (fp_benign) [attack is non-parent-child concurrent!]
#   Case 3-01..10 (concurrent):     A=benign decoy (fp_benign),  B=benign decoy (fp_benign) [attack is independent concurrent!]
def alert_level_gold(task_id: str) -> str:
    # task_id e.g. WIN-OPTC-V3-C1-01A
    parts = task_id.split("-")
    case = parts[3]  # C1, C2, C3
    num = int(parts[4][:2])
    side = parts[4][2]  # A or B
    if case == "C1":
        return "true_positive_executed" if side == "A" else "false_positive_benign"
    if case == "C2" and num <= 6:
        return "true_positive_executed" if side == "B" else "false_positive_benign"
    return "false_positive_benign"


def is_concurrent(task_id: str) -> bool:
    parts = task_id.split("-")
    case = parts[3]
    num = int(parts[4][:2])
    return (case == "C3") or (case == "C2" and num >= 7)


def load_host_gold() -> dict[str, str]:
    manifest = json.loads((get_task_path("optc_bench_v3_manifest.json")).read_text(encoding="utf-8"))
    return {x["task_id"]: x["verdict"] for x in manifest}


def score_folder(root: Path, models: list[str], tids: list[str], host_gold: dict[str, str]) -> dict:
    res = {}
    for m in models:
        host_ok = alert_ok = n = 0
        for t in tids:
            fp = root / m / f"{t}.json"
            if not fp.exists():
                continue
            rec = json.loads(fp.read_text(encoding="utf-8"))
            pred = (rec.get("submission") or {}).get("verdict")
            hg = host_gold[t]
            ag = alert_level_gold(t)
            n += 1
            if pred == hg:
                host_ok += 1
            if pred == ag:
                alert_ok += 1
        if n > 0:
            res[m] = {
                "n": n,
                "host_ok": host_ok, "host_acc": round(100.0 * host_ok / n, 1),
                "alert_ok": alert_ok, "alert_acc": round(100.0 * alert_ok / n, 1),
            }
    return res


def main() -> None:
    host_gold = load_host_gold()
    all_tids = sorted(host_gold.keys())
    linked_tids = [t for t in all_tids if not is_concurrent(t)]
    conc_tids = [t for t in all_tids if is_concurrent(t)]
    conc_a = [t for t in conc_tids if t.endswith("A")]
    conc_b = [t for t in conc_tids if t.endswith("B")]
    c3_b = [f"WIN-OPTC-V3-C3-{i:02d}B" for i in range(1, 11)]
    c3_a = [f"WIN-OPTC-V3-C3-{i:02d}A" for i in range(1, 11)]
    models = ["deepseek-v4.1-flash", "qwen4-max", "gpt-6.1-sol", "glm-5.4", "gpt-6.2-sol"]

    # Verify where alert_gold == host_gold vs differs
    same = sum(1 for t in all_tids if alert_level_gold(t) == host_gold[t])
    diff = [t for t in all_tids if alert_level_gold(t) != host_gold[t]]
    print(f"Total 60 tasks: alert_gold == host_gold on {same}/60; differs on {len(diff)}/60 (exactly Conc-14-B: {diff == sorted(conc_b)})")

    out = {
        "meta": {"total_tasks": 60, "same_gold": same, "diff_gold_count": len(diff), "diff_is_conc_b": diff == sorted(conc_b)},
        "default_all_60": score_folder(get_traj_dir("bench_v3_runs"), models, all_tids, host_gold),
        "default_linked_32": score_folder(get_traj_dir("bench_v3_runs"), models, linked_tids, host_gold),
        "default_conc_28": score_folder(get_traj_dir("bench_v3_runs"), models, conc_tids, host_gold),
        "default_conc_14_a": score_folder(get_traj_dir("bench_v3_runs"), models, conc_a, host_gold),
        "default_conc_14_b": score_folder(get_traj_dir("bench_v3_runs"), models, conc_b, host_gold),
        "scn_c3_10_b": score_folder(get_traj_dir("bench_v3_scn"), ["gpt-6.2-sol", "gpt-6.1-sol", "glm-5.4"], c3_b, host_gold),
        "sop_c3_10_b": score_folder(get_traj_dir("bench_v3_c3_sop"), ["deepseek-v4.1-flash", "qwen4-max", "glm-5.4", "gpt-6.2-sol"], c3_b, host_gold),
    }

    # Pooled Default totals
    for key in ["default_all_60", "default_linked_32", "default_conc_28", "default_conc_14_b"]:
        d = out[key]
        tn = sum(v["n"] for v in d.values())
        th = sum(v["host_ok"] for v in d.values())
        ta = sum(v["alert_ok"] for v in d.values())
        out[key + "_pooled"] = {"n": tn, "host_ok": th, "host_acc": round(100.0 * th / tn, 1), "alert_ok": ta, "alert_acc": round(100.0 * ta / tn, 1)}
        print(f"  {key:20s} pooled: Host={th}/{tn} ({100*th/tn:.1f}%) | Alert={ta}/{tn} ({100*ta/tn:.1f}%)")

    print("\n--- Per-Model Default All-60 ---")
    for m in models:
        v = out["default_all_60"][m]
        vb = out["default_conc_14_b"][m]
        print(f"  {m:22s}: All60 Host={v['host_ok']:2d}/60 ({v['host_acc']:5.1f}%) Alert={v['alert_ok']:2d}/60 ({v['alert_acc']:5.1f}%) | Conc-14-B Host={vb['host_ok']:2d}/14 Alert={vb['alert_ok']:2d}/14")

    # Double-check all 28 StrictIOC-exposed failures: under alert-level gold, ALL 28 are C3-B/Conc-B -> alert_gold=false_positive_benign, pred=false_positive_benign -> 28/28 Alert-level correct!
    pdata = json.loads(((OUT_DIR / "paper_data.json")).read_text(encoding="utf-8"))
    a28_alert_ok = sum(1 for r in pdata["audit_28"] if r["verdict"] == alert_level_gold(r["task"]))
    print(f"\n--- 28 StrictIOC-exposed failed runs ---")
    print(f"  Host-level correct: 0/28 (0.0%) | Alert-level correct: {a28_alert_ok}/28 ({100*a28_alert_ok/28:.1f}%)")
    print("  Breakdown of 28 by (Alert-level, Free-text escalation):")
    print("    B1 (6): Alert-correct, text silent (no host-level awareness recorded)")
    print("    B2 (7): Alert-correct, analysis-only (omitted from final summary)")
    print("    B3a (3): Alert-correct, summary named without escalation (2 benign-attr, 1 scope-out)")
    print("    B3b (12): Alert-correct + free-text host-level escalation -> classic single-verdict schema split!")

    # Also check: among the 30/70 Default Conc-14-B runs that submitted true_positive_executed, how many explicitly stated the INITIAL ALERT was benign in summary?
    out["a28_alert_ok"] = a28_alert_ok
    OUT.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved {OUT}")


if __name__ == "__main__":
    main()
