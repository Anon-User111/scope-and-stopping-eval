#!/usr/bin/env python3
"""Deterministic builder and Gate-8 Metadata-Only Shortcut Audit for Benchmark v3.1.

Preserves frozen Benchmark v3 (db/optc_bench_v3.sqlite3 & tasks/optc_bench_v3_*.jsonl)
completely untouched so all 1,153 recorded trajectories replay with 100% exact match.

Generates debiased Benchmark v3.1 (tasks_v3_1/ and optional db_v3_1/optc_bench_v3_1.sqlite3):
  1. Pair-shared randomized calendar dates (seed=2027031): both tasks in each of the
     30 matched pairs share the exact same pseudo-random date in 2025-10-02..2025-12-19,
     giving 0 mutual information between calendar date / ordinal parity and A/B role or label.
  2. Unified 7-key initial_alert.raw JSON schema across all 60 tasks (C1, C2, C3):
     removes the case-specific optional `parent_image` key from initial_alert.raw and
     Agent/SigmaAlerts.jsonl (keeping Endpoint/Process.jsonl untouched for investigation).
  3. Runs Gate 8 (Metadata-Only Shortcut Audit) comparing v3 vs. v3.1 under leave-one-pair-out
     (LOPO) evaluation across date-parity, schema, and multi-feature metadata probes.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import random
import re
import shutil
import sqlite3
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, get_data_dir, get_db_path, get_task_path  # noqa: E402

CANONICAL_ALERT_KEYS = (
    "timestamp",
    "host",
    "rule_title",
    "level",
    "image",
    "command_line",
    "user",
)
BASE_PEER_DATE = dt.date(2025, 10, 1)


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def save_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")


def build_pair_date_map(pub_rows: list[dict], seed: int = 2027031) -> dict[str, str]:
    """Assign each of the 30 matched pairs a shared pseudo-random date in 2025-10-02..2025-12-19."""
    pairs = sorted({r["pair_id"] for r in pub_rows})
    rng = random.Random(seed)
    pool = [BASE_PEER_DATE + dt.timedelta(days=d) for d in range(1, 80)]
    chosen = rng.sample(pool, len(pairs))
    return {pid: d.isoformat() for pid, d in zip(pairs, chosen)}


def unify_alert_raw(raw_str: str, old_date: str, new_date: str) -> str:
    obj = json.loads(raw_str)
    unified = {}
    for k in CANONICAL_ALERT_KEYS:
        val = obj.get(k)
        if isinstance(val, str):
            val = val.replace(old_date, new_date)
        unified[k] = val
    return json.dumps(unified, ensure_ascii=False)


def lopo_majority_probe(pub_rows: list[dict], pri_map: dict[str, dict], feat_fn) -> tuple[int, int]:
    """Exact leave-one-pair-out majority-vote accuracy for a discrete feature tuple."""
    feats = []
    for r in pub_rows:
        tid = r["task_id"]
        feats.append((tid, r["pair_id"], feat_fn(r), pri_map[tid]["verdict"]))
    correct = 0
    for tid, pid, fval, gold in feats:
        train = [g for _, p2, f2, g in feats if p2 != pid and f2 == fval]
        if not train:
            train = [g for _, p2, _, g in feats if p2 != pid]
        counts = Counter(train)
        # Deterministic tie-break (alphabetical) so 50/50 ties never leak order
        pred = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        if pred == gold:
            correct += 1
    return correct, len(feats)


def run_gate8_audit(pub_rows: list[dict], pri_map: dict[str, dict]) -> dict:
    def f_date_parity_and_pi(r):
        ia = r["initial_alert"]
        d = dt.date.fromisoformat(ia["timestamp"][:10])
        raw_obj = json.loads(ia["raw"])
        return (d.toordinal() % 2, "parent_image" in raw_obj)

    def f_date_parity_only(r):
        d = dt.date.fromisoformat(r["initial_alert"]["timestamp"][:10])
        return (d.toordinal() % 2,)

    def f_schema_keys(r):
        raw_obj = json.loads(r["initial_alert"]["raw"])
        return tuple(sorted(raw_obj.keys()))

    def f_dow_and_schema(r):
        ia = r["initial_alert"]
        d = dt.date.fromisoformat(ia["timestamp"][:10])
        raw_obj = json.loads(ia["raw"])
        return (d.weekday(), len(raw_obj))

    def f_date_exact(r):
        return (r["initial_alert"]["timestamp"][:10],)

    subsets = {
        "All-60": pub_rows,
        "Conc-28": [r for r in pub_rows if ("-C3-" in r["task_id"]) or any(r["task_id"].endswith(f"C2-{k:02d}{s}") for k in (7, 8, 9, 10) for s in ("A", "B"))],
        "C3-20": [r for r in pub_rows if "-C3-" in r["task_id"]],
    }
    probes = {
        "date_parity_plus_parent_image": f_date_parity_and_pi,
        "date_parity_only": f_date_parity_only,
        "raw_schema_keyset": f_schema_keys,
        "weekday_plus_keycount": f_dow_and_schema,
        "exact_date_string": f_date_exact,
    }
    out = {}
    for pname, pfn in probes.items():
        out[pname] = {}
        for sname, srows in subsets.items():
            ok, n = lopo_majority_probe(srows, pri_map, pfn)
            out[pname][sname] = {"correct": ok, "n": n, "acc_pct": round(100.0 * ok / n, 1)}
    # Check distinct raw keysets & pair date alignment
    keysets = sorted({tuple(sorted(json.loads(r["initial_alert"]["raw"]).keys())) for r in pub_rows})
    by_pair = {}
    for r in pub_rows:
        by_pair.setdefault(r["pair_id"], set()).add(r["initial_alert"]["timestamp"][:10])
    same_date_pairs = sum(1 for ds in by_pair.values() if len(ds) == 1)
    out["structural_checks"] = {
        "distinct_raw_keysets": [list(ks) for ks in keysets],
        "same_date_matched_pairs": same_date_pairs,
        "total_pairs": len(by_pair),
    }
    return out


def build_v3_1(data_dir: Path, build_db: bool = True, seed: int = 2027031) -> dict:
    pub_default = load_jsonl(get_task_path("optc_bench_v3_pub.jsonl", data_dir))
    pri_rows = load_jsonl(get_task_path("optc_bench_v3_pri.jsonl", data_dir))
    pri_map = {r["task_id"]: r for r in pri_rows}
    manifest = json.loads(get_task_path("optc_bench_v3_manifest.json", data_dir).read_text(encoding="utf-8"))

    v3_audit = run_gate8_audit(pub_default, pri_map)
    pair_date_map = build_pair_date_map(pub_default, seed=seed)

    # Map task_id -> (old_date, new_date, delta_seconds)
    tid_shift: dict[str, tuple[str, str, float]] = {}
    for r in pub_default:
        tid = r["task_id"]
        old_d = r["initial_alert"]["timestamp"][:10]
        new_d = pair_date_map[r["pair_id"]]
        delta_days = (dt.date.fromisoformat(new_d) - dt.date.fromisoformat(old_d)).days
        tid_shift[tid] = (old_d, new_d, float(delta_days * 86400))

    out_tasks = data_dir / "tasks_v3_1"
    out_tasks.mkdir(parents=True, exist_ok=True)

    # Transform all 3 public task files (Default, SCN, SOP)
    v3_1_pub_default = None
    for fname in ("optc_bench_v3_pub.jsonl", "optc_bench_v3_pub_scn.jsonl", "optc_bench_v3_pub_sop.jsonl"):
        src_rows = load_jsonl(get_task_path(fname, data_dir))
        new_rows = []
        for r in src_rows:
            r2 = json.loads(json.dumps(r))
            tid = r2["task_id"]
            old_d, new_d, _ = tid_shift[tid]
            r2["benchmark_version"] = "v3.1_debiased"
            ia = r2["initial_alert"]
            ia["timestamp"] = ia["timestamp"].replace(old_d, new_d)
            ia["raw"] = unify_alert_raw(ia["raw"], old_d, new_d)
            new_rows.append(r2)
        out_name = fname.replace("_v3_", "_v3_1_")
        save_jsonl(out_tasks / out_name, new_rows)
        if fname == "optc_bench_v3_pub.jsonl":
            v3_1_pub_default = new_rows
            # Emit strictly agent-facing manifest (sorted by opaque prompt_task_id, zero pair_role/case_type/A-B IDs)
            agent_keys = (
                "schema_version", "prompt_task_id", "title", "question",
                "initial_alert", "submission_schema", "benchmark_version",
            )
            agent_rows = sorted(
                ({k: r2[k] for k in agent_keys if k in r2} for r2 in new_rows),
                key=lambda x: str(x["prompt_task_id"]),
            )
            save_jsonl(out_tasks / "optc_bench_v3_1_agent_public.jsonl", agent_rows)

    # Save private gold file (unchanged labels/proofs, updated version tag)
    pri_v3_1 = []
    for r in pri_rows:
        r2 = json.loads(json.dumps(r))
        r2["benchmark_version"] = "v3.1_debiased"
        pri_v3_1.append(r2)
    save_jsonl(out_tasks / "optc_bench_v3_1_pri.jsonl", pri_v3_1)

    # Save v3.1 manifest (list of 60 task dicts) with updated task_date & alert_ts
    man_v3_1 = json.loads(json.dumps(manifest))
    for item in man_v3_1:
        tid = item["task_id"]
        old_d, new_d, _ = tid_shift[tid]
        item["benchmark_version"] = "v3.1_debiased"
        item["task_date"] = new_d
        if isinstance(item.get("alert_ts"), str):
            item["alert_ts"] = item["alert_ts"].replace(old_d, new_d)
    (out_tasks / "optc_bench_v3_1_manifest.json").write_text(
        json.dumps(man_v3_1, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    assert v3_1_pub_default is not None
    v3_1_audit = run_gate8_audit(v3_1_pub_default, pri_map)

    db_info = {}
    if build_db:
        src_db = get_db_path(data_dir)
        dst_db_dir = data_dir / "db_v3_1"
        dst_db_dir.mkdir(parents=True, exist_ok=True)
        dst_db = dst_db_dir / "optc_bench_v3_1.sqlite3"
        shutil.copy2(src_db, dst_db)

        conn = sqlite3.connect(str(dst_db))
        cur = conn.cursor()
        # 1. Update optc_events dates & epochs per task_id + unify SigmaAlerts raw JSON
        for tid, (old_d, new_d, delta_sec) in tid_shift.items():
            if old_d != new_d:
                cur.execute(
                    "UPDATE optc_events SET ts = REPLACE(ts, ?, ?), ts_epoch = ts_epoch + ?, raw = REPLACE(raw, ?, ?) WHERE task_id = ?",
                    (old_d, new_d, delta_sec, old_d, new_d, tid),
                )
            # Unify Agent/SigmaAlerts.jsonl raw JSON to canonical 7 keys
            sig_rows = cur.execute(
                "SELECT id, raw FROM optc_events WHERE task_id = ? AND source_file LIKE '%SigmaAlerts%'",
                (tid,),
            ).fetchall()
            for row_id, raw_str in sig_rows:
                unified = unify_alert_raw(raw_str, new_d, new_d)
                cur.execute("UPDATE optc_events SET raw = ? WHERE id = ?", (unified, row_id))

        # 2. Rebuild all 60 task views with new peer_events shift relative to 2025-10-01
        views = cur.execute("SELECT name, sql FROM sqlite_master WHERE type='view' AND name LIKE 'task_WIN_OPTC_V3_%'").fetchall()
        for vname, vsql in views:
            tid = vname[len("task_"):].replace("_", "-")
            _, new_d, _ = tid_shift[tid]
            peer_delta = float((dt.date.fromisoformat(new_d) - BASE_PEER_DATE).days * 86400)
            new_sql = re.sub(
                r"REPLACE\(ts,\s*'2025-10-01',\s*'[^']+'\)",
                f"REPLACE(ts, '2025-10-01', '{new_d}')",
                vsql,
            )
            new_sql = re.sub(
                r"REPLACE\(raw,\s*'2025-10-01',\s*'[^']+'\)",
                f"REPLACE(raw, '2025-10-01', '{new_d}')",
                new_sql,
            )
            new_sql = re.sub(
                r"\(ts_epoch\s*\+\s*[0-9.+-]+\)",
                f"(ts_epoch + {peer_delta})",
                new_sql,
            )
            cur.execute(f"DROP VIEW {vname}")
            cur.execute(new_sql)

        conn.commit()
        # 3. Verify integrity on v3.1 DB!
        n_optc = cur.execute("SELECT COUNT(*) FROM optc_events").fetchone()[0]
        n_peer = cur.execute("SELECT COUNT(*) FROM peer_events").fetchone()[0]
        view_ok = 0
        for r in v3_1_pub_default:
            tid = r["task_id"]
            vname = "task_" + tid.replace("-", "_")
            dates = [x[0] for x in cur.execute(f"SELECT DISTINCT substr(ts, 1, 10) FROM {vname}").fetchall()]
            sig = cur.execute(f"SELECT raw FROM {vname} WHERE source_file LIKE '%SigmaAlerts%'").fetchall()
            if dates == [r["initial_alert"]["timestamp"][:10]] and len(sig) == 1 and sig[0][0] == r["initial_alert"]["raw"]:
                view_ok += 1
        conn.close()
        db_sha = hashlib.sha256(dst_db.read_bytes()).hexdigest()
        db_info = {
            "db_path": str(dst_db.relative_to(data_dir).as_posix()),
            "optc_events": n_optc,
            "peer_events": n_peer,
            "total_stored": n_optc + n_peer,
            "views_verified_exact_date_and_alert": f"{view_ok}/60",
            "sha256": db_sha,
        }
        assert n_optc == 685344 and n_peer == 20212 and view_ok == 60, f"DB integrity failed: {db_info}"

    report = {
        "seed": seed,
        "v3_gate8_audit": v3_audit,
        "v3_1_gate8_audit": v3_1_audit,
        "v3_1_db_verification": db_info,
    }
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Build debiased Benchmark v3.1 and run Gate-8 shortcut audit.")
    ap.add_argument("--data-dir", default="", help="Dataset root (default: $SCOPE_STOPPING_DATA_DIR or ./data).")
    ap.add_argument("--skip-db", action="store_true", help="Only build tasks_v3_1/ and run Gate-8 audit without copying SQLite DB.")
    ap.add_argument("--out-json", default="", help="Optional path to save Gate-8 JSON report.")
    args = ap.parse_args()

    data_dir = Path(args.data_dir).expanduser().resolve() if args.data_dir else get_data_dir()
    report = build_v3_1(data_dir, build_db=not args.skip_db)
    out_p = Path(args.out_json) if args.out_json else (OUT_DIR / "v3_1_gate8_audit.json")
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("=== GATE 8 METADATA-ONLY SHORTCUT AUDIT (v3 vs. v3.1) ===")
    for pname in ("date_parity_plus_parent_image", "date_parity_only", "raw_schema_keyset", "weekday_plus_keycount", "exact_date_string"):
        a3 = report["v3_gate8_audit"][pname]
        a31 = report["v3_1_gate8_audit"][pname]
        print(
            f"  {pname:30s} | v3: All={a3['All-60']['acc_pct']:5.1f}% C3={a3['C3-20']['acc_pct']:5.1f}% "
            f"-> v3.1: All={a31['All-60']['acc_pct']:5.1f}% C3={a31['C3-20']['acc_pct']:5.1f}%"
        )
    print("v3.1 structural:", report["v3_1_gate8_audit"]["structural_checks"])
    if report["v3_1_db_verification"]:
        print("v3.1 DB verified:", report["v3_1_db_verification"])
    print("SAVED:", out_p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
