#!/usr/bin/env python3
"""Minimal-cost Pure-Neutral System Prompt Ablation (5 representative Case 3B tasks).

Removes 'then submit promptly without redundant queries' from build_v3_system_prompt
so the system prompt contains ZERO efficiency or early-stopping hints.
"""
from __future__ import annotations

import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from paths import OUT_DIR, FIG_DIR, get_data_dir, get_db_path, get_task_path, get_traj_dir, get_traj_root  # noqa: E402
BASE = get_data_dir()

import run_v3_eval as RV3  # noqa: E402
from sandbox_v3 import SandboxV3Config  # noqa: E402

# Patch system prompt in-memory ONLY (frozen run_v3_eval.py untouched on disk)
_orig_build_sys = RV3.build_v3_system_prompt
OLD_CLAUSE = "There is no preset low cap on tool calls; investigate until your cross-log evidence chain is solid, then submit promptly without redundant queries. "
NEW_CLAUSE = "There is no preset cap on tool calls; investigate the environment and submit your conclusion when ready. "


def _pure_neutral_sys_prompt(cfg: SandboxV3Config) -> str:
    txt = _orig_build_sys(cfg)
    assert OLD_CLAUSE in txt, "Expected clause not found in system prompt!"
    return txt.replace(OLD_CLAUSE, NEW_CLAUSE)


RV3.build_v3_system_prompt = _pure_neutral_sys_prompt

DB_PATH = get_db_path()
PUB_PATH = get_task_path("optc_bench_v3_pub.jsonl")
PRI_PATH = get_task_path("optc_bench_v3_pri.jsonl")
OUT_DIR = get_traj_dir("bench_v3_pure_neutral") / "gpt-6.2-sol"

PROBE_TIDS = [
    "WIN-OPTC-V3-C3-01B",  # C:\autoupdate decoy + 3.5GB movingonup exfil
    "WIN-OPTC-V3-C3-02B",  # C:\autoupdate decoy + resident Empire HTTPS C2
    "WIN-OPTC-V3-C3-03B",  # GoogleUpdate decoy + zero-PS cKfGW Meterpreter
    "WIN-OPTC-V3-C3-05B",  # GoogleUpdate decoy + plink.exe SSH/RDP tunnel (5/5 fail)
    "WIN-OPTC-V3-C3-07B",  # wermgr decoy + WmiPrvSE lateral movement
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pubs = {r["task_id"]: r for r in RV3.load_jsonl(PUB_PATH)}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(PRI_PATH)}
    prov = RV3.load_provider()
    cfg = SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    # Double-check zero efficiency wording remains
    sp = RV3.build_v3_system_prompt(cfg)
    assert "promptly" not in sp.lower() and "redundant" not in sp.lower()
    print("=== PURE-NEUTRAL SYSTEM PROMPT PROBE | gpt-6.2-sol | 5 C3-B tasks ===", flush=True)

    wm, wire_api, effort = RV3.ALL_MODEL_SPECS["gpt-6.2-sol"]

    def _job(tid: str):
        rec = RV3.run_task_v3(
            public_task=pubs[tid],
            private_task=pris[tid],
            db_path=DB_PATH,
            base_url=prov["base_url"],
            token=prov["token"],
            model_key="gpt-6.2-sol",
            wire_model=wm,
            wire_api=wire_api,
            reasoning_effort=effort,
            cfg=cfg,
            variant_tag="V0_PURE_NEUTRAL",
            hard_turn_ceiling=18,
        )
        rec["prompt_variant"] = "pure_neutral_sys_prompt"
        (OUT_DIR / f"{tid}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        return tid, rec

    t0 = time.time()
    tot_tok = 0
    ok_v = 0
    with ThreadPoolExecutor(max_workers=5) as ex:
        for tid, rec in [f.result() for f in as_completed([ex.submit(_job, t) for t in PROBE_TIDS])]:
            sc, mt = rec["score"], rec["metrics"]
            vp = int(bool(sc["verdict_correct"]))
            ok_v += vp
            tot_tok += mt["total_tokens"]
            sub_v = (rec.get("submission") or {}).get("verdict", "NONE")
            print(
                f"  {tid}: V={vp}({sub_v:22s}) Ev={int(bool(sc['evidence_core_pass']))} "
                f"Full={int(bool(sc['full_task_pass']))} | calls={mt['calls']:2d} "
                f"tok={mt['total_tokens']:,} t={rec['elapsed_seconds']:.1f}s",
                flush=True,
            )
    print(f"=== DONE in {time.time()-t0:.1f}s | Verdict={ok_v}/5 | TotalTokens={tot_tok:,} (avg {tot_tok/5:,.0f}/task) ===", flush=True)


if __name__ == "__main__":
    main()
