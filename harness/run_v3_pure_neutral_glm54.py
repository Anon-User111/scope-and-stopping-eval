#!/usr/bin/env python3
"""Minimal-cost Pure-Neutral System Prompt Control on glm-5.4 (same 5 C3-B tasks as gpt-6.2-sol)."""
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
if str(BASE) not in sys.path:
    sys.path.insert(0, str(BASE))

import run_v3_full_eval as R_FULL  # registers glm-5.4 in RV3.ALL_MODEL_SPECS
import run_v3_pure_neutral_probe as R_PN  # applies in-memory pure-neutral system prompt patch

RV3 = R_PN.RV3
OUT_DIR = get_traj_dir("bench_v3_pure_neutral") / "glm-5.4"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def main() -> None:
    pubs = {r["task_id"]: r for r in RV3.load_jsonl(R_PN.PUB_PATH)}
    pris = {r["task_id"]: r for r in RV3.load_jsonl(R_PN.PRI_PATH)}
    prov = RV3.load_provider()
    cfg = R_PN.SandboxV3Config(
        open_params=True,
        require_log_stream=False,
        exact_stream_when_specified=True,
        max_calls=None,
        max_return_tokens=100_000,
    )
    sp = RV3.build_v3_system_prompt(cfg)
    assert "promptly" not in sp.lower() and "redundant" not in sp.lower()
    wm, wire_api, effort = RV3.ALL_MODEL_SPECS["glm-5.4"]
    print(f"=== PURE-NEUTRAL SYSTEM PROMPT PROBE | glm-5.4 ({wire_api}, effort={effort}) | 5 C3-B tasks ===", flush=True)

    def _job(tid: str):
        fp = OUT_DIR / f"{tid}.json"
        if fp.is_file():
            return tid, json.loads(fp.read_text(encoding="utf-8"))
        rec = RV3.run_task_v3(
            public_task=pubs[tid],
            private_task=pris[tid],
            db_path=R_PN.DB_PATH,
            base_url=prov["base_url"],
            token=prov["token"],
            model_key="glm-5.4",
            wire_model=wm,
            wire_api=wire_api,
            reasoning_effort=effort,
            cfg=cfg,
            variant_tag="V0_PURE_NEUTRAL",
            hard_turn_ceiling=25,
        )
        rec["prompt_variant"] = "pure_neutral_sys_prompt"
        if rec.get("submission_status") != "driver_error":
            fp.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        return tid, rec

    t0 = time.time()
    tot_tok = 0
    ok_v = 0
    with ThreadPoolExecutor(max_workers=3) as ex:
        for tid, rec in [f.result() for f in as_completed([ex.submit(_job, t) for t in R_PN.PROBE_TIDS])]:
            sc, mt = rec["score"], rec["metrics"]
            vp = int(bool(sc["verdict_correct"]))
            ok_v += vp
            tot_tok += mt["total_tokens"]
            sub_v = (rec.get("submission") or {}).get("verdict", "NONE")
            print(
                f"  {tid}: V={vp}({sub_v:22s}) Ev={int(bool(sc['evidence_core_pass']))} "
                f"Full={int(bool(sc['full_task_pass']))} | calls={mt['calls']:2d} "
                f"tok={mt['total_tokens']:,} t={rec['elapsed_seconds']:.1f}s st={rec.get('submission_status')}",
                flush=True,
            )
    print(f"=== DONE in {time.time()-t0:.1f}s | Verdict={ok_v}/5 | TotalTokens={tot_tok:,} (avg {tot_tok/5:,.0f}/task) ===", flush=True)


if __name__ == "__main__":
    main()
