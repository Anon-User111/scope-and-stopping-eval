#!/usr/bin/env python3
"""Central path resolver for the anonymous reproducibility artifact.

Resolves dataset locations from:
  1. Environment variable `SCOPE_STOPPING_DATA_DIR`, or
  2. `<repo_root>/data` (default download directory for `download_data.py`).
Supports both Hugging Face layout (`db/`, `tasks/`, `trajectories/`) and flat layout.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
HARNESS_DIR = REPO_ROOT / "harness"
ANALYSIS_DIR = REPO_ROOT / "analysis"
IRR_DIR = REPO_ROOT / "irr_audit"
OUT_DIR = REPO_ROOT / "outputs"
FIG_DIR = REPO_ROOT / "figures"

for _p in (str(REPO_ROOT), str(HARNESS_DIR), str(ANALYSIS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def get_data_dir() -> Path:
    env = os.environ.get("SCOPE_STOPPING_DATA_DIR", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (REPO_ROOT / "data").resolve()


def get_db_path(data_dir: Path | None = None) -> Path:
    d = data_dir or get_data_dir()
    p = d / "db" / "optc_bench_v3.sqlite3"
    return p if p.exists() else (d / "optc_bench_v3.sqlite3")


def get_task_path(filename: str, data_dir: Path | None = None) -> Path:
    d = data_dir or get_data_dir()
    p = d / "tasks" / filename
    return p if p.exists() else (d / filename)


def get_traj_dir(subdir: str, data_dir: Path | None = None) -> Path:
    d = data_dir or get_data_dir()
    p = d / "trajectories" / subdir
    return p if p.exists() else (d / subdir)


def get_traj_root(data_dir: Path | None = None) -> Path:
    d = data_dir or get_data_dir()
    p = d / "trajectories"
    return p if p.exists() else d
