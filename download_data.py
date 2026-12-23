#!/usr/bin/env python3
"""Download the frozen benchmark database, task manifests, and 1,153 trajectories from Hugging Face."""
from __future__ import annotations

import argparse
from pathlib import Path


def main() -> None:
    ap = argparse.ArgumentParser(description="Download benchmark dataset from Hugging Face Hub.")
    ap.add_argument(
        "--repo-id",
        default="Anon-User1/scope-stopping-telemetry-eval",
        help="Anonymous Hugging Face dataset repository ID.",
    )
    ap.add_argument(
        "--local-dir",
        default=str(Path(__file__).resolve().parent / "data"),
        help="Destination directory for downloaded dataset files (default: ./data).",
    )
    args = ap.parse_args()

    from huggingface_hub import snapshot_download

    out = Path(args.local_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    print(f"Downloading dataset {args.repo_id} -> {out} ...")
    snapshot_download(
        repo_id=args.repo_id,
        repo_type="dataset",
        local_dir=str(out),
    )
    print(f"Done. Set SCOPE_STOPPING_DATA_DIR={out} or run `python reproduce_all.py`.")


if __name__ == "__main__":
    main()
