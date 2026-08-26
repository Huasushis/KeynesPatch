#!/usr/bin/env python3
"""Materialize the frozen public task manifest into ``work/tasks.json``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from datasets import load_dataset

ROOT_PATH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_PATH)
from runner.config import DEFAULT_TASKS_FILE, ROOT  # noqa: E402

DEFAULT_MANIFEST = ROOT / "experiments" / "swebench_lite_30.json"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_TASKS_FILE)
    parser.add_argument("--check", action="store_true", help="validate an existing output")
    return parser.parse_args()


def materialize(manifest_path: Path) -> list[dict]:
    with manifest_path.open(encoding="utf-8") as fh:
        manifest = json.load(fh)
    instance_ids = manifest["instance_ids"]
    if len(instance_ids) != manifest["sample_size"] or len(set(instance_ids)) != len(instance_ids):
        raise ValueError("manifest sample_size or instance ID uniqueness is invalid")
    dataset = load_dataset(
        manifest["dataset"], split=manifest["split"], revision=manifest["revision"]
    )
    selected_ids = set(instance_ids)
    rows = [row for row in dataset if row["instance_id"] in selected_ids]
    by_id = {row["instance_id"]: row for row in rows}
    missing = [instance_id for instance_id in instance_ids if instance_id not in by_id]
    if missing:
        raise RuntimeError(f"dataset is missing frozen instances: {missing}")
    return [by_id[instance_id] for instance_id in instance_ids]


def main() -> int:
    args = parse_args()
    tasks = materialize(args.manifest)
    if args.check:
        with args.output.open(encoding="utf-8") as fh:
            existing = json.load(fh)
        if existing != tasks:
            missing_columns = sorted(
                set().union(*(task.keys() for task in tasks))
                - set().union(*(task.keys() for task in existing))
            )
            detail = f"; missing columns: {missing_columns}" if missing_columns else ""
            raise SystemExit(f"task file content does not match the pinned dataset{detail}")
        print(f"[tasks] OK: {len(tasks)} frozen instances")
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as fh:
        json.dump(tasks, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    print(f"[tasks] wrote {len(tasks)} instances to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
