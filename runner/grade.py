#!/usr/bin/env python3
"""Grade one arm of model outputs against vanilla SWE-bench.

Usage:  runner/grade.py <arm> [--only INDEX ...] [--timeout SEC]
needs docker images for evaluation via the official swebench harness.
"""

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import swebench  # noqa: E402
from swebench.harness import utils as sb_utils  # noqa: E402

from runner.config import (  # noqa: E402
    case_name,
    load_arm_configs,
    load_tasks,
    run_label,
    validate_tag,
)
from runner.pull_images import tag as image_tag  # noqa: E402

ARMS = list(load_arm_configs())
DATASET_NAME = "SWE-bench/SWE-bench_Lite"


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("arm", choices=ARMS)
    ap.add_argument("--only", nargs="*", type=int)
    ap.add_argument("--timeout", type=int, default=2700)
    ap.add_argument("--max-workers", type=int, default=8)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--tag", type=validate_tag, default=None)
    return ap.parse_args()


def main():
    args = parse_args()
    base = os.path.join(ROOT, "work", "runs", args.arm)
    label = run_label(args.arm, args.tag)
    tasks = load_tasks()
    predictions = []
    skipped = []
    for i, task in enumerate(tasks):
        if args.only and i not in args.only:
            continue
        rd = os.path.join(base, case_name(i, args.tag))
        patch_path = None
        for cand in ("model_patch.diff", "patch.diff"):
            p = os.path.join(rd, cand)
            if os.path.isfile(p) and os.path.getsize(p) > 0:
                patch_path = p
                break
        if not patch_path:
            skipped.append(i)
            continue
        content = open(patch_path, encoding="utf8", errors="replace").read()
        if not content.strip():
            skipped.append(i)
            continue
        predictions.append(
            {
                "instance_id": task["instance_id"],
                "model_patch": content,
                "model_name_or_path": "keynespatch::" + label,
            }
        )

    if not predictions:
        print("no usable non-empty patches", file=sys.stderr)
        return 2
    pred_path = os.path.join(ROOT, "work", f"predictions_{label}.json")
    with open(pred_path, "w", encoding="utf-8") as fh:
        json.dump(predictions, fh, ensure_ascii=False)
    off_map = {task["instance_id"]: task for task in tasks}
    enriched = []
    for p in predictions:
        d = dict(off_map[p["instance_id"]])
        d["image"] = image_tag(next(t for t in tasks if t["instance_id"] == p["instance_id"]))
        enriched.append(d)

    def _local_dataset(name="", split="", instance_ids=None):
        if instance_ids:
            return [e for e in enriched if e["instance_id"] in set(instance_ids)]
        return enriched

    sb_utils.load_swebench_dataset = _local_dataset

    report_dir = os.path.join(ROOT, "work", "reports", label)
    print(
        f"[grade:{args.arm}] {len(predictions)} predicted instances; skipped (no patch): {skipped}"
    )
    swebench.run_evaluation(
        dataset_name=DATASET_NAME,
        split="test",
        instance_ids=[p["instance_id"] for p in predictions],
        predictions_path=pred_path,
        max_workers=args.max_workers,
        open_file_limit=4096,
        run_id=args.run_id or f"keynespatch-{label}",
        timeout=args.timeout,
        rewrite_reports=False,
        modal=False,
        report_dir=report_dir,
    )
    print(f"[grade:{args.arm}] report dir: {report_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
