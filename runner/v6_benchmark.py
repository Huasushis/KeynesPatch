"""Run the frozen V6 eight-task SWE-bench comparison serially and resumably."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from runner.checkpoint_smoke import _write_json_exclusive
from runner.v5_campaign import run_v5_campaign

EXPECTED_DESIGN = "v6-swebench-lite-8task-full-comparison"
EXPECTED_ARM_IDS = {
    "strategic_beauty",
    "strategic_minimum",
    "self_risk",
    "action_only_random",
}


class V6BenchmarkError(RuntimeError):
    """The frozen batch or one of its terminal cells violated its contract."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_object(path: Path, *, label: str) -> dict[str, Any]:
    try:
        document = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError) as exc:
        raise V6BenchmarkError(f"{label} is not readable JSON") from exc
    if not isinstance(document, dict):
        raise V6BenchmarkError(f"{label} must be a JSON object")
    return document


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise V6BenchmarkError(message)


def _resolve_input(repo_root: Path, value: object, *, label: str) -> Path:
    _require(isinstance(value, str) and value, f"{label} path is invalid")
    path = (repo_root / value).resolve(strict=True)
    _require(path == repo_root or repo_root in path.parents, f"{label} escaped the repository")
    _require(not path.is_symlink(), f"{label} must not be a symlink")
    return path


def _validate_arm(arm: object) -> dict[str, Any]:
    _require(isinstance(arm, Mapping), "arm must be an object")
    result = dict(arm)
    arm_id = result.get("arm_id")
    expected = {
        "strategic_beauty": ("strategic", "beauty", "alternating-mirrored"),
        "strategic_minimum": ("strategic", "minimum", "alternating-mirrored"),
        "self_risk": ("self-risk", "self-risk", "lower-only"),
        "action_only_random": ("action-only", "random", "lower-only"),
    }
    _require(arm_id in expected, "unknown arm ID")
    _require(
        (
            result.get("protocol"),
            result.get("policy"),
            result.get("strategic_rule_schedule"),
        )
        == expected[arm_id],
        f"arm {arm_id} conditions changed",
    )
    return result


def load_manifest(path: str | Path) -> tuple[dict[str, Any], str, Path]:
    """Strictly validate all frozen inputs before any model generation."""

    manifest_path = Path(path).resolve(strict=True)
    repo_root = manifest_path.parent.parent.resolve(strict=True)
    document = _load_object(manifest_path, label="manifest")
    _require(document.get("schema_version") == 1, "manifest schema changed")
    _require(document.get("design") == EXPECTED_DESIGN, "manifest design changed")
    _require(
        document.get("status") == "frozen-before-v6-model-generation",
        "manifest is not frozen",
    )
    benchmark = document.get("benchmark")
    common = document.get("common_conditions")
    runtime = document.get("runtime")
    _require(isinstance(benchmark, Mapping), "benchmark conditions are missing")
    _require(isinstance(common, Mapping), "common conditions are missing")
    _require(isinstance(runtime, Mapping), "runtime conditions are missing")
    _require(
        benchmark.get("dataset") == "SWE-bench/SWE-bench_Lite"
        and benchmark.get("split") == "test"
        and benchmark.get("task_count") == 8,
        "benchmark identity changed",
    )
    _require(
        (
            common.get("width"),
            common.get("maximum"),
            common.get("max_steps"),
            common.get("history_mode"),
            common.get("tie_seed"),
        )
        == (4, 1000, 10, "fresh-step", 20260824),
        "common experiment conditions changed",
    )
    _require(
        runtime.get("model") == "gpt-5.6-luna"
        and runtime.get("effort") == "max"
        and runtime.get("physical_concurrency") == 2
        and runtime.get("cross_cell_concurrency") == 1,
        "runtime conditions changed",
    )
    arms_raw = document.get("arms")
    _require(isinstance(arms_raw, list) and len(arms_raw) == 4, "arm list changed")
    arms = [_validate_arm(arm) for arm in arms_raw]
    arm_ids = [arm["arm_id"] for arm in arms]
    _require(set(arm_ids) == EXPECTED_ARM_IDS and len(set(arm_ids)) == 4, "arms changed")

    tasks_raw = document.get("tasks")
    _require(isinstance(tasks_raw, list) and len(tasks_raw) == 8, "task list changed")
    task_ids: set[str] = set()
    position_counts = {arm_id: [0, 0, 0, 0] for arm_id in arm_ids}
    for expected_ordinal, task in enumerate(tasks_raw, start=1):
        _require(isinstance(task, Mapping), "task must be an object")
        task_id = task.get("task_id")
        _require(
            task.get("ordinal") == expected_ordinal
            and isinstance(task_id, str)
            and task_id
            and task_id not in task_ids,
            "task order or identity changed",
        )
        task_ids.add(task_id)
        order = task.get("arm_order")
        _require(
            isinstance(order, list) and len(order) == 4 and set(order) == EXPECTED_ARM_IDS,
            f"arm order changed for {task_id}",
        )
        for position, arm_id in enumerate(order):
            position_counts[arm_id][position] += 1
        base_repo = _resolve_input(repo_root, task.get("base_repo"), label="base repository")
        tasks_path = _resolve_input(repo_root, task.get("tasks_path"), label="task document")
        baseline_path = _resolve_input(
            repo_root,
            task.get("empty_baseline_path"),
            label="empty baseline",
        )
        _require(base_repo.is_dir(), f"base repository is not a directory for {task_id}")
        _require(
            _sha256_file(tasks_path) == task.get("tasks_sha256"),
            f"task document hash changed for {task_id}",
        )
        _require(
            _sha256_file(baseline_path) == task.get("empty_baseline_sha256"),
            f"baseline hash changed for {task_id}",
        )
        tasks_document = _load_object(tasks_path, label=f"task document for {task_id}")
        source_tasks = tasks_document.get("tasks")
        _require(
            isinstance(source_tasks, list)
            and len(source_tasks) == 1
            and source_tasks[0].get("task_id") == task_id
            and source_tasks[0].get("base_commit") == task.get("base_commit"),
            f"task document identity changed for {task_id}",
        )
        baseline = _load_object(baseline_path, label=f"baseline for {task_id}")
        _require(
            baseline.get("task_id") == task_id
            and baseline.get("base_commit") == task.get("base_commit")
            and baseline.get("status") == "fail"
            and baseline.get("gate_pass") is True,
            f"empty-patch FAIL gate changed for {task_id}",
        )
    _require(
        all(counts == [2, 2, 2, 2] for counts in position_counts.values()),
        "arm order is not position-balanced",
    )
    return document, _sha256_file(manifest_path), repo_root


def _cell_directory(
    output_root: Path, cell_ordinal: int, task: Mapping[str, Any], arm_id: str
) -> Path:
    safe_task = str(task["task_id"]).replace("/", "_")
    return output_root / f"{cell_ordinal:02d}-{safe_task}-{arm_id}"


def _campaign_path(cell_root: Path, protocol: str) -> Path:
    return cell_root / ("v6-campaign.json" if protocol == "strategic" else "v5-campaign.json")


def _cell_summary(
    campaign_path: Path,
    *,
    cell_ordinal: int,
    task: Mapping[str, Any],
    arm: Mapping[str, Any],
) -> dict[str, Any]:
    document = _load_object(campaign_path, label="campaign result")
    _require(document.get("task_id") == task.get("task_id"), "campaign task changed")
    _require(document.get("base_commit") == task.get("base_commit"), "campaign base changed")
    _require(document.get("protocol") == arm.get("protocol"), "campaign protocol changed")
    _require(document.get("policy") == arm.get("policy"), "campaign policy changed")
    _require(
        document.get("width") == 4 and document.get("maximum") == 1000, "campaign scale changed"
    )
    _require(document.get("status") in {"pass", "completed_fail"}, "campaign is not terminal")
    _require(document.get("worktrees_removed") is True, "campaign worktrees were not removed")
    cleanup = document.get("thread_cleanup")
    _require(
        isinstance(cleanup, Mapping) and cleanup.get("verified") is True,
        "campaign thread cleanup was not verified",
    )
    steps = document.get("steps")
    _require(isinstance(steps, list) and steps, "campaign completed no boundaries")
    number_rows = [
        [
            proposal.get("number")
            for proposal in step.get("proposals", [])
            if proposal.get("status") == "complete"
            and isinstance(proposal.get("number"), int)
            and not isinstance(proposal.get("number"), bool)
        ]
        for step in steps
    ]
    return {
        "cell_ordinal": cell_ordinal,
        "task_ordinal": task.get("ordinal"),
        "task_id": task.get("task_id"),
        "arm_id": arm.get("arm_id"),
        "protocol": arm.get("protocol"),
        "policy": arm.get("policy"),
        "status": document.get("status"),
        "final_grade": document.get("final_grade", {}).get("status"),
        "completed_steps": len(steps),
        "candidate_turn_count": len(steps) * 4,
        "numbers_by_step": number_rows,
        "probe_total_tokens": document.get("running", {}).get("probe_total_token_sum"),
        "campaign_elapsed_ms": document.get("campaign_elapsed_ms"),
        "campaign_sha256": _sha256_file(campaign_path),
        "thread_cleanup_verified": True,
        "worktrees_removed": True,
    }


def _atomic_progress(path: Path, document: Mapping[str, Any]) -> None:
    temporary = path.with_suffix(".tmp")
    encoded = (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode()
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


async def run_benchmark(
    *,
    manifest_path: str | Path,
    output_dir: str | Path,
    oauth_profile: str | Path,
    codex: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run or resume all 32 frozen cells with one exclusive profile user at a time."""

    manifest, manifest_sha256, repo_root = load_manifest(manifest_path)
    output_root = Path(output_dir).expanduser().absolute()
    output_root.mkdir(parents=True, exist_ok=True)
    index_path = output_root / "index.json"
    if index_path.is_file():
        existing = _load_object(index_path, label="benchmark index")
        _require(existing.get("manifest_sha256") == manifest_sha256, "index manifest changed")
        _require(existing.get("status") == "completed", "existing index is not complete")
        return existing
    if dry_run:
        return {
            "schema_version": 1,
            "design": EXPECTED_DESIGN,
            "status": "dry-run-pass",
            "manifest_sha256": manifest_sha256,
            "task_count": 8,
            "arm_count": 4,
            "cell_count": 32,
        }

    arms = {arm["arm_id"]: arm for arm in manifest["arms"]}
    common = manifest["common_conditions"]
    completed: list[dict[str, Any]] = []
    batch_started = time.monotonic()
    cell_ordinal = 0
    for task in manifest["tasks"]:
        for arm_id in task["arm_order"]:
            cell_ordinal += 1
            arm = arms[arm_id]
            cell_root = _cell_directory(output_root, cell_ordinal, task, arm_id)
            campaign_path = _campaign_path(cell_root, arm["protocol"])
            if campaign_path.is_file():
                summary = _cell_summary(
                    campaign_path,
                    cell_ordinal=cell_ordinal,
                    task=task,
                    arm=arm,
                )
                completed.append(summary)
                print(
                    json.dumps(
                        {
                            "event": "cell-resumed",
                            "cell": cell_ordinal,
                            "task_id": task["task_id"],
                            "arm_id": arm_id,
                            "grade": summary["final_grade"],
                            "completed": len(completed),
                            "total": 32,
                        },
                        sort_keys=True,
                    ),
                    flush=True,
                )
                continue
            if cell_root.exists() and any(cell_root.iterdir()):
                raise V6BenchmarkError(
                    f"cell {cell_ordinal} has a non-terminal output; inspect its failure artifact"
                )
            print(
                json.dumps(
                    {
                        "event": "cell-start",
                        "cell": cell_ordinal,
                        "task_id": task["task_id"],
                        "arm_id": arm_id,
                        "completed": len(completed),
                        "total": 32,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            await run_v5_campaign(
                benchmark="swebench-lite",
                base_repo=repo_root / task["base_repo"],
                tasks_path=repo_root / task["tasks_path"],
                task_id=task["task_id"],
                output_dir=cell_root,
                oauth_profile=oauth_profile,
                codex=codex,
                protocol=arm["protocol"],
                policy=arm["policy"],
                width=common["width"],
                maximum=common["maximum"],
                max_steps=common["max_steps"],
                physical_concurrency=manifest["runtime"]["physical_concurrency"],
                history_mode=common["history_mode"],
                strategic_rule_schedule=arm["strategic_rule_schedule"],
                tie_seed=common["tie_seed"],
                timeout=900,
                usage_timeout=30,
                action_timeout=600,
                grade_timeout=600,
            )
            summary = _cell_summary(
                campaign_path,
                cell_ordinal=cell_ordinal,
                task=task,
                arm=arm,
            )
            completed.append(summary)
            progress = {
                "schema_version": 1,
                "design": EXPECTED_DESIGN,
                "status": "running",
                "manifest_sha256": manifest_sha256,
                "completed_cell_count": len(completed),
                "total_cell_count": 32,
                "last_cell": summary,
                "batch_elapsed_ms": round((time.monotonic() - batch_started) * 1000),
            }
            _atomic_progress(output_root / "progress.json", progress)
            print(
                json.dumps(
                    {
                        "event": "cell-complete",
                        "cell": cell_ordinal,
                        "task_id": task["task_id"],
                        "arm_id": arm_id,
                        "grade": summary["final_grade"],
                        "steps": summary["completed_steps"],
                        "completed": len(completed),
                        "total": 32,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
    result = {
        "schema_version": 1,
        "design": EXPECTED_DESIGN,
        "status": "completed",
        "manifest_sha256": manifest_sha256,
        "task_count": 8,
        "arm_count": 4,
        "cell_count": 32,
        "batch_elapsed_ms": round((time.monotonic() - batch_started) * 1000),
        "cells": completed,
        "reasoning_text_persisted": False,
    }
    digest = _write_json_exclusive(index_path, result)
    print(
        json.dumps(
            {"event": "benchmark-complete", "index_sha256": digest, "cell_count": 32},
            sort_keys=True,
        ),
        flush=True,
    )
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--oauth-profile", required=True)
    parser.add_argument("--codex", required=True)
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = asyncio.run(
        run_benchmark(
            manifest_path=args.manifest,
            output_dir=args.output_dir,
            oauth_profile=args.oauth_profile,
            codex=args.codex,
            dry_run=args.dry_run,
        )
    )
    if args.dry_run:
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
