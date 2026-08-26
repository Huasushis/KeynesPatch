import asyncio
import hashlib
import json
from pathlib import Path

import pytest

from runner.v6_benchmark import (
    V6BenchmarkError,
    _cell_summary,
    _validate_arm,
    load_manifest,
    run_benchmark,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
MANIFEST = REPO_ROOT / "experiments" / "v6_swebench_8task_full_comparison.json"


def test_frozen_eight_task_manifest_and_all_input_gates_validate():
    document, digest, repo_root = load_manifest(MANIFEST)

    assert repo_root == REPO_ROOT
    assert digest == "b89de5d794c39261a36a6c06e346bfa96d646e5f58219d99545c0ae6b0f12468"
    assert len(document["tasks"]) == 8
    assert len(document["arms"]) == 4
    assert len({task["task_id"] for task in document["tasks"]}) == 8
    position_counts = {
        arm["arm_id"]: [
            sum(task["arm_order"][position] == arm["arm_id"] for task in document["tasks"])
            for position in range(4)
        ]
        for arm in document["arms"]
    }
    assert all(counts == [2, 2, 2, 2] for counts in position_counts.values())


def test_manifest_bytes_are_frozen():
    assert hashlib.sha256(MANIFEST.read_bytes()).hexdigest() == (
        "b89de5d794c39261a36a6c06e346bfa96d646e5f58219d99545c0ae6b0f12468"
    )


def test_benchmark_dry_run_does_not_require_auth_or_codex(tmp_path):
    result = asyncio.run(
        run_benchmark(
            manifest_path=MANIFEST,
            output_dir=tmp_path / "output",
            oauth_profile="unused",
            codex="unused",
            dry_run=True,
        )
    )

    assert result["status"] == "dry-run-pass"
    assert result["task_count"] == 8
    assert result["arm_count"] == 4
    assert result["cell_count"] == 32


def test_rejects_a_strategic_minimum_arm_that_discloses_a_different_schedule():
    with pytest.raises(V6BenchmarkError, match="conditions changed"):
        _validate_arm(
            {
                "arm_id": "strategic_minimum",
                "protocol": "strategic",
                "policy": "minimum",
                "strategic_rule_schedule": "lower-only",
            }
        )


def test_action_only_null_placeholders_are_not_indexed_as_numbers(tmp_path):
    campaign = {
        "task_id": "task",
        "base_commit": "base",
        "protocol": "action-only",
        "policy": "random",
        "width": 4,
        "maximum": 1000,
        "status": "completed_fail",
        "worktrees_removed": True,
        "thread_cleanup": {"verified": True},
        "steps": [
            {
                "proposals": [
                    {"status": "complete", "number": None},
                    {"status": "complete", "number": None},
                    {"status": "failed", "number": None},
                    {"status": "complete", "number": None},
                ]
            }
        ],
        "final_grade": {"status": "fail"},
        "running": {"probe_total_token_sum": 123},
        "campaign_elapsed_ms": 456,
    }
    path = tmp_path / "v5-campaign.json"
    path.write_text(json.dumps(campaign), encoding="utf-8")

    result = _cell_summary(
        path,
        cell_ordinal=1,
        task={"ordinal": 1, "task_id": "task", "base_commit": "base"},
        arm={"arm_id": "action_only_random", "protocol": "action-only", "policy": "random"},
    )

    assert result["numbers_by_step"] == [[]]
