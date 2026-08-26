import asyncio

import pytest

from runner.v5_campaign import (
    _design_name,
    _number_prompt_role,
    _tie_block_id,
    run_v5_campaign,
)


def test_tie_randomization_block_is_arm_independent():
    block = _tie_block_id(task_id="org__repo-123", width=4, step=7)

    assert block == "org__repo-123-n4-step-07"
    assert "minimum" not in block
    assert "beauty" not in block


@pytest.mark.parametrize(
    "kwargs",
    [
        {"task_id": "", "width": 4, "step": 1},
        {"task_id": "task", "width": 3, "step": 1},
        {"task_id": "task", "width": 4, "step": 0},
    ],
)
def test_tie_randomization_block_rejects_invalid_identity(kwargs):
    with pytest.raises(ValueError):
        _tie_block_id(**kwargs)


def test_strategic_runs_have_a_distinct_design_identity():
    assert _design_name("strategic") == "v6-strategic-routing-action-boundary"
    assert _number_prompt_role("strategic") == "p-beauty-game"
    assert _design_name("primary") == "v5-dynamic-tool-action-boundary"
    assert _number_prompt_role("primary") == "undefined-legacy-control"


def test_non_strategic_run_rejects_alternating_strategic_schedule_before_io():
    with pytest.raises(ValueError, match="require the strategic protocol"):
        asyncio.run(
            run_v5_campaign(
                base_repo="unused",
                tasks_path="unused",
                task_id="unused",
                output_dir="unused",
                oauth_profile="unused",
                codex="unused",
                policy="minimum",
                protocol="primary",
                width=1,
                physical_concurrency=1,
                strategic_rule_schedule="alternating-mirrored",
            )
        )
