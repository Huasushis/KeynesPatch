import hashlib
import json
from pathlib import Path

import pytest

from runner.v5_full_matrix_analysis import (
    _arm_outcome_summary,
    _numeric_summary,
    _wilson_95,
)


def test_numeric_summary_retains_mean_median_and_nearest_rank_p90():
    result = _numeric_summary([1, 2, 3, 100])

    assert result == {
        "count": 4,
        "sum": 106.0,
        "mean": 26.5,
        "median": 2.5,
        "minimum": 1.0,
        "maximum": 100.0,
        "p90_nearest_rank": 100.0,
    }


def test_wilson_interval_and_arm_summary_do_not_count_protocol_failure_as_fail():
    campaigns = [{"final_grade": "pass"}, {"final_grade": "fail"}]

    result = _arm_outcome_summary(campaigns, allocated=3, protocol_failures=1)

    assert result["allocated_cells"] == 3
    assert result["observed_task_outcomes"] == 2
    assert result["pass_count"] == 1
    assert result["fail_count"] == 1
    assert result["protocol_failure_count"] == 1
    assert result["pass_rate_among_observed_outcomes"] == 0.5
    assert result["wilson_95_interval_descriptive"] == pytest.approx(_wilson_95(1, 2))


def test_wilson_interval_is_absent_without_an_observed_outcome():
    assert _wilson_95(0, 0) is None


def test_checked_in_full_matrix_artifact_has_frozen_denominators():
    artifact = Path(__file__).resolve().parents[1] / "artifacts" / "v5_full_matrix_2026-08-24.json"
    content = artifact.read_bytes()
    document = json.loads(content)

    assert hashlib.sha256(content).hexdigest() == (
        "5e3661869121eb98268c961b916a658eba669bd5340f7a0ab07cd2113a499290"
    )
    assert document["benchmark"]["allocated_cells"] == 32
    assert document["benchmark"]["completed_task_outcome_cells"] == 31
    summaries = document["observations"]["arm_summaries"]
    assert summaries["primary_minimum"]["pass_count"] == 2
    assert summaries["primary_two_thirds_mean"]["pass_count"] == 4
    assert summaries["self_risk_minimum"]["pass_count"] == 2
    assert summaries["action_only_random"]["observed_task_outcomes"] == 7
    assert summaries["action_only_random"]["protocol_failure_count"] == 1
