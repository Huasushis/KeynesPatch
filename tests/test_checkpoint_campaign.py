from copy import deepcopy

import pytest

from runner.checkpoint_campaign import (
    CheckpointCampaignError,
    _pearson,
    _spearman,
    build_campaign,
)


def _candidate(candidate_id: str, number: int | None, grade: str, tokens: int) -> dict:
    return {
        "round": 1,
        "ordinal": int(candidate_id[-1]) + 1,
        "candidate_id": candidate_id,
        "number": number,
        "inherited_token_baseline": 0,
        "observed_thread_total_tokens": tokens,
        "turn_cached_input_tokens": max(0, tokens - 8),
        "turn_input_tokens": tokens - 2,
        "turn_output_tokens": 2,
        "turn_reasoning_output_tokens": tokens - 5,
        "turn_total_tokens": tokens,
        "last_model_call_tokens": 5,
        "duration_ms": tokens * 2,
        "command_execution_count": 2,
        "file_change_count": 1,
        "reasoning_item_count": 3,
        "summary_char_count": 10,
        "patch_bytes": 20,
        "copied_turn_count": 0,
        "grade_status": grade,
        "selected": candidate_id == "c0",
    }


def _analysis(protocol: str, source: str) -> dict:
    numbers = [1, 2, 3, 4] if protocol == "primary" else [None] * 4
    candidates = [
        _candidate(f"c{index}", number, "pass" if index < 3 else "fail", 10 + index)
        for index, number in enumerate(numbers)
    ]
    return {
        "schema_version": 1,
        "experiment": "keynespatch-v4-checkpoint-smoke-analysis",
        "source": {"sha256": source},
        "task_id": "TASK",
        "protocol": protocol,
        "history_mode": "lineage",
        "maximum": 1000,
        "round_count": 1,
        "turn_count": 4,
        "rounds": [
            {
                "round": 1,
                "candidate_count": 4,
                "winner_candidate_id": "c0",
                "minimum_winner": (
                    {"candidate_id": "c0", "number": 1} if protocol == "primary" else None
                ),
                "beauty_winner": (
                    {"candidate_id": "c0", "number": 1} if protocol == "primary" else None
                ),
                "reference_winner": (
                    {"candidate_id": "c0"} if protocol == "summary-only" else None
                ),
                "candidates": candidates,
            }
        ],
    }


def test_correlations_handle_order_ties_and_constant_values() -> None:
    assert _pearson([1, 2, 3], [2, 4, 6]) == pytest.approx(1)
    assert _spearman([1, 1, 3, 4], [4, 4, 2, 1]) == pytest.approx(-1)
    assert _pearson([1, 1], [2, 3]) is None


def test_campaign_separates_schema_control_and_counts_sources() -> None:
    primary = _analysis("primary", "0" * 64)
    control = _analysis("summary-only", "1" * 64)
    campaign = build_campaign([primary, control], campaign_manifest_sha256="a" * 64)
    assert campaign["turns"] == {
        "total": 8,
        "independent_root": 8,
        "dependent_continuation": 0,
    }
    assert campaign["campaign_manifest_sha256"] == "a" * 64
    assert campaign["root_cohorts"]["primary_default_m1000"]["candidate_count"] == 4
    correlations = campaign["root_cohorts"]["primary_default_m1000"]["correlations"]
    assert correlations["number_vs_reasoning_output_tokens"]["pearson"] == pytest.approx(1)
    assert campaign["root_cohorts"]["summary_only"]["number"]["count"] == 0
    assert campaign["selector_pools"]["winner_disagreement_count"] == 0
    assert campaign["schema_comparisons"][0]["primary_pass_rate_minus_control"] == 0


def test_campaign_rejects_repeated_source() -> None:
    analysis = _analysis("primary", "0" * 64)
    with pytest.raises(CheckpointCampaignError, match="repeated"):
        build_campaign([analysis, deepcopy(analysis)])


def test_campaign_rejects_malformed_manifest_identity() -> None:
    with pytest.raises(CheckpointCampaignError, match="manifest SHA-256"):
        build_campaign([_analysis("primary", "0" * 64)], campaign_manifest_sha256="wrong")
