import pytest

from runner.v5_extension_analysis import (
    V5ExtensionAnalysisError,
    _calibration_observations,
    _calibration_summary,
    _number_token_diagnostic,
    _pearson,
    _project_steps,
)


def _slot(candidate_id, action_kind, number):
    return {
        "candidate_id": candidate_id,
        "status": "complete",
        "action_kind": action_kind,
        "number": number,
    }


def test_self_risk_calibration_uses_only_justified_post_action_outcomes():
    campaign = {
        "protocol": "self-risk",
        "steps": [
            {
                "step": 1,
                "selected_candidate_id": "s1-replace",
                "winner_action_kind": "replace",
                "winner_grade_status": "pass",
                "candidate_slots": [
                    _slot("s1-replace", "replace", 200),
                    _slot("s1-command", "command", 800),
                    _slot("s1-loser-replace", "replace", 900),
                ],
            },
            {
                "step": 2,
                "selected_candidate_id": "s2-command",
                "winner_action_kind": "command",
                "winner_grade_status": "pass",
                "candidate_slots": [
                    _slot("s2-command", "command", 100),
                    _slot("s2-loser-replace", "replace", 700),
                ],
            },
        ],
    }

    observations = _calibration_observations(campaign)
    summary = _calibration_summary(observations)

    assert [item["candidate_id"] for item in observations] == [
        "s1-replace",
        "s1-command",
        "s2-command",
    ]
    assert [item["actual_failure"] for item in observations] == [0, 1, 0]
    assert summary["known_outcome_count"] == 3
    assert summary["mean_prediction"] == pytest.approx(1.1 / 3)
    assert summary["empirical_failure_rate"] == pytest.approx(1 / 3)
    assert summary["brier_score"] == pytest.approx(0.03)


def test_self_risk_calibration_rejects_side_effect_free_outcome_change():
    campaign = {
        "protocol": "self-risk",
        "steps": [
            {
                "step": 1,
                "selected_candidate_id": "winner",
                "winner_action_kind": "command",
                "winner_grade_status": "pass",
                "candidate_slots": [_slot("winner", "command", 100)],
            }
        ],
    }

    with pytest.raises(
        V5ExtensionAnalysisError,
        match="side-effect-free winner changed",
    ):
        _calibration_observations(campaign)


def test_calibration_final_decile_includes_one_thousand():
    observations = [
        {
            "number": 1000,
            "predicted_failure_probability": 1.0,
            "actual_failure": 1,
            "squared_error": 0.0,
        }
    ]

    summary = _calibration_summary(observations)

    assert summary["known_outcome_count"] == 1
    assert summary["decile_table"] == [
        {
            "number_lower_inclusive": 900,
            "number_upper_exclusive_except_1000": 1000,
            "count": 1,
            "mean_prediction": 1.0,
            "empirical_failure_rate": 1.0,
            "brier_score": 0.0,
        }
    ]


def test_pearson_returns_none_for_constant_probe_and_exact_for_linear_pairs():
    assert _pearson([(1.0, 5.0), (1.0, 6.0)]) is None
    assert _pearson([(1.0, 10.0), (2.0, 20.0), (3.0, 30.0)]) == pytest.approx(1.0)


def test_number_token_diagnostic_keeps_within_pool_contrast_separate():
    usage_1 = {
        "totalTokens": 100,
        "reasoningOutputTokens": 50,
    }
    usage_2 = {
        "totalTokens": 90,
        "reasoningOutputTokens": 40,
    }
    usage_later_2 = {
        "totalTokens": 1000,
        "reasoningOutputTokens": 500,
    }
    campaigns = [
        {
            "steps": [
                {
                    "candidate_slots": [
                        {"number": 1, "probe_model_call_usage": usage_1},
                        {"number": 2, "probe_model_call_usage": usage_2},
                    ]
                },
                {
                    "candidate_slots": [
                        {"number": 2, "probe_model_call_usage": usage_later_2},
                    ]
                },
            ]
        }
    ]

    result = _number_token_diagnostic(campaigns)

    assert result["pearson_number_vs_probe_total_tokens"] > 0
    assert result["mixed_1_2_pool_count_with_probe_usage"] == 1
    assert result["mixed_pool_mean_token_difference_2_minus_1"] == -10
    assert result["mixed_pool_positive_token_difference_count"] == 0


def test_step_projection_uses_selection_eligibility_after_barrier():
    proposals = [
        {
            "candidate_id": f"c{number}",
            "status": "complete",
            "number": number,
            "action_kind": "command",
            "proposal_elapsed_ms": number * 10,
        }
        for number in range(1, 5)
    ]
    candidates = [
        {
            "candidate_id": f"c{number}",
            "trajectory": {
                "ok": number != 1,
                "failure_code": "dynamic_call_count_mismatch" if number == 1 else None,
            },
        }
        for number in range(1, 5)
    ]
    raw_step = {
        "step": 1,
        "proposals": proposals,
        "candidates": candidates,
        "selection": {
            "policy": "minimum",
            "candidate_results": [
                {"candidate_id": "c1", "status": "failed"},
                {"candidate_id": "c2", "status": "complete", "number": 2},
                {"candidate_id": "c3", "status": "complete", "number": 3},
                {"candidate_id": "c4", "status": "complete", "number": 4},
            ],
            "complete_count": 3,
            "failed_count": 1,
            "sum": 9,
            "mean": 3.0,
            "population_variance": 2 / 3,
            "unique_count": 3,
            "exact_target_numerator": 18,
            "exact_target_denominator": 9,
            "stable_candidate_priority": ["c1", "c2", "c3", "c4"],
            "tie_break_round_seed_sha256": "seed",
            "trial_id": "task-n4-step-01",
            "winner": {"candidate_id": "c2", "number": 2},
        },
        "running": {"number_mean": 2.5, "probe_total_token_mean": None},
        "winner_action": {"candidate_id": "c2", "action_kind": "command"},
        "winner_patch": {"sha256": "patch"},
        "winner_grade": {"status": "fail", "evaluation_mode": "official"},
        "winner_candidate_id": "c2",
        "step_elapsed_ms": 100,
    }

    projected = _project_steps(
        [raw_step],
        width=4,
        protocol="primary",
        policy="minimum",
        selection_authoritative=True,
    )[0]

    assert projected["number_values"] == [2, 3, 4]
    assert projected["complete_count"] == 3
    excluded = projected["candidate_slots"][0]
    assert excluded["status"] == "failed"
    assert excluded["number"] is None
    assert excluded["submitted_number_at_barrier"] == 1
    assert excluded["proposal_status_at_barrier"] == "complete"
    assert excluded["post_barrier_trajectory_failure_code"] == ("dynamic_call_count_mismatch")
