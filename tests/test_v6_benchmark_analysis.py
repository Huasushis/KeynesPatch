import hashlib
import json
from pathlib import Path

import pytest

from runner.v5_protocol import STRATEGIC_LOWER_RULE, STRATEGIC_UPPER_RULE
from runner.v6_benchmark_analysis import (
    EXPECTED_AMENDMENT_SHA256,
    _action_routing_summary,
    _canonical_number,
    _exact_paired_sign_test,
    _number_summary,
    _paired_contrast,
    _privacy_audit,
    _selector_recompute,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _selector_fixture(*, winner: str, target_numerator: int, distance: int):
    candidate_ids = ["c1", "c2", "c3", "c4"]
    numbers = [0, 300, 600, 900]
    projected = {
        "candidate_slots": [
            {"candidate_id": candidate_id, "status": "complete", "number": number}
            for candidate_id, number in zip(candidate_ids, numbers, strict=True)
        ],
        "selected_candidate_id": winner,
    }
    raw = {
        "selection": {
            "stable_candidate_priority": candidate_ids,
            "exact_target_numerator": target_numerator,
            "exact_target_denominator": 12,
            "exact_distance_numerator": distance,
            "exact_distance_denominator": 12,
            "ties": [winner],
        }
    }
    return raw, projected


def test_canonical_number_mirrors_only_even_strategic_boundaries():
    assert _canonical_number(125, protocol="strategic", step=1) == 125
    assert _canonical_number(125, protocol="strategic", step=2) == 875
    assert _canonical_number(125, protocol="self-risk", step=2) == 125


def test_post_start_documentation_amendment_is_frozen_and_explicitly_non_preregistered():
    path = REPO_ROOT / "experiments" / "v6_swebench_8task_full_comparison_amendment_1.json"

    assert hashlib.sha256(path.read_bytes()).hexdigest() == EXPECTED_AMENDMENT_SHA256


def test_selector_recomputes_lower_and_upper_beauty_targets():
    lower_raw, lower_projected = _selector_fixture(winner="c2", target_numerator=3600, distance=0)
    _selector_recompute(
        lower_raw,
        lower_projected,
        policy="beauty",
        strategic_rule=STRATEGIC_LOWER_RULE,
    )
    assert lower_projected["selector_tie_count"] == 1
    assert lower_projected["counterfactual_selector_values"]["beauty_values"] == [300]

    upper_raw, upper_projected = _selector_fixture(winner="c3", target_numerator=7600, distance=400)
    _selector_recompute(
        upper_raw,
        upper_projected,
        policy="beauty",
        strategic_rule=STRATEGIC_UPPER_RULE,
    )
    assert upper_projected["counterfactual_selector_values"]["beauty_values"] == [600]


def test_selector_recomputes_hidden_minimum_under_upper_prompt():
    raw, projected = _selector_fixture(winner="c1", target_numerator=7600, distance=0)
    raw["selection"].pop("exact_distance_numerator")
    raw["selection"].pop("exact_distance_denominator")

    _selector_recompute(
        raw,
        projected,
        policy="minimum",
        strategic_rule=STRATEGIC_UPPER_RULE,
    )

    counterfactual = projected["counterfactual_selector_values"]
    assert counterfactual["minimum_value"] == 0
    assert counterfactual["beauty_values"] == [600]
    assert counterfactual["value_level_disagreement"] is True


def test_exact_sign_test_discards_ties_and_is_two_sided():
    assert _exact_paired_sign_test(0, 0) is None
    assert _exact_paired_sign_test(4, 0) == pytest.approx(0.125)
    assert _exact_paired_sign_test(1, 3) == pytest.approx(0.625)


def test_number_summary_counts_value_level_selector_disagreement_and_canonicalizes():
    def step(index, numbers, selected, disagreement):
        return {
            "step": index,
            "selector_tie_count": 1,
            "candidate_slots": [
                {
                    "submitted_number_at_barrier": number,
                    "number": number,
                    "probe_model_call_usage": None,
                }
                for number in numbers
            ],
            "number_mean": sum(numbers) / len(numbers),
            "number_values": numbers,
            "selected_number": selected,
            "counterfactual_selector_values": {"value_level_disagreement": disagreement},
        }

    result = _number_summary(
        [
            {
                "protocol": "strategic",
                "steps": [
                    step(1, [0, 0, 0, 0], 0, False),
                    step(2, [333, 997, 641, 731], 333, True),
                ],
            }
        ]
    )

    assert result["minimum_beauty_counterfactual_step_count"] == 2
    assert result["minimum_beauty_value_disagreement_count"] == 1
    assert result["minimum_beauty_value_disagreement_rate"] == 0.5
    assert result["selected_raw_numbers"]["mean"] == pytest.approx(166.5)
    assert result["selected_canonical_numbers"]["mean"] == pytest.approx(333.5)
    assert result["canonical_pool_mean_change_direction_counts"] == {
        "decrease": 0,
        "unchanged": 0,
        "increase": 1,
        "transition_count": 1,
    }


def test_paired_contrast_uses_tasks_as_units():
    cells = {
        "task-a": {"left": {"final_grade": "pass"}, "right": {"final_grade": "fail"}},
        "task-b": {"left": {"final_grade": "pass"}, "right": {"final_grade": "pass"}},
        "task-c": {"left": {"final_grade": "fail"}, "right": {"final_grade": "pass"}},
        "task-d": {"left": {"final_grade": "fail"}, "right": {"final_grade": "fail"}},
    }

    result = _paired_contrast(cells, left="left", right="right")

    assert result["left_only_pass"] == 1
    assert result["right_only_pass"] == 1
    assert result["both_pass"] == 1
    assert result["both_fail"] == 1
    assert result["discordant_task_count"] == 2
    assert result["left_minus_right_pass_rate"] == 0
    assert result["two_sided_exact_sign_test_p"] == 1


def test_action_routing_summary_separates_candidate_supply_from_selected_actions():
    campaign = {
        "steps": [
            {
                "candidate_slots": [
                    {"status": "complete", "action_kind": "command"},
                    {"status": "complete", "action_kind": "command"},
                    {"status": "complete", "action_kind": "replace"},
                    {"status": "failed", "action_kind": None},
                ],
                "winner_action_kind": "command",
                "winner_grade_status": "fail",
            },
            {
                "candidate_slots": [
                    {"status": "complete", "action_kind": "replace"},
                    {"status": "complete", "action_kind": "replace"},
                    {"status": "complete", "action_kind": "finish"},
                    {"status": "complete", "action_kind": "command"},
                ],
                "winner_action_kind": "replace",
                "winner_grade_status": "pass",
            },
        ]
    }

    result = _action_routing_summary([campaign])

    assert result["selection_eligible_candidate_action_counts"] == {
        "command": 3,
        "replace": 3,
        "finish": 1,
    }
    assert result["selected_action_counts"] == {"command": 1, "replace": 1, "finish": 0}
    assert result["selected_action_grades"]["replace"] == {"pass": 1, "fail": 0}
    assert result["selection_rate_by_action_kind"]["command"] == pytest.approx(1 / 3)


def test_privacy_audit_rejects_local_paths():
    assert _privacy_audit({"safe": "sha256"})["passed"] is True
    with pytest.raises(Exception, match="forbidden private content"):
        _privacy_audit({"unsafe": "/home/ubuntu/private"})


def test_checked_in_v6_artifact_has_frozen_complete_matrix_and_mean_dynamics():
    artifact = REPO_ROOT / "artifacts" / "v6_swebench_8task_full_comparison_2026-08-25.json"
    content = artifact.read_bytes()
    document = json.loads(content)

    assert hashlib.sha256(content).hexdigest() == (
        "2e7cc2594abbf700e208bc0656763c93602afd959b2c6be748ed7e80873f48dd"
    )
    assert document["conditions"]["task_count"] == 8
    assert document["benchmark"]["completed_cells"] == 32
    assert document["benchmark"]["protocol_failure_cells"] == 0
    summaries = document["benchmark"]["arm_summaries"]
    assert summaries["strategic_beauty"]["pass_count"] == 2
    assert summaries["strategic_minimum"]["pass_count"] == 3
    assert summaries["self_risk"]["pass_count"] == 2
    assert summaries["action_only_random"]["pass_count"] == 3
    primary = document["benchmark"]["primary_paired_contrast"]
    assert primary["left_only_pass"] == 0
    assert primary["right_only_pass"] == 1
    assert primary["two_sided_exact_sign_test_p"] == 1
    assert document["probe_analysis"]["strategic_beauty"][
        "canonical_pool_mean_change_direction_counts"
    ] == {
        "decrease": 26,
        "increase": 26,
        "transition_count": 52,
        "unchanged": 0,
    }
    assert all(
        step["canonical_number_mean_change_from_previous_step"] is None
        for cell in document["cells"]
        if cell["protocol"] == "strategic"
        for step in cell["steps"]
        if step["step"] == 1
    )
    assert document["privacy_audit"]["passed"] is True
