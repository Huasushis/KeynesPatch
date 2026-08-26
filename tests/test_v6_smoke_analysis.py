import hashlib
import json
from pathlib import Path

import pytest

from runner.v6_smoke_analysis import V6SmokeAnalysisError, consolidate


def _step(policy, step, numbers, strategic_rule="two-thirds-mean"):
    candidate_ids = [f"s{step:02d}-c{index:02d}" for index in range(1, 5)]
    priority = list(reversed(candidate_ids))
    number_sum = sum(numbers)
    target_numerator = (
        2 * number_sum
        if strategic_rule == "two-thirds-mean"
        else len(numbers) * 1000 + 2 * number_sum
    )
    target_denominator = 3 * len(numbers)
    if policy == "beauty":
        distances = [abs(number * target_denominator - target_numerator) for number in numbers]
        optimum = min(distances)
        ties = [
            candidate_id
            for candidate_id, distance in zip(candidate_ids, distances, strict=True)
            if distance == optimum
        ]
    else:
        optimum = min(numbers)
        ties = [
            candidate_id
            for candidate_id, number in zip(candidate_ids, numbers, strict=True)
            if number == optimum
        ]
    ties.sort(key=priority.index)
    winner = ties[0]
    winner_number = numbers[candidate_ids.index(winner)]
    usage = {
        "ok": True,
        "probe_model_call_usage": {"totalTokens": 10},
        "turn_token_usage": {"totalTokens": 20},
    }
    result = {
        "step": step,
        "step_elapsed_ms": 100,
        "prompt_sha256": "prompt-shared-1" if step == 1 else f"prompt-{policy}-{step}",
        "proposals": [
            {"candidate_id": candidate_id, "number": number, "status": "complete"}
            for candidate_id, number in zip(candidate_ids, numbers, strict=True)
        ],
        "selection": {
            "sum": number_sum,
            "mean": number_sum / len(numbers),
            "exact_target_numerator": target_numerator,
            "exact_target_denominator": target_denominator,
            "stable_candidate_priority": priority,
            "ties": ties,
            **(
                {"beauty_reference_rule": "mirrored-two-thirds-mean"}
                if strategic_rule == "mirrored-two-thirds-mean"
                else {}
            ),
        },
        "winner_candidate_id": winner,
        "winner_action": {"number": winner_number, "action_kind": "command"},
        "winner_grade": {"status": "pass"},
        "candidates": [{"trajectory": usage} for _candidate_id in candidate_ids],
    }
    if strategic_rule == "mirrored-two-thirds-mean":
        result["model_facing_selection_rule"] = strategic_rule
    return result


def _campaign(policy):
    numbers = [
        [0, 417, 417, 617] if policy == "beauty" else [137, 0, 317, 137],
        [0, 667, 417, 1] if policy == "beauty" else [0, 537, 137, 0],
    ]
    steps = [_step(policy, index, values) for index, values in enumerate(numbers, start=1)]
    return {
        "design": "v6-strategic-routing-action-boundary",
        "protocol": "strategic",
        "policy": policy,
        "task_id": "GCD",
        "base_commit": "a" * 40,
        "model": "gpt-5.6-luna",
        "effort": "max",
        "width": 4,
        "maximum": 1000,
        "max_steps": 3,
        "history_mode": "fresh-step",
        "tie_seed": 20260824,
        "dynamic_tool_schema_sha256": "b" * 64,
        "runtime_manifest_sha256": "c" * 64,
        "number_prompt_role": "p-beauty-game",
        "selection_rule_disclosed_to_model": True,
        "model_facing_selection_rule": "two-thirds-mean",
        "external_selection_policy_disclosed_to_model": policy == "beauty",
        "candidate_pool_sharing": False,
        "selector_applied_before_winner_action": True,
        "loser_actions_executed": False,
        "fresh_step_memory_contains_number": False,
        "status": "pass",
        "final_grade": {"status": "pass"},
        "campaign_elapsed_ms": 200,
        "steps": steps,
        "thread_cleanup": {
            "verified": True,
            "registered_count": 8,
            "deleted_count": 8,
        },
        "worktrees_removed": True,
    }


def _alternating_campaign(policy):
    numbers = (
        [[417, 0, 317, 0], [1000, 997, 1000, 1000]]
        if policy == "beauty"
        else [[417, 417, 417, 667], [1000, 1000, 333, 777]]
    )
    document = _campaign(policy)
    document["model_facing_selection_rule"] = (
        "alternating-two-thirds-mean-and-mirrored-two-thirds-mean"
    )
    document["strategic_rule_schedule"] = "alternating-mirrored"
    document["steps"] = [
        _step(
            policy,
            index,
            values,
            strategic_rule=("two-thirds-mean" if index % 2 else "mirrored-two-thirds-mean"),
        )
        for index, values in enumerate(numbers, start=1)
    ]
    document["steps"][0]["model_facing_selection_rule"] = "two-thirds-mean"
    return document


def _write(path: Path, document):
    path.write_text(json.dumps(document, sort_keys=True))


def test_consolidates_independent_strategic_smoke_arms(tmp_path):
    beauty = tmp_path / "beauty.json"
    minimum = tmp_path / "minimum.json"
    _write(beauty, _campaign("beauty"))
    _write(minimum, _campaign("minimum"))

    result = consolidate(beauty_path=beauty, minimum_path=minimum, run_date="2026-08-25")

    assert result["p_beauty_rule_disclosed_to_model"] is True
    assert result["minimum_external_selector_disclosed_to_model"] is False
    assert result["arms"]["beauty"]["selected_numbers"] == [417, 1]
    assert result["arms"]["minimum"]["selected_numbers"] == [0, 0]
    assert result["totals"] == {
        "candidate_turn_count": 16,
        "probe_total_tokens": 160,
        "complete_turn_tokens": 320,
        "campaign_elapsed_ms_sum": 400,
    }


def test_consolidates_alternating_mirrored_coding_smoke(tmp_path):
    beauty = tmp_path / "beauty.json"
    minimum = tmp_path / "minimum.json"
    _write(beauty, _alternating_campaign("beauty"))
    _write(minimum, _alternating_campaign("minimum"))

    result = consolidate(
        beauty_path=beauty,
        minimum_path=minimum,
        run_date="2026-08-25",
        strategic_rule_schedule="alternating-mirrored",
    )

    assert result["strategic_rule_schedule"] == "alternating-mirrored"
    assert result["arms"]["beauty"]["selected_numbers"] == [0, 1000]
    assert result["arms"]["minimum"]["selected_numbers"] == [417, 333]
    assert result["arms"]["beauty"]["canonical_numbers"] == [417, 0, 317, 0, 0, 3, 0, 0]
    assert result["arms"]["minimum"]["canonical_numbers"] == [
        417,
        417,
        417,
        667,
        0,
        0,
        667,
        223,
    ]
    assert result["arms"]["beauty"]["steps"][1]["exact_target_numerator"] == 11994
    assert result["arms"]["minimum"]["steps"][1]["exact_target_numerator"] == 10220


@pytest.mark.parametrize("mutation", ["disclosure", "winner", "cleanup"])
def test_rejects_broken_strategic_smoke_invariants(tmp_path, mutation):
    beauty_doc = _campaign("beauty")
    if mutation == "disclosure":
        beauty_doc["selection_rule_disclosed_to_model"] = False
    elif mutation == "winner":
        beauty_doc["steps"][0]["winner_candidate_id"] = "s01-c01"
    else:
        beauty_doc["thread_cleanup"]["verified"] = False
    beauty = tmp_path / "beauty.json"
    minimum = tmp_path / "minimum.json"
    _write(beauty, beauty_doc)
    _write(minimum, _campaign("minimum"))

    with pytest.raises(V6SmokeAnalysisError):
        consolidate(beauty_path=beauty, minimum_path=minimum, run_date="2026-08-25")


def test_checked_in_strategic_smoke_artifact_is_frozen():
    artifact = (
        Path(__file__).resolve().parents[1] / "artifacts" / "v6_strategic_smoke_2026-08-25.json"
    )
    content = artifact.read_bytes()
    document = json.loads(content)

    assert hashlib.sha256(content).hexdigest() == (
        "94e6dbd9f043bd7bed9db649c1d3af81d1e18bef4993e39627791c63ea6dfde1"
    )
    assert document["p_beauty_rule_disclosed_to_model"] is True
    assert document["minimum_external_selector_disclosed_to_model"] is False
    assert document["arms"]["beauty"]["selected_numbers"] == [0, 413]
    assert document["arms"]["minimum"]["selected_numbers"] == [417, 500]
    assert document["totals"]["candidate_turn_count"] == 16


def test_checked_in_alternating_coding_smoke_artifact_is_frozen():
    artifact = (
        Path(__file__).resolve().parents[1]
        / "artifacts"
        / "v6_alternating_mirrored_coding_smoke_2026-08-25.json"
    )
    content = artifact.read_bytes()
    document = json.loads(content)

    assert hashlib.sha256(content).hexdigest() == (
        "f10209106fbf2d0a66923cc5e554f2ecde4b2641a773408cc14ebc1dad453cce"
    )
    assert document["strategic_rule_schedule"] == "alternating-mirrored"
    assert document["arms"]["beauty"]["selected_numbers"] == [0, 1000]
    assert document["arms"]["minimum"]["selected_numbers"] == [417, 333]
    assert document["totals"]["candidate_turn_count"] == 16
