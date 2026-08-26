import hashlib
import json

import pytest

from runner import v5_analysis
from runner.v5_analysis import V5AnalysisError

EMPTY_PATCH_SHA256 = hashlib.sha256(b"").hexdigest()


def _campaign(protocol, policy, pools):
    action_kinds = ("command", "command", "replace")
    steps = []
    for index, numbers in enumerate(pools, start=1):
        proposals = [{"status": "complete", "number": number} for number in numbers]
        selected_number = numbers[0] if numbers else None
        patch_sha = EMPTY_PATCH_SHA256 if index < 3 else "f" * 64
        steps.append(
            {
                "step": index,
                "selection": {
                    "policy": policy,
                    "sum": sum(number for number in numbers if number is not None)
                    if numbers
                    else None,
                    "mean": (
                        sum(number for number in numbers if number is not None) / len(numbers)
                        if numbers
                        else None
                    ),
                    "exact_target_numerator": None,
                    "exact_target_denominator": None,
                    "winner": {
                        "candidate_id": "candidate-1",
                        "number": selected_number,
                    },
                    "ties": ["candidate-1"],
                },
                "proposals": proposals,
                "winner_candidate_id": "candidate-1",
                "winner_action": {"action_kind": action_kinds[index - 1]},
                "winner_patch": {"sha256": patch_sha},
                "winner_grade": {
                    "status": "fail" if index < 3 else "pass",
                    "duration_seconds": 1.0,
                    "evaluation_mode": "executed",
                },
                "candidates": [
                    {
                        "candidate_id": f"candidate-{candidate_index}",
                        "trajectory": {
                            "ok": True,
                            "probe_model_call_usage": {"totalTokens": candidate_index * 5},
                            "turn_token_usage": {"totalTokens": candidate_index * 10},
                        },
                    }
                    for candidate_index in range(1, 5)
                ],
            }
        )
    return {
        "design": "v5-dynamic-tool-action-boundary",
        "task_id": "sympy__sympy-24066",
        "task_prompt_sha256": "1" * 64,
        "base_commit": "2" * 40,
        "benchmark": {
            "dataset": "SWE-bench/SWE-bench_Lite",
            "split": "test",
            "image_id": f"sha256:{'3' * 64}",
        },
        "protocol": protocol,
        "policy": policy,
        "width": 4,
        "maximum": 1000,
        "model": "gpt-5.6-luna",
        "effort": "max",
        "history_mode": "fresh-step",
        "candidate_pool_sharing": False,
        "fresh_step_memory_contains_number": False,
        "status": "pass",
        "completed_steps": 3,
        "steps": steps,
        "running": {"probe_total_token_sum": 120, "probe_total_token_mean": 10.0},
        "final_grade": {"status": "pass"},
    }


def _write_campaigns(root):
    configurations = {
        "swe-sympy-24066-primary-minimum-n4": (
            "primary",
            "minimum",
            [[1, 2, 2, 2], [1, 1, 2, 2], [1, 2, 1, 2]],
        ),
        "swe-sympy-24066-primary-beauty-n4": (
            "primary",
            "beauty",
            [[1, 2, 2, 2], [1, 1, 2, 2], [1, 2, 1, 2]],
        ),
        "swe-sympy-24066-self-risk-n4": (
            "self-risk",
            "self-risk",
            [[500, 1, 80, 120], [1, 1, 2, 1000], [1, 1, 150, 1]],
        ),
        "swe-sympy-24066-action-only-random-n4": (
            "action-only",
            "random",
            [[], [], []],
        ),
    }
    for name, (protocol, policy, pools) in configurations.items():
        directory = root / name
        directory.mkdir()
        document = _campaign(protocol, policy, pools)
        (directory / "v5-campaign.json").write_text(json.dumps(document), encoding="utf-8")


def test_consolidate_validates_independent_formal_arms_and_costs(tmp_path, monkeypatch):
    _write_campaigns(tmp_path)
    monkeypatch.setattr(v5_analysis, "DIAGNOSTIC_RUNS", ())

    result = v5_analysis.consolidate(tmp_path)

    assert result["observations"]["formal_arm_count"] == 4
    assert result["observations"]["task_replicate_count"] == 1
    assert result["observations"]["selector_effect_estimable"] is False
    assert result["self_risk_known_outcome_calibration"]["known_candidate_count"] == 8
    assert result["formal_arms"][0]["all_candidate_turn_total_tokens"] == 300
    assert result["formal_arms"][0]["selected_candidate_turn_total_tokens"] == 30


def test_consolidate_rejects_a_formal_arm_configuration_mismatch(tmp_path, monkeypatch):
    _write_campaigns(tmp_path)
    monkeypatch.setattr(v5_analysis, "DIAGNOSTIC_RUNS", ())
    path = tmp_path / "swe-sympy-24066-primary-beauty-n4" / "v5-campaign.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["width"] = 8
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(V5AnalysisError, match="configuration mismatch"):
        v5_analysis.consolidate(tmp_path)


def test_consolidate_sequence_smoke_projects_only_content_safe_metrics(tmp_path):
    capability = {
        "status": "pass",
        "step_wire_format": "ordered-sequence-v2",
        "protocol": "primary",
        "maximum": 1000,
        "candidate_count": 1,
        "dynamic_call_paused_before_execution": True,
        "winner_action_executed_after_selection": True,
        "action_execution": {"action_kind": "finish"},
        "thread_cleanup": {"verified": True},
        "worktree_removed": True,
        "proposals": [
            {
                "status": "complete",
                "action_kind": "finish",
                "number": 1,
            }
        ],
        "trajectory": {"probe_model_call_usage": {"totalTokens": 8}},
    }
    campaign = _campaign(
        "primary",
        "minimum",
        [[1, 2, 2, 2], [1, 1, 2, 2], [1, 2, 1, 2]],
    )
    campaign.update(
        {
            "step_wire_format": "ordered-sequence-v2",
            "width": 1,
            "worktrees_removed": True,
            "thread_cleanup": {"verified": True},
        }
    )
    for index, step in enumerate(campaign["steps"], start=1):
        step["proposals"] = [step["proposals"][0]]
        step["candidates"] = [step["candidates"][0]]
        step["pre_number_state_summary_injected"] = index > 1
    capability_path = tmp_path / "capability.json"
    campaign_path = tmp_path / "campaign.json"
    capability_path.write_text(json.dumps(capability), encoding="utf-8")
    campaign_path.write_text(json.dumps(campaign), encoding="utf-8")

    result = v5_analysis.consolidate_sequence_smoke(
        capability_path,
        campaign_path,
    )

    assert result["step_wire_format"] == "ordered-sequence-v2"
    assert result["capability"]["number"] == 1
    assert result["repository_smoke"]["complete_turn_total_tokens"] == 30
    assert result["interpretation"]["raw_token_order_observable"] is False
    assert "Current task state" not in json.dumps(result)
