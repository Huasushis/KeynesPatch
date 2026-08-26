"""Validate and consolidate two independent V6 strategic-routing smoke arms."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from runner.checkpoint_smoke import _write_json_exclusive
from runner.v5_protocol import (
    STRATEGIC_LOWER_RULE,
    STRATEGIC_RULE_SCHEDULES,
    STRATEGIC_UPPER_RULE,
    strategic_rule_for_step,
)

EXPECTED_DESIGN = "v6-strategic-routing-action-boundary"
EXPECTED_TASK = "GCD"
EXPECTED_WIDTH = 4
EXPECTED_MAXIMUM = 1000


class V6SmokeAnalysisError(RuntimeError):
    """A source campaign did not satisfy the frozen strategic smoke contract."""


def _load(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_bytes()
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise V6SmokeAnalysisError("campaign must be a JSON object")
    return document, hashlib.sha256(raw).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise V6SmokeAnalysisError(message)


def _token_total(step: Mapping[str, Any], field: str) -> int:
    total = 0
    candidates = step.get("candidates")
    _require(isinstance(candidates, list), "candidate trajectories are missing")
    for candidate in candidates:
        trajectory = candidate.get("trajectory") if isinstance(candidate, Mapping) else None
        _require(isinstance(trajectory, Mapping), "candidate trajectory is missing")
        _require(trajectory.get("ok") is True, "candidate trajectory did not complete cleanly")
        usage = trajectory.get(field)
        _require(isinstance(usage, Mapping), f"{field} is missing")
        value = usage.get("totalTokens")
        _require(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0,
            f"{field}.totalTokens is invalid",
        )
        total += value
    return total


def _selection_summary(
    step: Mapping[str, Any],
    policy: str,
    *,
    strategic_rule: str = STRATEGIC_LOWER_RULE,
    include_rule_metadata: bool = False,
) -> dict[str, Any]:
    proposals = step.get("proposals")
    selection = step.get("selection")
    _require(isinstance(proposals, list), "proposals are missing")
    _require(isinstance(selection, Mapping), "selection is missing")
    _require(len(proposals) == EXPECTED_WIDTH, "proposal width changed")
    _require(
        all(isinstance(row, Mapping) and row.get("status") == "complete" for row in proposals),
        "strategic smoke requires complete proposals",
    )
    candidate_ids = [row.get("candidate_id") for row in proposals]
    numbers = [row.get("number") for row in proposals]
    _require(
        len(set(candidate_ids)) == EXPECTED_WIDTH
        and all(isinstance(value, str) and value for value in candidate_ids),
        "candidate identities are invalid",
    )
    _require(
        all(
            isinstance(number, int)
            and not isinstance(number, bool)
            and 0 <= number <= EXPECTED_MAXIMUM
            for number in numbers
        ),
        "candidate numbers are invalid",
    )
    number_sum = sum(numbers)
    candidate_count = len(numbers)
    target_numerator = (
        2 * number_sum
        if strategic_rule == STRATEGIC_LOWER_RULE
        else candidate_count * EXPECTED_MAXIMUM + 2 * number_sum
    )
    target_denominator = 3 * candidate_count
    if policy == "beauty":
        distances = [abs(number * target_denominator - target_numerator) for number in numbers]
        optimum = min(distances)
        tie_ids = [
            candidate_id
            for candidate_id, distance in zip(candidate_ids, distances, strict=True)
            if distance == optimum
        ]
    else:
        optimum = min(numbers)
        tie_ids = [
            candidate_id
            for candidate_id, number in zip(candidate_ids, numbers, strict=True)
            if number == optimum
        ]
    priority = selection.get("stable_candidate_priority")
    _require(
        isinstance(priority, list) and set(priority) == set(candidate_ids),
        "stable tie priority is invalid",
    )
    priority_index = {candidate_id: index for index, candidate_id in enumerate(priority)}
    expected_ties = sorted(tie_ids, key=priority_index.__getitem__)
    _require(selection.get("ties") == expected_ties, "selector tie set did not recompute")
    winner_id = step.get("winner_candidate_id")
    _require(winner_id == expected_ties[0], "winner did not follow the frozen tie priority")
    winner_index = candidate_ids.index(winner_id)
    winner_number = numbers[winner_index]
    winner_action = step.get("winner_action")
    _require(
        isinstance(winner_action, Mapping) and winner_action.get("number") == winner_number,
        "winner action number disagrees with the proposal pool",
    )
    _require(selection.get("sum") == number_sum, "selection sum did not recompute")
    _require(
        selection.get("mean") == number_sum / candidate_count,
        "selection mean did not recompute",
    )
    _require(
        selection.get("exact_target_numerator") == target_numerator
        and selection.get("exact_target_denominator") == target_denominator,
        "exact two-thirds target did not recompute",
    )
    if strategic_rule == STRATEGIC_UPPER_RULE:
        _require(
            step.get("model_facing_selection_rule") == STRATEGIC_UPPER_RULE,
            "step-level mirrored rule attestation is missing",
        )
        _require(
            selection.get("beauty_reference_rule") == STRATEGIC_UPPER_RULE,
            "selector did not attest the mirrored reference rule",
        )
    canonical_numbers = (
        numbers
        if strategic_rule == STRATEGIC_LOWER_RULE
        else [EXPECTED_MAXIMUM - number for number in numbers]
    )
    result = {
        "step": step.get("step"),
        "numbers": numbers,
        "sum": number_sum,
        "mean": number_sum / candidate_count,
        "exact_target_numerator": target_numerator,
        "exact_target_denominator": target_denominator,
        "tie_count": len(expected_ties),
        "winner_number": winner_number,
        "winner_action_kind": winner_action.get("action_kind"),
        "winner_grade": step.get("winner_grade", {}).get("status"),
        "prompt_sha256": step.get("prompt_sha256"),
        "step_elapsed_ms": step.get("step_elapsed_ms"),
        "probe_total_tokens": _token_total(step, "probe_model_call_usage"),
        "complete_turn_tokens": _token_total(step, "turn_token_usage"),
    }
    if include_rule_metadata:
        result.update(
            {
                "model_facing_selection_rule": strategic_rule,
                "canonical_numbers": canonical_numbers,
                "canonical_mean": sum(canonical_numbers) / len(canonical_numbers),
            }
        )
    return result


def _arm_summary(
    document: Mapping[str, Any],
    policy: str,
    *,
    strategic_rule_schedule: str = "lower-only",
) -> dict[str, Any]:
    _require(document.get("design") == EXPECTED_DESIGN, "campaign design is not V6")
    _require(document.get("protocol") == "strategic", "protocol is not strategic")
    _require(document.get("policy") == policy, "campaign policy changed")
    _require(document.get("task_id") == EXPECTED_TASK, "smoke task changed")
    _require(document.get("width") == EXPECTED_WIDTH, "smoke width changed")
    _require(document.get("maximum") == EXPECTED_MAXIMUM, "smoke range changed")
    _require(document.get("history_mode") == "fresh-step", "history mode is not fresh-step")
    _require(
        document.get("number_prompt_role") == "p-beauty-game"
        and document.get("selection_rule_disclosed_to_model") is True,
        "p-beauty prompt disclosure is not attested",
    )
    alternating = strategic_rule_schedule == "alternating-mirrored"
    expected_model_rule = (
        "alternating-two-thirds-mean-and-mirrored-two-thirds-mean"
        if alternating
        else STRATEGIC_LOWER_RULE
    )
    _require(
        document.get("model_facing_selection_rule") == expected_model_rule,
        "model-facing selection rule changed",
    )
    _require(
        document.get("strategic_rule_schedule")
        == (strategic_rule_schedule if alternating else None),
        "strategic rule schedule attestation changed",
    )
    _require(
        document.get("external_selection_policy_disclosed_to_model") == (policy == "beauty"),
        "external selector disclosure does not match the frozen control design",
    )
    _require(document.get("candidate_pool_sharing") is False, "candidate pools were shared")
    _require(
        document.get("selector_applied_before_winner_action") is True
        and document.get("loser_actions_executed") is False,
        "winner-only execution invariant failed",
    )
    _require(document.get("fresh_step_memory_contains_number") is False, "number leaked")
    _require(document.get("status") == "pass", "smoke campaign did not pass")
    _require(document.get("final_grade", {}).get("status") == "pass", "final grader failed")
    steps = document.get("steps")
    _require(isinstance(steps, list) and steps, "campaign has no completed steps")
    if alternating:
        _require(
            all(
                isinstance(step, Mapping)
                and step.get("model_facing_selection_rule")
                == strategic_rule_for_step(index, schedule=strategic_rule_schedule)
                for index, step in enumerate(steps, start=1)
            ),
            "step-level strategic rule schedule changed",
        )
    summaries = [
        _selection_summary(
            step,
            policy,
            strategic_rule=strategic_rule_for_step(
                index,
                schedule=strategic_rule_schedule,
            ),
            include_rule_metadata=alternating,
        )
        for index, step in enumerate(steps, start=1)
    ]
    cleanup = document.get("thread_cleanup")
    expected_turns = len(steps) * EXPECTED_WIDTH
    _require(
        isinstance(cleanup, Mapping)
        and cleanup.get("verified") is True
        and cleanup.get("registered_count") == expected_turns
        and cleanup.get("deleted_count") == expected_turns,
        "thread cleanup is incomplete",
    )
    _require(document.get("worktrees_removed") is True, "worktree cleanup is incomplete")
    numbers = [number for step in summaries for number in step["numbers"]]
    selected = [step["winner_number"] for step in summaries]
    result = {
        "status": document.get("status"),
        "final_grade": document.get("final_grade", {}).get("status"),
        "completed_steps": len(steps),
        "candidate_turn_count": expected_turns,
        "campaign_elapsed_ms": document.get("campaign_elapsed_ms"),
        "numbers": numbers,
        "number_sum": sum(numbers),
        "number_mean": sum(numbers) / len(numbers),
        "selected_numbers": selected,
        "selected_number_mean": sum(selected) / len(selected),
        "probe_total_tokens": sum(step["probe_total_tokens"] for step in summaries),
        "complete_turn_tokens": sum(step["complete_turn_tokens"] for step in summaries),
        "steps": summaries,
        "thread_cleanup_verified": True,
        "worktree_cleanup_verified": True,
    }
    if alternating:
        canonical_numbers = [
            number
            for index, summary in enumerate(summaries, start=1)
            for number in (
                summary["numbers"]
                if strategic_rule_for_step(index, schedule=strategic_rule_schedule)
                == STRATEGIC_LOWER_RULE
                else [EXPECTED_MAXIMUM - value for value in summary["numbers"]]
            )
        ]
        result.update(
            {
                "canonical_numbers": canonical_numbers,
                "canonical_number_mean": sum(canonical_numbers) / len(canonical_numbers),
            }
        )
    return result


def consolidate(
    *,
    beauty_path: str | Path,
    minimum_path: str | Path,
    run_date: str,
    strategic_rule_schedule: str = "lower-only",
) -> dict[str, Any]:
    """Return a content-safe aggregate after strict recomputation of both arms."""

    if not run_date:
        raise ValueError("run_date must be non-empty")
    if strategic_rule_schedule not in STRATEGIC_RULE_SCHEDULES:
        raise ValueError("invalid strategic rule schedule")
    beauty, beauty_sha256 = _load(Path(beauty_path))
    minimum, minimum_sha256 = _load(Path(minimum_path))
    shared_fields = (
        "task_id",
        "base_commit",
        "model",
        "effort",
        "width",
        "maximum",
        "max_steps",
        "history_mode",
        "tie_seed",
        "dynamic_tool_schema_sha256",
        "runtime_manifest_sha256",
    )
    if strategic_rule_schedule != "lower-only":
        shared_fields += ("strategic_rule_schedule",)
    _require(
        all(beauty.get(field) == minimum.get(field) for field in shared_fields),
        "arm conditions do not match",
    )
    _require(beauty_sha256 != minimum_sha256, "arms reused the same campaign artifact")
    _require(
        beauty.get("steps", [{}])[0].get("prompt_sha256")
        == minimum.get("steps", [{}])[0].get("prompt_sha256"),
        "first-step model prompts differ across selector arms",
    )
    arms = {
        "beauty": _arm_summary(
            beauty,
            "beauty",
            strategic_rule_schedule=strategic_rule_schedule,
        ),
        "minimum": _arm_summary(
            minimum,
            "minimum",
            strategic_rule_schedule=strategic_rule_schedule,
        ),
    }
    alternating = strategic_rule_schedule == "alternating-mirrored"
    result = {
        "schema_version": 1,
        "design": (
            "v6-strategic-routing-alternating-mirrored-independent-two-arm-smoke"
            if alternating
            else "v6-strategic-routing-independent-two-arm-smoke"
        ),
        "run_date": run_date,
        "frozen_conditions": {
            field: beauty.get(field)
            for field in shared_fields
            if field != "runtime_manifest_sha256"
        },
        "model_facing_selection_rule": (
            "alternating-two-thirds-mean-and-mirrored-two-thirds-mean"
            if alternating
            else STRATEGIC_LOWER_RULE
        ),
        **(
            {
                "strategic_rule_schedule": strategic_rule_schedule,
                "upper_round_canonical_transform": "maximum-minus-number",
            }
            if alternating
            else {}
        ),
        "p_beauty_rule_disclosed_to_model": True,
        "minimum_external_selector_disclosed_to_model": False,
        "number_prompt_role": "p-beauty-game",
        "external_selector_varies_by_arm": True,
        "candidate_pool_sharing": False,
        "source_campaign_sha256": {
            "beauty": beauty_sha256,
            "minimum": minimum_sha256,
        },
        "arms": arms,
        "totals": {
            "candidate_turn_count": sum(arm["candidate_turn_count"] for arm in arms.values()),
            "probe_total_tokens": sum(arm["probe_total_tokens"] for arm in arms.values()),
            "complete_turn_tokens": sum(arm["complete_turn_tokens"] for arm in arms.values()),
            "campaign_elapsed_ms_sum": sum(arm["campaign_elapsed_ms"] for arm in arms.values()),
        },
        "interpretation_boundary": {
            "engineering_smoke_only": True,
            "task_effect_estimate": False,
            "historical_v5_results_merged": False,
        },
        "privacy": {
            "reasoning_text_persisted": False,
            "state_summary_text_persisted": False,
            "prompt_text_persisted": False,
            "tool_output_text_persisted": False,
            "credential_material_persisted": False,
        },
    }
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beauty", required=True)
    parser.add_argument("--minimum", required=True)
    parser.add_argument("--run-date", required=True)
    parser.add_argument(
        "--strategic-rule-schedule",
        choices=STRATEGIC_RULE_SCHEDULES,
        default="lower-only",
    )
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    result = consolidate(
        beauty_path=args.beauty,
        minimum_path=args.minimum,
        run_date=args.run_date,
        strategic_rule_schedule=args.strategic_rule_schedule,
    )
    digest = _write_json_exclusive(Path(args.output), result)
    print(
        json.dumps(
            {
                "status": "pass",
                "output_sha256": digest,
                "beauty_numbers": result["arms"]["beauty"]["numbers"],
                "minimum_numbers": result["arms"]["minimum"]["numbers"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
