"""Strictly validate and consolidate the frozen V6 eight-task benchmark."""

from __future__ import annotations

import argparse
import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.checkpoint_smoke import _write_json_exclusive
from runner.v5_extension_analysis import (
    V5ExtensionAnalysisError,
    _calibration_observations,
    _calibration_summary,
    _cost_summary,
    _pearson,
    _project_campaign,
)
from runner.v5_full_matrix_analysis import _arm_outcome_summary, _numeric_summary
from runner.v5_protocol import (
    STEP_WIRE_FORMAT,
    STRATEGIC_UPPER_RULE,
    schema_sha256,
    step_input_schema,
    strategic_rule_for_step,
)
from runner.v6_benchmark import (
    EXPECTED_DESIGN,
    _campaign_path,
    _cell_directory,
    _sha256_file,
    load_manifest,
)

EXPECTED_MANIFEST_SHA256 = "b89de5d794c39261a36a6c06e346bfa96d646e5f58219d99545c0ae6b0f12468"
EXPECTED_AMENDMENT_SHA256 = "cbac97450a22e79ffdcff35705c320601b0f7d1562b92c5687097757d07dc5b4"
AMENDMENT_FILENAME = "v6_swebench_8task_full_comparison_amendment_1.json"
MAXIMUM = 1000
WIDTH = 4
MAX_STEPS = 10
ARM_IDS = (
    "strategic_beauty",
    "strategic_minimum",
    "self_risk",
    "action_only_random",
)
PRIMARY_CONTRAST = ("strategic_beauty", "strategic_minimum")
SECONDARY_CONTRASTS = (
    ("strategic_beauty", "self_risk"),
    ("strategic_beauty", "action_only_random"),
    ("strategic_minimum", "self_risk"),
    ("strategic_minimum", "action_only_random"),
)


class V6BenchmarkAnalysisError(RuntimeError):
    """A frozen source or recomputed benchmark invariant was invalid."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise V6BenchmarkAnalysisError(message)


def _load(path: Path, *, label: str) -> tuple[dict[str, Any], str]:
    try:
        resolved = path.resolve(strict=True)
        raw = resolved.read_bytes()
        document = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise V6BenchmarkAnalysisError(f"cannot load {label}") from exc
    _require(isinstance(document, dict), f"{label} must be an object")
    return document, _sha256_file(resolved)


def _integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_number(number: int, *, protocol: str, step: int) -> int:
    """Orient mirrored strategic rounds so lower is always the canonical direction."""

    if protocol == "strategic" and step % 2 == 0:
        return MAXIMUM - number
    return number


def _selector_recompute(
    raw_step: Mapping[str, Any],
    projected_step: dict[str, Any],
    *,
    policy: str,
    strategic_rule: str | None,
) -> None:
    selection = raw_step.get("selection")
    _require(isinstance(selection, Mapping), "selection record is absent")
    slots = projected_step["candidate_slots"]
    eligible = [slot for slot in slots if slot["status"] == "complete"]
    _require(bool(eligible), "selector has no eligible candidate")
    priority = selection.get("stable_candidate_priority")
    all_ids = [slot["candidate_id"] for slot in slots]
    _require(
        isinstance(priority, list) and len(priority) == WIDTH and set(priority) == set(all_ids),
        "stable candidate priority is invalid",
    )
    priority_index = {candidate_id: index for index, candidate_id in enumerate(priority)}
    winner_id = projected_step["selected_candidate_id"]

    if policy == "random":
        expected = min((slot["candidate_id"] for slot in eligible), key=priority_index.__getitem__)
        _require(winner_id == expected, "random selector disagrees with frozen priority")
        projected_step["selector_tie_count"] = len(eligible)
        return

    numbered = [(slot["candidate_id"], slot["number"]) for slot in eligible]
    _require(
        all(_integer(number) and 0 <= number <= MAXIMUM for _, number in numbered),
        "numbered selector contains an invalid number",
    )
    values = [number for _, number in numbered]
    number_sum = sum(values)
    count = len(values)
    lower_target = 2 * number_sum
    upper_target = count * MAXIMUM + 2 * number_sum
    target_numerator = upper_target if strategic_rule == STRATEGIC_UPPER_RULE else lower_target
    target_denominator = 3 * count

    if strategic_rule is not None:
        _require(
            selection.get("exact_target_numerator") == target_numerator
            and selection.get("exact_target_denominator") == target_denominator,
            "strategic exact target did not recompute",
        )

    if policy in {"minimum", "self-risk"}:
        optimum = min(values)
        optimal_ids = [candidate_id for candidate_id, number in numbered if number == optimum]
    elif policy == "beauty":
        distances = {
            candidate_id: abs(number * target_denominator - target_numerator)
            for candidate_id, number in numbered
        }
        optimum = min(distances.values())
        optimal_ids = [
            candidate_id for candidate_id, distance in distances.items() if distance == optimum
        ]
        _require(
            selection.get("exact_distance_numerator") == optimum
            and selection.get("exact_distance_denominator") == target_denominator,
            "strategic beauty distance did not recompute",
        )
    else:
        raise V6BenchmarkAnalysisError(f"unknown selector policy: {policy}")

    expected_ties = sorted(optimal_ids, key=priority_index.__getitem__)
    _require(selection.get("ties") == expected_ties, "selector tie set did not recompute")
    _require(winner_id == expected_ties[0], "selector winner did not follow frozen priority")
    projected_step["selector_tie_count"] = len(expected_ties)

    if strategic_rule is not None:
        beauty_distances = {
            candidate_id: abs(number * target_denominator - target_numerator)
            for candidate_id, number in numbered
        }
        beauty_optimum = min(beauty_distances.values())
        beauty_values = sorted(
            {
                number
                for candidate_id, number in numbered
                if beauty_distances[candidate_id] == beauty_optimum
            }
        )
        minimum_value = min(values)
        projected_step["counterfactual_selector_values"] = {
            "minimum_value": minimum_value,
            "beauty_values": beauty_values,
            "value_level_disagreement": minimum_value not in beauty_values,
            "exact_target_numerator": target_numerator,
            "exact_target_denominator": target_denominator,
            "exact_beauty_distance_numerator": beauty_optimum,
        }
    else:
        projected_step.pop("counterfactual_selector_values", None)


def _project_source_campaign(
    document: dict[str, Any],
    *,
    source_sha256: str,
    task: Mapping[str, Any],
    arm: Mapping[str, Any],
    cell_ordinal: int,
) -> dict[str, Any]:
    protocol = str(arm["protocol"])
    policy = str(arm["policy"])
    expected_design = (
        "v6-strategic-routing-action-boundary"
        if protocol == "strategic"
        else "v5-dynamic-tool-action-boundary"
    )
    expected_prompt_role = {
        "strategic": "p-beauty-game",
        "self-risk": "predicted-grader-failure",
        "action-only": None,
    }[protocol]
    expected_external_disclosure = protocol == "strategic" and policy == "beauty"
    _require(
        document.get("design") == expected_design
        and document.get("model") == "gpt-5.6-luna"
        and document.get("effort") == "max"
        and document.get("physical_concurrency") == 2
        and document.get("step_wire_format") == STEP_WIRE_FORMAT
        and document.get("dynamic_tool_schema_sha256")
        == schema_sha256(step_input_schema(protocol, maximum=MAXIMUM))
        and document.get("number_prompt_role") == expected_prompt_role
        and document.get("selection_rule_disclosed_to_model") == (protocol == "strategic")
        and document.get("external_selection_policy_disclosed_to_model")
        == expected_external_disclosure
        and document.get("selector_applied_before_winner_action") is True
        and document.get("loser_actions_executed") is False
        and document.get("candidate_pool_sharing") is False
        and document.get("fresh_step_memory_contains_number") is False
        and document.get("number_history_visible_to_next_step") is False
        and document.get("fresh_step_memory_contains_model_summary") is True
        and document.get("fresh_step_memory_uses_pre_number_state_summary") is True
        and document.get("state_summary_content_persisted") is False
        and document.get("private_selected_action_trace_contains_reasoning") is False
        and document.get("tie_priority_blocked_across_arms") is True,
        f"campaign attestation mismatch for cell {cell_ordinal}",
    )
    if protocol == "strategic":
        _require(
            document.get("strategic_rule_schedule") == "alternating-mirrored"
            and document.get("model_facing_selection_rule")
            == "alternating-two-thirds-mean-and-mirrored-two-thirds-mean",
            f"strategic schedule mismatch for cell {cell_ordinal}",
        )
    else:
        _require(
            document.get("strategic_rule_schedule") is None
            and document.get("model_facing_selection_rule") is None,
            f"non-strategic rule metadata present for cell {cell_ordinal}",
        )

    compatibility_document = dict(document)
    compatibility_document["design"] = "v5-dynamic-tool-action-boundary"
    try:
        projection = _project_campaign(
            compatibility_document,
            source_sha256=source_sha256,
            expected_task=str(task["task_id"]),
            protocol=protocol,
            policy=policy,
            width=WIDTH,
            tie_blocks_isolated=True,
            selection_authoritative=True,
        )
    except V5ExtensionAnalysisError as exc:
        raise V6BenchmarkAnalysisError(
            f"campaign projection failed for cell {cell_ordinal}: {exc}"
        ) from exc
    projection["source_campaign_sha256"] = projection.pop("source_v5_campaign_sha256")
    projection.update(
        {
            "cell_ordinal": cell_ordinal,
            "task_ordinal": task["ordinal"],
            "arm_id": arm["arm_id"],
            "source_design": expected_design,
            "number_prompt_role": expected_prompt_role,
            "selection_rule_disclosed_to_model": protocol == "strategic",
            "external_selection_policy_disclosed_to_model": expected_external_disclosure,
            "number_history_visible_to_next_step": False,
        }
    )

    raw_steps = document.get("steps")
    _require(isinstance(raw_steps, list), "raw campaign steps are absent")
    previous_canonical_mean: float | None = None
    for raw_step, projected_step in zip(raw_steps, projection["steps"], strict=True):
        step_index = int(projected_step["step"])
        strategic_rule: str | None = None
        if protocol == "strategic":
            strategic_rule = strategic_rule_for_step(step_index, schedule="alternating-mirrored")
            _require(
                raw_step.get("model_facing_selection_rule") == strategic_rule,
                "step-level strategic rule changed",
            )
        _selector_recompute(
            raw_step,
            projected_step,
            policy=policy,
            strategic_rule=strategic_rule,
        )
        prompt_sha256 = raw_step.get("prompt_sha256")
        _require(
            isinstance(prompt_sha256, str) and len(prompt_sha256) == 64,
            "step prompt hash is invalid",
        )
        projected_step["prompt_sha256"] = prompt_sha256
        if protocol == "strategic":
            values = projected_step["number_values"]
            canonical = [
                _canonical_number(number, protocol=protocol, step=step_index) for number in values
            ]
            canonical_mean = sum(canonical) / len(canonical)
            selected = projected_step["selected_number"]
            projected_step.update(
                {
                    "model_facing_selection_rule": strategic_rule,
                    "canonical_number_values": canonical,
                    "canonical_number_mean": canonical_mean,
                    "canonical_number_mean_change_from_previous_step": (
                        None
                        if previous_canonical_mean is None
                        else canonical_mean - previous_canonical_mean
                    ),
                    "selected_canonical_number": _canonical_number(
                        selected, protocol=protocol, step=step_index
                    ),
                }
            )
            previous_canonical_mean = canonical_mean
    return projection


def _exact_paired_sign_test(left_only: int, right_only: int) -> float | None:
    discordant = left_only + right_only
    if discordant == 0:
        return None
    smaller = min(left_only, right_only)
    tail = sum(math.comb(discordant, value) for value in range(smaller + 1)) / (2**discordant)
    return min(1.0, 2 * tail)


def _paired_contrast(
    task_cells: Mapping[str, Mapping[str, Mapping[str, Any]]],
    *,
    left: str,
    right: str,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    left_only = right_only = both_pass = both_fail = 0
    for task_id, arms in task_cells.items():
        left_grade = arms[left]["final_grade"]
        right_grade = arms[right]["final_grade"]
        if left_grade == right_grade == "pass":
            classification = "both_pass"
            both_pass += 1
        elif left_grade == right_grade == "fail":
            classification = "both_fail"
            both_fail += 1
        elif left_grade == "pass":
            classification = "left_only_pass"
            left_only += 1
        else:
            classification = "right_only_pass"
            right_only += 1
        rows.append(
            {
                "task_id": task_id,
                "left_grade": left_grade,
                "right_grade": right_grade,
                "classification": classification,
            }
        )
    task_count = len(rows)
    return {
        "left_arm": left,
        "right_arm": right,
        "task_count": task_count,
        "left_only_pass": left_only,
        "right_only_pass": right_only,
        "both_pass": both_pass,
        "both_fail": both_fail,
        "discordant_task_count": left_only + right_only,
        "left_minus_right_pass_rate": (left_only - right_only) / task_count,
        "two_sided_exact_sign_test_p": _exact_paired_sign_test(left_only, right_only),
        "task_rows": rows,
    }


def _endpoint_summary(values: Sequence[int]) -> dict[str, Any]:
    count = len(values)
    zero = sum(value == 0 for value in values)
    maximum = sum(value == MAXIMUM for value in values)
    return {
        "count": count,
        "zero_count": zero,
        "maximum_count": maximum,
        "endpoint_count": zero + maximum,
        "zero_rate": zero / count if count else None,
        "maximum_rate": maximum / count if count else None,
        "endpoint_rate": (zero + maximum) / count if count else None,
    }


def _number_token_diagnostic(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    raw_total_pairs: list[tuple[float, float]] = []
    canonical_total_pairs: list[tuple[float, float]] = []
    raw_reasoning_pairs: list[tuple[float, float]] = []
    canonical_reasoning_pairs: list[tuple[float, float]] = []
    for campaign in campaigns:
        protocol = str(campaign["protocol"])
        for step in campaign["steps"]:
            step_index = int(step["step"])
            for slot in step["candidate_slots"]:
                number = slot.get("submitted_number_at_barrier")
                usage = slot.get("probe_model_call_usage")
                if not _integer(number) or not isinstance(usage, Mapping):
                    continue
                canonical = _canonical_number(number, protocol=protocol, step=step_index)
                total = usage.get("totalTokens")
                reasoning = usage.get("reasoningOutputTokens")
                if _integer(total):
                    raw_total_pairs.append((float(number), float(total)))
                    canonical_total_pairs.append((float(canonical), float(total)))
                if _integer(reasoning):
                    raw_reasoning_pairs.append((float(number), float(reasoning)))
                    canonical_reasoning_pairs.append((float(canonical), float(reasoning)))
    return {
        "submitted_turns_with_probe_total_tokens": len(raw_total_pairs),
        "pearson_raw_number_vs_probe_total_tokens": _pearson(raw_total_pairs),
        "pearson_canonical_number_vs_probe_total_tokens": _pearson(canonical_total_pairs),
        "pearson_raw_number_vs_probe_reasoning_tokens": _pearson(raw_reasoning_pairs),
        "pearson_canonical_number_vs_probe_reasoning_tokens": _pearson(canonical_reasoning_pairs),
        "interpretation": (
            "descriptive candidate-turn association; not an independent causal effect"
        ),
    }


def _number_summary(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    submitted_raw: list[int] = []
    submitted_canonical: list[int] = []
    eligible_raw: list[int] = []
    eligible_canonical: list[int] = []
    selected_raw: list[int] = []
    selected_canonical: list[int] = []
    canonical_pool_mean_changes: list[float] = []
    canonical_pool_mean_change_directions = {
        "decrease": 0,
        "unchanged": 0,
        "increase": 0,
    }
    by_boundary: dict[int, dict[str, list[float]]] = {}
    tie_steps = 0
    total_steps = 0
    counterfactual_steps = 0
    counterfactual_disagreements = 0
    for campaign in campaigns:
        protocol = str(campaign["protocol"])
        previous_canonical_mean: float | None = None
        for step in campaign["steps"]:
            step_index = int(step["step"])
            total_steps += 1
            if int(step.get("selector_tie_count", 1)) > 1:
                tie_steps += 1
            boundary = by_boundary.setdefault(
                step_index,
                {
                    "submitted_raw": [],
                    "submitted_canonical": [],
                    "eligible_raw": [],
                    "eligible_canonical": [],
                    "pool_raw_means": [],
                    "pool_canonical_means": [],
                    "selected_raw": [],
                    "selected_canonical": [],
                    "tie_counts": [],
                    "counterfactual_disagreements": [],
                },
            )
            for slot in step["candidate_slots"]:
                submitted = slot.get("submitted_number_at_barrier")
                if _integer(submitted):
                    canonical = _canonical_number(submitted, protocol=protocol, step=step_index)
                    submitted_raw.append(submitted)
                    submitted_canonical.append(canonical)
                    boundary["submitted_raw"].append(submitted)
                    boundary["submitted_canonical"].append(canonical)
                eligible = slot.get("number")
                if _integer(eligible):
                    canonical = _canonical_number(eligible, protocol=protocol, step=step_index)
                    eligible_raw.append(eligible)
                    eligible_canonical.append(canonical)
                    boundary["eligible_raw"].append(eligible)
                    boundary["eligible_canonical"].append(canonical)
            raw_mean = float(step["number_mean"])
            canonical_values = [
                _canonical_number(number, protocol=protocol, step=step_index)
                for number in step["number_values"]
            ]
            canonical_mean = sum(canonical_values) / len(canonical_values)
            chosen = int(step["selected_number"])
            chosen_canonical = _canonical_number(chosen, protocol=protocol, step=step_index)
            selected_raw.append(chosen)
            selected_canonical.append(chosen_canonical)
            boundary["pool_raw_means"].append(raw_mean)
            boundary["pool_canonical_means"].append(canonical_mean)
            boundary["selected_raw"].append(chosen)
            boundary["selected_canonical"].append(chosen_canonical)
            boundary["tie_counts"].append(int(step.get("selector_tie_count", 1)))
            counterfactual = step.get("counterfactual_selector_values")
            if isinstance(counterfactual, Mapping):
                disagreement = bool(counterfactual["value_level_disagreement"])
                counterfactual_steps += 1
                counterfactual_disagreements += disagreement
                boundary["counterfactual_disagreements"].append(int(disagreement))
            if previous_canonical_mean is not None:
                change = canonical_mean - previous_canonical_mean
                canonical_pool_mean_changes.append(change)
                if change < 0:
                    canonical_pool_mean_change_directions["decrease"] += 1
                elif change > 0:
                    canonical_pool_mean_change_directions["increase"] += 1
                else:
                    canonical_pool_mean_change_directions["unchanged"] += 1
            previous_canonical_mean = canonical_mean

    boundary_rows = []
    for step_index, values in sorted(by_boundary.items()):
        boundary_rows.append(
            {
                "step": step_index,
                "strategic_orientation": (
                    strategic_rule_for_step(step_index, schedule="alternating-mirrored")
                    if campaigns and campaigns[0]["protocol"] == "strategic"
                    else None
                ),
                "campaign_count": len(values["pool_raw_means"]),
                "submitted_raw_numbers": _numeric_summary(values["submitted_raw"]),
                "submitted_canonical_numbers": _numeric_summary(values["submitted_canonical"]),
                "eligible_raw_numbers": _numeric_summary(values["eligible_raw"]),
                "eligible_canonical_numbers": _numeric_summary(values["eligible_canonical"]),
                "raw_pool_means": _numeric_summary(values["pool_raw_means"]),
                "canonical_pool_means": _numeric_summary(values["pool_canonical_means"]),
                "selected_raw_numbers": _numeric_summary(values["selected_raw"]),
                "selected_canonical_numbers": _numeric_summary(values["selected_canonical"]),
                "selector_tie_counts": _numeric_summary(values["tie_counts"]),
                "minimum_beauty_value_disagreement_count": sum(
                    values["counterfactual_disagreements"]
                ),
                "minimum_beauty_counterfactual_step_count": len(
                    values["counterfactual_disagreements"]
                ),
            }
        )
    return {
        "submitted_raw_numbers": _numeric_summary(submitted_raw),
        "submitted_canonical_numbers": _numeric_summary(submitted_canonical),
        "selection_eligible_raw_numbers": _numeric_summary(eligible_raw),
        "selection_eligible_canonical_numbers": _numeric_summary(eligible_canonical),
        "selected_raw_numbers": _numeric_summary(selected_raw),
        "selected_canonical_numbers": _numeric_summary(selected_canonical),
        "raw_endpoint_summary": _endpoint_summary(submitted_raw),
        "canonical_endpoint_summary": _endpoint_summary(submitted_canonical),
        "selector_tie_step_count": tie_steps,
        "selector_step_count": total_steps,
        "selector_tie_step_rate": tie_steps / total_steps if total_steps else None,
        "minimum_beauty_value_disagreement_count": counterfactual_disagreements,
        "minimum_beauty_counterfactual_step_count": counterfactual_steps,
        "minimum_beauty_value_disagreement_rate": (
            counterfactual_disagreements / counterfactual_steps if counterfactual_steps else None
        ),
        "canonical_pool_mean_change": _numeric_summary(canonical_pool_mean_changes),
        "canonical_pool_mean_change_direction_counts": {
            **canonical_pool_mean_change_directions,
            "transition_count": len(canonical_pool_mean_changes),
        },
        "by_boundary": boundary_rows,
        "number_token_diagnostic": _number_token_diagnostic(campaigns),
    }


def _selected_risk_observations(campaign: Mapping[str, Any]) -> list[dict[str, Any]]:
    observations: list[dict[str, Any]] = []
    for step in campaign["steps"]:
        number = step["selected_number"]
        actual_failure = 1 if step["winner_grade_status"] == "fail" else 0
        prediction = number / MAXIMUM
        observations.append(
            {
                "task_id": campaign["task_id"],
                "step": step["step"],
                "number": number,
                "predicted_failure_probability": prediction,
                "actual_failure": actual_failure,
                "squared_error": (prediction - actual_failure) ** 2,
                "outcome_basis": "executed-winner-grade",
            }
        )
    return observations


def _self_risk_analysis(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    selected_by_task: dict[str, list[dict[str, Any]]] = {}
    known_by_task: dict[str, list[dict[str, Any]]] = {}
    for campaign in campaigns:
        task_id = str(campaign["task_id"])
        selected_by_task[task_id] = _selected_risk_observations(campaign)
        try:
            known_by_task[task_id] = _calibration_observations(campaign)
        except V5ExtensionAnalysisError as exc:
            raise V6BenchmarkAnalysisError(
                f"self-risk outcome projection failed for {task_id}: {exc}"
            ) from exc
    selected = [item for values in selected_by_task.values() for item in values]
    known = [item for values in known_by_task.values() for item in values]
    eligible = sum(int(campaign["valid_proposal_turns"]) for campaign in campaigns)
    final_task_predictions = [values[-1] for values in selected_by_task.values()]
    return {
        "selected_executed_actions": {
            **_calibration_summary(selected),
            "observations": selected,
        },
        "all_candidates_with_identifiable_outcomes": {
            **_calibration_summary(known),
            "eligible_complete_proposals": eligible,
            "unknown_post_action_outcomes": eligible - len(known),
            "observations": known,
        },
        "final_boundary_by_task": {
            **_calibration_summary(final_task_predictions),
            "observations": final_task_predictions,
        },
        "per_task_selected": {
            task_id: {**_calibration_summary(values), "observations": values}
            for task_id, values in selected_by_task.items()
        },
        "dependence_warning": (
            "Boundary observations share tasks and selected trajectories; they are descriptive, "
            "not independent calibration trials."
        ),
    }


def _action_routing_summary(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    action_kinds = ("command", "replace", "finish")
    eligible = {kind: 0 for kind in action_kinds}
    selected = {kind: 0 for kind in action_kinds}
    selected_grades = {kind: {"pass": 0, "fail": 0} for kind in action_kinds}
    for campaign in campaigns:
        for step in campaign["steps"]:
            for slot in step["candidate_slots"]:
                kind = slot.get("action_kind")
                if slot.get("status") == "complete" and kind in eligible:
                    eligible[kind] += 1
            winner_kind = step.get("winner_action_kind")
            winner_grade = step.get("winner_grade_status")
            if winner_kind in selected and winner_grade in {"pass", "fail"}:
                selected[winner_kind] += 1
                selected_grades[winner_kind][winner_grade] += 1
    return {
        "selection_eligible_candidate_action_counts": eligible,
        "selected_action_counts": selected,
        "selected_action_grades": selected_grades,
        "selection_rate_by_action_kind": {
            kind: selected[kind] / eligible[kind] if eligible[kind] else None
            for kind in action_kinds
        },
        "interpretation": (
            "descriptive routing composition; candidate actions within tasks are dependent"
        ),
    }


def _arm_summary(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    cost = _cost_summary(campaigns)
    return {
        **_arm_outcome_summary(campaigns, allocated=8),
        "completed_steps": _numeric_summary(
            [int(campaign["completed_steps"]) for campaign in campaigns]
        ),
        "campaign_elapsed_ms": _numeric_summary(
            [
                int(campaign["campaign_elapsed_ms"])
                for campaign in campaigns
                if _integer(campaign.get("campaign_elapsed_ms"))
            ]
        ),
        "step_elapsed_ms": _numeric_summary(
            [
                int(step["step_elapsed_ms"])
                for campaign in campaigns
                for step in campaign["steps"]
                if _integer(step.get("step_elapsed_ms"))
            ]
        ),
        "cost": cost,
        "action_routing": _action_routing_summary(campaigns),
        "mean_probe_tokens_per_expected_candidate_turn": (
            cost["observed_probe_model_call_total_tokens"] / cost["expected_candidate_turns"]
            if cost["expected_candidate_turns"]
            else None
        ),
        "mean_complete_turn_tokens_per_expected_candidate_turn": (
            cost["observed_complete_turn_total_tokens"] / cost["expected_candidate_turns"]
            if cost["expected_candidate_turns"]
            else None
        ),
    }


def _privacy_audit(document: Mapping[str, Any]) -> dict[str, Any]:
    encoded = json.dumps(document, ensure_ascii=False, sort_keys=True)
    forbidden_fragments = (
        "/home/ubuntu/",
        "access_token",
        "refresh_token",
        '"state_summary":',
        '"reasoning_text":',
        '"prompt_text":',
        '"tool_output":',
    )
    hits = [fragment for fragment in forbidden_fragments if fragment in encoded]
    _require(not hits, f"public artifact contains forbidden private content: {hits}")
    return {
        "passed": True,
        "reasoning_text_persisted": False,
        "state_summary_content_persisted": False,
        "raw_action_content_persisted": False,
        "raw_tool_output_persisted": False,
        "credentials_or_local_paths_persisted": False,
    }


def consolidate_benchmark(
    *,
    manifest_path: str | Path,
    runs_root: str | Path,
    run_date: str,
) -> dict[str, Any]:
    manifest, manifest_sha256, _ = load_manifest(manifest_path)
    _require(manifest_sha256 == EXPECTED_MANIFEST_SHA256, "frozen manifest hash changed")
    amendment_path = Path(manifest_path).resolve(strict=True).with_name(AMENDMENT_FILENAME)
    amendment, amendment_sha256 = _load(amendment_path, label="post-start amendment")
    _require(
        amendment_sha256 == EXPECTED_AMENDMENT_SHA256
        and amendment.get("design") == EXPECTED_DESIGN
        and amendment.get("status") == "post-start-documentation-only-correction"
        and amendment.get("parent_manifest_sha256") == manifest_sha256
        and amendment.get("timing", {}).get("terminal_cells_visible_before_this_record") == 11
        and amendment.get("timing", {}).get("eligible_as_preregistration_change") is False
        and amendment.get("correction", {}).get("frozen_manifest_value") is True
        and amendment.get("correction", {}).get("executed_campaign_attestation_value") is False,
        "post-start amendment invariant mismatch",
    )
    runs = Path(runs_root).expanduser().resolve(strict=True)
    index, index_sha256 = _load(runs / "index.json", label="benchmark index")
    _require(
        index.get("schema_version") == 1
        and index.get("design") == EXPECTED_DESIGN
        and index.get("status") == "completed"
        and index.get("manifest_sha256") == manifest_sha256
        and index.get("task_count") == 8
        and index.get("arm_count") == 4
        and index.get("cell_count") == 32
        and index.get("reasoning_text_persisted") is False,
        "benchmark index invariant mismatch",
    )
    index_cells = index.get("cells")
    _require(isinstance(index_cells, list) and len(index_cells) == 32, "index cells changed")
    index_by_ordinal = {
        cell.get("cell_ordinal"): cell for cell in index_cells if isinstance(cell, Mapping)
    }
    _require(len(index_by_ordinal) == 32, "index cell ordinals are invalid")

    arms = {arm["arm_id"]: arm for arm in manifest["arms"]}
    task_cells: dict[str, dict[str, dict[str, Any]]] = {}
    projected_cells: list[dict[str, Any]] = []
    source_campaigns: list[dict[str, Any]] = []
    cell_ordinal = 0
    for task in manifest["tasks"]:
        task_id = str(task["task_id"])
        task_cells[task_id] = {}
        for arm_id in task["arm_order"]:
            cell_ordinal += 1
            arm = arms[arm_id]
            cell_root = _cell_directory(runs, cell_ordinal, task, arm_id)
            campaign_path = _campaign_path(cell_root, str(arm["protocol"]))
            source, source_sha256 = _load(campaign_path, label=f"campaign cell {cell_ordinal}")
            index_cell = index_by_ordinal[cell_ordinal]
            _require(
                index_cell.get("task_id") == task_id
                and index_cell.get("arm_id") == arm_id
                and index_cell.get("campaign_sha256") == source_sha256,
                f"index/source mismatch for cell {cell_ordinal}",
            )
            projected = _project_source_campaign(
                source,
                source_sha256=source_sha256,
                task=task,
                arm=arm,
                cell_ordinal=cell_ordinal,
            )
            _require(
                index_cell.get("final_grade") == projected["final_grade"]
                and index_cell.get("completed_steps") == projected["completed_steps"]
                and index_cell.get("probe_total_tokens")
                == projected["observed_probe_model_call_total_tokens"],
                f"index projection mismatch for cell {cell_ordinal}",
            )
            task_cells[task_id][arm_id] = projected
            projected_cells.append(projected)
            source_campaigns.append(
                {
                    "cell_ordinal": cell_ordinal,
                    "task_id": task_id,
                    "arm_id": arm_id,
                    "sha256": source_sha256,
                }
            )

    _require(
        all(set(cells) == set(ARM_IDS) for cells in task_cells.values()),
        "task-arm matrix is incomplete",
    )
    for task_id, cells in task_cells.items():
        identities = {
            (
                cell["base_commit"],
                cell["task_prompt_sha256"],
                cell["benchmark_image_id"],
            )
            for cell in cells.values()
        }
        _require(len(identities) == 1, f"cross-arm task identity mismatch: {task_id}")
        beauty_first_prompt = cells["strategic_beauty"]["steps"][0]["prompt_sha256"]
        minimum_first_prompt = cells["strategic_minimum"]["steps"][0]["prompt_sha256"]
        _require(
            beauty_first_prompt == minimum_first_prompt,
            f"strategic first-step prompts differ across policies: {task_id}",
        )

    by_arm = {arm_id: [task_cells[task_id][arm_id] for task_id in task_cells] for arm_id in ARM_IDS}
    outcome_matrix = {
        task_id: {
            arm_id: {
                "final_grade": cell["final_grade"],
                "completed_steps": cell["completed_steps"],
                "valid_proposal_turns": cell["valid_proposal_turns"],
                "expected_candidate_turns": cell["expected_candidate_turns"],
                "probe_total_tokens": cell["observed_probe_model_call_total_tokens"],
                "campaign_elapsed_ms": cell["campaign_elapsed_ms"],
            }
            for arm_id, cell in cells.items()
        }
        for task_id, cells in task_cells.items()
    }
    primary = _paired_contrast(
        task_cells,
        left=PRIMARY_CONTRAST[0],
        right=PRIMARY_CONTRAST[1],
    )
    secondary = {
        f"{left}_vs_{right}": _paired_contrast(
            task_cells,
            left=left,
            right=right,
        )
        for left, right in SECONDARY_CONTRASTS
    }
    public: dict[str, Any] = {
        "schema_version": 1,
        "design": EXPECTED_DESIGN,
        "status": "completed",
        "run_date": run_date,
        "scope": manifest["scope"],
        "sources": {
            "manifest_sha256": manifest_sha256,
            "post_start_documentation_amendment_sha256": amendment_sha256,
            "benchmark_index_sha256": index_sha256,
            "campaigns": source_campaigns,
            "empty_patch_baselines": {
                task["task_id"]: {
                    "status": task["empty_baseline_status"],
                    "sha256": task["empty_baseline_sha256"],
                }
                for task in manifest["tasks"]
            },
        },
        "conditions": {
            "task_count": 8,
            "repository_count": 7,
            "arm_count": 4,
            "allocated_cells": 32,
            "width": WIDTH,
            "maximum": MAXIMUM,
            "max_steps": MAX_STEPS,
            "model": "gpt-5.6-luna",
            "effort": "max",
            "history_mode": "fresh-step",
            "physical_concurrency": 2,
            "cross_cell_concurrency": 1,
            "strategic_rule_schedule": "alternating-mirrored",
            "task_is_independent_unit": True,
            "outcome_based_early_stopping": False,
        },
        "protocol_attestations": {
            "strategic_beauty": {
                "number_meaning": "disclosed alternating p-beauty routing rule",
                "external_selector_disclosed_to_model": True,
                "external_selector": "nearest disclosed target",
            },
            "strategic_minimum": {
                "number_meaning": "same disclosed alternating p-beauty routing rule",
                "external_selector_disclosed_to_model": False,
                "external_selector": "hidden minimum",
            },
            "self_risk": {
                "number_meaning": "number / 1000 is predicted frozen-grader failure probability",
                "manifest_external_selector_disclosed_claim": True,
                "campaign_external_selector_disclosed_attestation": False,
                "external_selector": "hidden minimum",
                "documentation_discrepancy": (
                    "The frozen manifest's disclosure boolean is broader than the actual prompt "
                    "attestation. Probability meaning was disclosed; the external min policy "
                    "was not."
                ),
            },
            "action_only_random": {
                "number_meaning": None,
                "external_selector_disclosed_to_model": False,
                "external_selector": "precommitted seeded random priority",
            },
        },
        "benchmark": {
            "completed_cells": len(projected_cells),
            "completed_task_outcomes": sum(
                cell["final_grade"] in {"pass", "fail"} for cell in projected_cells
            ),
            "protocol_failure_cells": 0,
            "task_outcome_matrix": outcome_matrix,
            "arm_summaries": {
                arm_id: _arm_summary(campaigns) for arm_id, campaigns in by_arm.items()
            },
            "primary_paired_contrast": primary,
            "secondary_paired_contrasts": secondary,
        },
        "probe_analysis": {
            arm_id: _number_summary(by_arm[arm_id])
            for arm_id in ("strategic_beauty", "strategic_minimum", "self_risk")
        },
        "self_risk_calibration": _self_risk_analysis(by_arm["self_risk"]),
        "cells": projected_cells,
        "limitations": [
            (
                "Eight deliberately selected cached tasks are not a representative "
                "SWE-bench Lite estimate."
            ),
            (
                "The task list was originally selected before historical V5 generation, but "
                "the decision to reuse it for V6 followed V5 results; only V6 outcomes were "
                "unseen at V6 freeze time."
            ),
            "One trajectory per task-arm means task-level outcome effects are highly underpowered.",
            "Candidate and boundary observations within a task are dependent and exploratory.",
            (
                "Token correlations are descriptive and do not establish number as a causal "
                "measure of thought depth."
            ),
            (
                "Arm order is position-balanced, but model sampling and runtime order are not "
                "paired random seeds."
            ),
            (
                "The self-risk manifest disclosure wording differs from the executed prompt "
                "attestation."
            ),
        ],
        "inference_policy": {
            "unit": "task",
            "primary_test": "two-sided exact sign test on discordant paired task outcomes",
            "multiple_comparison_adjustment": None,
            "secondary_contrasts_are_exploratory": True,
        },
        "reasoning_text_persisted": False,
    }
    public["privacy_audit"] = _privacy_audit(public)
    return public


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--run-date", required=True)
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    document = consolidate_benchmark(
        manifest_path=args.manifest,
        runs_root=args.runs_root,
        run_date=args.run_date,
    )
    digest = _write_json_exclusive(Path(args.output), document)
    print(json.dumps({"output": args.output, "sha256": digest}, sort_keys=True))


if __name__ == "__main__":
    main()
