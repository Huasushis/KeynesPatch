"""Consolidate the frozen V5 multi-task and semantic-control extension."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from statistics import median
from typing import Any

from runner.v5_harder_analysis import _counterfactual, _usage
from runner.v5_protocol import STEP_WIRE_FORMAT, schema_sha256, step_input_schema

PRIMARY_CAMPAIGNS = {
    "pytest_minimum": (
        "harder-pytest-5495-sequence-v2-primary-minimum-n4",
        "pytest-dev__pytest-5495",
        "minimum",
        False,
    ),
    "pytest_beauty": (
        "harder-pytest-5495-sequence-v2-primary-beauty-n4",
        "pytest-dev__pytest-5495",
        "beauty",
        False,
    ),
    "django_minimum": (
        "extension-django-15996-sequence-v2-primary-minimum-n4",
        "django__django-15996",
        "minimum",
        True,
    ),
    "django_beauty": (
        "extension-django-15996-sequence-v2-primary-beauty-n4",
        "django__django-15996",
        "beauty",
        True,
    ),
    "matplotlib_minimum": (
        "extension-matplotlib-18869-sequence-v2-primary-minimum-n4",
        "matplotlib__matplotlib-18869",
        "minimum",
        True,
    ),
    "matplotlib_beauty": (
        "extension-matplotlib-18869-sequence-v2-primary-beauty-n4",
        "matplotlib__matplotlib-18869",
        "beauty",
        True,
    ),
    "seaborn_minimum": (
        "extension-seaborn-3010-sequence-v2-primary-minimum-n4",
        "mwaskom__seaborn-3010",
        "minimum",
        True,
    ),
    "seaborn_beauty": (
        "extension-seaborn-3010-sequence-v2-primary-beauty-n4",
        "mwaskom__seaborn-3010",
        "beauty",
        True,
    ),
}

SELF_RISK_CAMPAIGNS = {
    "pytest_self_risk": (
        "extension-pytest-5495-sequence-v2-self-risk-n4",
        "pytest-dev__pytest-5495",
    ),
    "django_self_risk": (
        "extension-django-15996-sequence-v2-self-risk-n4",
        "django__django-15996",
    ),
}

ACTION_ONLY_CAMPAIGNS = {
    "pytest_action_only": (
        "extension-pytest-5495-sequence-v2-action-only-random-n4",
        "pytest-dev__pytest-5495",
    ),
    "django_action_only": (
        "extension-django-15996-sequence-v2-action-only-random-n4",
        "django__django-15996",
    ),
}

N1_CAMPAIGNS = {
    "pytest_n1": (
        "harder-pytest-5495-sequence-v2-primary-minimum-n1",
        "pytest-dev__pytest-5495",
        False,
    ),
    "django_n1": (
        "harder-django-15996-sequence-v2-primary-minimum-n1",
        "django__django-15996",
        False,
    ),
    "seaborn_n1": (
        "extension-seaborn-3010-sequence-v2-primary-minimum-n1",
        "mwaskom__seaborn-3010",
        True,
    ),
}

BASELINES = {
    "pytest-dev__pytest-5495": "pytest-5495.empty-baseline.json",
    "django__django-15996": "django-15996.empty-baseline.json",
    "matplotlib__matplotlib-18869": "matplotlib-18869.empty-baseline.json",
    "mwaskom__seaborn-3010": "seaborn-3010.empty-baseline.json",
}

MANIFEST_SHA256 = {
    "v5_multitask_controls_extension.json": (
        "26d495fb6fea1fb7103117355a78446ebf85d0233d9d67834bb60dbe405b1a78"
    ),
    "v5_multitask_controls_extension_amendment_1.json": (
        "d83b2febaa7c378628118f3b13e8b08dc5b55fa5a3ff6b9c279819d98169ae9d"
    ),
}

MATPLOTLIB_N1_FAILURE = "extension-matplotlib-18869-sequence-v2-primary-minimum-n1"
MAXIMUM = 1000


class V5ExtensionAnalysisError(RuntimeError):
    """A frozen extension source was absent or inconsistent."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _load(path: Path, label: str) -> tuple[dict[str, Any], str]:
    try:
        source = path.resolve(strict=True)
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise V5ExtensionAnalysisError(f"cannot load {label}") from exc
    if not isinstance(document, dict):
        raise V5ExtensionAnalysisError(f"invalid {label}")
    return document, _sha256(source)


def _candidate_slots(
    raw_step: Mapping[str, Any],
    *,
    width: int,
    numbered: bool,
    selection_status: Mapping[str, str],
    selection_numbers: Mapping[str, int],
    selection_authoritative: bool,
) -> tuple[list[dict[str, Any]], list[int]]:
    proposals = raw_step.get("proposals")
    candidates = raw_step.get("candidates")
    if not isinstance(proposals, list) or len(proposals) != width:
        raise V5ExtensionAnalysisError("campaign proposal pool is invalid")
    if not isinstance(candidates, list) or len(candidates) != width:
        raise V5ExtensionAnalysisError("campaign candidate pool is invalid")
    trajectories: dict[str, object] = {}
    for candidate in candidates:
        if not isinstance(candidate, Mapping) or not isinstance(candidate.get("candidate_id"), str):
            raise V5ExtensionAnalysisError("campaign candidate is invalid")
        candidate_id = candidate["candidate_id"]
        if candidate_id in trajectories:
            raise V5ExtensionAnalysisError("duplicate campaign candidate")
        trajectories[candidate_id] = candidate.get("trajectory")

    slots: list[dict[str, Any]] = []
    numbers: list[int] = []
    seen: set[str] = set()
    for proposal in proposals:
        if not isinstance(proposal, Mapping) or not isinstance(proposal.get("candidate_id"), str):
            raise V5ExtensionAnalysisError("campaign proposal is invalid")
        candidate_id = proposal["candidate_id"]
        if candidate_id in seen or candidate_id not in trajectories:
            raise V5ExtensionAnalysisError("campaign proposal identity is invalid")
        seen.add(candidate_id)
        proposal_status = proposal.get("status")
        status = selection_status.get(candidate_id) if selection_authoritative else proposal_status
        if selection_authoritative and status not in {"complete", "failed"}:
            raise V5ExtensionAnalysisError("campaign selection eligibility is invalid")
        trajectory = trajectories[candidate_id]
        probe_usage = (
            _usage(trajectory.get("probe_model_call_usage"))
            if isinstance(trajectory, Mapping)
            else None
        )
        turn_usage = (
            _usage(trajectory.get("turn_token_usage")) if isinstance(trajectory, Mapping) else None
        )
        submitted_number = proposal.get("number") if proposal_status == "complete" else None
        if (
            numbered
            and proposal_status == "complete"
            and (
                isinstance(submitted_number, bool)
                or not isinstance(submitted_number, int)
                or not 0 <= submitted_number <= MAXIMUM
            )
        ):
            raise V5ExtensionAnalysisError("number submitted at the barrier is invalid")
        number = submitted_number if status == "complete" else None
        if status == "complete":
            if selection_authoritative and proposal_status != "complete":
                raise V5ExtensionAnalysisError("eligible proposal was not complete at the barrier")
            if numbered:
                if (
                    isinstance(number, bool)
                    or not isinstance(number, int)
                    or not 0 <= number <= MAXIMUM
                    or (selection_authoritative and selection_numbers.get(candidate_id) != number)
                ):
                    raise V5ExtensionAnalysisError("numbered proposal is invalid")
                numbers.append(number)
            elif number is not None:
                raise V5ExtensionAnalysisError("action-only proposal contains a number")
        elif selection_authoritative and candidate_id in selection_numbers:
            raise V5ExtensionAnalysisError("failed selection candidate contains a selected number")
        trajectory_ok = trajectory.get("ok") if isinstance(trajectory, Mapping) else None
        trajectory_failure_code = (
            trajectory.get("failure_code") if isinstance(trajectory, Mapping) else None
        )
        slot = {
            "candidate_id": candidate_id,
            "status": status,
            "action_kind": proposal.get("action_kind") if status == "complete" else None,
            "number": number if numbered and status == "complete" else None,
            "failure_code": (
                (
                    proposal.get("failure_code") or trajectory_failure_code
                    if selection_authoritative
                    else proposal.get("failure_code")
                )
                if status != "complete"
                else None
            ),
            "proposal_elapsed_ms": proposal.get("proposal_elapsed_ms"),
            "probe_model_call_usage": probe_usage,
            "complete_turn_usage": turn_usage,
            "token_usage_observed": probe_usage is not None and turn_usage is not None,
        }
        if selection_authoritative:
            slot.update(
                {
                    "submitted_number_at_barrier": submitted_number if numbered else None,
                    "proposal_status_at_barrier": proposal_status,
                    "post_barrier_trajectory_ok": trajectory_ok,
                    "post_barrier_trajectory_failure_code": trajectory_failure_code,
                }
            )
        slots.append(slot)
    if len(seen) != width:
        raise V5ExtensionAnalysisError("campaign proposal pool is incomplete")
    return slots, numbers


def _project_steps(
    raw_steps: Sequence[object],
    *,
    width: int,
    protocol: str,
    policy: str,
    selection_authoritative: bool = False,
) -> list[dict[str, Any]]:
    numbered = protocol != "action-only"
    projected: list[dict[str, Any]] = []
    previous_pool_mean: float | None = None
    previous_running_mean: float | None = None
    for expected_step, raw in enumerate(raw_steps, start=1):
        if not isinstance(raw, Mapping) or raw.get("step") != expected_step:
            raise V5ExtensionAnalysisError("campaign step sequence is invalid")
        selection = raw.get("selection")
        running = raw.get("running")
        winner_action = raw.get("winner_action")
        winner_grade = raw.get("winner_grade")
        if not all(
            isinstance(item, Mapping) for item in (selection, running, winner_action, winner_grade)
        ):
            raise V5ExtensionAnalysisError("campaign step record is invalid")
        assert isinstance(selection, Mapping)
        assert isinstance(running, Mapping)
        assert isinstance(winner_action, Mapping)
        assert isinstance(winner_grade, Mapping)
        selection_status: dict[str, str] = {}
        selection_numbers: dict[str, int] = {}
        if selection_authoritative and numbered:
            results = selection.get("candidate_results")
            if not isinstance(results, list) or len(results) != width:
                raise V5ExtensionAnalysisError("campaign numbered selection pool is invalid")
            for result in results:
                if (
                    not isinstance(result, Mapping)
                    or not isinstance(result.get("candidate_id"), str)
                    or result["candidate_id"] in selection_status
                    or result.get("status") not in {"complete", "failed"}
                ):
                    raise V5ExtensionAnalysisError("campaign numbered selection result is invalid")
                candidate_id = result["candidate_id"]
                selection_status[candidate_id] = result["status"]
                if result["status"] == "complete":
                    number = result.get("number")
                    if isinstance(number, bool) or not isinstance(number, int):
                        raise V5ExtensionAnalysisError(
                            "campaign numbered selection result has no number"
                        )
                    selection_numbers[candidate_id] = number
        elif selection_authoritative:
            eligible = selection.get("eligible_candidate_ids")
            failed = selection.get("failed_candidate_ids")
            if (
                not isinstance(eligible, list)
                or not isinstance(failed, list)
                or len(eligible) + len(failed) != width
                or any(not isinstance(candidate_id, str) for candidate_id in [*eligible, *failed])
                or len(set([*eligible, *failed])) != width
            ):
                raise V5ExtensionAnalysisError("campaign action-only selection pool is invalid")
            selection_status.update({candidate_id: "complete" for candidate_id in eligible})
            selection_status.update({candidate_id: "failed" for candidate_id in failed})
        slots, values = _candidate_slots(
            raw,
            width=width,
            numbered=numbered,
            selection_status=selection_status,
            selection_numbers=selection_numbers,
            selection_authoritative=selection_authoritative,
        )
        complete_count = sum(slot["status"] == "complete" for slot in slots)
        if (
            selection.get("policy") != policy
            or selection.get("complete_count") != complete_count
            or selection.get("failed_count") != width - complete_count
        ):
            raise V5ExtensionAnalysisError("campaign selection counts are inconsistent")
        winner = selection.get("winner")
        if not isinstance(winner, Mapping) or not isinstance(winner.get("candidate_id"), str):
            raise V5ExtensionAnalysisError("campaign winner is invalid")
        winner_id = winner["candidate_id"]
        winner_slot = next((slot for slot in slots if slot["candidate_id"] == winner_id), None)
        if winner_slot is None or winner_slot["status"] != "complete":
            raise V5ExtensionAnalysisError("campaign winner is not eligible")
        if (
            winner_action.get("candidate_id") != winner_id
            or raw.get("winner_candidate_id") != winner_id
            or winner_grade.get("status") not in {"pass", "fail"}
        ):
            raise V5ExtensionAnalysisError("campaign winner records disagree")

        record: dict[str, Any] = {
            "step": expected_step,
            "candidate_slots": slots,
            "complete_count": complete_count,
            "failed_count": width - complete_count,
            "actual_policy": policy,
            "selected_candidate_id": winner_id,
            "selected_number": winner_slot["number"] if numbered else None,
            "winner_action_kind": winner_action.get("action_kind"),
            "winner_patch_sha256": raw.get("winner_patch", {}).get("sha256"),
            "winner_grade_status": winner_grade.get("status"),
            "winner_grade_evaluation_mode": winner_grade.get("evaluation_mode"),
            "stable_candidate_priority": selection.get("stable_candidate_priority"),
            "tie_break_round_seed_sha256": selection.get("tie_break_round_seed_sha256"),
            "trial_id": selection.get("trial_id"),
            "step_elapsed_ms": raw.get("step_elapsed_ms"),
            "running_probe_total_token_mean": running.get("probe_total_token_mean"),
        }
        if numbered:
            if not values:
                raise V5ExtensionAnalysisError("numbered step has no valid number")
            number_sum = sum(values)
            number_mean = number_sum / len(values)
            if (
                selection.get("sum") != number_sum
                or selection.get("mean") != number_mean
                or winner.get("number") != winner_slot["number"]
            ):
                raise V5ExtensionAnalysisError("campaign number telemetry is inconsistent")
            counterfactual = _counterfactual(values)
            running_mean = running.get("number_mean")
            if not isinstance(running_mean, (int, float)):
                raise V5ExtensionAnalysisError("campaign running mean is invalid")
            record.update(
                {
                    "number_values": values,
                    "number_sum": number_sum,
                    "number_mean": number_mean,
                    "number_mean_change_from_previous_step": (
                        None if previous_pool_mean is None else number_mean - previous_pool_mean
                    ),
                    "population_variance": selection.get("population_variance"),
                    "unique_count": selection.get("unique_count"),
                    "exact_target_numerator": selection.get("exact_target_numerator"),
                    "exact_target_denominator": selection.get("exact_target_denominator"),
                    "counterfactual_selector_values": counterfactual,
                    "running_number_mean": running_mean,
                    "running_number_mean_change": (
                        None
                        if previous_running_mean is None
                        else float(running_mean) - previous_running_mean
                    ),
                }
            )
            previous_pool_mean = float(number_mean)
            previous_running_mean = float(running_mean)
        else:
            if (
                running.get("number_count") != 0
                or running.get("number_sum") != 0
                or running.get("number_mean") is not None
                or winner.get("number") is not None
            ):
                raise V5ExtensionAnalysisError("action-only number telemetry is invalid")
        projected.append(record)
    return projected


def _project_campaign(
    document: dict[str, Any],
    *,
    source_sha256: str,
    expected_task: str,
    protocol: str,
    policy: str,
    width: int,
    tie_blocks_isolated: bool,
    selection_authoritative: bool = False,
) -> dict[str, Any]:
    benchmark_record = document.get("benchmark")
    final_grade_record = document.get("final_grade")
    if not isinstance(benchmark_record, Mapping) or not isinstance(final_grade_record, Mapping):
        raise V5ExtensionAnalysisError("campaign benchmark record is invalid")
    grader_record = final_grade_record.get("grader")
    if not isinstance(grader_record, Mapping):
        raise V5ExtensionAnalysisError("campaign grader record is invalid")
    if (
        document.get("design") != "v5-dynamic-tool-action-boundary"
        or document.get("step_wire_format") != STEP_WIRE_FORMAT
        or document.get("dynamic_tool_schema_sha256")
        != schema_sha256(step_input_schema(protocol, maximum=MAXIMUM))
        or document.get("task_id") != expected_task
        or document.get("protocol") != protocol
        or document.get("policy") != policy
        or document.get("width") != width
        or document.get("maximum") != MAXIMUM
        or document.get("max_steps") != 10
        or document.get("history_mode") != "fresh-step"
        or document.get("candidate_pool_sharing") is not False
        or document.get("fresh_step_memory_contains_number") is not False
        or document.get("thread_cleanup", {}).get("verified") is not True
        or document.get("worktrees_removed") is not True
        or benchmark_record.get("name") != "SWE-bench Lite"
        or benchmark_record.get("dataset") != "SWE-bench/SWE-bench_Lite"
        or benchmark_record.get("split") != "test"
        or benchmark_record.get("commands_use_official_image") is not True
        or benchmark_record.get("command_network_enabled") is not False
        or grader_record.get("name") != "swebench.harness.run_evaluation"
        or grader_record.get("swebench_version") != "5.0.2"
        or grader_record.get("dataset") != "SWE-bench/SWE-bench_Lite"
        or grader_record.get("split") != "test"
        or grader_record.get("image_id") != benchmark_record.get("image_id")
    ):
        raise V5ExtensionAnalysisError("completed campaign invariant mismatch")
    if tie_blocks_isolated and document.get("tie_priority_blocked_across_arms") is not True:
        raise V5ExtensionAnalysisError("campaign tie block is not arm-independent")
    steps = document.get("steps")
    if not isinstance(steps, list) or not steps or document.get("completed_steps") != len(steps):
        raise V5ExtensionAnalysisError("completed campaign steps are invalid")
    projected_steps = _project_steps(
        steps,
        width=width,
        protocol=protocol,
        policy=policy,
        selection_authoritative=selection_authoritative,
    )
    if tie_blocks_isolated:
        for step in projected_steps:
            expected_trial = f"{expected_task}-n{width}-step-{step['step']:02d}"
            if step["trial_id"] != expected_trial:
                raise V5ExtensionAnalysisError("campaign tie block includes arm identity")
    final_grade = final_grade_record.get("status")
    expected_status = "pass" if final_grade == "pass" else "completed_fail"
    if final_grade not in {"pass", "fail"} or document.get("status") != expected_status:
        raise V5ExtensionAnalysisError("campaign final status is inconsistent")

    slots = [slot for step in projected_steps for slot in step["candidate_slots"]]
    valid = sum(slot["status"] == "complete" for slot in slots)
    barrier_complete = (
        sum(slot["proposal_status_at_barrier"] == "complete" for slot in slots)
        if selection_authoritative
        else valid
    )
    probe_usage = [
        slot["probe_model_call_usage"]["totalTokens"]
        for slot in slots
        if slot["probe_model_call_usage"] is not None
    ]
    turn_usage = [
        slot["complete_turn_usage"]["totalTokens"]
        for slot in slots
        if slot["complete_turn_usage"] is not None
    ]
    expected_turns = len(projected_steps) * width
    projection: dict[str, Any] = {
        "source_v5_campaign_sha256": source_sha256,
        "task_id": expected_task,
        "base_commit": document.get("base_commit"),
        "task_prompt_sha256": document.get("task_prompt_sha256"),
        "benchmark_image_id": benchmark_record.get("image_id"),
        "fail_to_pass_count": benchmark_record.get("fail_to_pass_count"),
        "pass_to_pass_count": benchmark_record.get("pass_to_pass_count"),
        "official_harness": grader_record.get("name"),
        "swebench_version": grader_record.get("swebench_version"),
        "protocol": protocol,
        "policy": policy,
        "width": width,
        "maximum": MAXIMUM,
        "status": document.get("status"),
        "final_grade": final_grade,
        "completed_steps": len(projected_steps),
        "expected_candidate_turns": expected_turns,
        "valid_proposal_turns": valid,
        "invalid_or_missing_proposal_turns": expected_turns - valid,
        "proposal_completion_rate": valid / expected_turns,
        "observed_probe_model_call_total_tokens": sum(probe_usage),
        "probe_usage_observed_turns": len(probe_usage),
        "observed_complete_turn_total_tokens": sum(turn_usage),
        "complete_turn_usage_observed_turns": len(turn_usage),
        "candidate_turns_with_missing_token_usage": expected_turns - len(turn_usage),
        "token_totals_are_lower_bounds": len(turn_usage) != expected_turns,
        "campaign_elapsed_ms": document.get("campaign_elapsed_ms"),
        "tie_blocks_isolated_across_arms": tie_blocks_isolated,
        "steps": projected_steps,
        "thread_cleanup_verified": True,
        "worktrees_removed": True,
    }
    if selection_authoritative:
        projection.update(
            {
                "barrier_complete_proposal_turns": barrier_complete,
                "selection_eligible_proposal_turns": valid,
                "barrier_complete_but_selector_ineligible_turns": (barrier_complete - valid),
            }
        )
    if protocol != "action-only":
        campaign_numbers = (
            [
                slot["submitted_number_at_barrier"]
                for slot in slots
                if slot["submitted_number_at_barrier"] is not None
            ]
            if selection_authoritative
            else [slot["number"] for slot in slots if slot["number"] is not None]
        )
        selection_eligible_numbers = [
            slot["number"] for slot in slots if slot["number"] is not None
        ]
        selected_numbers = [step["selected_number"] for step in projected_steps]
        root_running = document.get("running")
        if (
            not isinstance(root_running, Mapping)
            or root_running.get("number_count") != len(campaign_numbers)
            or root_running.get("number_sum") != sum(campaign_numbers)
            or root_running.get("number_mean") != sum(campaign_numbers) / len(campaign_numbers)
            or root_running.get("selected_number_count") != len(selected_numbers)
            or root_running.get("selected_number_sum") != sum(selected_numbers)
        ):
            raise V5ExtensionAnalysisError("campaign running number telemetry is inconsistent")
        projection["distinct_numbers"] = sorted(set(campaign_numbers))
        projection["number_mean"] = sum(campaign_numbers) / len(campaign_numbers)
        if selection_authoritative:
            projection["submitted_number_count"] = len(campaign_numbers)
            projection["selection_eligible_number_count"] = len(selection_eligible_numbers)
            projection["selection_eligible_distinct_numbers"] = sorted(
                set(selection_eligible_numbers)
            )
            projection["selection_eligible_number_mean"] = sum(selection_eligible_numbers) / len(
                selection_eligible_numbers
            )
        projection["selected_numbers"] = selected_numbers
        projection["selected_number_mean"] = sum(selected_numbers) / len(selected_numbers)
    else:
        root_running = document.get("running")
        if (
            not isinstance(root_running, Mapping)
            or root_running.get("number_count") != 0
            or root_running.get("number_sum") != 0
            or root_running.get("number_mean") is not None
            or root_running.get("selected_number_count") != 0
        ):
            raise V5ExtensionAnalysisError("action-only running telemetry is inconsistent")
    return projection


def _calibration_observations(campaign: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Attach only outcomes justified by executed or side-effect-free actions."""

    if campaign.get("protocol") != "self-risk":
        raise ValueError("calibration requires a self-risk campaign")
    pre_state_status = "fail"
    observations: list[dict[str, Any]] = []
    for step in campaign["steps"]:
        winner_id = step["selected_candidate_id"]
        winner_grade = step["winner_grade_status"]
        winner_action = step["winner_action_kind"]
        if winner_action in {"command", "finish"} and winner_grade != pre_state_status:
            raise V5ExtensionAnalysisError(
                "side-effect-free winner changed the frozen grader outcome"
            )
        for slot in step["candidate_slots"]:
            if slot["status"] != "complete":
                continue
            action_kind = slot["action_kind"]
            actual_status: str | None = None
            outcome_basis: str | None = None
            if action_kind in {"command", "finish"}:
                actual_status = pre_state_status
                outcome_basis = "side-effect-free-action"
            elif slot["candidate_id"] == winner_id:
                actual_status = winner_grade
                outcome_basis = "executed-winner-grade"
            if actual_status is None:
                continue
            number = slot["number"]
            if not isinstance(number, int):
                raise V5ExtensionAnalysisError("calibration number is missing")
            prediction = number / MAXIMUM
            actual_failure = 1 if actual_status == "fail" else 0
            observations.append(
                {
                    "step": step["step"],
                    "candidate_id": slot["candidate_id"],
                    "action_kind": action_kind,
                    "number": number,
                    "predicted_failure_probability": prediction,
                    "actual_failure": actual_failure,
                    "outcome_basis": outcome_basis,
                    "squared_error": (prediction - actual_failure) ** 2,
                }
            )
        pre_state_status = winner_grade
    return observations


def _calibration_summary(observations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if not observations:
        return {
            "known_outcome_count": 0,
            "mean_prediction": None,
            "empirical_failure_rate": None,
            "brier_score": None,
            "decile_table": [],
        }
    predictions = [float(item["predicted_failure_probability"]) for item in observations]
    outcomes = [int(item["actual_failure"]) for item in observations]
    squared = [float(item["squared_error"]) for item in observations]
    bins: list[dict[str, Any]] = []
    for lower_number in range(0, MAXIMUM, 100):
        upper_number = lower_number + 100
        members = [
            item
            for item in observations
            if lower_number <= int(item["number"]) < upper_number
            or (upper_number == MAXIMUM and int(item["number"]) == MAXIMUM)
        ]
        if not members:
            continue
        bins.append(
            {
                "number_lower_inclusive": lower_number,
                "number_upper_exclusive_except_1000": upper_number,
                "count": len(members),
                "mean_prediction": sum(
                    float(item["predicted_failure_probability"]) for item in members
                )
                / len(members),
                "empirical_failure_rate": sum(int(item["actual_failure"]) for item in members)
                / len(members),
                "brier_score": sum(float(item["squared_error"]) for item in members) / len(members),
            }
        )
    return {
        "known_outcome_count": len(observations),
        "mean_prediction": sum(predictions) / len(predictions),
        "empirical_failure_rate": sum(outcomes) / len(outcomes),
        "brier_score": sum(squared) / len(squared),
        "decile_table": bins,
    }


def _campaign_identity(campaign: Mapping[str, Any]) -> tuple[object, object, object]:
    return (
        campaign.get("base_commit"),
        campaign.get("task_prompt_sha256"),
        campaign.get("benchmark_image_id"),
    )


def _pearson(pairs: Sequence[tuple[float, float]]) -> float | None:
    if len(pairs) < 2:
        return None
    xs = [pair[0] for pair in pairs]
    ys = [pair[1] for pair in pairs]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    covariance = sum((x - mean_x) * (y - mean_y) for x, y in pairs)
    x_deviation = sum((x - mean_x) ** 2 for x in xs)
    y_deviation = sum((y - mean_y) ** 2 for y in ys)
    if x_deviation == 0 or y_deviation == 0:
        return None
    return covariance / (x_deviation * y_deviation) ** 0.5


def _number_token_diagnostic(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    by_number: dict[int, dict[str, list[int]]] = {}
    candidate_counts: dict[int, int] = {}
    number_probe_pairs: list[tuple[float, float]] = []
    number_reasoning_pairs: list[tuple[float, float]] = []
    mixed_pool_total_differences: list[float] = []
    mixed_pool_reasoning_differences: list[float] = []
    for campaign in campaigns:
        for step in campaign["steps"]:
            step_totals: dict[int, list[int]] = {}
            step_reasoning: dict[int, list[int]] = {}
            for slot in step["candidate_slots"]:
                number = slot.get("number")
                if isinstance(number, bool) or not isinstance(number, int):
                    continue
                candidate_counts[number] = candidate_counts.get(number, 0) + 1
                record = by_number.setdefault(
                    number,
                    {"probe_total_tokens": [], "probe_reasoning_tokens": []},
                )
                usage = slot.get("probe_model_call_usage")
                if not isinstance(usage, Mapping):
                    continue
                total = usage.get("totalTokens")
                reasoning = usage.get("reasoningOutputTokens")
                if isinstance(total, int) and not isinstance(total, bool):
                    record["probe_total_tokens"].append(total)
                    number_probe_pairs.append((float(number), float(total)))
                    step_totals.setdefault(number, []).append(total)
                if isinstance(reasoning, int) and not isinstance(reasoning, bool):
                    record["probe_reasoning_tokens"].append(reasoning)
                    number_reasoning_pairs.append((float(number), float(reasoning)))
                    step_reasoning.setdefault(number, []).append(reasoning)
            if 1 in step_totals and 2 in step_totals:
                mixed_pool_total_differences.append(
                    sum(step_totals[2]) / len(step_totals[2])
                    - sum(step_totals[1]) / len(step_totals[1])
                )
            if 1 in step_reasoning and 2 in step_reasoning:
                mixed_pool_reasoning_differences.append(
                    sum(step_reasoning[2]) / len(step_reasoning[2])
                    - sum(step_reasoning[1]) / len(step_reasoning[1])
                )
    groups: dict[str, dict[str, Any]] = {}
    for number, record in sorted(by_number.items()):
        totals = record["probe_total_tokens"]
        reasoning = record["probe_reasoning_tokens"]
        groups[str(number)] = {
            "valid_proposal_turns": candidate_counts[number],
            "turns_with_probe_usage": len(totals),
            "mean_probe_total_tokens": sum(totals) / len(totals) if totals else None,
            "mean_probe_reasoning_tokens": (sum(reasoning) / len(reasoning) if reasoning else None),
        }
    return {
        "usage_observed_candidate_turns": len(number_probe_pairs),
        "by_number": groups,
        "pearson_number_vs_probe_total_tokens": _pearson(number_probe_pairs),
        "pearson_number_vs_probe_reasoning_tokens": _pearson(number_reasoning_pairs),
        "mixed_1_2_pool_count_with_probe_usage": len(mixed_pool_total_differences),
        "mixed_pool_mean_token_difference_2_minus_1": (
            sum(mixed_pool_total_differences) / len(mixed_pool_total_differences)
            if mixed_pool_total_differences
            else None
        ),
        "mixed_pool_median_token_difference_2_minus_1": (
            median(mixed_pool_total_differences) if mixed_pool_total_differences else None
        ),
        "mixed_pool_positive_token_difference_count": sum(
            difference > 0 for difference in mixed_pool_total_differences
        ),
        "mixed_pool_mean_reasoning_difference_2_minus_1": (
            sum(mixed_pool_reasoning_differences) / len(mixed_pool_reasoning_differences)
            if mixed_pool_reasoning_differences
            else None
        ),
        "independent_effect_estimate": False,
        "diagnostic_only": True,
    }


def _cost_summary(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    return {
        "campaign_count": len(campaigns),
        "completed_steps": sum(int(campaign["completed_steps"]) for campaign in campaigns),
        "expected_candidate_turns": sum(
            int(campaign["expected_candidate_turns"]) for campaign in campaigns
        ),
        "valid_proposal_turns": sum(
            int(campaign["valid_proposal_turns"]) for campaign in campaigns
        ),
        "observed_probe_model_call_total_tokens": sum(
            int(campaign["observed_probe_model_call_total_tokens"]) for campaign in campaigns
        ),
        "observed_complete_turn_total_tokens": sum(
            int(campaign["observed_complete_turn_total_tokens"]) for campaign in campaigns
        ),
        "token_totals_are_lower_bounds": any(
            bool(campaign["token_totals_are_lower_bounds"]) for campaign in campaigns
        ),
    }


def consolidate_extension(
    *,
    runs_root: str | Path,
    bases_root: str | Path,
    experiments_root: str | Path,
    prior_artifact_path: str | Path,
) -> dict[str, Any]:
    runs = Path(runs_root).expanduser().resolve(strict=True)
    bases = Path(bases_root).expanduser().resolve(strict=True)
    experiments = Path(experiments_root).expanduser().resolve(strict=True)
    prior, prior_sha = _load(Path(prior_artifact_path), "prior harder screen")
    if prior.get("design") != "v5-harder-multitask-and-pytest-n4-exploratory":
        raise V5ExtensionAnalysisError("prior harder screen identity is invalid")

    manifests: list[dict[str, Any]] = []
    manifest_documents: dict[str, dict[str, Any]] = {}
    for filename, expected_sha in MANIFEST_SHA256.items():
        manifest, source_sha = _load(experiments / filename, f"manifest {filename}")
        if source_sha != expected_sha or not str(manifest.get("status", "")).startswith(
            "frozen-before-"
        ):
            raise V5ExtensionAnalysisError(f"manifest changed after freezing: {filename}")
        manifests.append({"name": filename, "sha256": source_sha, "status": manifest["status"]})
        manifest_documents[filename] = manifest

    amendment = manifest_documents["v5_multitask_controls_extension_amendment_1.json"]
    eligibility = amendment.get("eligibility_results")
    if not isinstance(eligibility, list):
        raise V5ExtensionAnalysisError("extension eligibility record is invalid")
    registered_new_baselines = {
        item.get("task_id"): item.get("empty_patch_baseline_sha256")
        for item in eligibility
        if isinstance(item, Mapping) and item.get("selected_for_model_cells") is True
    }

    baselines: dict[str, dict[str, Any]] = {}
    for task_id, filename in BASELINES.items():
        baseline, source_sha = _load(bases / filename, f"baseline {task_id}")
        if (
            baseline.get("task_id") != task_id
            or baseline.get("status") != "fail"
            or baseline.get("gate_pass") is not True
        ):
            raise V5ExtensionAnalysisError(f"negative baseline mismatch: {task_id}")
        registered_sha = registered_new_baselines.get(task_id)
        if registered_sha is not None and registered_sha != source_sha:
            raise V5ExtensionAnalysisError(f"registered baseline changed: {task_id}")
        baselines[task_id] = {
            "source_baseline_sha256": source_sha,
            "status": "fail",
            "duration_seconds": baseline.get("duration_seconds"),
            "grader_protocol_sha256": baseline.get("grader", {}).get("protocol_sha256"),
        }

    primary: dict[str, dict[str, Any]] = {}
    for label, (directory, task_id, policy, tie_isolated) in PRIMARY_CAMPAIGNS.items():
        document, source_sha = _load(runs / directory / "v5-campaign.json", label)
        primary[label] = _project_campaign(
            document,
            source_sha256=source_sha,
            expected_task=task_id,
            protocol="primary",
            policy=policy,
            width=4,
            tie_blocks_isolated=tie_isolated,
        )

    self_risk: dict[str, dict[str, Any]] = {}
    self_risk_observations: dict[str, list[dict[str, Any]]] = {}
    for label, (directory, task_id) in SELF_RISK_CAMPAIGNS.items():
        document, source_sha = _load(runs / directory / "v5-campaign.json", label)
        projected = _project_campaign(
            document,
            source_sha256=source_sha,
            expected_task=task_id,
            protocol="self-risk",
            policy="self-risk",
            width=4,
            tie_blocks_isolated=True,
        )
        observations = _calibration_observations(projected)
        projected["calibration"] = {
            **_calibration_summary(observations),
            "eligible_complete_proposals": projected["valid_proposal_turns"],
            "unknown_post_action_outcomes": (projected["valid_proposal_turns"] - len(observations)),
            "observations": observations,
        }
        self_risk[label] = projected
        self_risk_observations[label] = observations

    action_only: dict[str, dict[str, Any]] = {}
    for label, (directory, task_id) in ACTION_ONLY_CAMPAIGNS.items():
        document, source_sha = _load(runs / directory / "v5-campaign.json", label)
        action_only[label] = _project_campaign(
            document,
            source_sha256=source_sha,
            expected_task=task_id,
            protocol="action-only",
            policy="random",
            width=4,
            tie_blocks_isolated=True,
        )

    n1: dict[str, dict[str, Any]] = {}
    for label, (directory, task_id, tie_isolated) in N1_CAMPAIGNS.items():
        document, source_sha = _load(runs / directory / "v5-campaign.json", label)
        n1[label] = _project_campaign(
            document,
            source_sha256=source_sha,
            expected_task=task_id,
            protocol="primary",
            policy="minimum",
            width=1,
            tie_blocks_isolated=tie_isolated,
        )

    failure, failure_sha = _load(
        runs / MATPLOTLIB_N1_FAILURE / "v5-failure.json",
        "matplotlib n1 protocol failure",
    )
    cleanup, cleanup_sha = _load(
        runs / MATPLOTLIB_N1_FAILURE / "v5-failure-cleanup.json",
        "matplotlib n1 failure cleanup",
    )
    if (
        failure.get("task_id") != "matplotlib__matplotlib-18869"
        or failure.get("status") != "failed_before_selection"
        or failure.get("failure_code") != "no_pre_release_eligible_candidate"
        or failure.get("step") != 4
        or failure.get("completed_steps") != 3
        or cleanup.get("failure_artifact_sha256") != failure_sha
        or cleanup.get("thread_cleanup", {}).get("verified") is not True
        or cleanup.get("worktrees_removed") is not True
    ):
        raise V5ExtensionAnalysisError("matplotlib n1 failure record is inconsistent")
    failed_trajectory = failure.get("failed_candidate_trajectories", {}).get("s04-c01")
    failure_completed_steps = failure.get("completed_step_records")
    if not isinstance(failure_completed_steps, list):
        raise V5ExtensionAnalysisError("matplotlib n1 prior steps are missing")
    projected_failure_steps = _project_steps(
        failure_completed_steps,
        width=1,
        protocol="primary",
        policy="minimum",
    )
    prior_failure_slots = [
        slot for step in projected_failure_steps for slot in step["candidate_slots"]
    ]
    failed_probe_usage = (
        _usage(failed_trajectory.get("probe_model_call_usage"))
        if isinstance(failed_trajectory, Mapping)
        else None
    )
    failed_usage = (
        _usage(failed_trajectory.get("turn_token_usage"))
        if isinstance(failed_trajectory, Mapping)
        else None
    )
    matplotlib_n1_failure = {
        "source_failure_sha256": failure_sha,
        "source_cleanup_sha256": cleanup_sha,
        "task_id": failure.get("task_id"),
        "status": failure.get("status"),
        "failure_code": failure.get("failure_code"),
        "failed_step": failure.get("step"),
        "completed_steps": failure.get("completed_steps"),
        "completed_step_numbers": [
            step.get("selection", {}).get("winner", {}).get("number")
            for step in failure_completed_steps
        ],
        "completed_step_records": projected_failure_steps,
        "prior_step_probe_total_tokens": failure.get("running", {}).get("probe_total_token_sum"),
        "observed_probe_model_call_total_tokens": sum(
            slot["probe_model_call_usage"]["totalTokens"]
            for slot in prior_failure_slots
            if slot["probe_model_call_usage"] is not None
        )
        + (failed_probe_usage["totalTokens"] if failed_probe_usage is not None else 0),
        "observed_complete_turn_total_tokens": sum(
            slot["complete_turn_usage"]["totalTokens"]
            for slot in prior_failure_slots
            if slot["complete_turn_usage"] is not None
        )
        + (failed_usage["totalTokens"] if failed_usage is not None else 0),
        "failed_step_probe_usage": failed_probe_usage,
        "failed_step_turn_usage": failed_usage,
        "failed_turn_interrupted": (
            isinstance(failed_trajectory, Mapping)
            and failed_trajectory.get("turn_status") == "interrupted"
            and failed_trajectory.get("interrupt_requested") is True
        ),
        "cleanup_verified": True,
        "counted_as_task_outcome": False,
    }

    by_task: dict[str, dict[str, Mapping[str, Any]]] = {}
    for campaign in primary.values():
        by_task.setdefault(str(campaign["task_id"]), {})[str(campaign["policy"])] = campaign
    if set(by_task) != set(BASELINES) or any(
        set(pair) != {"minimum", "beauty"} for pair in by_task.values()
    ):
        raise V5ExtensionAnalysisError("primary task pairing is incomplete")
    for task_id, pair in by_task.items():
        if len({_campaign_identity(campaign) for campaign in pair.values()}) != 1:
            raise V5ExtensionAnalysisError(f"task identity mismatch across arms: {task_id}")
        related = [
            campaign
            for campaign in [*self_risk.values(), *action_only.values(), *n1.values()]
            if campaign["task_id"] == task_id
        ]
        if any(
            _campaign_identity(campaign) != _campaign_identity(pair["minimum"])
            for campaign in related
        ):
            raise V5ExtensionAnalysisError(f"task identity mismatch across controls: {task_id}")

    task_outcomes: dict[str, dict[str, Any]] = {}
    for task_id, pair in sorted(by_task.items()):
        minimum_grade = pair["minimum"]["final_grade"]
        beauty_grade = pair["beauty"]["final_grade"]
        task_outcomes[task_id] = {
            "minimum": minimum_grade,
            "beauty": beauty_grade,
            "same_outcome": minimum_grade == beauty_grade,
            "tie_blocks_isolated_across_arms": all(
                bool(campaign["tie_blocks_isolated_across_arms"]) for campaign in pair.values()
            ),
        }
    primary_steps = [step for campaign in primary.values() for step in campaign["steps"]]
    value_disagreement_count = sum(
        bool(step["counterfactual_selector_values"]["value_level_disagreement"])
        for step in primary_steps
    )
    all_control_observations = [
        observation
        for observations in self_risk_observations.values()
        for observation in observations
    ]
    all_campaigns = [*primary.values(), *self_risk.values(), *action_only.values(), *n1.values()]
    observed_campaign_elapsed = [
        campaign["campaign_elapsed_ms"]
        for campaign in all_campaigns
        if isinstance(campaign.get("campaign_elapsed_ms"), int)
        and not isinstance(campaign.get("campaign_elapsed_ms"), bool)
    ]

    minimum_passes = sum(pair["minimum"]["final_grade"] == "pass" for pair in by_task.values())
    beauty_passes = sum(pair["beauty"]["final_grade"] == "pass" for pair in by_task.values())
    return {
        "schema_version": 1,
        "recorded_date": "2026-08-24",
        "design": "v5-multitask-primary-and-semantic-controls-extension",
        "benchmark": {
            "dataset": "SWE-bench/SWE-bench_Lite",
            "split": "test",
            "official_harness": "swebench==5.0.2",
            "independent_unit": "SWE-bench task",
            "task_count_with_primary_pairs": len(by_task),
            "repositories": [
                "pytest-dev/pytest",
                "django/django",
                "matplotlib/matplotlib",
                "mwaskom/seaborn",
            ],
        },
        "current_step_wire_format": STEP_WIRE_FORMAT,
        "current_dynamic_tool_schema_sha256": {
            protocol: schema_sha256(step_input_schema(protocol, maximum=MAXIMUM))
            for protocol in ("primary", "self-risk", "action-only")
        },
        "sources": {
            "prior_harder_screen_sha256": prior_sha,
            "manifests": manifests,
            "negative_baselines": baselines,
        },
        "primary_campaigns": primary,
        "self_risk_campaigns": self_risk,
        "action_only_campaigns": action_only,
        "n1_trajectory_screens": n1,
        "non_outcome_protocol_failure": matplotlib_n1_failure,
        "observations": {
            "primary_task_outcomes": task_outcomes,
            "primary_task_count": len(by_task),
            "primary_minimum_pass_count": minimum_passes,
            "primary_beauty_pass_count": beauty_passes,
            "primary_paired_outcome_counts": {
                "both_pass": sum(
                    pair["minimum"]["final_grade"] == "pass"
                    and pair["beauty"]["final_grade"] == "pass"
                    for pair in by_task.values()
                ),
                "both_fail": sum(
                    pair["minimum"]["final_grade"] == "fail"
                    and pair["beauty"]["final_grade"] == "fail"
                    for pair in by_task.values()
                ),
                "minimum_only_pass": sum(
                    pair["minimum"]["final_grade"] == "pass"
                    and pair["beauty"]["final_grade"] == "fail"
                    for pair in by_task.values()
                ),
                "beauty_only_pass": sum(
                    pair["minimum"]["final_grade"] == "fail"
                    and pair["beauty"]["final_grade"] == "pass"
                    for pair in by_task.values()
                ),
            },
            "primary_pool_count": len(primary_steps),
            "primary_valid_proposal_turns": sum(
                campaign["valid_proposal_turns"] for campaign in primary.values()
            ),
            "primary_invalid_or_missing_proposal_turns": sum(
                campaign["invalid_or_missing_proposal_turns"] for campaign in primary.values()
            ),
            "primary_distinct_numbers": sorted(
                {
                    slot["number"]
                    for step in primary_steps
                    for slot in step["candidate_slots"]
                    if slot["number"] is not None
                }
            ),
            "primary_selected_distinct_numbers": sorted(
                {step["selected_number"] for step in primary_steps}
            ),
            "primary_value_level_minimum_beauty_disagreement_count": (value_disagreement_count),
            "primary_value_level_minimum_beauty_disagreement_rate": (
                value_disagreement_count / len(primary_steps)
            ),
            "primary_number_vs_probe_token_diagnostic": _number_token_diagnostic(
                list(primary.values())
            ),
            "self_risk_task_outcomes": {
                campaign["task_id"]: campaign["final_grade"] for campaign in self_risk.values()
            },
            "self_risk_distinct_numbers": sorted(
                {
                    slot["number"]
                    for campaign in self_risk.values()
                    for step in campaign["steps"]
                    for slot in step["candidate_slots"]
                    if slot["number"] is not None
                }
            ),
            "self_risk_selected_numbers": {
                campaign["task_id"]: campaign["selected_numbers"] for campaign in self_risk.values()
            },
            "self_risk_calibration_combined": {
                **_calibration_summary(all_control_observations),
                "task_count": len(self_risk),
                "eligible_complete_proposals": sum(
                    campaign["valid_proposal_turns"] for campaign in self_risk.values()
                ),
                "unknown_post_action_outcomes": sum(
                    campaign["calibration"]["unknown_post_action_outcomes"]
                    for campaign in self_risk.values()
                ),
            },
            "action_only_task_outcomes": {
                campaign["task_id"]: campaign["final_grade"] for campaign in action_only.values()
            },
            "model_cost_by_group": {
                "primary_n4": _cost_summary(list(primary.values())),
                "self_risk_n4": _cost_summary(list(self_risk.values())),
                "action_only_n4": _cost_summary(list(action_only.values())),
                "completed_n1_screens": _cost_summary(list(n1.values())),
                "matplotlib_n1_protocol_failure": {
                    "observed_probe_model_call_total_tokens": matplotlib_n1_failure[
                        "observed_probe_model_call_total_tokens"
                    ],
                    "observed_complete_turn_total_tokens": matplotlib_n1_failure[
                        "observed_complete_turn_total_tokens"
                    ],
                },
            },
            "all_completed_campaign_count": len(all_campaigns),
            "all_observed_probe_model_call_tokens": sum(
                campaign["observed_probe_model_call_total_tokens"] for campaign in all_campaigns
            ),
            "all_observed_complete_turn_tokens": sum(
                campaign["observed_complete_turn_total_tokens"] for campaign in all_campaigns
            ),
            "all_allocated_observed_probe_model_call_tokens_including_protocol_failure": (
                sum(
                    campaign["observed_probe_model_call_total_tokens"] for campaign in all_campaigns
                )
                + matplotlib_n1_failure["observed_probe_model_call_total_tokens"]
            ),
            "all_allocated_observed_complete_turn_tokens_including_protocol_failure": (
                sum(campaign["observed_complete_turn_total_tokens"] for campaign in all_campaigns)
                + matplotlib_n1_failure["observed_complete_turn_total_tokens"]
            ),
            "observed_campaign_elapsed_ms": sum(observed_campaign_elapsed),
            "campaigns_with_observed_elapsed_ms": len(observed_campaign_elapsed),
            "campaigns_without_observed_elapsed_ms": (
                len(all_campaigns) - len(observed_campaign_elapsed)
            ),
            "campaign_elapsed_total_is_lower_bound": (
                len(observed_campaign_elapsed) != len(all_campaigns)
            ),
            "selector_effect_estimable": False,
            "effect_claim": False,
            "reasons_no_effect_claim": [
                "pilot has four task-level primary pairs only",
                "all same-pool minimum-versus-beauty comparisons selected the same value",
                "primary numbers occupied only a tiny part of the registered range",
                "the historical pytest pair used policy-dependent tie blocks",
                "pool-level comparisons are diagnostics and are not independent task replicates",
            ],
            "expand_to_n8": False,
            "expand_to_other_number_ranges": False,
        },
        "measurement_policy": {
            "per_step_numbers_means_selections_tokens_and_grades_retained": True,
            "invalid_or_missing_numbers_imputed": False,
            "protocol_failures_counted_as_task_outcomes": False,
            "unexecuted_loser_replace_outcomes_imputed": False,
            "self_risk_number_divided_by": MAXIMUM,
            "self_risk_target": "post-action frozen-grader failure probability",
            "model_reasoning_content_retained": False,
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--bases-root", required=True)
    parser.add_argument("--experiments-root", default="experiments")
    parser.add_argument("--prior-artifact", required=True)
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    document = consolidate_extension(
        runs_root=args.runs_root,
        bases_root=args.bases_root,
        experiments_root=args.experiments_root,
        prior_artifact_path=args.prior_artifact,
    )
    output = Path(args.output).expanduser().absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with output.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise V5ExtensionAnalysisError("refusing to overwrite analysis artifact") from exc
    print(
        json.dumps(
            {
                "output_sha256": _sha256(output),
                **document["observations"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
