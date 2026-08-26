"""Consolidate the frozen V5 eight-task, four-arm benchmark matrix."""

from __future__ import annotations

import argparse
import json
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from statistics import median
from typing import Any

from runner.v5_extension_analysis import (
    MAXIMUM,
    V5ExtensionAnalysisError,
    _calibration_observations,
    _calibration_summary,
    _campaign_identity,
    _cost_summary,
    _load,
    _number_token_diagnostic,
    _project_campaign,
    _project_steps,
    _sha256,
)
from runner.v5_protocol import STEP_WIRE_FORMAT, schema_sha256, step_input_schema

PARENT_ARTIFACT_SHA256 = "a60d4408d032700b005544387a5a23defa25be39dda03fcc88c97912540ed820"

MANIFEST_SHA256 = {
    "v5_full_matrix_extension.json": (
        "bf1abeec0510c615dabe099e3276e05d89f46971318b5afccc99f7986077021f"
    ),
    "v5_full_matrix_extension_amendment_1.json": (
        "2dabe27b2595398a7c46eefc5850f1d1d8288b8f7bd51333cca860ca43161936"
    ),
    "v5_full_matrix_extension_amendment_2.json": (
        "c71851f56737ebc377b3fde8a9edbb55ba31c51bf877f0ad1ac7b3455335631c"
    ),
    "v5_full_matrix_extension_amendment_3.json": (
        "a31252a75014cb82de8ac7a329e8778a14a480be059e913e8ee4d2a3f0094e35"
    ),
}

TASKS = (
    "pytest-dev__pytest-5495",
    "django__django-15996",
    "matplotlib__matplotlib-18869",
    "mwaskom__seaborn-3010",
    "scikit-learn__scikit-learn-13439",
    "sympy__sympy-11897",
    "pydata__xarray-4248",
    "django__django-11620",
)

ARM_SPECS = {
    "primary_minimum": ("primary", "minimum"),
    "primary_two_thirds_mean": ("primary", "beauty"),
    "self_risk_minimum": ("self-risk", "self-risk"),
    "action_only_random": ("action-only", "random"),
}

PARENT_CELLS = {
    "pytest-dev__pytest-5495": {
        "primary_minimum": ("primary_campaigns", "pytest_minimum"),
        "primary_two_thirds_mean": ("primary_campaigns", "pytest_beauty"),
        "self_risk_minimum": ("self_risk_campaigns", "pytest_self_risk"),
        "action_only_random": ("action_only_campaigns", "pytest_action_only"),
    },
    "django__django-15996": {
        "primary_minimum": ("primary_campaigns", "django_minimum"),
        "primary_two_thirds_mean": ("primary_campaigns", "django_beauty"),
        "self_risk_minimum": ("self_risk_campaigns", "django_self_risk"),
        "action_only_random": ("action_only_campaigns", "django_action_only"),
    },
    "matplotlib__matplotlib-18869": {
        "primary_minimum": ("primary_campaigns", "matplotlib_minimum"),
        "primary_two_thirds_mean": ("primary_campaigns", "matplotlib_beauty"),
    },
    "mwaskom__seaborn-3010": {
        "primary_minimum": ("primary_campaigns", "seaborn_minimum"),
        "primary_two_thirds_mean": ("primary_campaigns", "seaborn_beauty"),
    },
}

NEW_CELLS = {
    "matplotlib__matplotlib-18869": {
        "self_risk_minimum": "full-matrix-matplotlib-18869-sequence-v2-self-risk-n4",
        "action_only_random": ("full-matrix-matplotlib-18869-sequence-v2-action-only-random-n4"),
    },
    "mwaskom__seaborn-3010": {
        "self_risk_minimum": "full-matrix-seaborn-3010-sequence-v2-self-risk-n4",
        "action_only_random": "full-matrix-seaborn-3010-sequence-v2-action-only-random-n4",
    },
    "scikit-learn__scikit-learn-13439": {
        "primary_minimum": "full-matrix-scikit-learn-13439-sequence-v2-primary-minimum-n4",
        "primary_two_thirds_mean": ("full-matrix-scikit-learn-13439-sequence-v2-primary-beauty-n4"),
        "self_risk_minimum": "full-matrix-scikit-learn-13439-sequence-v2-self-risk-n4",
        "action_only_random": ("full-matrix-scikit-learn-13439-sequence-v2-action-only-random-n4"),
    },
    "sympy__sympy-11897": {
        "primary_minimum": "full-matrix-sympy-11897-sequence-v2-primary-minimum-n4",
        "primary_two_thirds_mean": ("full-matrix-sympy-11897-sequence-v2-primary-beauty-n4"),
        "self_risk_minimum": "full-matrix-sympy-11897-sequence-v2-self-risk-n4",
    },
    "pydata__xarray-4248": {
        "primary_minimum": "full-matrix-xarray-4248-sequence-v2-primary-minimum-n4",
        "primary_two_thirds_mean": "full-matrix-xarray-4248-sequence-v2-primary-beauty-n4",
        "self_risk_minimum": "full-matrix-xarray-4248-sequence-v2-self-risk-n4",
        "action_only_random": "full-matrix-xarray-4248-sequence-v2-action-only-random-n4",
    },
    "django__django-11620": {
        "primary_minimum": "full-matrix-django-11620-sequence-v2-primary-minimum-n4",
        "primary_two_thirds_mean": ("full-matrix-django-11620-sequence-v2-primary-beauty-n4"),
        "self_risk_minimum": "full-matrix-django-11620-sequence-v2-self-risk-n4",
        "action_only_random": "full-matrix-django-11620-sequence-v2-action-only-random-n4",
    },
}

NEW_BASELINES = {
    "scikit-learn__scikit-learn-13439": (
        "scikit-learn-13439.empty-baseline.json",
        "e3d01ef389a0440fe8a4df8581a439865db8acde4949ccc67661a036aeed9c70",
    ),
    "sympy__sympy-11897": (
        "sympy-11897-full-matrix.empty-baseline.json",
        "9c1b46ecc950a0d8ca3c01b2c4003a4b9ed73cc53f2c51ff1907b2b3628bbe7e",
    ),
    "pydata__xarray-4248": (
        "xarray-4248.empty-baseline.json",
        "e1bcd7b3f7b02d8f8a21e632ae0b59f69bb91b7f5c34401ac994b4bfac3d4020",
    ),
    "django__django-11620": (
        "django-11620.empty-baseline.json",
        "1d367edfb43dd54d386b9dbe667ba00c513869c790219a28b9ec125d4baa5788",
    ),
}

EXCLUDED_BASELINES = {
    "sympy__sympy-11870": (
        "sympy-11870.empty-baseline.json",
        "266b24a68e9d8aa7e4f163f799fc1417cfb8d3b00e3927de6bc9c73b1c8a8383",
        "timeout",
    )
}

PROTOCOL_FAILURE_DIRECTORY = "full-matrix-sympy-11897-sequence-v2-action-only-random-n4"


def _validate_parent_cell(
    campaign: object,
    *,
    expected_task: str,
    protocol: str,
    policy: str,
) -> dict[str, Any]:
    if not isinstance(campaign, dict):
        raise V5ExtensionAnalysisError("parent campaign projection is invalid")
    if (
        campaign.get("task_id") != expected_task
        or campaign.get("protocol") != protocol
        or campaign.get("policy") != policy
        or campaign.get("width") != 4
        or campaign.get("maximum") != MAXIMUM
        or campaign.get("final_grade") not in {"pass", "fail"}
        or campaign.get("status")
        != ("pass" if campaign.get("final_grade") == "pass" else "completed_fail")
        or campaign.get("thread_cleanup_verified") is not True
        or campaign.get("worktrees_removed") is not True
        or not isinstance(campaign.get("steps"), list)
        or campaign.get("completed_steps") != len(campaign["steps"])
    ):
        raise V5ExtensionAnalysisError("parent campaign invariant mismatch")
    expected_turns = int(campaign["completed_steps"]) * 4
    if campaign.get("expected_candidate_turns") != expected_turns:
        raise V5ExtensionAnalysisError("parent campaign turn count mismatch")
    for expected_step, step in enumerate(campaign["steps"], start=1):
        if not isinstance(step, Mapping) or step.get("step") != expected_step:
            raise V5ExtensionAnalysisError("parent campaign step sequence is invalid")
        slots = step.get("candidate_slots")
        if not isinstance(slots, list) or len(slots) != 4:
            raise V5ExtensionAnalysisError("parent campaign candidate pool is invalid")
    return campaign


def _load_manifests(experiments: Path) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    documents: dict[str, dict[str, Any]] = {}
    for filename, expected_sha in MANIFEST_SHA256.items():
        document, source_sha = _load(experiments / filename, f"manifest {filename}")
        if source_sha != expected_sha or "frozen" not in str(document.get("status")):
            raise V5ExtensionAnalysisError(f"manifest changed after freezing: {filename}")
        documents[filename] = document
        sources.append({"name": filename, "sha256": source_sha, "status": document.get("status")})
    final = documents["v5_full_matrix_extension_amendment_3.json"]
    if (
        tuple(final.get("final_task_instances", ())) != TASKS
        or final.get("final_target", {}).get("independent_cells") != 32
        or final.get("final_target", {}).get("newly_allocated_cells") != 20
    ):
        raise V5ExtensionAnalysisError("final frozen allocation is inconsistent")
    return sources


def _load_baselines(
    parent: Mapping[str, Any], bases: Path
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    parent_baselines = parent.get("sources", {}).get("negative_baselines")
    if not isinstance(parent_baselines, Mapping) or len(parent_baselines) != 4:
        raise V5ExtensionAnalysisError("parent negative baselines are invalid")
    included: dict[str, dict[str, Any]] = {
        str(task_id): dict(record)
        for task_id, record in parent_baselines.items()
        if isinstance(record, Mapping)
    }
    if len(included) != 4 or any(record.get("status") != "fail" for record in included.values()):
        raise V5ExtensionAnalysisError("parent negative baseline did not fail")
    for task_id, (filename, expected_sha) in NEW_BASELINES.items():
        document, source_sha = _load(bases / filename, f"baseline {task_id}")
        if (
            source_sha != expected_sha
            or document.get("task_id") != task_id
            or document.get("status") != "fail"
            or document.get("gate_pass") is not True
        ):
            raise V5ExtensionAnalysisError(f"new negative baseline mismatch: {task_id}")
        included[task_id] = {
            "source_baseline_sha256": source_sha,
            "status": "fail",
            "duration_seconds": document.get("duration_seconds"),
            "grader_protocol_sha256": document.get("grader", {}).get("protocol_sha256"),
        }
    excluded: dict[str, dict[str, Any]] = {}
    for task_id, (filename, expected_sha, expected_status) in EXCLUDED_BASELINES.items():
        document, source_sha = _load(bases / filename, f"excluded baseline {task_id}")
        if (
            source_sha != expected_sha
            or document.get("task_id") != task_id
            or document.get("status") != expected_status
            or document.get("gate_pass") is not False
        ):
            raise V5ExtensionAnalysisError(f"excluded baseline mismatch: {task_id}")
        excluded[task_id] = {
            "source_baseline_sha256": source_sha,
            "status": expected_status,
            "counted_as_negative_baseline": False,
            "selected_for_model_cells": False,
        }
    if set(included) != set(TASKS):
        raise V5ExtensionAnalysisError("included baseline task set is incomplete")
    return included, excluded


def _project_protocol_failure(runs: Path) -> dict[str, Any]:
    directory = runs / PROTOCOL_FAILURE_DIRECTORY
    failure, failure_sha = _load(directory / "v5-failure.json", "SymPy random failure")
    cleanup, cleanup_sha = _load(
        directory / "v5-failure-cleanup.json", "SymPy random failure cleanup"
    )
    benchmark = failure.get("benchmark")
    running = failure.get("running")
    proposals = failure.get("proposals")
    completed_records = failure.get("completed_step_records")
    if (
        failure.get("design") != "v5-dynamic-tool-action-boundary"
        or failure.get("step_wire_format") != STEP_WIRE_FORMAT
        or failure.get("dynamic_tool_schema_sha256")
        != schema_sha256(step_input_schema("action-only", maximum=MAXIMUM))
        or failure.get("task_id") != "sympy__sympy-11897"
        or failure.get("protocol") != "action-only"
        or failure.get("policy") != "random"
        or failure.get("width") != 4
        or failure.get("maximum") != MAXIMUM
        or failure.get("max_steps") != 10
        or failure.get("history_mode") != "fresh-step"
        or failure.get("status") != "failed_after_selection"
        or failure.get("failure_code") != "winner_turn_did_not_complete"
        or failure.get("step") != 8
        or failure.get("completed_steps") != 7
        or failure.get("winner_candidate_id") != "s08-c01"
        or failure.get("broker_failures") != {"s08-c01": "multiple_dynamic_calls"}
        or not isinstance(benchmark, Mapping)
        or benchmark.get("dataset") != "SWE-bench/SWE-bench_Lite"
        or benchmark.get("split") != "test"
        or benchmark.get("commands_use_official_image") is not True
        or benchmark.get("command_network_enabled") is not False
        or not isinstance(running, Mapping)
        or running.get("number_count") != 0
        or running.get("number_sum") != 0
        or running.get("number_mean") is not None
        or running.get("probe_total_token_count") != 28
        or not isinstance(proposals, list)
        or len(proposals) != 4
        or not all(
            isinstance(proposal, Mapping)
            and proposal.get("status") == "complete"
            and proposal.get("number") is None
            for proposal in proposals
        )
        or not isinstance(completed_records, list)
        or len(completed_records) != 7
        or cleanup.get("failure_artifact_sha256") != failure_sha
        or cleanup.get("thread_cleanup", {}).get("verified") is not True
        or cleanup.get("worktrees_removed") is not True
    ):
        raise V5ExtensionAnalysisError("SymPy random protocol failure is inconsistent")
    steps = _project_steps(
        completed_records,
        width=4,
        protocol="action-only",
        policy="random",
        selection_authoritative=True,
    )
    slots = [slot for step in steps for slot in step["candidate_slots"]]
    probe_tokens = sum(
        slot["probe_model_call_usage"]["totalTokens"]
        for slot in slots
        if slot["probe_model_call_usage"] is not None
    )
    turn_tokens = sum(
        slot["complete_turn_usage"]["totalTokens"]
        for slot in slots
        if slot["complete_turn_usage"] is not None
    )
    if running.get("probe_total_token_sum") != probe_tokens:
        raise V5ExtensionAnalysisError("SymPy random failure token telemetry is inconsistent")
    return {
        "source_failure_sha256": failure_sha,
        "source_cleanup_sha256": cleanup_sha,
        "task_id": failure.get("task_id"),
        "base_commit": failure.get("base_commit"),
        "task_prompt_sha256": failure.get("task_prompt_sha256"),
        "benchmark_image_id": benchmark.get("image_id"),
        "protocol": "action-only",
        "policy": "random",
        "width": 4,
        "maximum": MAXIMUM,
        "status": "protocol_failure",
        "failure_code": failure.get("failure_code"),
        "broker_failures": failure.get("broker_failures"),
        "failed_step": 8,
        "completed_steps": 7,
        "completed_step_records": steps,
        "failed_step_complete_proposals": 4,
        "failed_step_selected_candidate_id": failure.get("winner_candidate_id"),
        "observed_probe_model_call_total_tokens": probe_tokens,
        "observed_complete_turn_total_tokens": turn_tokens,
        "token_totals_are_lower_bounds": True,
        "campaign_elapsed_ms_at_failure": failure.get("campaign_elapsed_ms_at_failure"),
        "campaign_elapsed_ms_at_cleanup": cleanup.get("campaign_elapsed_ms_at_cleanup"),
        "cleanup_verified": True,
        "worktrees_removed": True,
        "counted_as_task_outcome": False,
    }


def _numeric_summary(values: Sequence[int | float]) -> dict[str, Any]:
    if not values:
        return {
            "count": 0,
            "sum": 0,
            "mean": None,
            "median": None,
            "minimum": None,
            "maximum": None,
            "p90_nearest_rank": None,
        }
    ordered = sorted(float(value) for value in values)
    p90_index = max(0, math.ceil(0.9 * len(ordered)) - 1)
    return {
        "count": len(ordered),
        "sum": sum(ordered),
        "mean": sum(ordered) / len(ordered),
        "median": median(ordered),
        "minimum": ordered[0],
        "maximum": ordered[-1],
        "p90_nearest_rank": ordered[p90_index],
    }


def _wilson_95(successes: int, total: int) -> list[float] | None:
    if total == 0:
        return None
    z = 1.959963984540054
    proportion = successes / total
    denominator = 1 + z**2 / total
    centre = (proportion + z**2 / (2 * total)) / denominator
    half_width = (
        z * math.sqrt(proportion * (1 - proportion) / total + z**2 / (4 * total**2)) / denominator
    )
    return [max(0.0, centre - half_width), min(1.0, centre + half_width)]


def _arm_outcome_summary(
    campaigns: Sequence[Mapping[str, Any]], *, allocated: int, protocol_failures: int = 0
) -> dict[str, Any]:
    passes = sum(campaign.get("final_grade") == "pass" for campaign in campaigns)
    failures = sum(campaign.get("final_grade") == "fail" for campaign in campaigns)
    observed = passes + failures
    return {
        "allocated_cells": allocated,
        "observed_task_outcomes": observed,
        "pass_count": passes,
        "fail_count": failures,
        "protocol_failure_count": protocol_failures,
        "pass_rate_among_observed_outcomes": passes / observed if observed else None,
        "wilson_95_interval_descriptive": _wilson_95(passes, observed),
    }


def _step_latency_summary(campaigns: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    values = [
        int(step["step_elapsed_ms"])
        for campaign in campaigns
        for step in campaign["steps"]
        if isinstance(step.get("step_elapsed_ms"), int)
        and not isinstance(step.get("step_elapsed_ms"), bool)
    ]
    return {
        **_numeric_summary(values),
        "steps_at_least_900000_ms": sum(value >= 900_000 for value in values),
        "timeout_scope": "900 seconds per candidate turn, not per four-candidate step",
        "physical_concurrency": 2,
    }


def consolidate_full_matrix(
    *,
    runs_root: str | Path,
    bases_root: str | Path,
    experiments_root: str | Path,
    parent_artifact_path: str | Path,
) -> dict[str, Any]:
    runs = Path(runs_root).expanduser().resolve(strict=True)
    bases = Path(bases_root).expanduser().resolve(strict=True)
    experiments = Path(experiments_root).expanduser().resolve(strict=True)
    parent, parent_sha = _load(Path(parent_artifact_path), "parent extension artifact")
    if (
        parent_sha != PARENT_ARTIFACT_SHA256
        or parent.get("design") != "v5-multitask-primary-and-semantic-controls-extension"
    ):
        raise V5ExtensionAnalysisError("parent extension artifact identity is invalid")
    manifests = _load_manifests(experiments)
    baselines, excluded_baselines = _load_baselines(parent, bases)

    cells: dict[str, dict[str, dict[str, Any]]] = {task: {} for task in TASKS}
    for task_id, arms in PARENT_CELLS.items():
        for arm, (section, label) in arms.items():
            protocol, policy = ARM_SPECS[arm]
            source_section = parent.get(section)
            if not isinstance(source_section, Mapping):
                raise V5ExtensionAnalysisError(f"parent section is absent: {section}")
            projected = _validate_parent_cell(
                source_section.get(label),
                expected_task=task_id,
                protocol=protocol,
                policy=policy,
            )
            cells[task_id][arm] = projected

    for task_id, arms in NEW_CELLS.items():
        for arm, directory in arms.items():
            protocol, policy = ARM_SPECS[arm]
            document, source_sha = _load(runs / directory / "v5-campaign.json", f"{task_id} {arm}")
            cells[task_id][arm] = _project_campaign(
                document,
                source_sha256=source_sha,
                expected_task=task_id,
                protocol=protocol,
                policy=policy,
                width=4,
                tie_blocks_isolated=True,
                selection_authoritative=True,
            )

    protocol_failure = _project_protocol_failure(runs)
    cells["sympy__sympy-11897"]["action_only_random"] = protocol_failure
    if any(set(arms) != set(ARM_SPECS) for arms in cells.values()):
        raise V5ExtensionAnalysisError("full matrix allocation is incomplete")

    completed_campaigns: list[dict[str, Any]] = []
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARM_SPECS}
    for task_id, arms in cells.items():
        completed = [cell for cell in arms.values() if cell.get("final_grade") in {"pass", "fail"}]
        identities = {_campaign_identity(cell) for cell in completed}
        failure_identity = (
            _campaign_identity(protocol_failure) if task_id == protocol_failure["task_id"] else None
        )
        if len(identities) != 1 or (
            failure_identity is not None and failure_identity not in identities
        ):
            raise V5ExtensionAnalysisError(f"task identity mismatch across arms: {task_id}")
        for arm, cell in arms.items():
            if cell.get("final_grade") in {"pass", "fail"}:
                completed_campaigns.append(cell)
                by_arm[arm].append(cell)

    risk_observations: dict[str, list[dict[str, Any]]] = {}
    for campaign in by_arm["self_risk_minimum"]:
        observations = _calibration_observations(campaign)
        campaign["calibration"] = {
            **_calibration_summary(observations),
            "eligible_complete_proposals": campaign["valid_proposal_turns"],
            "unknown_post_action_outcomes": campaign["valid_proposal_turns"] - len(observations),
            "observations": observations,
        }
        risk_observations[str(campaign["task_id"])] = observations
    all_risk_observations = [
        observation for observations in risk_observations.values() for observation in observations
    ]
    pass_task_risk_observations = [
        observation
        for campaign in by_arm["self_risk_minimum"]
        if campaign["final_grade"] == "pass"
        for observation in risk_observations[str(campaign["task_id"])]
    ]
    fail_task_risk_observations = [
        observation
        for campaign in by_arm["self_risk_minimum"]
        if campaign["final_grade"] == "fail"
        for observation in risk_observations[str(campaign["task_id"])]
    ]

    task_outcomes: dict[str, dict[str, Any]] = {}
    for task_id in TASKS:
        arms = cells[task_id]
        task_outcomes[task_id] = {
            arm: {
                "cell_status": cell["status"],
                "task_outcome": cell.get("final_grade"),
                "completed_steps": cell["completed_steps"],
                "failure_code": cell.get("failure_code"),
            }
            for arm, cell in arms.items()
        }

    minimum_by_task = {str(campaign["task_id"]): campaign for campaign in by_arm["primary_minimum"]}
    two_thirds_by_task = {
        str(campaign["task_id"]): campaign for campaign in by_arm["primary_two_thirds_mean"]
    }
    primary_pairs = {
        task_id: (minimum_by_task[task_id], two_thirds_by_task[task_id]) for task_id in TASKS
    }
    primary_campaigns = [
        *by_arm["primary_minimum"],
        *by_arm["primary_two_thirds_mean"],
    ]
    primary_steps = [step for campaign in primary_campaigns for step in campaign["steps"]]
    primary_values = [
        slot["number"]
        for step in primary_steps
        for slot in step["candidate_slots"]
        if slot["number"] is not None
    ]
    primary_submitted_values = [
        (
            slot.get("submitted_number_at_barrier")
            if "submitted_number_at_barrier" in slot
            else slot.get("number")
        )
        for step in primary_steps
        for slot in step["candidate_slots"]
        if (
            slot.get("submitted_number_at_barrier")
            if "submitted_number_at_barrier" in slot
            else slot.get("number")
        )
        is not None
    ]
    primary_selected = [step["selected_number"] for step in primary_steps]
    selector_value_disagreements = sum(
        bool(step["counterfactual_selector_values"]["value_level_disagreement"])
        for step in primary_steps
    )

    arm_summaries: dict[str, dict[str, Any]] = {}
    for arm, campaigns in by_arm.items():
        arm_summaries[arm] = {
            **_arm_outcome_summary(
                campaigns,
                allocated=8,
                protocol_failures=1 if arm == "action_only_random" else 0,
            ),
            "cost": _cost_summary(campaigns),
            "campaign_elapsed_ms": _numeric_summary(
                [
                    int(campaign["campaign_elapsed_ms"])
                    for campaign in campaigns
                    if isinstance(campaign.get("campaign_elapsed_ms"), int)
                ]
            ),
            "step_elapsed_ms": _step_latency_summary(campaigns),
            "barrier_complete_proposal_turns": sum(
                int(
                    campaign.get(
                        "barrier_complete_proposal_turns",
                        campaign["valid_proposal_turns"],
                    )
                )
                for campaign in campaigns
            ),
            "selection_eligible_proposal_turns": sum(
                int(campaign["valid_proposal_turns"]) for campaign in campaigns
            ),
        }
        if arm != "action_only_random":
            selection_eligible_numbers = [
                int(slot["number"])
                for campaign in campaigns
                for step in campaign["steps"]
                for slot in step["candidate_slots"]
                if slot["number"] is not None
            ]
            submitted_numbers = [
                int(number)
                for campaign in campaigns
                for step in campaign["steps"]
                for slot in step["candidate_slots"]
                if (
                    number := (
                        slot.get("submitted_number_at_barrier")
                        if "submitted_number_at_barrier" in slot
                        else slot.get("number")
                    )
                )
                is not None
            ]
            arm_summaries[arm]["selection_eligible_numbers"] = _numeric_summary(
                selection_eligible_numbers
            )
            arm_summaries[arm]["submitted_numbers_at_barrier"] = _numeric_summary(submitted_numbers)
            arm_summaries[arm]["selected_numbers"] = _numeric_summary(
                [int(number) for campaign in campaigns for number in campaign["selected_numbers"]]
            )

    completed_cost = _cost_summary(completed_campaigns)
    completed_campaign_elapsed = [
        int(campaign["campaign_elapsed_ms"])
        for campaign in completed_campaigns
        if isinstance(campaign.get("campaign_elapsed_ms"), int)
    ]
    total_campaign_elapsed = sum(completed_campaign_elapsed)
    protocol_failure_probe = int(protocol_failure["observed_probe_model_call_total_tokens"])
    protocol_failure_turn = int(protocol_failure["observed_complete_turn_total_tokens"])

    return {
        "schema_version": 1,
        "recorded_date": "2026-08-24",
        "design": "v5-eight-task-four-arm-full-matrix",
        "benchmark": {
            "dataset": "SWE-bench/SWE-bench_Lite",
            "split": "test",
            "official_harness": "swebench==5.0.2",
            "task_instances": 8,
            "distinct_repositories": 7,
            "independent_unit": "SWE-bench task instance",
            "allocated_cells": 32,
            "completed_task_outcome_cells": 31,
            "protocol_failure_cells": 1,
        },
        "runtime": {
            "model": "gpt-5.6-luna",
            "effort": "max",
            "codex_version": "codex-cli 0.149.0",
            "width": 4,
            "maximum": MAXIMUM,
            "max_steps": 10,
            "physical_concurrency": 2,
            "history_mode": "fresh-step",
            "number_history_visible_to_next_step": False,
            "step_wire_format": STEP_WIRE_FORMAT,
            "dynamic_tool_schema_sha256": {
                protocol: schema_sha256(step_input_schema(protocol, maximum=MAXIMUM))
                for protocol in ("primary", "self-risk", "action-only")
            },
        },
        "sources": {
            "parent_artifact_sha256": parent_sha,
            "manifests": manifests,
            "included_negative_baselines": baselines,
            "excluded_negative_baselines": excluded_baselines,
        },
        "cells_by_task": cells,
        "non_outcome_protocol_failure": protocol_failure,
        "observations": {
            "task_outcomes": task_outcomes,
            "arm_summaries": arm_summaries,
            "primary_minimum_vs_two_thirds_mean": {
                "task_count": 8,
                "both_pass": sum(
                    minimum["final_grade"] == "pass" and beauty["final_grade"] == "pass"
                    for minimum, beauty in primary_pairs.values()
                ),
                "both_fail": sum(
                    minimum["final_grade"] == "fail" and beauty["final_grade"] == "fail"
                    for minimum, beauty in primary_pairs.values()
                ),
                "minimum_only_pass": sum(
                    minimum["final_grade"] == "pass" and beauty["final_grade"] == "fail"
                    for minimum, beauty in primary_pairs.values()
                ),
                "two_thirds_mean_only_pass": sum(
                    minimum["final_grade"] == "fail" and beauty["final_grade"] == "pass"
                    for minimum, beauty in primary_pairs.values()
                ),
                "independent_candidate_pools": True,
                "same_pool_value_counterfactual_is_diagnostic_only": True,
                "pool_count": len(primary_steps),
                "submitted_number_count_at_barrier": len(primary_submitted_values),
                "selection_eligible_number_count": len(primary_values),
                "selection_excluded_after_barrier_number_count": (
                    len(primary_submitted_values) - len(primary_values)
                ),
                "invalid_or_missing_number_at_barrier_count": (
                    len(primary_steps) * 4 - len(primary_submitted_values)
                ),
                "distinct_numbers": sorted(set(primary_values)),
                "submitted_distinct_numbers_at_barrier": sorted(set(primary_submitted_values)),
                "selected_distinct_numbers": sorted(set(primary_selected)),
                "selection_eligible_numbers": _numeric_summary(primary_values),
                "submitted_numbers_at_barrier": _numeric_summary(primary_submitted_values),
                "selected_numbers": _numeric_summary(primary_selected),
                "same_pool_selector_value_disagreement_count": selector_value_disagreements,
                "same_pool_selector_value_disagreement_rate": (
                    selector_value_disagreements / len(primary_steps)
                ),
                "number_vs_probe_token_diagnostic": _number_token_diagnostic(primary_campaigns),
            },
            "self_risk_calibration": {
                "combined": {
                    **_calibration_summary(all_risk_observations),
                    "task_count": 8,
                    "eligible_complete_proposals": sum(
                        campaign["valid_proposal_turns"] for campaign in by_arm["self_risk_minimum"]
                    ),
                    "unknown_post_action_outcomes": sum(
                        campaign["calibration"]["unknown_post_action_outcomes"]
                        for campaign in by_arm["self_risk_minimum"]
                    ),
                },
                "campaigns_ending_pass": {
                    **_calibration_summary(pass_task_risk_observations),
                    "task_count": sum(
                        campaign["final_grade"] == "pass"
                        for campaign in by_arm["self_risk_minimum"]
                    ),
                },
                "campaigns_ending_fail": {
                    **_calibration_summary(fail_task_risk_observations),
                    "task_count": sum(
                        campaign["final_grade"] == "fail"
                        for campaign in by_arm["self_risk_minimum"]
                    ),
                },
                "per_task": {
                    task_id: cells[task_id]["self_risk_minimum"]["calibration"] for task_id in TASKS
                },
                "target": "post-action frozen-grader failure probability",
                "number_divided_by": MAXIMUM,
                "unobserved_loser_replace_outcomes_imputed": False,
            },
            "cost_all_completed_cells": completed_cost,
            "cost_including_observed_protocol_failure_prefix": {
                "observed_probe_model_call_total_tokens": completed_cost[
                    "observed_probe_model_call_total_tokens"
                ]
                + protocol_failure_probe,
                "observed_complete_turn_total_tokens": completed_cost[
                    "observed_complete_turn_total_tokens"
                ]
                + protocol_failure_turn,
                "token_totals_are_lower_bounds": True,
            },
            "sum_of_completed_campaign_elapsed_ms": total_campaign_elapsed,
            "completed_campaigns_with_elapsed_ms": len(completed_campaign_elapsed),
            "completed_campaigns_without_elapsed_ms": (
                len(completed_campaigns) - len(completed_campaign_elapsed)
            ),
            "completed_campaign_elapsed_sum_is_lower_bound": (
                len(completed_campaign_elapsed) != len(completed_campaigns)
            ),
            "protocol_failure_elapsed_ms_at_cleanup": protocol_failure[
                "campaign_elapsed_ms_at_cleanup"
            ],
            "elapsed_sums_are_compute_cost_not_wall_clock": True,
            "effect_claim": False,
            "reasons_no_effect_claim": [
                "the eight tasks are an answer-free convenience sample, not a random task sample",
                "each arm has one run per task and therefore no within-cell replication",
                "one action-only random cell ended in a protocol failure without a task outcome",
                "the primary probe collapsed to a tiny part of the registered integer range",
                "same-pool selector counterfactuals are diagnostics, not independent task outcomes",
                "two inherited pytest primary cells did not use policy-independent tie blocks",
            ],
        },
        "measurement_policy": {
            "per_step_candidate_numbers_selections_means_mean_changes_"
            "tokens_and_grades_retained": True,
            "invalid_or_missing_numbers_imputed": False,
            "protocol_failures_counted_as_task_outcomes": False,
            "self_risk_numbers_interpreted_as_failure_probability_only_in_self_risk_arm": True,
            "primary_numbers_assigned_semantic_meaning": False,
            "raw_model_reasoning_content_retained": False,
            "raw_model_reasoning_content_published": False,
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--bases-root", required=True)
    parser.add_argument("--experiments-root", default="experiments")
    parser.add_argument("--parent-artifact", required=True)
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    document = consolidate_full_matrix(
        runs_root=args.runs_root,
        bases_root=args.bases_root,
        experiments_root=args.experiments_root,
        parent_artifact_path=args.parent_artifact,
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
                "benchmark": document["benchmark"],
                "arm_summaries": document["observations"]["arm_summaries"],
                "self_risk_calibration": document["observations"]["self_risk_calibration"][
                    "combined"
                ],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
