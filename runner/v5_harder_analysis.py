"""Build the content-safe V5 harder-task screening artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from runner.v5_protocol import STEP_WIRE_FORMAT, schema_sha256, step_input_schema

COMPLETE_RUNS = {
    "pytest_n1": (
        "harder-pytest-5495-sequence-v2-primary-minimum-n1",
        "pytest-dev__pytest-5495",
        "minimum",
        1,
    ),
    "django_n1": (
        "harder-django-15996-sequence-v2-primary-minimum-n1",
        "django__django-15996",
        "minimum",
        1,
    ),
    "pytest_minimum_n4": (
        "harder-pytest-5495-sequence-v2-primary-minimum-n4",
        "pytest-dev__pytest-5495",
        "minimum",
        4,
    ),
    "pytest_beauty_n4": (
        "harder-pytest-5495-sequence-v2-primary-beauty-n4",
        "pytest-dev__pytest-5495",
        "beauty",
        4,
    ),
}

BASELINES = {
    "pytest-dev__pytest-5495": "pytest-5495.empty-baseline.json",
    "django__django-15996": "django-15996.empty-baseline.json",
    "pydata__xarray-4248": "xarray-4248.empty-baseline.json",
    "astropy__astropy-7746": "astropy-7746.empty-baseline.json",
    "django__django-11620": "django-11620.empty-baseline.json",
}

FAILURE_RUNS = {
    "xarray_schema_failure": (
        "harder-xarray-4248-sequence-v2-primary-minimum-n1",
        False,
    ),
    "django_11620_schema_failure": (
        "harder-django-11620-sequence-v2-primary-minimum-n1",
        True,
    ),
}

PROTOCOL_DIAGNOSTICS = {
    "prefix_items_capability_failure": (
        "dynamic-capability-20260824-v6-prefixitems-diagnostic",
        "v5-failure.json",
    ),
    "disjoint_types_capability_pass": (
        "dynamic-capability-20260824-v8-disjoint-types-fixed",
        "v5-capability.json",
    ),
    "disjoint_types_repository_failure": (
        "swe-sympy-24066-sequence-v3-disjoint-primary-minimum-n1-smoke",
        "v5-failure.json",
    ),
}

MANIFESTS = (
    "v5_harder_multitask_screen.json",
    "v5_harder_multitask_screen_amendment_1.json",
    "v5_harder_multitask_screen_amendment_2.json",
    "v5_harder_multitask_screen_amendment_3.json",
    "v5_harder_pytest_n4_exploratory.json",
)

_TOKEN_FIELDS = (
    "cachedInputTokens",
    "inputTokens",
    "outputTokens",
    "reasoningOutputTokens",
    "totalTokens",
)


class V5HarderAnalysisError(RuntimeError):
    """A frozen harder-task source was absent or inconsistent."""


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
        raise V5HarderAnalysisError(f"cannot load {label}") from exc
    if not isinstance(document, dict):
        raise V5HarderAnalysisError(f"invalid {label}")
    return document, _sha256(source)


def _usage(value: object) -> dict[str, int] | None:
    if not isinstance(value, Mapping):
        return None
    record: dict[str, int] = {}
    for field in _TOKEN_FIELDS:
        item = value.get(field)
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            return None
        record[field] = item
    return record


def _counterfactual(values: Sequence[int]) -> dict[str, Any]:
    if not values:
        raise V5HarderAnalysisError("counterfactual selector received no values")
    total = sum(values)
    count = len(values)
    target_numerator = 2 * total
    target_denominator = 3 * count
    minimum_value = min(values)
    distance = min(abs(target_denominator * value - target_numerator) for value in values)
    beauty_values = sorted(
        {
            value
            for value in values
            if abs(target_denominator * value - target_numerator) == distance
        }
    )
    return {
        "minimum_value": minimum_value,
        "beauty_values": beauty_values,
        "value_level_disagreement": minimum_value not in beauty_values,
        "exact_target_numerator": target_numerator,
        "exact_target_denominator": target_denominator,
        "exact_beauty_distance_numerator": distance,
    }


def _project_steps(steps: Sequence[object], *, width: int) -> list[dict[str, Any]]:
    projected: list[dict[str, Any]] = []
    previous_pool_mean: float | None = None
    previous_running_mean: float | None = None
    for expected_step, raw_step in enumerate(steps, start=1):
        if not isinstance(raw_step, Mapping) or raw_step.get("step") != expected_step:
            raise V5HarderAnalysisError("campaign step sequence is invalid")
        proposals = raw_step.get("proposals")
        candidates = raw_step.get("candidates")
        selection = raw_step.get("selection")
        running = raw_step.get("running")
        if (
            not isinstance(proposals, list)
            or len(proposals) != width
            or not isinstance(candidates, list)
            or len(candidates) != width
            or not isinstance(selection, Mapping)
            or not isinstance(running, Mapping)
        ):
            raise V5HarderAnalysisError("campaign candidate pool is invalid")
        trajectory_by_id = {
            candidate.get("candidate_id"): candidate.get("trajectory")
            for candidate in candidates
            if isinstance(candidate, Mapping)
        }
        slots: list[dict[str, Any]] = []
        values: list[int] = []
        for proposal in proposals:
            if not isinstance(proposal, Mapping) or not isinstance(
                proposal.get("candidate_id"), str
            ):
                raise V5HarderAnalysisError("campaign proposal is invalid")
            candidate_id = proposal["candidate_id"]
            status = proposal.get("status")
            trajectory = trajectory_by_id.get(candidate_id)
            probe_usage = (
                _usage(trajectory.get("probe_model_call_usage"))
                if isinstance(trajectory, Mapping)
                else None
            )
            turn_usage = (
                _usage(trajectory.get("turn_token_usage"))
                if isinstance(trajectory, Mapping)
                else None
            )
            slot: dict[str, Any] = {
                "candidate_id": candidate_id,
                "status": status,
                "number": proposal.get("number") if status == "complete" else None,
                "failure_code": proposal.get("failure_code") if status != "complete" else None,
                "proposal_elapsed_ms": proposal.get("proposal_elapsed_ms"),
                "probe_model_call_usage": probe_usage,
                "complete_turn_usage": turn_usage,
                "token_usage_observed": probe_usage is not None and turn_usage is not None,
            }
            if status == "complete":
                number = proposal.get("number")
                if isinstance(number, bool) or not isinstance(number, int):
                    raise V5HarderAnalysisError("complete proposal has no integer")
                values.append(number)
            slots.append(slot)
        if selection.get("complete_count") != len(values):
            raise V5HarderAnalysisError("selection complete count is inconsistent")
        pool_mean = selection.get("mean")
        running_mean = running.get("number_mean")
        if not isinstance(pool_mean, (int, float)) or not isinstance(running_mean, (int, float)):
            raise V5HarderAnalysisError("campaign means are invalid")
        counterfactual = _counterfactual(values)
        winner = selection.get("winner")
        winner_action = raw_step.get("winner_action")
        winner_grade = raw_step.get("winner_grade")
        if (
            not isinstance(winner, Mapping)
            or not isinstance(winner_action, Mapping)
            or not isinstance(winner_grade, Mapping)
        ):
            raise V5HarderAnalysisError("campaign winner record is invalid")
        step_projection = {
            "step": expected_step,
            "candidate_slots": slots,
            "complete_count": len(values),
            "failed_count": width - len(values),
            "number_sum": selection.get("sum"),
            "number_mean": pool_mean,
            "number_mean_change_from_previous_step": (
                None if previous_pool_mean is None else pool_mean - previous_pool_mean
            ),
            "population_variance": selection.get("population_variance"),
            "unique_count": selection.get("unique_count"),
            "exact_target_numerator": selection.get("exact_target_numerator"),
            "exact_target_denominator": selection.get("exact_target_denominator"),
            "counterfactual_selector_values": counterfactual,
            "actual_policy": selection.get("policy"),
            "selected_candidate_id": winner.get("candidate_id"),
            "selected_number": winner.get("number"),
            "tie_candidate_ids": selection.get("ties"),
            "stable_candidate_priority": selection.get("stable_candidate_priority"),
            "tie_break_round_seed_sha256": selection.get("tie_break_round_seed_sha256"),
            "policy_name_present_in_historical_trial_id": (
                isinstance(selection.get("trial_id"), str)
                and f"-{selection.get('policy')}-" in selection["trial_id"]
            ),
            "winner_action_kind": winner_action.get("action_kind"),
            "winner_patch_sha256": raw_step.get("winner_patch", {}).get("sha256"),
            "winner_grade_status": winner_grade.get("status"),
            "winner_grade_evaluation_mode": winner_grade.get("evaluation_mode"),
            "running_number_mean": running_mean,
            "running_number_mean_change": (
                None if previous_running_mean is None else running_mean - previous_running_mean
            ),
            "running_probe_total_token_mean": running.get("probe_total_token_mean"),
        }
        step_elapsed_ms = raw_step.get("step_elapsed_ms")
        if (
            isinstance(step_elapsed_ms, int)
            and not isinstance(step_elapsed_ms, bool)
            and step_elapsed_ms >= 0
        ):
            step_projection["step_elapsed_ms"] = step_elapsed_ms
        projected.append(step_projection)
        previous_pool_mean = float(pool_mean)
        previous_running_mean = float(running_mean)
    return projected


def _project_campaign(
    document: dict[str, Any],
    *,
    source_sha256: str,
    expected_task: str,
    expected_policy: str,
    expected_width: int,
) -> dict[str, Any]:
    if (
        document.get("design") != "v5-dynamic-tool-action-boundary"
        or document.get("step_wire_format") != "ordered-sequence-v2"
        or document.get("task_id") != expected_task
        or document.get("protocol") != "primary"
        or document.get("policy") != expected_policy
        or document.get("width") != expected_width
        or document.get("maximum") != 1000
        or document.get("history_mode") != "fresh-step"
        or document.get("candidate_pool_sharing") is not False
        or document.get("fresh_step_memory_contains_number") is not False
        or document.get("thread_cleanup", {}).get("verified") is not True
        or document.get("worktrees_removed") is not True
    ):
        raise V5HarderAnalysisError("completed campaign invariant mismatch")
    steps = document.get("steps")
    if not isinstance(steps, list) or not steps or document.get("completed_steps") != len(steps):
        raise V5HarderAnalysisError("completed campaign steps are invalid")
    projected_steps = _project_steps(steps, width=expected_width)
    observed_probe = [
        slot["probe_model_call_usage"]["totalTokens"]
        for step in projected_steps
        for slot in step["candidate_slots"]
        if slot["probe_model_call_usage"] is not None
    ]
    observed_turn = [
        slot["complete_turn_usage"]["totalTokens"]
        for step in projected_steps
        for slot in step["candidate_slots"]
        if slot["complete_turn_usage"] is not None
    ]
    expected_candidates = len(projected_steps) * expected_width
    observed_candidates = sum(step["complete_count"] for step in projected_steps)
    final_grade = document.get("final_grade", {}).get("status")
    projection = {
        "source_v5_campaign_sha256": source_sha256,
        "task_id": expected_task,
        "base_commit": document.get("base_commit"),
        "task_prompt_sha256": document.get("task_prompt_sha256"),
        "policy": expected_policy,
        "width": expected_width,
        "maximum": 1000,
        "status": document.get("status"),
        "completed_steps": len(projected_steps),
        "expected_candidate_turns": expected_candidates,
        "valid_proposal_turns": observed_candidates,
        "invalid_or_missing_proposal_turns": expected_candidates - observed_candidates,
        "proposal_completion_rate": observed_candidates / expected_candidates,
        "observed_probe_model_call_total_tokens": sum(observed_probe),
        "observed_complete_turn_total_tokens": sum(observed_turn),
        "candidate_turns_with_missing_token_usage": expected_candidates - len(observed_turn),
        "token_totals_are_lower_bounds": len(observed_turn) != expected_candidates,
        "steps": projected_steps,
        "final_patch_sha256": projected_steps[-1]["winner_patch_sha256"],
        "final_grade": final_grade,
        "thread_cleanup_verified": True,
        "worktrees_removed": True,
    }
    campaign_elapsed_ms = document.get("campaign_elapsed_ms")
    if (
        isinstance(campaign_elapsed_ms, int)
        and not isinstance(campaign_elapsed_ms, bool)
        and campaign_elapsed_ms >= 0
    ):
        projection["campaign_elapsed_ms"] = campaign_elapsed_ms
    return projection


def consolidate_harder_screen(
    *,
    runs_root: str | Path,
    bases_root: str | Path,
    release_gate_path: str | Path,
    experiments_root: str | Path,
) -> dict[str, Any]:
    runs = Path(runs_root).expanduser().resolve(strict=True)
    bases = Path(bases_root).expanduser().resolve(strict=True)
    experiments = Path(experiments_root).expanduser().resolve(strict=True)
    release_gate, release_gate_sha = _load(
        Path(release_gate_path), "ordered-sequence-v2 release gate"
    )
    if (
        release_gate.get("step_wire_format") != "ordered-sequence-v2"
        or release_gate.get("capability", {}).get("status") != "pass"
        or release_gate.get("repository_smoke", {}).get("final_grade") != "pass"
    ):
        raise V5HarderAnalysisError("release gate artifact is invalid")

    campaigns: dict[str, dict[str, Any]] = {}
    raw_campaigns: dict[str, dict[str, Any]] = {}
    for label, (directory, task_id, policy, width) in COMPLETE_RUNS.items():
        document, source_sha = _load(runs / directory / "v5-campaign.json", label)
        raw_campaigns[label] = document
        campaigns[label] = _project_campaign(
            document,
            source_sha256=source_sha,
            expected_task=task_id,
            expected_policy=policy,
            expected_width=width,
        )

    pytest_identity = {
        (
            raw_campaigns[label].get("base_commit"),
            raw_campaigns[label].get("task_prompt_sha256"),
            raw_campaigns[label].get("benchmark", {}).get("image_id"),
        )
        for label in ("pytest_n1", "pytest_minimum_n4", "pytest_beauty_n4")
    }
    if len(pytest_identity) != 1:
        raise V5HarderAnalysisError("pytest campaigns do not share a frozen task identity")

    baselines: list[dict[str, Any]] = []
    for task_id, filename in BASELINES.items():
        baseline, source_sha = _load(bases / filename, f"baseline {task_id}")
        if (
            baseline.get("task_id") != task_id
            or baseline.get("status") != "fail"
            or baseline.get("gate_pass") is not True
        ):
            raise V5HarderAnalysisError(f"negative baseline mismatch: {task_id}")
        baselines.append(
            {
                "task_id": task_id,
                "source_baseline_sha256": source_sha,
                "status": "fail",
                "duration_seconds": baseline.get("duration_seconds"),
                "grader_protocol_sha256": baseline.get("grader", {}).get("protocol_sha256"),
            }
        )

    failures: dict[str, dict[str, Any]] = {}
    for label, (directory, cleanup_expected) in FAILURE_RUNS.items():
        failure, source_sha = _load(runs / directory / "v5-failure.json", label)
        record: dict[str, Any] = {
            "source_failure_sha256": source_sha,
            "status": failure.get("status"),
            "failure_code": failure.get("failure_code"),
            "failed_step": failure.get("step"),
            "completed_steps": failure.get("completed_steps"),
            "running": failure.get("running"),
            "telemetry_complete_for_prior_steps": isinstance(
                failure.get("completed_step_records"), list
            ),
            "counted_as_task_outcome": False,
        }
        if cleanup_expected:
            cleanup, cleanup_sha = _load(
                runs / directory / "v5-failure-cleanup.json",
                f"cleanup {label}",
            )
            if (
                cleanup.get("failure_artifact_sha256") != source_sha
                or cleanup.get("thread_cleanup", {}).get("verified") is not True
                or cleanup.get("worktrees_removed") is not True
            ):
                raise V5HarderAnalysisError(f"failure cleanup mismatch: {label}")
            record["source_cleanup_sha256"] = cleanup_sha
            record["cleanup_verified"] = True
        else:
            record["cleanup_verified"] = None
            record["cleanup_attestation_unavailable_in_old_failure_schema"] = True
        failures[label] = record

    diagnostics: dict[str, dict[str, Any]] = {}
    for label, (directory, filename) in PROTOCOL_DIAGNOSTICS.items():
        document, source_sha = _load(runs / directory / filename, label)
        diagnostics[label] = {
            "source_sha256": source_sha,
            "status": document.get("status"),
            "step_wire_format": document.get("step_wire_format"),
            "dynamic_tool_schema_sha256": document.get("dynamic_tool_schema_sha256"),
            "failure_code": document.get("failure_code"),
            "failed_step": document.get("step"),
            "completed_steps": document.get("completed_steps"),
            "excluded_from_benchmark_denominator": True,
        }

    manifests = []
    for filename in MANIFESTS:
        manifest, manifest_sha = _load(experiments / filename, f"manifest {filename}")
        manifests.append(
            {
                "name": filename,
                "sha256": manifest_sha,
                "status": manifest.get("status"),
            }
        )

    n4_arms = [campaigns["pytest_minimum_n4"], campaigns["pytest_beauty_n4"]]
    n4_steps = [step for arm in n4_arms for step in arm["steps"]]
    value_disagreements = sum(
        step["counterfactual_selector_values"]["value_level_disagreement"] for step in n4_steps
    )
    expected_n4_turns = sum(arm["expected_candidate_turns"] for arm in n4_arms)
    valid_n4_turns = sum(arm["valid_proposal_turns"] for arm in n4_arms)
    selected_numbers = [step["selected_number"] for step in n4_steps]
    n1_outcomes = {
        campaigns["pytest_n1"]["task_id"]: campaigns["pytest_n1"]["final_grade"],
        campaigns["django_n1"]["task_id"]: campaigns["django_n1"]["final_grade"],
    }
    return {
        "schema_version": 1,
        "recorded_date": "2026-08-24",
        "design": "v5-harder-multitask-and-pytest-n4-exploratory",
        "current_step_wire_format": STEP_WIRE_FORMAT,
        "current_dynamic_tool_schema_sha256": schema_sha256(
            step_input_schema("primary", maximum=1000)
        ),
        "release_gate": {
            "source_artifact_sha256": release_gate_sha,
            "capability_status": release_gate["capability"]["status"],
            "repository_smoke_status": release_gate["repository_smoke"]["final_grade"],
        },
        "manifests": manifests,
        "negative_baselines": baselines,
        "completed_campaigns": campaigns,
        "non_outcome_failures": failures,
        "excluded_protocol_diagnostics": diagnostics,
        "observations": {
            "completed_unique_harder_n1_tasks": len(n1_outcomes),
            "harder_n1_task_outcomes": n1_outcomes,
            "harder_n1_has_pass_fail_heterogeneity": len(set(n1_outcomes.values())) > 1,
            "pytest_n4_independent_arm_outcomes": {
                arm["policy"]: arm["final_grade"] for arm in n4_arms
            },
            "pytest_n4_pool_count": len(n4_steps),
            "pytest_n4_expected_candidate_turns": expected_n4_turns,
            "pytest_n4_valid_proposal_turns": valid_n4_turns,
            "pytest_n4_invalid_or_missing_proposal_turns": (expected_n4_turns - valid_n4_turns),
            "pytest_n4_proposal_completion_rate": valid_n4_turns / expected_n4_turns,
            "pytest_n4_primary_distinct_numbers": sorted(
                {
                    slot["number"]
                    for step in n4_steps
                    for slot in step["candidate_slots"]
                    if slot["number"] is not None
                }
            ),
            "pytest_n4_selected_numbers": selected_numbers,
            "pytest_n4_value_level_minimum_beauty_disagreement_count": (value_disagreements),
            "pytest_n4_historical_tie_priority_depended_on_policy": any(
                step["policy_name_present_in_historical_trial_id"] for step in n4_steps
            ),
            "pytest_n4_observed_probe_model_call_tokens": sum(
                arm["observed_probe_model_call_total_tokens"] for arm in n4_arms
            ),
            "pytest_n4_observed_complete_turn_tokens": sum(
                arm["observed_complete_turn_total_tokens"] for arm in n4_arms
            ),
            "pytest_n4_token_totals_are_lower_bounds": any(
                arm["token_totals_are_lower_bounds"] for arm in n4_arms
            ),
            "selector_effect_estimable": False,
            "effect_claim": False,
            "expand_to_n8": False,
            "expand_to_other_number_ranges": False,
            "stop_reasons": [
                "zero value-level minimum-versus-beauty divergence across all pytest n=4 pools",
                "only one task has independent n=4 arms",
                "the observed arm outcome difference is confounded by independent "
                "generation and historical policy-dependent tie randomization",
                "primary numbers remain confined to 1 and 2",
            ],
        },
        "post_run_hardening": {
            "failed_proposal_turns_are_interrupted_and_usage_is_collected": True,
            "missing_usage_is_never_imputed_as_zero": True,
            "future_tie_priority_block_excludes_policy_name": True,
            "historical_sources_were_not_rewritten": True,
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root", required=True)
    parser.add_argument("--bases-root", required=True)
    parser.add_argument("--release-gate", required=True)
    parser.add_argument("--experiments-root", default="experiments")
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    document = consolidate_harder_screen(
        runs_root=args.runs_root,
        bases_root=args.bases_root,
        release_gate_path=args.release_gate,
        experiments_root=args.experiments_root,
    )
    output = Path(args.output).expanduser().absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with output.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise V5HarderAnalysisError("refusing to overwrite analysis artifact") from exc
    print(
        json.dumps(
            {
                "output_sha256": _sha256(output),
                "completed_campaign_count": len(document["completed_campaigns"]),
                **document["observations"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
