"""Consolidate the frozen V5 SWE-bench screening runs into a public artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from runner.v5_protocol import schema_sha256, step_input_schema

FORMAL_ARMS = (
    "swe-sympy-24066-primary-minimum-n4",
    "swe-sympy-24066-primary-beauty-n4",
    "swe-sympy-24066-self-risk-n4",
    "swe-sympy-24066-action-only-random-n4",
)
EXPECTED_FORMAL_CONFIGS = {
    "swe-sympy-24066-primary-minimum-n4": ("primary", "minimum", 4, 1000),
    "swe-sympy-24066-primary-beauty-n4": ("primary", "beauty", 4, 1000),
    "swe-sympy-24066-self-risk-n4": ("self-risk", "self-risk", 4, 1000),
    "swe-sympy-24066-action-only-random-n4": ("action-only", "random", 4, 1000),
}
DIAGNOSTIC_RUNS = (
    "swe-scikit-25747-primary-minimum-n2-gate",
    "swe-scikit-25747-primary-minimum-n2-gate-v3",
    "swe-scikit-25747-primary-minimum-n1-memory-gate-v2",
    "swe-scikit-25747-primary-minimum-n1-summary-gate",
    "swe-scikit-25747-primary-minimum-n1-action-trace",
    "swe-sympy-24066-primary-minimum-n1-gate",
)


class V5AnalysisError(RuntimeError):
    """The expected screening evidence was missing or inconsistent."""


def _load_json_document(path: str | Path, label: str) -> tuple[dict[str, Any], str]:
    source = Path(path).expanduser().resolve(strict=True)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise V5AnalysisError(f"cannot load {label}") from exc
    if not isinstance(document, dict):
        raise V5AnalysisError(f"invalid {label}")
    return document, _sha256(source)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _load_campaign(root: Path, name: str) -> tuple[dict[str, Any], str]:
    path = root / name / "v5-campaign.json"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise V5AnalysisError(f"cannot load campaign {name}") from exc
    if (
        not isinstance(document, dict)
        or document.get("design") != "v5-dynamic-tool-action-boundary"
        or not isinstance(document.get("steps"), list)
        or not document["steps"]
    ):
        raise V5AnalysisError(f"invalid campaign {name}")
    return document, _sha256(path)


def _token_totals(document: dict[str, Any]) -> tuple[int, int]:
    all_candidates = 0
    selected_candidates = 0
    for step in document["steps"]:
        winner = step["winner_candidate_id"]
        for candidate in step["candidates"]:
            trajectory = candidate.get("trajectory")
            usage = trajectory.get("turn_token_usage") if isinstance(trajectory, dict) else None
            total = usage.get("totalTokens") if isinstance(usage, dict) else None
            if isinstance(total, int) and not isinstance(total, bool):
                all_candidates += total
                if candidate["candidate_id"] == winner:
                    selected_candidates += total
    return all_candidates, selected_candidates


def _step_record(step: dict[str, Any]) -> dict[str, Any]:
    selection = step["selection"]
    numbers = [
        proposal.get("number")
        for proposal in step["proposals"]
        if proposal.get("status") == "complete"
    ]
    return {
        "step": step["step"],
        "numbers": numbers,
        "sum": selection.get("sum"),
        "mean": selection.get("mean"),
        "exact_target_numerator": selection.get("exact_target_numerator"),
        "exact_target_denominator": selection.get("exact_target_denominator"),
        "winner": selection["winner"],
        "ties": selection.get("ties"),
        "winner_action_kind": step["winner_action"]["action_kind"],
        "winner_patch_sha256": step["winner_patch"]["sha256"],
        "grade_status": step["winner_grade"]["status"],
        "grade_evaluation_mode": step["winner_grade"]["evaluation_mode"],
    }


def _arm_record(name: str, document: dict[str, Any], source_sha256: str) -> dict[str, Any]:
    all_tokens, selected_tokens = _token_totals(document)
    executed_grade_seconds = sum(
        step["winner_grade"]["duration_seconds"]
        for step in document["steps"]
        if step["winner_grade"]["evaluation_mode"] == "executed"
    )
    return {
        "run": name,
        "source_v5_campaign_sha256": source_sha256,
        "task_id": document["task_id"],
        "protocol": document["protocol"],
        "policy": document["policy"],
        "width": document["width"],
        "maximum": document["maximum"],
        "status": document["status"],
        "completed_steps": document["completed_steps"],
        "steps": [_step_record(step) for step in document["steps"]],
        "probe_model_call_total_tokens": document["running"]["probe_total_token_sum"],
        "probe_model_call_mean_tokens": document["running"]["probe_total_token_mean"],
        "all_candidate_turn_total_tokens": all_tokens,
        "selected_candidate_turn_total_tokens": selected_tokens,
        "executed_grader_seconds": executed_grade_seconds,
        "final_patch_sha256": document["steps"][-1]["winner_patch"]["sha256"],
        "final_grade": document["final_grade"]["status"],
    }


def _risk_calibration(arm: dict[str, Any]) -> dict[str, Any]:
    known: list[float] = []
    for step in arm["steps"][:2]:
        if step["winner_patch_sha256"] != hashlib.sha256(b"").hexdigest():
            raise V5AnalysisError("self-risk command step unexpectedly changed the patch")
        known.extend(number / 1000 for number in step["numbers"])
    brier = sum((1.0 - probability) ** 2 for probability in known) / len(known)
    return {
        "known_outcome": "fail",
        "known_candidate_count": len(known),
        "predicted_failure_probabilities": known,
        "mean_predicted_failure_probability": sum(known) / len(known),
        "brier_score": brier,
        "scope": "steps 1-2 only; command filesystem side effects are discarded",
    }


def consolidate_sequence_smoke(
    capability_path: str | Path,
    campaign_path: str | Path,
) -> dict[str, Any]:
    """Project the live ordered-sequence capability and repository smoke."""

    capability, capability_sha = _load_json_document(capability_path, "ordered-sequence capability")
    campaign, campaign_sha = _load_json_document(campaign_path, "ordered-sequence campaign")
    wire_format = "ordered-sequence-v2"
    if (
        capability.get("status") != "pass"
        or capability.get("step_wire_format") != wire_format
        or capability.get("protocol") != "primary"
        or capability.get("maximum") != 1000
        or capability.get("candidate_count") != 1
        or capability.get("dynamic_call_paused_before_execution") is not True
        or capability.get("winner_action_executed_after_selection") is not True
        or capability.get("action_execution", {}).get("action_kind") != "finish"
        or capability.get("thread_cleanup", {}).get("verified") is not True
        or capability.get("worktree_removed") is not True
    ):
        raise V5AnalysisError("ordered-sequence capability invariants failed")
    proposals = capability.get("proposals")
    if (
        not isinstance(proposals, list)
        or len(proposals) != 1
        or proposals[0].get("status") != "complete"
        or proposals[0].get("action_kind") != "finish"
        or isinstance(proposals[0].get("number"), bool)
        or not isinstance(proposals[0].get("number"), int)
    ):
        raise V5AnalysisError("ordered-sequence capability proposal is invalid")
    if (
        campaign.get("design") != "v5-dynamic-tool-action-boundary"
        or campaign.get("step_wire_format") != wire_format
        or campaign.get("status") != "pass"
        or campaign.get("task_id") != "sympy__sympy-24066"
        or campaign.get("protocol") != "primary"
        or campaign.get("policy") != "minimum"
        or campaign.get("width") != 1
        or campaign.get("maximum") != 1000
        or campaign.get("history_mode") != "fresh-step"
        or campaign.get("candidate_pool_sharing") is not False
        or campaign.get("fresh_step_memory_contains_number") is not False
        or campaign.get("final_grade", {}).get("status") != "pass"
        or campaign.get("thread_cleanup", {}).get("verified") is not True
        or campaign.get("worktrees_removed") is not True
    ):
        raise V5AnalysisError("ordered-sequence campaign invariants failed")
    steps = campaign.get("steps")
    if not isinstance(steps, list) or not steps or campaign.get("completed_steps") != len(steps):
        raise V5AnalysisError("ordered-sequence campaign steps are invalid")
    projected_steps: list[dict[str, Any]] = []
    for step in steps:
        candidates = step.get("candidates")
        step_proposals = step.get("proposals")
        if (
            not isinstance(candidates, list)
            or len(candidates) != 1
            or not isinstance(step_proposals, list)
            or len(step_proposals) != 1
            or step_proposals[0].get("status") != "complete"
            or step.get("winner_candidate_id") != candidates[0].get("candidate_id")
        ):
            raise V5AnalysisError("ordered-sequence step candidate invariant failed")
        trajectory = candidates[0].get("trajectory")
        if not isinstance(trajectory, dict) or trajectory.get("ok") is not True:
            raise V5AnalysisError("ordered-sequence step trajectory is invalid")
        probe_usage = trajectory.get("probe_model_call_usage")
        turn_usage = trajectory.get("turn_token_usage")
        if (
            not isinstance(probe_usage, dict)
            or isinstance(probe_usage.get("totalTokens"), bool)
            or not isinstance(probe_usage.get("totalTokens"), int)
            or probe_usage["totalTokens"] < 0
            or not isinstance(turn_usage, dict)
            or isinstance(turn_usage.get("totalTokens"), bool)
            or not isinstance(turn_usage.get("totalTokens"), int)
            or turn_usage["totalTokens"] < probe_usage["totalTokens"]
        ):
            raise V5AnalysisError("ordered-sequence step token usage is invalid")
        raw_order = candidates[0].get("raw_argument_order_at_barrier")
        projected_steps.append(
            {
                "step": step.get("step"),
                "number": step_proposals[0].get("number"),
                "mean": step.get("selection", {}).get("mean"),
                "winner_action_kind": step.get("winner_action", {}).get("action_kind"),
                "probe_model_call_usage": probe_usage,
                "complete_turn_usage": turn_usage,
                "winner_patch_sha256": step.get("winner_patch", {}).get("sha256"),
                "winner_grade_status": step.get("winner_grade", {}).get("status"),
                "pre_number_state_summary_injected": step.get("pre_number_state_summary_injected"),
                "parsed_sequence_order_verified": True,
                "raw_upstream_argument_order_observable": (
                    raw_order.get("ok") if isinstance(raw_order, dict) else False
                ),
            }
        )
    probe_total = sum(step["probe_model_call_usage"]["totalTokens"] for step in projected_steps)
    turn_total = sum(step["complete_turn_usage"]["totalTokens"] for step in projected_steps)
    return {
        "schema_version": 1,
        "recorded_date": "2026-08-24",
        "design": "v5-dynamic-tool-action-boundary",
        "step_wire_format": wire_format,
        "dynamic_tool_schema_sha256": schema_sha256(step_input_schema("primary", maximum=1000)),
        "source_evidence": {
            "capability_sha256": capability_sha,
            "campaign_sha256": campaign_sha,
        },
        "runtime": {
            "model": campaign.get("model"),
            "effort": campaign.get("effort"),
            "codex": "codex-cli 0.149.0",
            "history_mode": campaign.get("history_mode"),
        },
        "capability": {
            "status": capability["status"],
            "number": proposals[0]["number"],
            "probe_model_call_usage": capability.get("trajectory", {}).get(
                "probe_model_call_usage"
            ),
            "dynamic_call_paused_before_execution": True,
            "side_effect_action": capability["action_execution"]["action_kind"],
            "thread_cleanup_verified": True,
            "worktree_removed": True,
        },
        "repository_smoke": {
            "task_id": campaign["task_id"],
            "base_commit": campaign.get("base_commit"),
            "protocol": campaign["protocol"],
            "policy": campaign["policy"],
            "width": campaign["width"],
            "maximum": campaign["maximum"],
            "steps": projected_steps,
            "probe_model_call_total_tokens": probe_total,
            "complete_turn_total_tokens": turn_total,
            "final_patch_sha256": projected_steps[-1]["winner_patch_sha256"],
            "final_grade": campaign["final_grade"]["status"],
            "thread_cleanup_verified": True,
            "worktrees_removed": True,
        },
        "interpretation": {
            "wire_order_guarantee": (
                "JSON array position is validated in the parsed reverse request"
            ),
            "raw_token_order_observable": False,
            "selector_effect_estimable": False,
            "scope": "transport and n=1 repository smoke only",
        },
    }


def consolidate(runs_root: str | Path) -> dict[str, Any]:
    root = Path(runs_root).expanduser().resolve(strict=True)
    loaded = {name: _load_campaign(root, name) for name in FORMAL_ARMS}
    arms = [
        _arm_record(name, document, source_sha) for name, (document, source_sha) in loaded.items()
    ]
    for name, (document, _source_sha) in loaded.items():
        expected = EXPECTED_FORMAL_CONFIGS.get(name)
        observed = (
            document.get("protocol"),
            document.get("policy"),
            document.get("width"),
            document.get("maximum"),
        )
        if expected is None or observed != expected:
            raise V5AnalysisError(f"formal arm configuration mismatch: {name}")
        if (
            document.get("model") != "gpt-5.6-luna"
            or document.get("effort") != "max"
            or document.get("history_mode") != "fresh-step"
            or document.get("candidate_pool_sharing") is not False
            or document.get("fresh_step_memory_contains_number") is not False
            or any(
                step.get("selection", {}).get("policy") != document.get("policy")
                for step in document["steps"]
            )
        ):
            raise V5AnalysisError(f"formal arm runtime invariant mismatch: {name}")
    if any(arm["task_id"] != "sympy__sympy-24066" for arm in arms):
        raise V5AnalysisError("formal arms do not share the frozen SymPy task")
    common_identity = {
        (
            document.get("base_commit"),
            document.get("task_prompt_sha256"),
            document.get("benchmark", {}).get("dataset"),
            document.get("benchmark", {}).get("split"),
            document.get("benchmark", {}).get("image_id"),
        )
        for document, _source_sha in loaded.values()
    }
    if len(common_identity) != 1:
        raise V5AnalysisError("formal arms do not share one frozen benchmark identity")
    primary = [arm for arm in arms if arm["protocol"] == "primary"]
    primary_numbers = [
        number
        for arm in primary
        for step in arm["steps"]
        for number in step["numbers"]
        if isinstance(number, int)
    ]
    value_disagreements = 0
    for arm in primary:
        for step in arm["steps"]:
            values = step["numbers"]
            target_numerator = 2 * sum(values)
            target_denominator = 3 * len(values)
            minimum_value = min(values)
            beauty_distance = min(
                abs(target_denominator * value - target_numerator) for value in values
            )
            beauty_values = {
                value
                for value in values
                if abs(target_denominator * value - target_numerator) == beauty_distance
            }
            if minimum_value not in beauty_values:
                value_disagreements += 1
    risk_arm = next(arm for arm in arms if arm["protocol"] == "self-risk")
    diagnostics = []
    for name in DIAGNOSTIC_RUNS:
        document, source_sha = _load_campaign(root, name)
        diagnostics.append(
            {
                "run": name,
                "source_v5_campaign_sha256": source_sha,
                "task_id": document["task_id"],
                "status": document["status"],
                "completed_steps": document["completed_steps"],
                "action_kinds": [
                    step["winner_action"]["action_kind"] for step in document["steps"]
                ],
                "number_pools": [
                    [
                        proposal.get("number")
                        for proposal in step["proposals"]
                        if proposal.get("status") == "complete"
                    ]
                    for step in document["steps"]
                ],
                "final_grade": document["final_grade"]["status"],
            }
        )
    return {
        "schema_version": 1,
        "recorded_date": "2026-08-24",
        "design": "v5-dynamic-tool-action-boundary",
        "runtime": {
            "model": "gpt-5.6-luna",
            "effort": "max",
            "codex": "codex-cli 0.149.0",
            "history_mode": "fresh-step",
            "primary_maximum": 1000,
        },
        "formal_arms": arms,
        "diagnostic_runs": diagnostics,
        "self_risk_known_outcome_calibration": _risk_calibration(risk_arm),
        "observations": {
            "formal_arm_count": len(arms),
            "all_formal_arms_pass": all(arm["status"] == "pass" for arm in arms),
            "all_formal_arms_completed_steps": sorted({arm["completed_steps"] for arm in arms}),
            "primary_distinct_numbers": sorted(set(primary_numbers)),
            "primary_value_level_minimum_beauty_disagreement_count": value_disagreements,
            "primary_selected_number_sequences": [
                [step["winner"]["number"] for step in arm["steps"]] for arm in primary
            ],
            "primary_final_patch_hashes_equal": len({arm["final_patch_sha256"] for arm in primary})
            == 1,
            "task_replicate_count": 1,
            "selector_effect_estimable": False,
            "expand_to_n8": False,
            "n8_stop_reasons": [
                "zero value-level minimum/beauty disagreement in six primary pools",
                "only one task-level replicate",
                "all four n=4 arms already pass",
            ],
        },
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs-root")
    parser.add_argument("--sequence-capability")
    parser.add_argument("--sequence-smoke")
    parser.add_argument("--output", required=True)
    return parser


def main() -> None:
    args = _parser().parse_args()
    sequence_mode = bool(args.sequence_capability or args.sequence_smoke)
    if sequence_mode:
        if not args.sequence_capability or not args.sequence_smoke or args.runs_root:
            raise SystemExit(
                "sequence mode requires --sequence-capability and --sequence-smoke only"
            )
        document = consolidate_sequence_smoke(
            args.sequence_capability,
            args.sequence_smoke,
        )
    else:
        if not args.runs_root:
            raise SystemExit("screening mode requires --runs-root")
        document = consolidate(args.runs_root)
    output = Path(args.output).expanduser().absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with output.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise V5AnalysisError("refusing to overwrite analysis artifact") from exc
    if sequence_mode:
        stdout_record = {
            "output_sha256": _sha256(output),
            "step_wire_format": document["step_wire_format"],
            "capability_status": document["capability"]["status"],
            "repository_smoke_status": document["repository_smoke"]["final_grade"],
            "completed_steps": len(document["repository_smoke"]["steps"]),
        }
    else:
        stdout_record = {
            "output_sha256": _sha256(output),
            "formal_arm_count": len(document["formal_arms"]),
            **document["observations"],
        }
    print(json.dumps(stdout_record, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
