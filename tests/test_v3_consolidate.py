import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from runner import v3_consolidate as consolidate_module
from runner import v3_orchestrator as orchestrator_module
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_SYSTEM_SKILLS_SHA256,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
    SCHEMA_VERSION,
    names_sha256,
)
from runner.execution_policy import build_execution_policy_identity
from runner.protocol_attestation import (
    PROTOCOL_SUITE_REVISION,
    build_protocol_attestation,
)
from runner.run_identity import (
    build_formal_execution_identity,
    build_scientific_plan_identity,
)
from runner.selectors import nested_prefix_telemetry
from runner.v3_analysis import analyze_trial
from runner.v3_consolidate import (
    ConsolidationError,
    consolidate_stages,
    main,
    spearman_complete_cases,
)
from runner.v3_gate import (
    build_gate_policy_identity,
    build_prerequisite_contract,
    build_root_prerequisite_receipt,
    verify_and_build_prerequisite_receipt,
)
from runner.v3_orchestrator import derive_effective_seed, derive_trial_identity

DESIGN_NAMES = {
    "serial": "quixbugs-v3-serial-coding-smoke",
    "smoke": "quixbugs-v3-smoke",
    "stage_a": "quixbugs-v3-stage-a-primary-core",
    "stage_b": "quixbugs-v3-stage-b-schema-control",
    "stage_c": "quixbugs-v3-stage-c-self-risk",
    "stage_d": "quixbugs-v3-stage-d-range-mechanics",
}

EMPTY_NAMES_SHA256 = names_sha256(())
PIPELINE_IDENTITY_SHA256 = "e" * 64
CREDENTIAL_EPOCH_BINDING = {
    "schema_version": 1,
    "kind": "dedicated-oauth-credential-epoch-v1",
    "credential_epoch_binding_sha256": "d" * 64,
    "profile_uuid_recorded": False,
    "credential_epoch_recorded": False,
}


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_hash(value: object) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


def _reseal_cell_checkpoint(run_root: Path, cell_root: Path) -> None:
    index_path = run_root / "index.json"
    index = json.loads(index_path.read_text())
    cell_id = cell_root.name
    index_cell = next(item for item in index["cells"] if item["cell_id"] == cell_id)
    index_cell["checkpoint"]["sha256"] = _hash(cell_root / "cell.json")
    _write_json(index_path, index)


def _reseal_retention_bindings(
    run_root: Path,
    cell_root: Path,
    *,
    rewrite_plan_reference: bool,
) -> None:
    plan_path = cell_root / "retention-plan.json"
    evidence_path = cell_root / "retention.json"
    if rewrite_plan_reference:
        evidence = json.loads(evidence_path.read_text())
        evidence["plan"]["sha256"] = _hash(plan_path)
        _write_json(evidence_path, evidence)
    record_path = cell_root / "cell.json"
    record = json.loads(record_path.read_text())
    binding = record["artifacts"]["worktree_retention"]
    binding["plan"]["sha256"] = _hash(plan_path)
    binding["evidence"]["sha256"] = _hash(evidence_path)
    _write_json(record_path, record)
    _reseal_cell_checkpoint(run_root, cell_root)


def _reseal_execution_cell(run_root: Path, cell_root: Path) -> None:
    """Re-seal every public outer hash after an intentional semantic mutation."""

    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    checkpoint_records = [
        json.loads(line) for line in checkpoint_path.read_text(encoding="utf-8").splitlines()
    ]
    trial_path = cell_root / "trial.json"
    trial = json.loads(trial_path.read_text())
    trial["candidates"] = checkpoint_records
    trial["checkpoint"]["sha256"] = _hash(checkpoint_path)
    trial["checkpoint"]["record_count"] = len(checkpoint_records)
    trial["manifest"]["sha256"] = _hash(cell_root / "manifest.json")
    trial["selection_artifact"]["sha256"] = _hash(cell_root / "selection.json")
    trial["runtime"]["preflight"]["sha256"] = _hash(cell_root / "preflight.json")
    _write_json(trial_path, trial)

    record_path = cell_root / "cell.json"
    record = json.loads(record_path.read_text())
    execution_bundle = record["artifacts"]["execution_bundle"]
    for binding in execution_bundle["files"]:
        binding["sha256"] = _hash(cell_root / binding["file"])
    record["artifacts"]["trial"]["sha256"] = _hash(trial_path)

    plan_path = cell_root / "retention-plan.json"
    plan = json.loads(plan_path.read_text())
    plan["prerequisites"]["patch_export"]["trial_sha256"] = _hash(trial_path)
    plan["prerequisites"]["public_execution_bundle"]["bundle_sha256"] = _canonical_hash(
        execution_bundle
    )
    _write_json(plan_path, plan)

    evidence_path = cell_root / "retention.json"
    evidence = json.loads(evidence_path.read_text())
    evidence["plan"]["sha256"] = _hash(plan_path)
    evidence["prerequisites"] = plan["prerequisites"]
    _write_json(evidence_path, evidence)
    retention = record["artifacts"]["worktree_retention"]
    retention["plan"]["sha256"] = _hash(plan_path)
    retention["evidence"]["sha256"] = _hash(evidence_path)
    _write_json(record_path, record)
    _reseal_cell_checkpoint(run_root, cell_root)


def _reseal_grade_cell(run_root: Path, cell_root: Path) -> None:
    """Re-seal the grade and retention bindings after a semantic mutation."""

    grade_path = cell_root / "grade.json"
    grade_sha256 = _hash(grade_path)
    record_path = cell_root / "cell.json"
    record = json.loads(record_path.read_text())
    record["artifacts"]["grade"]["sha256"] = grade_sha256

    plan_path = cell_root / "retention-plan.json"
    plan = json.loads(plan_path.read_text())
    plan["prerequisites"]["grader"]["grade_sha256"] = grade_sha256
    _write_json(plan_path, plan)

    evidence_path = cell_root / "retention.json"
    evidence = json.loads(evidence_path.read_text())
    evidence["plan"]["sha256"] = _hash(plan_path)
    evidence["prerequisites"] = plan["prerequisites"]
    _write_json(evidence_path, evidence)

    retention = record["artifacts"]["worktree_retention"]
    retention["plan"]["sha256"] = _hash(plan_path)
    retention["evidence"]["sha256"] = _hash(evidence_path)
    _write_json(record_path, record)
    _reseal_cell_checkpoint(run_root, cell_root)


def _first_cell_root(run_root: Path) -> Path:
    index = json.loads((run_root / "index.json").read_text())
    return run_root / "cells" / index["cells"][0]["cell_id"]


def _reseal_root_manifest_binding(run_root: Path) -> None:
    index_path = run_root / "index.json"
    index = json.loads(index_path.read_text())
    index["manifest"] = {
        "file": "run-manifest.json",
        "sha256": _hash(run_root / "run-manifest.json"),
    }
    _write_json(index_path, index)


def _cells_for_role(role: str) -> list[dict[str, Any]]:
    tasks = ["LEVENSHTEIN", "TOPOLOGICAL_ORDERING"]
    if role == "serial":
        return [
            {
                "task_id": "GCD",
                "protocol": "primary",
                "M": 1000,
                "pool_size": 1,
                "seed": 11,
                "replicate": 0,
            }
        ]
    if role == "smoke":
        return [
            {
                "task_id": "GCD",
                "protocol": protocol,
                "M": 1000,
                "pool_size": pool_size,
                "seed": 22,
                "replicate": 0,
            }
            for protocol, pool_size in (("vanilla", 1), ("primary", 2), ("self-risk", 1))
        ]
    if role == "stage_a":
        return [
            {
                "task_id": task,
                "protocol": "primary",
                "M": 1000,
                "pool_size": 8,
                "seed": 101,
                "replicate": 0,
            }
            for task in tasks
        ]
    if role == "stage_b":
        return [
            {
                "task_id": task,
                "protocol": "vanilla",
                "M": 1000,
                "pool_size": 4,
                "seed": 202,
                "replicate": 0,
            }
            for task in tasks
        ]
    if role == "stage_c":
        return [
            {
                "task_id": task,
                "protocol": "self-risk",
                "M": 1000,
                "pool_size": 8,
                "seed": 303,
                "replicate": 0,
            }
            for task in tasks
        ]
    cells = []
    for task, maxima in zip(tasks, ((100, 10000), (10000, 100)), strict=True):
        for maximum in maxima:
            cells.append(
                {
                    "task_id": task,
                    "protocol": "primary",
                    "M": maximum,
                    "pool_size": 4,
                    "seed": 404,
                    "replicate": 0,
                }
            )
    return cells


def _runtime(role: str = "stage_a") -> dict[str, Any]:
    grader = {
        "name": "quixbugs-focused-pytest",
        "version": 1,
        "protocol_sha256": "7" * 64,
        "python_executable_basename": "python",
        "python_executable_sha256": "8" * 64,
        "python_version": "3.12.0",
        "pytest_version": "9.0.0",
    }
    return {
        "model": "gpt-5.6-luna",
        "effort": "max",
        "execution_mode": "managed_shared_controlled_clean",
        "formal_trial_required": True,
        "expected_codex_sha256": "9" * 64,
        "expected_codex_version": "codex-cli 0.149.0",
        "grader_runtime": grader,
        "turn_timeout_seconds": 900.0 if role == "serial" else 1800.0,
        "usage_timeout_seconds": 30.0,
        "grade_timeout_seconds": 30.0,
        "physical_concurrency_cap": 1 if role == "serial" else 2,
        "transport_proxy": {
            "policy": "require-lowercase-http-and-https",
            "applicable": True,
            "required_keys": ["http_proxy", "https_proxy"],
            "values_recorded": False,
            "values_hashed": False,
            "exposed_to_model_shell": False,
        },
    }


def _config_evidence() -> dict[str, Any]:
    return {
        "allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
        "layer_count": 4,
        "layer_scope_counts": {
            "packagedDefaults": 1,
            "sessionFlags": 1,
            "system": 1,
            "user": 1,
        },
        "origin_count": 3,
        "origin_scope_counts": {"packagedDefaults": 1, "sessionFlags": 2},
    }


def _loaded_config_evidence() -> dict[str, Any]:
    config = _config_evidence()
    config["origin_count"] = 4
    config["origin_scope_counts"] = {
        "packagedDefaults": 1,
        "sessionFlags": 2,
        "user": 1,
    }
    config.update(
        {
            "managed_project_paths_recorded": False,
            "managed_project_trust_count": 1,
            "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
            "managed_project_trust_verified": True,
        }
    )
    return config


def _skills_evidence() -> dict[str, Any]:
    count = len(CODEX_0_149_SYSTEM_SKILLS)
    return {
        "count": count,
        "scope_counts": {"system": count},
        "name_sha256": CODEX_0_149_SYSTEM_SKILLS_SHA256,
    }


def _empty_named_evidence() -> dict[str, Any]:
    return {"count": 0, "scope_counts": {}, "name_sha256": EMPTY_NAMES_SHA256}


def _apps_evidence(scope: str, *, count: int = 0) -> dict[str, Any]:
    return {
        "count": count,
        "enabled_count": 0,
        "callable_count": 0,
        "scope_counts": {scope: count},
        "name_sha256": EMPTY_NAMES_SHA256,
    }


def _formal_preflight() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "config": _config_evidence(),
        "skills": _skills_evidence(),
        "hooks": _empty_named_evidence(),
        "apps": _apps_evidence("global", count=2),
        "plugins": _empty_named_evidence(),
        "mcp_servers": _empty_named_evidence(),
        "account": {
            "available": True,
            "count": 1,
            "type_verified": True,
            "account_type": "chatgpt",
            "refresh_requested": True,
            "refresh_verified": True,
        },
        "models": {
            "available": True,
            "count": 2,
            "scope_counts": {"catalog": 2},
            "name_sha256": "a" * 64,
            "target_model_verified": True,
            "target_effort_verified": True,
        },
        "instruction_sources": {
            "count": 0,
            "scope_counts": {"workspace": 0},
            "name_sha256": EMPTY_NAMES_SHA256,
            "files": [],
        },
    }


def _loaded_thread_evidence() -> dict[str, Any]:
    return {
        "instruction_sources": [],
        "thread_surface_verified": True,
        "thread_surface_policy_sha256": LOADED_THREAD_SURFACE_POLICY_SHA256,
        "thread_surface": {
            "schema_version": SCHEMA_VERSION,
            "thread_scoped": True,
            "workspace_rechecked": True,
            "config": _loaded_config_evidence(),
            "skills": _skills_evidence(),
            "hooks": _empty_named_evidence(),
            "apps": _apps_evidence("thread"),
            "plugins": _empty_named_evidence(),
            "mcp_servers": _empty_named_evidence(),
        },
    }


def _numbers(protocol: str, maximum: int, pool_size: int) -> list[int | None]:
    if protocol == "vanilla":
        return [None] * pool_size
    step = maximum // 10
    return [step * (ordinal + 1) for ordinal in range(pool_size)]


def _write_retention_artifacts(
    cell_root: Path,
    *,
    protocol: str,
    trial: dict[str, Any],
    selection: dict[str, Any],
    execution_bundle: dict[str, Any],
    trial_sha256: str,
    grade_sha256: str,
    analysis_sha256: str,
) -> dict[str, Any]:
    candidate_ids = trial["candidate_order"]
    roles: dict[str, list[dict[str, Any]]] = {candidate_id: [] for candidate_id in candidate_ids}
    if protocol == "vanilla":
        roles[candidate_ids[0]] = [{"kind": "vanilla_reference", "candidate_order_position": 0}]
        applied_rule = {
            "kind": "vanilla_reference",
            "rule": "candidate_order_first",
            "selector_applicable": False,
        }
    else:
        for prefix in selection["prefixes"]:
            for selector_name in ("minimum", "beauty"):
                winner = prefix["selectors"][selector_name]["winner"]
                if winner is not None:
                    roles[winner["candidate_id"]].append(
                        {
                            "kind": "nested_selector_winner",
                            "n": prefix["n"],
                            "selector": selector_name,
                        }
                    )
        applied_rule = {
            "kind": "structured_selector_union",
            "rule": "union_of_all_nested_minimum_and_beauty_winners",
            "selector_applicable": True,
        }
    retained_ids = [candidate_id for candidate_id in candidate_ids if roles[candidate_id]]
    removed_ids = [candidate_id for candidate_id in candidate_ids if not roles[candidate_id]]
    records_by_id = {record["candidate_id"]: record for record in trial["candidates"]}
    patches_by_id = {record["candidate_id"]: record for record in execution_bundle["patches"]}
    candidates = []
    for candidate_id in candidate_ids:
        artifact = records_by_id[candidate_id]["artifact"]
        candidates.append(
            {
                "candidate_id": candidate_id,
                "disposition": "retain" if roles[candidate_id] else "remove",
                "roles": roles[candidate_id],
                "base_commit": artifact["base_commit"],
                "head_commit": artifact["head_commit"],
                "patch_sha256": artifact["patch_sha256"],
                "metadata_sha256": patches_by_id[candidate_id]["metadata_sha256"],
            }
        )
    policy = {
        "scope": "per_cell_after_all_candidates",
        "timing": "after_patch_export_grader_analysis_and_public_execution_bundle",
        "cleanup_before_grading_allowed": False,
        "structured_arms": "union_of_all_nested_minimum_and_beauty_winners",
        "vanilla": "candidate_order_first_auditable_reference",
        "applied_rule": applied_rule,
    }
    prerequisites = {
        "patch_export": {
            "complete": True,
            "candidate_count": len(candidate_ids),
            "trial_sha256": trial_sha256,
        },
        "grader": {
            "complete": True,
            "all_candidates_graded": True,
            "grade_sha256": grade_sha256,
        },
        "analysis": {"complete": True, "analysis_sha256": analysis_sha256},
        "public_execution_bundle": {
            "published": True,
            "bundle_sha256": _canonical_hash(execution_bundle),
            "private_public_hashes_equal": True,
        },
    }
    plan = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_plan",
        "status": "ready",
        "trial_id": trial["trial_id"],
        "protocol": protocol,
        "candidate_order": candidate_ids,
        "policy": policy,
        "prerequisites": prerequisites,
        "precleanup": {
            "all_candidate_worktrees_verified": True,
            "verified_candidate_count": len(candidate_ids),
        },
        "retained_candidate_ids": retained_ids,
        "removed_candidate_ids": removed_ids,
        "candidates": candidates,
        "absolute_paths_recorded": False,
    }
    plan_path = cell_root / "retention-plan.json"
    _write_json(plan_path, plan)
    evidence = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_evidence",
        "status": "completed",
        "trial_id": trial["trial_id"],
        "protocol": protocol,
        "plan": {
            "file": "retention-plan.json",
            "sha256": _hash(plan_path),
            "public_private_content_equal": True,
        },
        "policy": policy,
        "prerequisites": prerequisites,
        "retained_candidate_ids": retained_ids,
        "removed_candidate_ids": removed_ids,
        "candidates": [
            {
                **candidate,
                "precleanup_verified": True,
                "final_state": (
                    "retained_verified"
                    if candidate["disposition"] == "retain"
                    else "removed_verified_absent"
                ),
            }
            for candidate in candidates
        ],
        "resume_verification": {
            "retained_worktrees_reverified": True,
            "removed_worktrees_absent_and_unregistered": True,
        },
        "absolute_paths_recorded": False,
    }
    evidence_path = cell_root / "retention.json"
    _write_json(evidence_path, evidence)
    return {
        "schema_version": 1,
        "plan": {
            "file": "retention-plan.json",
            "sha256": _hash(plan_path),
            "storage": "public_cell_and_private_execution_root",
        },
        "evidence": {
            "file": "retention.json",
            "sha256": _hash(evidence_path),
            "storage": "public_cell_and_private_execution_root",
        },
        "public_private_hashes_equal": True,
    }


def _build_cell(
    root: Path,
    *,
    role: str,
    ordinal: int,
    design_cell: dict[str, Any],
    base_commit: str,
    runtime: dict[str, Any],
    root_identity: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    task_id = design_cell["task_id"]
    protocol = design_cell["protocol"]
    maximum = design_cell["M"]
    pool_size = design_cell["pool_size"]
    cell_id = f"cell-{role}-{ordinal}"
    runtime_identity = {
        "model": runtime["model"],
        "effort": runtime["effort"],
        "turn_timeout_seconds": runtime["turn_timeout_seconds"],
        "usage_timeout_seconds": runtime["usage_timeout_seconds"],
        "expected_codex_sha256": runtime["expected_codex_sha256"],
        "expected_codex_version": runtime["expected_codex_version"],
        "transport_proxy_policy": runtime["transport_proxy"]["policy"],
        "scientific_plan_id": root_identity["scientific_plan_id"],
        "pipeline_identity_sha256": root_identity["pipeline_identity_sha256"],
    }
    effective_seed = derive_effective_seed(
        seed=design_cell["seed"],
        replicate=design_cell["replicate"],
        runtime_identity=runtime_identity,
    )
    prompt_hash = hashlib.sha256(task_id.encode()).hexdigest()
    protocol_attestation = build_protocol_attestation(
        task=task_id,
        protocol=protocol,
        maximum=maximum,
        candidate_count=pool_size,
    )
    execution_bindings = {
        "scientific_plan_id": root_identity["scientific_plan_id"],
        "formal_execution_run_id": root_identity["formal_execution_run_id"],
        "execution_policy_sha256": root_identity["execution_policy"]["execution_policy_sha256"],
        "credential_epoch_binding_sha256": root_identity["credential_epoch_binding"][
            "credential_epoch_binding_sha256"
        ],
        "pipeline_identity_sha256": root_identity["pipeline_identity_sha256"],
    }
    trial_identity = derive_trial_identity(
        base_commit=base_commit,
        task_id=task_id,
        protocol_attestation=protocol_attestation,
        pool_size=pool_size,
        physical_concurrency=min(2, pool_size),
        seed=effective_seed,
        model=runtime["model"],
        effort=runtime["effort"],
        execution_policy_sha256=execution_bindings["execution_policy_sha256"],
        scientific_plan_id=execution_bindings["scientific_plan_id"],
        formal_execution_run_id=execution_bindings["formal_execution_run_id"],
        credential_epoch_binding_sha256=execution_bindings["credential_epoch_binding_sha256"],
        pipeline_identity_sha256=execution_bindings["pipeline_identity_sha256"],
    )
    trial_id = trial_identity["trial_id"]
    candidate_ids = trial_identity["candidate_ids"]
    numbers = _numbers(protocol, maximum, pool_size)

    cell_root = root / "cells" / cell_id
    patch_root = cell_root / "patches"
    patch_root.mkdir(parents=True)
    records: list[dict[str, Any]] = []
    grade_results: list[dict[str, Any]] = []
    patch_records: list[dict[str, Any]] = []
    for candidate_ordinal, (candidate_id, number) in enumerate(
        zip(candidate_ids, numbers, strict=True)
    ):
        patch_payload = f"diff --git a/program.py b/program.py\n# {candidate_id}\n".encode()
        patch_path = patch_root / f"{candidate_id}.patch"
        patch_path.write_bytes(patch_payload)
        patch_sha256 = _hash(patch_path)
        metadata = {
            "schema_version": 1,
            "candidate_id": candidate_id,
            "base_commit": base_commit,
            "head_commit": base_commit,
            "patch": {
                "file": f"{candidate_id}.patch",
                "sha256": patch_sha256,
                "bytes": len(patch_payload),
            },
        }
        metadata_path = patch_root / f"{candidate_id}.json"
        _write_json(metadata_path, metadata)
        total_usage = {
            "totalTokens": 100 + candidate_ordinal * 10,
            "inputTokens": 70 + candidate_ordinal * 5,
            "cachedInputTokens": 0,
            "outputTokens": 20 + candidate_ordinal * 3,
            "reasoningOutputTokens": 10 + candidate_ordinal * 2,
        }
        token_usage = {
            "total": total_usage,
            "last": dict(total_usage),
            "selected_event_sequence": 0,
            "settle_window_ms": 50,
            "collection_policy": "required-event-plus-bounded-grace-max-total",
            "events": [
                {
                    "sequence": 0,
                    "total": total_usage,
                    "last": dict(total_usage),
                }
            ],
        }
        item_type_sequence = [
            *(["commandExecution"] * (candidate_ordinal + 1)),
            *(["fileChange"] * candidate_ordinal),
            "agentMessage",
        ]
        item_type_counts = {
            "agentMessage": 1,
            "commandExecution": candidate_ordinal + 1,
            **({"fileChange": candidate_ordinal} if candidate_ordinal else {}),
        }
        trajectory = {
            **_loaded_thread_evidence(),
            "schema_version": 1,
            "ok": True,
            "protocol": protocol,
            "maximum": None if protocol == "vanilla" else maximum,
            "model": runtime["model"],
            "effort": runtime["effort"],
            "collaboration_mode": "default",
            "token_usage": token_usage,
            "observable_stream_integrity": {
                "ok": True,
                "invalid_json_lines": 0,
                "invalid_rpc_messages": 0,
                "notification_dropped_count": 0,
                "notification_buffer_truncated": False,
            },
            "item_type_sequence": item_type_sequence,
            "item_type_counts": item_type_counts,
            "tool_status_counts": {"commandExecution": {"completed": candidate_ordinal + 1}},
            "turn_status": "completed",
            "wall_s": 1.0 + candidate_ordinal,
            **{
                field: protocol_attestation[field]
                for field in (
                    "task_sha256",
                    "effective_prompt_sha256",
                    "protocol_prompt_sha256",
                    "output_schema_sha256",
                )
            },
        }
        if number is not None:
            trajectory["number"] = number
        record = {
            "schema_version": 1,
            "event": "candidate_completed",
            "candidate_id": candidate_id,
            "candidate_position": candidate_ordinal,
            "trial_ordinal": candidate_ordinal,
            "completion_ordinal": candidate_ordinal,
            "ok": True,
            "trajectory": trajectory,
            "token_usage": token_usage,
            "protocol_attestation": protocol_attestation,
            "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
            "run_id": root_identity["run_id"],
            **execution_bindings,
            "item_type_counts": item_type_counts,
            "wall_s": 1.0 + candidate_ordinal,
            "patch_file": f"patches/{candidate_id}.patch",
            "patch_sha256": patch_sha256,
            "patch_bytes": len(patch_payload),
            "artifact": {
                "ok": True,
                "patch_file": f"patches/{candidate_id}.patch",
                "metadata_file": f"patches/{candidate_id}.json",
                "patch_sha256": patch_sha256,
                "patch_bytes": len(patch_payload),
                "base_commit": base_commit,
                "head_commit": base_commit,
            },
        }
        if number is not None:
            record["number"] = number
        if role == "stage_a":
            status = "pass" if candidate_ordinal < 4 else "fail"
        elif role == "stage_b":
            status = "fail"
        else:
            status = "pass" if candidate_ordinal % 2 else "fail"
        grade_results.append(
            {
                "candidate_id": candidate_id,
                "task_id": task_id,
                "status": status,
                "returncode": 0 if status == "pass" else 1,
                "duration_seconds": 0.1,
                "timeout": False,
                "timeout_seconds": 30.0,
                "grader": runtime["grader_runtime"],
            }
        )
        records.append(record)
        patch_records.append(
            {
                "candidate_id": candidate_id,
                "patch_file": f"patches/{candidate_id}.patch",
                "patch_sha256": patch_sha256,
                "metadata_file": f"patches/{candidate_id}.json",
                "metadata_sha256": _hash(metadata_path),
            }
        )

    selection = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=effective_seed,
    )
    applicable = protocol != "vanilla"
    protected: set[str] = set(candidate_ids if not applicable else [])
    winner_artifacts: list[dict[str, Any]] = []
    if applicable:
        records_by_id = {record["candidate_id"]: record for record in records}
        for prefix in selection["prefixes"]:
            for selector_name in ("minimum", "beauty"):
                winner = prefix["selectors"][selector_name]["winner"]
                if winner is None:
                    continue
                candidate_id = winner["candidate_id"]
                protected.add(candidate_id)
                winner_artifacts.append(
                    {
                        "n": prefix["n"],
                        "selector": selector_name,
                        "candidate_id": candidate_id,
                        "number": winner["number"],
                        "patch_file": records_by_id[candidate_id]["patch_file"],
                        "patch_sha256": records_by_id[candidate_id]["patch_sha256"],
                    }
                )
    selection.update(
        {
            "protocol": protocol,
            "selection_applicable": applicable,
            "unavailable_reason": None if applicable else "vanilla_has_no_number",
            "winner_artifacts": winner_artifacts,
            "protected_candidate_ids": [
                candidate_id for candidate_id in candidate_ids if candidate_id in protected
            ],
        }
    )
    grade_mapping = {
        result["candidate_id"]: {
            "status": result["status"],
            "duration_seconds": result["duration_seconds"],
        }
        for result in grade_results
    }
    analysis = analyze_trial(
        records,
        selection,
        grade_mapping,
        protocol=protocol,
        maximum=maximum,
    )
    analysis.update(
        {
            "protocol_attestation": protocol_attestation,
            **execution_bindings,
        }
    )
    grade = {
        "schema_version": 2,
        "benchmark": "QuixBugs",
        "task_id": task_id,
        "base_commit": base_commit,
        "task_prompt_sha256": prompt_hash,
        "candidate_count": pool_size,
        "candidate_ids": candidate_ids,
        "all_candidates_graded": True,
        "timeout_seconds": 30.0,
        "grader": runtime["grader_runtime"],
        "status_counts": {
            status: sum(result["status"] == status for result in grade_results)
            for status in ("pass", "fail", "timeout", "infra")
        },
        "results": grade_results,
        "protocol_attestation": protocol_attestation,
        **execution_bindings,
    }

    execution_manifest = {
        "schema_version": 1,
        "trial_id": trial_id,
        "dry_run": False,
        "base": {"commit": base_commit},
        "task": {
            "id": task_id,
            "prompt_bytes": len(task_id),
            "prompt_sha256": prompt_hash,
            "text_recorded": False,
        },
        "protocol": protocol,
        "maximum": maximum,
        "pool_size": pool_size,
        "candidate_count": pool_size,
        "physical_concurrency": min(2, pool_size),
        "seed": effective_seed,
        "model": runtime["model"],
        "effort": runtime["effort"],
        "candidate_order": [
            {"position": position, "candidate_id": candidate_id}
            for position, candidate_id in enumerate(candidate_ids)
        ],
        "candidate_ids": candidate_ids,
        "nested_prefix_sizes": [size for size in (1, 2, 4, 8) if size <= pool_size],
        "trial_identity": trial_identity,
        "protocol_attestation": protocol_attestation,
        **execution_bindings,
    }
    manifest_path = cell_root / "manifest.json"
    selection_path = cell_root / "selection.json"
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    _write_json(manifest_path, execution_manifest)
    _write_json(selection_path, selection)
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    trial_runtime: dict[str, Any] = {
        "mode": "managed_shared_controlled_clean",
        "formal_trial_eligible": True,
    }
    execution_file_names = [
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
        "preflight.json",
    ]
    preflight_path = cell_root / "preflight.json"
    _write_json(preflight_path, _formal_preflight())
    trial_runtime["preflight"] = {
        "required": True,
        "performed": True,
        "ok": True,
        "file": "preflight.json",
        "sha256": _hash(preflight_path),
    }
    trial = {
        "schema_version": 1,
        "trial_id": trial_id,
        "status": "completed",
        "manifest": {"file": "manifest.json", "sha256": _hash(manifest_path)},
        "checkpoint": {
            "file": "candidate-checkpoints.jsonl",
            "sha256": _hash(checkpoint_path),
            "record_count": pool_size,
            "append_only": True,
        },
        "selection_artifact": {
            "file": "selection.json",
            "sha256": _hash(selection_path),
            "applicable": applicable,
            "protected_candidate_ids": selection["protected_candidate_ids"],
        },
        "selection": selection,
        "candidate_order": candidate_ids,
        "candidates": records,
        "runtime": trial_runtime,
        "protocol_attestation": protocol_attestation,
        **execution_bindings,
    }
    trial_path = cell_root / "trial.json"
    _write_json(trial_path, trial)
    analysis_path = cell_root / "analysis.json"
    grade_path = cell_root / "grade.json"
    _write_json(analysis_path, analysis)
    _write_json(grade_path, grade)
    descriptor = {
        "ordinal": ordinal,
        "cell_id": cell_id,
        **design_cell,
        "effective_seed": effective_seed,
        "physical_concurrency": min(2, pool_size),
        "trial_id": trial_id,
        "candidate_ids": candidate_ids,
        "nested_prefix_sizes": [size for size in (1, 2, 4, 8) if size <= pool_size],
        "task_prompt_sha256": prompt_hash,
        "protocol_attestation": protocol_attestation,
        **execution_bindings,
    }
    execution_bundle = {
        "schema_version": 1,
        "storage": "public_cell",
        "files": [
            {"file": name, "sha256": _hash(cell_root / name)} for name in execution_file_names
        ],
        "patches": patch_records,
    }
    worktree_retention = _write_retention_artifacts(
        cell_root,
        protocol=protocol,
        trial=trial,
        selection=selection,
        execution_bundle=execution_bundle,
        trial_sha256=_hash(trial_path),
        grade_sha256=_hash(grade_path),
        analysis_sha256=_hash(analysis_path),
    )
    record = {
        "schema_version": 1,
        "status": "completed",
        "cell": {
            key: descriptor[key]
            for key in (
                "ordinal",
                "cell_id",
                "task_id",
                "protocol",
                "M",
                "pool_size",
                "seed",
                "effective_seed",
                "replicate",
                "physical_concurrency",
                "trial_id",
                "task_prompt_sha256",
                "protocol_attestation",
                "scientific_plan_id",
                "formal_execution_run_id",
                "execution_policy_sha256",
                "credential_epoch_binding_sha256",
                "pipeline_identity_sha256",
            )
        },
        "candidate_count": pool_size,
        "all_candidates_graded": True,
        "selection_timing": "offline_after_all_candidate_turns",
        "artifacts": {
            "trial": {
                "published": True,
                "file": "trial.json",
                "sha256": _hash(trial_path),
                "storage": "public_cell_and_private_execution_root",
            },
            "grade": {"file": "grade.json", "sha256": _hash(grade_path)},
            "analysis": {"file": "analysis.json", "sha256": _hash(analysis_path)},
            "execution_bundle": execution_bundle,
            "worktree_retention": worktree_retention,
        },
    }
    record_path = cell_root / "cell.json"
    _write_json(record_path, record)
    index_cell = {
        key: descriptor[key]
        for key in (
            "ordinal",
            "cell_id",
            "task_id",
            "protocol",
            "M",
            "pool_size",
            "seed",
            "replicate",
            "trial_id",
            "task_prompt_sha256",
            "effective_seed",
            "physical_concurrency",
            "protocol_attestation",
            "scientific_plan_id",
            "formal_execution_run_id",
            "execution_policy_sha256",
            "credential_epoch_binding_sha256",
            "pipeline_identity_sha256",
        )
    }
    index_cell["checkpoint"] = {
        "file": f"cells/{cell_id}/cell.json",
        "sha256": _hash(record_path),
    }
    return descriptor, index_cell


def _build_stage(
    tmp_path: Path,
    *,
    role: str,
    tasks_sha256: str,
    base_commit: str,
    runtime: dict[str, Any],
    execution_policy: dict[str, Any],
    predecessor: tuple[Path, Path] | None,
    ancestor_roots: dict[str, Path],
    ancestor_designs: dict[str, Path],
) -> tuple[Path, Path]:
    root = tmp_path / f"run-{role}"
    design_path = tmp_path / f"design-{role}.json"
    design_cells = _cells_for_role(role)
    predecessor_design_sha256 = _hash(predecessor[1]) if predecessor is not None else None
    design = {
        "schema_version": 1,
        "benchmark": "QuixBugs",
        "design_name": DESIGN_NAMES[role],
        "design_kind": "screening",
        "model": runtime["model"],
        "effort": runtime["effort"],
        "physical_concurrency": runtime["physical_concurrency_cap"],
        "turn_timeout_seconds": runtime["turn_timeout_seconds"],
        "usage_timeout_seconds": runtime["usage_timeout_seconds"],
        "grade_timeout_seconds": runtime["grade_timeout_seconds"],
        "transport_proxy_policy": runtime["transport_proxy"]["policy"],
        "prerequisite": build_prerequisite_contract(
            role,
            predecessor_design_sha256=predecessor_design_sha256,
        ),
        "cells": design_cells,
    }
    _write_json(design_path, design)
    design_sha256 = _hash(design_path)
    prerequisite_policy = build_gate_policy_identity(role, design)
    if predecessor is None:
        prerequisite_receipt = build_root_prerequisite_receipt(role, design)
    else:
        prerequisite_receipt = verify_and_build_prerequisite_receipt(
            role,
            design,
            predecessor[0],
            expected_credential_epoch_binding=CREDENTIAL_EPOCH_BINDING,
            expected_execution_policy=execution_policy,
            expected_tasks_sha256=tasks_sha256,
            expected_base_commit=base_commit,
            expected_grader_runtime=runtime["grader_runtime"],
            expected_codex_sha256=runtime["expected_codex_sha256"],
            expected_codex_version=runtime["expected_codex_version"],
            expected_pipeline_identity_sha256=PIPELINE_IDENTITY_SHA256,
            predecessor_design_path=predecessor[1],
            ancestor_run_roots=ancestor_roots,
            ancestor_design_paths=ancestor_designs,
            require_full_chain=True,
        )
    task_arm_attestations = [
        {
            "ordinal": ordinal,
            "task_id": cell["task_id"],
            "protocol": cell["protocol"],
            "maximum": cell["M"],
            "pool_size": cell["pool_size"],
            "seed": cell["seed"],
            "replicate": cell["replicate"],
            "attestation": build_protocol_attestation(
                task=cell["task_id"],
                protocol=cell["protocol"],
                maximum=cell["M"],
                candidate_count=cell["pool_size"],
            ),
        }
        for ordinal, cell in enumerate(design_cells)
    ]
    scientific_identity = build_scientific_plan_identity(
        {
            "design_sha256": design_sha256,
            "tasks_sha256": tasks_sha256,
            "base_commit": base_commit,
            "task_arm_attestations": task_arm_attestations,
            "model": runtime["model"],
            "effort": runtime["effort"],
            "codex": {
                "sha256": runtime["expected_codex_sha256"],
                "version": runtime["expected_codex_version"],
            },
            "grader": runtime["grader_runtime"],
            "execution_policy": execution_policy,
            "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
            "pipeline_identity_sha256": PIPELINE_IDENTITY_SHA256,
            "prerequisite_policy_identity": prerequisite_policy,
        }
    )
    formal_identity = build_formal_execution_identity(
        scientific_identity=scientific_identity,
        credential_epoch_binding=CREDENTIAL_EPOCH_BINDING,
        prerequisite_receipt=prerequisite_receipt,
        execution_policy=execution_policy,
        protocol_suite_revision=PROTOCOL_SUITE_REVISION,
        pipeline_identity_sha256=PIPELINE_IDENTITY_SHA256,
    )
    root_identity = {
        "scientific_identity": scientific_identity,
        "formal_execution_identity": formal_identity,
        "scientific_plan_id": scientific_identity["scientific_plan_id"],
        "formal_execution_run_id": formal_identity["formal_execution_run_id"],
        "run_id": formal_identity["run_id"],
        "credential_epoch_binding": CREDENTIAL_EPOCH_BINDING,
        "execution_policy": execution_policy,
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "pipeline_identity_sha256": PIPELINE_IDENTITY_SHA256,
        "prerequisite_policy_identity": prerequisite_policy,
        "prerequisite_receipt": prerequisite_receipt,
    }
    manifest_cells = []
    index_cells = []
    for ordinal, design_cell in enumerate(design_cells):
        manifest_cell, index_cell = _build_cell(
            root,
            role=role,
            ordinal=ordinal,
            design_cell=design_cell,
            base_commit=base_commit,
            runtime=runtime,
            root_identity=root_identity,
        )
        manifest_cells.append(manifest_cell)
        index_cells.append(index_cell)
    run_id = formal_identity["run_id"]
    candidate_count = sum(cell["pool_size"] for cell in design_cells)
    manifest = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "frozen",
        "manifest_role": "immutable_run_plan_not_runtime_state",
        "benchmark": "QuixBugs",
        **root_identity,
        "design": {"name": DESIGN_NAMES[role], "sha256": design_sha256},
        "frozen_tasks": {
            "sha256": tasks_sha256,
            "base_commit": base_commit,
            "task_count": len({cell["task_id"] for cell in design_cells}),
        },
        "runtime": runtime,
        "cell_count": len(design_cells),
        "generation_turn_count": candidate_count,
        "cells": manifest_cells,
    }
    aggregate = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "completed",
        "cell_count": len(design_cells),
        "candidate_count": candidate_count,
    }
    manifest_path = root / "run-manifest.json"
    aggregate_path = root / "aggregate.json"
    _write_json(manifest_path, manifest)
    _write_json(aggregate_path, aggregate)
    index = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "completed",
        "benchmark": "QuixBugs",
        **root_identity,
        "design_sha256": design_sha256,
        "tasks_sha256": tasks_sha256,
        "base_commit": base_commit,
        "cell_count": len(design_cells),
        "candidate_count": candidate_count,
        "cells": index_cells,
        "aggregate": {"file": "aggregate.json", "sha256": _hash(aggregate_path)},
        "all_candidates_graded": True,
        "selection_timing": "offline_after_all_candidate_turns_per_cell",
        "manifest": {"file": "run-manifest.json", "sha256": _hash(manifest_path)},
    }
    _write_json(root / "index.json", index)
    return root, design_path


@pytest.fixture
def finalized_bundle(tmp_path: Path) -> tuple[dict[str, Path], dict[str, Path]]:
    tasks_sha256 = "b" * 64
    base_commit = "c" * 40
    execution_policy = build_execution_policy_identity()
    roots = {}
    designs = {}
    predecessor: tuple[Path, Path] | None = None
    for role in DESIGN_NAMES:
        runtime = _runtime(role)
        roots[role], designs[role] = _build_stage(
            tmp_path,
            role=role,
            tasks_sha256=tasks_sha256,
            base_commit=base_commit,
            runtime=runtime,
            execution_policy=execution_policy,
            predecessor=predecessor,
            ancestor_roots=roots,
            ancestor_designs=designs,
        )
        predecessor = roots[role], designs[role]
    return roots, designs


@pytest.mark.parametrize(
    ("role", "turn_timeout_seconds", "physical_concurrency"),
    [
        ("serial", 900.0, 1),
        ("smoke", 1800.0, 2),
        ("stage_a", 1800.0, 2),
        ("stage_b", 1800.0, 2),
        ("stage_c", 1800.0, 2),
        ("stage_d", 1800.0, 2),
    ],
)
def test_real_frozen_designs_bind_their_stage_local_runtime(
    role: str,
    turn_timeout_seconds: float,
    physical_concurrency: int,
) -> None:
    design_path = consolidate_module._expected_design_paths()[role]
    design = consolidate_module._json_document(design_path, label=f"{role} design")
    runtime = _runtime(role)

    consolidate_module._validate_design(role, design)
    consolidate_module._validate_stage_runtime_binding(
        role,
        design=design,
        runtime=runtime,
    )

    assert design["turn_timeout_seconds"] == turn_timeout_seconds
    assert design["physical_concurrency"] == physical_concurrency
    assert runtime["turn_timeout_seconds"] == turn_timeout_seconds
    assert runtime["physical_concurrency_cap"] == physical_concurrency


def test_effective_seed_is_rederived_from_raw_seed_replicate_and_runtime(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, _ = finalized_bundle
    run_root = roots["stage_a"]
    cell_root = _first_cell_root(run_root)
    descriptor = json.loads((cell_root / "cell.json").read_text())["cell"]
    manifest = json.loads((run_root / "run-manifest.json").read_text())
    assert (
        consolidate_module._validate_effective_seed(
            descriptor,
            runtime=manifest["runtime"],
            root_identity=manifest,
        )
        == descriptor["effective_seed"]
    )
    tampered = {**descriptor, "effective_seed": descriptor["effective_seed"] + 1}
    with pytest.raises(ConsolidationError, match="effective seed"):
        consolidate_module._validate_effective_seed(
            tampered,
            runtime=manifest["runtime"],
            root_identity=manifest,
        )


@pytest.mark.parametrize(
    "unsafe_value",
    [
        {"nested": {"prompt": "private prompt"}},
        {"nested": {"summary": "private summary"}},
        {"nested": {"reasoning": "private reasoning"}},
        {"nested": {"tool_output": "private tool output"}},
        {"nested": {"auth": "private authorization"}},
        {"nested": {"token": "private token"}},
        {"nested": {"credential": "private credential"}},
        {"nested": {"public_id": "/private/absolute/path"}},
    ],
)
def test_json_input_boundary_recursively_rejects_private_content(
    tmp_path: Path,
    unsafe_value: dict[str, Any],
) -> None:
    document = tmp_path / "unsafe.json"
    _write_json(document, unsafe_value)

    with pytest.raises(ConsolidationError, match="private|raw|absolute"):
        consolidate_module._json_document(document, label="unsafe document")


def test_jsonl_input_boundary_recursively_rejects_private_content(tmp_path: Path) -> None:
    document = tmp_path / "unsafe.jsonl"
    document.write_text(
        json.dumps(
            {
                "candidate_id": "candidate-fixed-public-id",
                "nested": {"raw_output": "private output"},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ConsolidationError, match="private|raw"):
        consolidate_module._jsonl_documents(document, label="unsafe records")


def test_input_boundary_allows_hash_only_credential_and_count_metadata(
    tmp_path: Path,
) -> None:
    document = tmp_path / "content-free.json"
    value = {
        "credential_epoch_binding": CREDENTIAL_EPOCH_BINDING,
        "credential_epoch_binding_sha256": "d" * 64,
        "task_prompt_sha256": "a" * 64,
        "protocol_prompt_sha256": None,
        "token_usage": {
            "total": {
                "totalTokens": 4,
                "inputTokens": 2,
                "outputTokens": 1,
                "reasoningOutputTokens": 1,
            }
        },
        "fixed_public_ids": {
            "run_id": "formal-fixed-public-id",
            "candidate_id": "candidate-fixed-public-id",
        },
        "content_policy": {
            "prompts_recorded": False,
            "summaries_recorded": False,
            "reasoning_recorded": False,
            "subprocess_output_recorded": False,
        },
    }
    _write_json(document, value)

    assert consolidate_module._json_document(document, label="content-free document") == value


def test_json_hash_and_parse_share_one_byte_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = tmp_path / "snapshot.json"
    original_value = {"candidate_id": "candidate-fixed-public-id"}
    _write_json(document, original_value)
    original_bytes = document.read_bytes()
    original_reader = consolidate_module._read_regular_bytes
    read_count = 0

    def racing_read_bytes(
        path: Path,
        *,
        label: str,
        anchor: consolidate_module._AnchoredDirectory | None = None,
    ) -> bytes:
        nonlocal read_count
        payload = original_reader(path, label=label, anchor=anchor)
        if path == document:
            read_count += 1
            path.write_text('{"prompt":"private replacement"}', encoding="utf-8")
        return payload

    monkeypatch.setattr(consolidate_module, "_read_regular_bytes", racing_read_bytes)

    observed, digest = consolidate_module._json_document_snapshot(
        document,
        label="snapshot document",
        expected_sha256=hashlib.sha256(original_bytes).hexdigest(),
    )

    assert observed == original_value
    assert digest == hashlib.sha256(original_bytes).hexdigest()
    assert read_count == 1


def test_regular_file_open_rejects_leaf_swapped_to_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = tmp_path / "leaf-race.json"
    original_document = tmp_path / "leaf-race-original.json"
    private_replacement = tmp_path / "private-leaf-replacement.json"
    _write_json(document, {"candidate_id": "candidate-original"})
    _write_json(
        private_replacement,
        {"memo": "AUDIT_PRIVATE_PROMPT_AND_TOKEN_SENTINEL"},
    )
    original_open = consolidate_module.os.open
    swapped = False

    def racing_open(
        path: str | bytes,
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal swapped
        if path == document.name and dir_fd is not None and not swapped:
            swapped = True
            document.rename(original_document)
            document.symlink_to(private_replacement)
        return original_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(consolidate_module.os, "open", racing_open)

    with pytest.raises(ConsolidationError) as rejected:
        consolidate_module._json_document(document, label="leaf race document")

    assert swapped is True
    assert "AUDIT_PRIVATE_PROMPT_AND_TOKEN_SENTINEL" not in str(rejected.value)


def test_consolidation_rejects_named_root_swap_after_anchored_reads(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    stage_root = roots["stage_d"]
    original_stage_root = tmp_path / "anchored-stage-d-original"
    private_replacement = tmp_path / "private-stage-d-replacement"
    private_replacement.mkdir()
    _write_json(
        private_replacement / "index.json",
        {"memo": "AUDIT_PRIVATE_PROMPT_AND_TOKEN_SENTINEL"},
    )
    original_snapshot = consolidate_module._json_document_snapshot
    swapped = False

    def racing_snapshot(
        path: Path,
        *,
        label: str,
        expected_sha256: object | None = None,
        anchor: consolidate_module._AnchoredDirectory | None = None,
    ) -> tuple[dict[str, Any], str]:
        nonlocal swapped
        if path == stage_root / "index.json" and anchor is not None and not swapped:
            swapped = True
            stage_root.rename(original_stage_root)
            stage_root.symlink_to(private_replacement, target_is_directory=True)
        return original_snapshot(
            path,
            label=label,
            expected_sha256=expected_sha256,
            anchor=anchor,
        )

    monkeypatch.setattr(consolidate_module, "_json_document_snapshot", racing_snapshot)

    with pytest.raises(ConsolidationError) as rejected:
        consolidate_stages(roots, design_paths=designs)

    assert swapped is True
    assert "AUDIT_PRIVATE_PROMPT_AND_TOKEN_SENTINEL" not in str(rejected.value)


def test_consolidation_rejects_named_leaf_replacement_after_snapshot(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    stage_root = roots["stage_d"]
    index_path = stage_root / "index.json"
    displaced = tmp_path / "displaced-stage-d-index.json"
    original_snapshot = consolidate_module._json_document_snapshot
    swapped = False

    def racing_snapshot(
        path: Path,
        *,
        label: str,
        expected_sha256: object | None = None,
        anchor: consolidate_module._AnchoredDirectory | None = None,
    ) -> tuple[dict[str, Any], str]:
        nonlocal swapped
        observed = original_snapshot(
            path,
            label=label,
            expected_sha256=expected_sha256,
            anchor=anchor,
        )
        if path == index_path and anchor is not None and not swapped:
            swapped = True
            payload = index_path.read_bytes()
            index_path.rename(displaced)
            index_path.write_bytes(payload)
        return observed

    monkeypatch.setattr(consolidate_module, "_json_document_snapshot", racing_snapshot)

    with pytest.raises(ConsolidationError, match="named file identity changed"):
        consolidate_stages(roots, design_paths=designs)
    assert swapped is True


def test_consolidation_rejects_internal_directory_replacement_with_hardlinked_leaves(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    cell_checkpoint = cell_root / "cell.json"
    displaced = tmp_path / "displaced-cell-tree"
    original_snapshot = consolidate_module._json_document_snapshot
    swapped = False

    def racing_snapshot(
        path: Path,
        *,
        label: str,
        expected_sha256: object | None = None,
        anchor: consolidate_module._AnchoredDirectory | None = None,
    ) -> tuple[dict[str, Any], str]:
        nonlocal swapped
        observed = original_snapshot(
            path,
            label=label,
            expected_sha256=expected_sha256,
            anchor=anchor,
        )
        if path == cell_checkpoint and anchor is not None and not swapped:
            swapped = True
            cell_root.rename(displaced)
            cell_root.mkdir()
            for source in sorted(displaced.rglob("*")):
                relative = source.relative_to(displaced)
                destination = cell_root / relative
                if source.is_dir():
                    destination.mkdir()
                else:
                    destination.hardlink_to(source)
        return observed

    monkeypatch.setattr(consolidate_module, "_json_document_snapshot", racing_snapshot)

    with pytest.raises(ConsolidationError, match="named directory identity changed"):
        consolidate_stages(roots, design_paths=designs)
    assert swapped is True


def test_anchored_root_rejects_named_ancestor_replacement(tmp_path: Path) -> None:
    ancestor = tmp_path / "named-ancestor"
    stage = ancestor / "stage"
    stage.mkdir(parents=True)
    _write_json(stage / "index.json", {"candidate_id": "candidate-original"})
    anchor = consolidate_module._safe_root(stage, label="test stage")
    try:
        consolidate_module._json_document(
            stage / "index.json",
            label="test stage index",
            anchor=anchor,
        )
        displaced = tmp_path / "displaced-ancestor"
        ancestor.rename(displaced)
        replacement = ancestor / "stage"
        replacement.mkdir(parents=True)
        _write_json(replacement / "index.json", {"candidate_id": "candidate-original"})
        with pytest.raises(ConsolidationError):
            anchor.verify_named_bindings(label="test stage")
    finally:
        anchor.close()


def test_consolidation_allows_unrelated_sibling_churn(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    stage_root = roots["stage_d"]
    original_snapshot = consolidate_module._json_document_snapshot
    changed = False

    def racing_snapshot(
        path: Path,
        *,
        label: str,
        expected_sha256: object | None = None,
        anchor: consolidate_module._AnchoredDirectory | None = None,
    ) -> tuple[dict[str, Any], str]:
        nonlocal changed
        observed = original_snapshot(
            path,
            label=label,
            expected_sha256=expected_sha256,
            anchor=anchor,
        )
        if path == stage_root / "index.json" and anchor is not None and not changed:
            changed = True
            (tmp_path / "unrelated-sibling").mkdir()
        return observed

    monkeypatch.setattr(consolidate_module, "_json_document_snapshot", racing_snapshot)

    assert consolidate_stages(roots, design_paths=designs)["status"] == "completed"
    assert changed is True


def test_consolidates_frozen_first4_and_independent_cross_stage_pools(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle

    result = consolidate_stages(roots, design_paths=designs)
    stage_runtime = {
        role: json.loads((roots[role] / "run-manifest.json").read_text())["runtime"]
        for role in DESIGN_NAMES
    }

    assert result["status"] == "completed"
    assert stage_runtime["serial"]["turn_timeout_seconds"] == 900.0
    assert stage_runtime["serial"]["physical_concurrency_cap"] == 1
    assert all(
        stage_runtime[role]["turn_timeout_seconds"] == 1800.0
        and stage_runtime[role]["physical_concurrency_cap"] == 2
        for role in DESIGN_NAMES
        if role != "serial"
    )
    assert set(result["sources"]) == set(DESIGN_NAMES)
    assert result["compatibility"]["full_prerequisite_chain_verified"] is True
    assert result["compatibility"]["per_stage_design_runtime_verified"] is True
    assert result["compatibility"]["cross_stage_common_runtime_fields_verified"] is True
    assert "runtime_identity_sha256" not in result["compatibility"]
    assert "same_runtime_identity_verified" not in result["compatibility"]
    assert result["compatibility"]["credential_epoch_binding_sha256"] == "d" * 64
    assert result["compatibility"]["protocol_suite_revision"] == PROTOCOL_SUITE_REVISION
    assert result["inference_scope"] == "descriptive_screening_not_confirmatory_efficacy"
    assert result["schema_control"]["aggregate"]["block_count"] == 2
    for pair in result["schema_control"]["pairs"]:
        assert pair["primary_source"] == "stage_a_frozen_first4"
        assert pair["primary"]["candidate_count"] == 4
        assert pair["primary"]["grade_pass_count"] == 4
        assert pair["vanilla"]["grade_pass_count"] == 0
        assert pair["difference"]["grade_pass_rate_itt"] == 1
    assert result["semantic_auxiliary"]["candidate_pairing"] is False
    assert result["range_mechanics"]["raw_numbers_pooled_across_M"] is False
    assert all(
        set(block["ranges"]) == {"100", "1000", "10000"}
        for block in result["range_mechanics"]["blocks"]
    )
    for pool in result["rq1_primary_associations"]["per_pool"]:
        total_tokens = pool["associations"]["total_tokens"]
        assert total_tokens["complete_case_count"] == 8
        assert total_tokens["rho"] == pytest.approx(1)
        assert total_tokens["unavailable_reason"] is None
    assert result["compatibility"]["worktree_retention"] == {
        "public_evidence_chain_verified": True,
        "verification_scope": "published_artifact_internal_consistency_only",
        "live_worktree_filesystem_state_verified": False,
    }

    serialized = json.dumps(result, sort_keys=True)
    assert str(roots["stage_a"]) not in serialized
    assert '"summary"' not in serialized
    assert '"reasoning"' not in serialized
    assert "diff --git" not in serialized


@pytest.mark.parametrize("missing_role", ["serial", "smoke"])
def test_requires_serial_and_smoke_roots_for_full_chain(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    missing_role: str,
) -> None:
    roots, designs = finalized_bundle
    incomplete_roots = dict(roots)
    incomplete_designs = dict(designs)
    del incomplete_roots[missing_role]
    del incomplete_designs[missing_role]

    with pytest.raises(ConsolidationError, match="stage roots must contain exactly"):
        consolidate_stages(incomplete_roots, design_paths=incomplete_designs)


@pytest.mark.parametrize(
    ("pairs", "rho", "reason"),
    [
        ([(1, 1), (2, 2), (3, 3), (4, 4)], 1.0, None),
        ([(1, 4), (2, 3), (3, 2), (4, 1)], -1.0, None),
        ([(1, 1), (2, 2), (3, 4), (4, 3)], 0.8, None),
        ([(1, 1), (1, 2), (1, 3)], None, "constant_first"),
        ([(1, 1), (2, None), (3, 3)], None, "insufficient_pairs"),
    ],
)
def test_spearman_is_tie_aware_and_reports_small_sample_limits(pairs, rho, reason) -> None:
    result = spearman_complete_cases(pairs)

    assert result["rho"] == pytest.approx(rho) if rho is not None else result["rho"] is None
    assert result["unavailable_reason"] == reason


@pytest.mark.parametrize("bad", [[(True, 1)], [(1, float("nan"))], [("1", 2)]])
def test_spearman_rejects_non_numeric_or_nonfinite_inputs(bad) -> None:
    with pytest.raises(ValueError):
        spearman_complete_cases(bad)


def test_rejects_tampered_analysis_hash(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    index = json.loads((roots["stage_a"] / "index.json").read_text())
    analysis = roots["stage_a"] / "cells" / index["cells"][0]["cell_id"] / "analysis.json"
    analysis.write_text(analysis.read_text() + " ", encoding="utf-8")

    with pytest.raises(ConsolidationError, match="hash does not verify"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "artifact_name",
    [
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
        "preflight.json",
    ],
)
def test_rejects_tampered_execution_bundle_file_hashes(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    artifact_name: str,
) -> None:
    roots, designs = finalized_bundle
    index = json.loads((roots["stage_a"] / "index.json").read_text())
    cell_root = roots["stage_a"] / "cells" / index["cells"][0]["cell_id"]
    artifact = cell_root / artifact_name
    artifact.write_bytes(artifact.read_bytes() + b" ")

    with pytest.raises(ConsolidationError, match="hash does not verify"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize("artifact_name", ["retention-plan.json", "retention.json"])
def test_rejects_tampered_retention_artifact_hashes(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    artifact_name: str,
) -> None:
    roots, designs = finalized_bundle
    index = json.loads((roots["stage_a"] / "index.json").read_text())
    cell_root = roots["stage_a"] / "cells" / index["cells"][0]["cell_id"]
    artifact = cell_root / artifact_name
    artifact.write_bytes(artifact.read_bytes() + b" ")

    with pytest.raises(ConsolidationError, match="hash does not verify"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize("suffix", [".patch", ".json"])
def test_rejects_tampered_candidate_patch_bundle_hashes(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    suffix: str,
) -> None:
    roots, designs = finalized_bundle
    index = json.loads((roots["stage_a"] / "index.json").read_text())
    cell_root = roots["stage_a"] / "cells" / index["cells"][0]["cell_id"]
    trial = json.loads((cell_root / "trial.json").read_text())
    artifact = cell_root / "patches" / f"{trial['candidate_order'][0]}{suffix}"
    artifact.write_bytes(artifact.read_bytes() + b" ")

    with pytest.raises(ConsolidationError, match="hash does not verify"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize("mutation", ["extra_top_level", "extra_patch", "legacy_three_file"])
def test_rejects_nonexact_public_cell_bundle_inventory(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    index = json.loads((roots["stage_a"] / "index.json").read_text())
    cell_root = roots["stage_a"] / "cells" / index["cells"][0]["cell_id"]
    if mutation == "extra_top_level":
        (cell_root / "unexpected.json").write_text("{}", encoding="utf-8")
    elif mutation == "extra_patch":
        (cell_root / "patches" / "unexpected.patch").write_bytes(b"")
    else:
        for name in (
            "manifest.json",
            "candidate-checkpoints.jsonl",
            "selection.json",
            "trial.json",
            "preflight.json",
        ):
            (cell_root / name).unlink(missing_ok=True)
        for artifact in (cell_root / "patches").iterdir():
            artifact.unlink()
        (cell_root / "patches").rmdir()

    with pytest.raises(ConsolidationError, match="inventory|regular non-symlink"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_legacy_private_trial_binding_after_checkpoint_is_resealed(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_a"]
    index = json.loads((run_root / "index.json").read_text())
    cell_root = run_root / "cells" / index["cells"][0]["cell_id"]
    record_path = cell_root / "cell.json"
    record = json.loads(record_path.read_text())
    record["artifacts"]["trial"] = {
        "published": False,
        "sha256": record["artifacts"]["trial"]["sha256"],
        "storage": "private_execution_root",
    }
    _write_json(record_path, record)
    _reseal_cell_checkpoint(run_root, cell_root)

    with pytest.raises(ConsolidationError, match="published execution artifact"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_bundle_leaf_rebound_without_matching_trial_reference(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_a"]
    index = json.loads((run_root / "index.json").read_text())
    cell_root = run_root / "cells" / index["cells"][0]["cell_id"]
    execution_manifest_path = cell_root / "manifest.json"
    execution_manifest = json.loads(execution_manifest_path.read_text())
    execution_manifest["audit_marker"] = "safe-but-not-bound-by-trial"
    _write_json(execution_manifest_path, execution_manifest)

    record_path = cell_root / "cell.json"
    record = json.loads(record_path.read_text())
    file_binding = next(
        item
        for item in record["artifacts"]["execution_bundle"]["files"]
        if item["file"] == "manifest.json"
    )
    file_binding["sha256"] = _hash(execution_manifest_path)
    _write_json(record_path, record)
    _reseal_cell_checkpoint(run_root, cell_root)

    with pytest.raises(ConsolidationError, match="trial manifest binding does not verify"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "mutation",
    ["prerequisite", "candidate_head", "candidate_patch", "roles_and_disposition"],
)
def test_rejects_resealed_retention_plan_semantic_mismatch(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_a"]
    index = json.loads((run_root / "index.json").read_text())
    cell_root = run_root / "cells" / index["cells"][0]["cell_id"]
    plan_path = cell_root / "retention-plan.json"
    plan = json.loads(plan_path.read_text())
    if mutation == "prerequisite":
        plan["prerequisites"]["grader"]["grade_sha256"] = "0" * 64
    elif mutation == "candidate_head":
        plan["candidates"][0]["head_commit"] = "d" * 40
    elif mutation == "candidate_patch":
        plan["candidates"][0]["patch_sha256"] = "0" * 64
    else:
        candidate = next(item for item in plan["candidates"] if item["disposition"] == "retain")
        candidate["roles"] = []
        candidate["disposition"] = "remove"
        plan["retained_candidate_ids"].remove(candidate["candidate_id"])
        plan["removed_candidate_ids"].append(candidate["candidate_id"])
    _write_json(plan_path, plan)
    _reseal_retention_bindings(run_root, cell_root, rewrite_plan_reference=True)

    with pytest.raises(ConsolidationError, match="retention plan does not match"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize("mutation", ["final_state", "absence_declaration"])
def test_rejects_resealed_retention_evidence_semantic_mismatch(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_a"]
    index = json.loads((run_root / "index.json").read_text())
    cell_root = run_root / "cells" / index["cells"][0]["cell_id"]
    evidence_path = cell_root / "retention.json"
    evidence = json.loads(evidence_path.read_text())
    if mutation == "final_state":
        evidence["candidates"][0]["final_state"] = "removed_verified_absent"
    else:
        evidence["resume_verification"]["removed_worktrees_absent_and_unregistered"] = False
    _write_json(evidence_path, evidence)
    _reseal_retention_bindings(run_root, cell_root, rewrite_plan_reference=False)

    with pytest.raises(ConsolidationError, match="retention evidence does not match"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_nonformal_or_wrong_design_bundle(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    manifest_path = roots["stage_c"] / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["runtime"]["execution_mode"] = "injected_test_only"
    _write_json(manifest_path, manifest)
    _reseal_root_manifest_binding(roots["stage_c"])
    with pytest.raises(ConsolidationError, match="not a formal managed run"):
        consolidate_stages(roots, design_paths=designs)

    manifest["runtime"]["execution_mode"] = "managed_shared_controlled_clean"
    _write_json(manifest_path, manifest)
    _reseal_root_manifest_binding(roots["stage_c"])
    design = json.loads(designs["stage_b"].read_text())
    design["cells"][0]["seed"] += 1
    _write_json(designs["stage_b"], design)
    with pytest.raises(ConsolidationError, match="frozen design hash"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "mutation",
    ["missing", "chatgpt", "skill", "app", "mcp"],
)
def test_rejects_fully_resealed_nonformal_preflight(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    preflight_path = cell_root / "preflight.json"
    preflight = json.loads(preflight_path.read_text())
    if mutation == "missing":
        del preflight["models"]
    elif mutation == "chatgpt":
        preflight["account"]["account_type"] = "api"
    elif mutation == "skill":
        preflight["skills"]["count"] += 1
    elif mutation == "app":
        preflight["apps"]["enabled_count"] = 1
    else:
        preflight["mcp_servers"]["count"] = 1
    _write_json(preflight_path, preflight)
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError, match="formal execution evidence"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_fully_resealed_last_failed_candidate_without_thread_evidence(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    records[-1]["ok"] = False
    records[-1]["trajectory"]["ok"] = False
    records[-1]["trajectory"]["thread_surface_verified"] = False
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError, match="formal execution evidence"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_fully_resealed_last_failed_candidate_raw_attestation(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    records[-1]["trajectory"]["task_sha256"] = "0" * 64
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError, match="raw protocol attestation"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_resealed_stage_d_unknown_terminal_metadata(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    records[-1]["trajectory"]["nested_terminal_metadata"] = {
        "memo": "AUDIT_PRIVATE_PROMPT_AND_TOKEN_SENTINEL",
    }
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    record = json.loads((cell_root / "cell.json").read_text())
    checkpoint_binding = next(
        binding
        for binding in record["artifacts"]["execution_bundle"]["files"]
        if binding["file"] == "candidate-checkpoints.jsonl"
    )
    assert checkpoint_binding["sha256"] == _hash(checkpoint_path)

    with pytest.raises(ConsolidationError, match="trajectory schema"):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "mutation",
    [
        "item_count_object",
        "tool_status_object",
        "transport_count_object",
        "stream_count_object",
        "token_count_object",
    ],
)
def test_rejects_resealed_nested_telemetry_object_leaves(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    trajectory = records[0]["trajectory"]
    if mutation == "item_count_object":
        trajectory.setdefault("item_type_counts", {})["agentMessage"] = {"memo": 0}
    elif mutation == "tool_status_object":
        trajectory["tool_status_counts"] = {"commandExecution": {"completed": {"memo": 0}}}
    elif mutation == "transport_count_object":
        trajectory["transport_telemetry"] = {"client_requests": {"thread/start": {"memo": 0}}}
    elif mutation == "stream_count_object":
        trajectory["observable_stream_integrity"]["invalid_json_lines"] = {"memo": 0}
    else:
        trajectory["token_usage"]["last"]["cachedInputTokens"] = {"memo": 0}
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "field_path",
    [
        "trajectory.token_usage.selected_event_sequence",
        "trajectory.token_usage.settle_window_ms",
        "trajectory.token_usage.collection_policy",
        "trajectory.token_usage.events",
        "trajectory.item_type_sequence",
        "trajectory.item_type_counts",
        "trajectory.tool_status_counts",
        "trajectory.wall_s",
        "trajectory.turn_status",
        "candidate.token_usage",
        "candidate.item_type_counts",
        "candidate.wall_s",
    ],
)
def test_rejects_resealed_missing_required_success_telemetry(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    field_path: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    target: dict[str, Any] = records[0]
    parts = field_path.split(".")
    if parts[0] == "trajectory":
        target = target["trajectory"]
    for name in parts[1:-1]:
        target = target[name]
    target.pop(parts[-1])
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError):
        consolidate_stages(roots, design_paths=designs)


@pytest.mark.parametrize(
    "mutation",
    [
        "event",
        "ok",
        "run_id",
        "protocol_revision",
        "execution_binding",
        "trajectory_protocol",
        "trajectory_maximum",
        "trajectory_model",
        "trajectory_effort",
        "success_error",
        "outer_token_usage",
        "schema_version_bool",
        "candidate_position_bool",
        "trial_ordinal_bool",
        "outer_number_bool",
        "outer_patch_bytes_bool",
        "token_counter_bool",
    ],
)
def test_rejects_resealed_candidate_and_trajectory_semantic_drift(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    cell_root = _first_cell_root(run_root)
    checkpoint_path = cell_root / "candidate-checkpoints.jsonl"
    records = [json.loads(line) for line in checkpoint_path.read_text().splitlines()]
    candidate = records[0]
    trajectory = candidate["trajectory"]
    if mutation == "event":
        candidate["event"] = "candidate_aborted"
    elif mutation == "ok":
        candidate["ok"] = False
    elif mutation == "run_id":
        candidate["run_id"] = "formal-" + "0" * 64
    elif mutation == "protocol_revision":
        candidate["protocol_suite_revision"] = "unfrozen-revision"
    elif mutation == "execution_binding":
        candidate["pipeline_identity_sha256"] = "0" * 64
    elif mutation == "trajectory_protocol":
        trajectory["protocol"] = "self-risk"
    elif mutation == "trajectory_maximum":
        trajectory["maximum"] += 1
    elif mutation == "trajectory_model":
        trajectory["model"] = "different-model"
    elif mutation == "trajectory_effort":
        trajectory["effort"] = "different-effort"
    elif mutation == "success_error":
        trajectory["error"] = {"code": "candidate_failed", "stage": "trajectory"}
    elif mutation == "outer_token_usage":
        candidate["token_usage"]["last"]["totalTokens"] += 1
    elif mutation == "schema_version_bool":
        candidate["schema_version"] = True
    elif mutation == "candidate_position_bool":
        candidate["candidate_position"] = False
    elif mutation == "trial_ordinal_bool":
        candidate["trial_ordinal"] = False
    elif mutation == "outer_number_bool":
        candidate["number"] = True
        trajectory["number"] = 1
    elif mutation == "outer_patch_bytes_bool":
        candidate["patch_bytes"] = True
        candidate["artifact"]["patch_bytes"] = 1
    else:
        candidate["token_usage"]["last"]["cachedInputTokens"] = True
        trajectory["token_usage"]["last"]["cachedInputTokens"] = True
    checkpoint_path.write_text(
        "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records),
        encoding="utf-8",
    )
    _reseal_execution_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError):
        consolidate_stages(roots, design_paths=designs)


def test_accepts_rich_real_sanitized_trajectory_shape() -> None:
    attestation = build_protocol_attestation(
        task="GCD",
        protocol="primary",
        maximum=1000,
        candidate_count=1,
    )
    usage_counter = {
        "totalTokens": 100,
        "inputTokens": 60,
        "cachedInputTokens": 5,
        "outputTokens": 25,
        "reasoningOutputTokens": 10,
    }
    raw = {
        "ok": True,
        "number": 321,
        **_loaded_thread_evidence(),
        **{
            field: attestation[field]
            for field in (
                "task_sha256",
                "effective_prompt_sha256",
                "protocol_prompt_sha256",
                "output_schema_sha256",
            )
        },
        "observable_stream_integrity": {
            "ok": True,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_dropped_count": 0,
            "notification_buffer_truncated": False,
        },
        "item_type_sequence": ["reasoning", "commandExecution", "agentMessage"],
        "item_type_counts": {"reasoning": 1, "commandExecution": 1, "agentMessage": 1},
        "tool_status_counts": {"commandExecution": {"completed": 1}},
        "transport_telemetry": {
            "client_requests": {"thread/start": 1, "turn/start": 1},
            "notifications": {"turn/completed": 1},
        },
        "token_usage": {
            "total": usage_counter,
            "last": usage_counter,
            "selected_event_sequence": 0,
            "settle_window_ms": 50,
            "collection_policy": "required-event-plus-bounded-grace-max-total",
            "events": [{"sequence": 0, "total": usage_counter, "last": usage_counter}],
        },
        "duration_ms": 25,
        "wall_s": 0.025,
        "turn_status": "completed",
    }
    sanitized = orchestrator_module._sanitize_trajectory_result(
        raw,
        config=SimpleNamespace(
            protocol="primary",
            maximum=1000,
            model="gpt-5.6-luna",
            effort="max",
        ),
    )

    assert "schema_version" not in sanitized
    assert sanitized["collaboration_mode"] == "default"
    consolidate_module._validate_persisted_trajectory_schema(
        sanitized,
        protocol="primary",
        maximum=1000,
        model="gpt-5.6-luna",
        effort="max",
    )


@pytest.mark.parametrize("mutation", ["selected_none", "event_sequence_bool"])
def test_token_usage_rejects_null_or_boolean_sequence_identity(mutation: str) -> None:
    counter = {
        "totalTokens": 1,
        "inputTokens": 1,
        "cachedInputTokens": 0,
        "outputTokens": 0,
        "reasoningOutputTokens": 0,
    }
    usage: dict[str, Any] = {
        "total": counter,
        "last": counter,
        "selected_event_sequence": 0,
        "settle_window_ms": 50,
        "collection_policy": "required-event-plus-bounded-grace-max-total",
        "events": [{"sequence": 0, "total": counter, "last": counter}],
    }
    if mutation == "selected_none":
        usage["selected_event_sequence"] = None
    else:
        usage["events"][0]["sequence"] = False

    with pytest.raises(ConsolidationError):
        consolidate_module._validate_token_usage_schema(usage, label="test token usage")


def test_execution_manifest_trial_identity_projects_exact_candidate_order(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, _ = finalized_bundle
    run_root = roots["stage_a"]
    root_manifest = json.loads((run_root / "run-manifest.json").read_text())
    root_index = json.loads((run_root / "index.json").read_text())
    index_cell = root_index["cells"][0]
    cell_root = run_root / "cells" / index_cell["cell_id"]
    descriptor = json.loads((cell_root / "cell.json").read_text())["cell"]
    execution_manifest = json.loads((cell_root / "manifest.json").read_text())
    fake_ids = [f"candidate-fake-{ordinal}" for ordinal in range(descriptor["pool_size"])]
    execution_manifest["candidate_ids"] = fake_ids
    execution_manifest["candidate_order"] = [
        {"position": position, "candidate_id": candidate_id}
        for position, candidate_id in enumerate(fake_ids)
    ]
    execution_bindings = {
        field: descriptor[field] for field in consolidate_module._EXECUTION_BINDING_FIELDS
    }

    with pytest.raises(ConsolidationError, match="trial identity projection"):
        consolidate_module._validate_execution_manifest(
            execution_manifest,
            descriptor=descriptor,
            candidate_ids=fake_ids,
            base_commit=root_index["base_commit"],
            runtime=root_manifest["runtime"],
            execution_bindings=execution_bindings,
            protocol_attestation=descriptor["protocol_attestation"],
        )


@pytest.mark.parametrize(
    "mutation",
    [
        "top_timeout",
        "status_counts",
        "inner_task",
        "inner_grader",
        "inner_timeout_seconds",
        "inner_timeout_flag",
        "pass_returncode",
        "fail_returncode",
        "status_count_bool",
    ],
)
def test_rejects_resealed_grade_semantic_drift(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    mutation: str,
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_a"]
    cell_root = _first_cell_root(run_root)
    grade_path = cell_root / "grade.json"
    grade = json.loads(grade_path.read_text())
    if mutation == "top_timeout":
        grade["timeout_seconds"] = 777.0
    elif mutation == "status_counts":
        grade["status_counts"]["pass"] += 1
    elif mutation == "inner_task":
        grade["results"][0]["task_id"] = "OTHER_TASK"
    elif mutation == "inner_grader":
        grade["results"][0]["grader"] = {
            **grade["results"][0]["grader"],
            "name": "fallback-grader",
        }
    elif mutation == "inner_timeout_seconds":
        grade["results"][0]["timeout_seconds"] = 999.0
    elif mutation == "inner_timeout_flag":
        grade["results"][0]["timeout"] = True
    elif mutation == "pass_returncode":
        passing = next(result for result in grade["results"] if result["status"] == "pass")
        passing["returncode"] = 1
    elif mutation == "fail_returncode":
        failing = next(result for result in grade["results"] if result["status"] == "fail")
        failing["returncode"] = 0
    else:
        grade["status_counts"]["infra"] = False
    _write_json(grade_path, grade)
    _reseal_grade_cell(run_root, cell_root)

    with pytest.raises(ConsolidationError):
        consolidate_stages(roots, design_paths=designs)


def test_grade_timeout_accepts_integer_kill_returncode(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, _ = finalized_bundle
    run_root = roots["stage_a"]
    cell_root = _first_cell_root(run_root)
    descriptor = json.loads((cell_root / "cell.json").read_text())["cell"]
    analysis = json.loads((cell_root / "analysis.json").read_text())
    grade = json.loads((cell_root / "grade.json").read_text())
    runtime = json.loads((run_root / "run-manifest.json").read_text())["runtime"]
    result = grade["results"][0]
    previous = result["status"]
    grade["status_counts"][previous] -= 1
    grade["status_counts"]["timeout"] += 1
    result.update({"status": "timeout", "returncode": -9, "timeout": True})
    analysis["candidates"][0]["grade"].update({"status": "timeout", "passed": False})

    consolidate_module._validate_grade(
        grade,
        analysis,
        descriptor=descriptor,
        base_commit="c" * 40,
        task_prompt_sha256=descriptor["task_prompt_sha256"],
        runtime=runtime,
    )


def test_rejects_index_without_exact_manifest_binding(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    manifest_path = roots["stage_c"] / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["audit_marker"] = True
    _write_json(manifest_path, manifest)

    with pytest.raises(ConsolidationError, match="bind its exact run manifest"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_resealed_root_credential_projection_tamper(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_c"]
    manifest_path = run_root / "run-manifest.json"
    index_path = run_root / "index.json"
    manifest = json.loads(manifest_path.read_text())
    index = json.loads(index_path.read_text())
    manifest["credential_epoch_binding"]["credential_epoch_binding_sha256"] = "0" * 64
    index["credential_epoch_binding"] = manifest["credential_epoch_binding"]
    _write_json(manifest_path, manifest)
    _write_json(index_path, index)
    _reseal_root_manifest_binding(run_root)

    with pytest.raises(ConsolidationError, match="run identity|credential"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_resealed_stage_local_runtime_change(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    run_root = roots["stage_d"]
    manifest_path = run_root / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["runtime"]["turn_timeout_seconds"] = 1799.0
    _write_json(manifest_path, manifest)
    _reseal_root_manifest_binding(run_root)

    with pytest.raises(ConsolidationError, match="turn_timeout_seconds differs from its design"):
        consolidate_stages(roots, design_paths=designs)


def test_rejects_cross_stage_common_runtime_field_drift(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    stages = {
        role: consolidate_module._load_stage(
            roots[role],
            role=role,
            design_path=designs[role],
        )
        for role in DESIGN_NAMES
    }
    stages["stage_d"].manifest["runtime"]["transport_proxy"]["policy"] = (
        "different-public-transport-policy"
    )

    with pytest.raises(ConsolidationError, match="common runtime identity"):
        consolidate_module._validate_cross_stage_compatibility(stages)


def test_rejects_prerequisite_receipt_not_pointing_to_actual_ancestor_index(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
) -> None:
    roots, designs = finalized_bundle
    index_path = roots["serial"] / "index.json"
    index = json.loads(index_path.read_text())
    index["content_free_audit_marker"] = True
    _write_json(index_path, index)

    with pytest.raises(ConsolidationError, match="receipt does not bind"):
        consolidate_stages(roots, design_paths=designs)


def test_cli_writes_once_and_refuses_to_overwrite(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    monkeypatch.setattr(consolidate_module, "_expected_design_paths", lambda: designs)
    output = tmp_path / "consolidated.json"
    arguments = []
    for role in DESIGN_NAMES:
        flag = role.replace("_", "-")
        arguments.extend(
            [
                f"--{flag}",
                str(roots[role]),
                f"--{flag}-design",
                str(designs[role]),
            ]
        )
    arguments.extend(["--output", str(output)])

    assert main(arguments) == 0
    assert json.loads(output.read_text())["status"] == "completed"
    capsys.readouterr()
    assert main(arguments) == 2
    assert capsys.readouterr().err == ("v3-consolidate: rejected (input_or_output_error)\n")


def test_cli_file_and_parse_errors_are_fixed_and_path_free(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    monkeypatch.setattr(consolidate_module, "_expected_design_paths", lambda: designs)
    arguments = []
    for role in DESIGN_NAMES:
        flag = role.replace("_", "-")
        arguments.extend(
            [
                f"--{flag}",
                str(roots[role]),
                f"--{flag}-design",
                str(designs[role]),
            ]
        )
    serial_design_position = arguments.index("--serial-design") + 1
    secret_root = tmp_path / "private-secret-component"
    missing_design = secret_root / "missing-design.json"
    malformed_design = secret_root / "malformed-design.json"
    malformed_design.parent.mkdir(parents=True)
    malformed_design.write_text("{not-json", encoding="utf-8")

    for unsafe_design in (missing_design, malformed_design):
        arguments[serial_design_position] = str(unsafe_design)
        assert main(arguments) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err == "v3-consolidate: rejected (input_or_output_error)\n"
        assert str(unsafe_design) not in captured.err
        assert "private-secret-component" not in captured.err


@pytest.mark.parametrize(
    "failure_kind",
    [
        "unknown",
        "invalid_value",
        "missing_required",
        "missing_value",
        "extra_positional",
        "ambiguous_prefix",
    ],
)
def test_cli_argument_rejections_do_not_echo_private_argv(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    failure_kind: str,
) -> None:
    roots, designs = finalized_bundle
    sentinel = tmp_path / f"AUDIT_PRIVATE_{failure_kind.upper()}_SENTINEL"
    arguments: list[str] = []
    for role in DESIGN_NAMES:
        flag = role.replace("_", "-")
        arguments.extend(
            [
                f"--{flag}",
                str(roots[role]),
                f"--{flag}-design",
                str(designs[role]),
            ]
        )
    if failure_kind == "unknown":
        arguments.extend(["--audit-unknown", str(sentinel)])
    elif failure_kind == "invalid_value":
        arguments[arguments.index("--serial") + 1] = f"{sentinel}\x00"
    elif failure_kind == "missing_required":
        arguments = ["--serial", str(sentinel)]
    elif failure_kind == "missing_value":
        arguments.append("--output")
    elif failure_kind == "extra_positional":
        arguments.append(str(sentinel))
    else:
        arguments.extend(["--stage", str(sentinel)])

    assert main(arguments) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "v3-consolidate: rejected (input_or_output_error)\n"
    assert str(sentinel) not in captured.err
    assert sentinel.name not in captured.err


def test_cli_rejects_self_consistent_alternate_design_bytes(
    finalized_bundle: tuple[dict[str, Path], dict[str, Path]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots, designs = finalized_bundle
    monkeypatch.setattr(consolidate_module, "_expected_design_paths", lambda: designs)
    alternate = tmp_path / "alternate-stage-d-design.json"
    alternate_design = json.loads(designs["stage_d"].read_text())
    alternate_design["grade_timeout_seconds"] = 777.0
    _write_json(alternate, alternate_design)
    arguments: list[str] = []
    for role in DESIGN_NAMES:
        flag = role.replace("_", "-")
        arguments.extend(
            [
                f"--{flag}",
                str(roots[role]),
                f"--{flag}-design",
                str(alternate if role == "stage_d" else designs[role]),
            ]
        )

    assert main(arguments) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "v3-consolidate: rejected (input_or_output_error)\n"
    assert str(alternate) not in captured.err
