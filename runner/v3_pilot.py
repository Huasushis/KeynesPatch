#!/usr/bin/env python3
"""Run a frozen, resumable QuixBugs v3 screening design.

The batch layer is intentionally small: cells execute in their frozen order,
while :mod:`runner.v3_orchestrator` owns candidate-level concurrency.  Every
candidate worktree is graded before selection is analysed offline.  Public
artifacts contain hashes and aggregate telemetry only; task prompts, model
summaries, reasoning, tool output, subprocess output, credentials, and
absolute paths never cross this boundary.

A durably checkpointed aborted orchestration is a terminal pilot state: the
path-free execution evidence is published once, resume is verification-only,
and grading, selection analysis, retention, later cells, and completed-run
aggregation remain ineligible.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import inspect
import json
import math
import os
import re
import sys
import uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from runner.credential_identity import (
    CredentialIdentityError,
    build_credential_epoch_binding,
    verify_credential_epoch_binding,
)
from runner.execution_policy import (
    ExecutionPolicyError,
    build_execution_policy_identity,
    verify_execution_policy_identity,
)
from runner.formal_evidence import FORMAL_EVIDENCE_SCHEMA_VERSION
from runner.number_protocol import SUPPORTED_MAXIMA
from runner.oauth_profile import OAuthProfileStatus, locked_oauth_profile, validate_oauth_profile
from runner.protocol_attestation import (
    PROTOCOL_SUITE_REVISION,
    ProtocolAttestationError,
    build_protocol_attestation,
    validate_protocol_attestation,
)
from runner.quixbugs import (
    DEFAULT_PILOT_MANIFEST,
    grade_candidates_to_checkpoint,
    load_frozen_tasks,
    preflight_grader_runtime,
)
from runner.run_identity import (
    RunIdentityError,
    build_diagnostic_run_id,
    build_formal_execution_identity,
    build_scientific_plan_identity,
    verify_formal_execution_identity,
    verify_scientific_plan_identity,
)
from runner.selectors import PREFIX_SIZES, nested_prefix_telemetry
from runner.trajectory import TRAJECTORY_PROTOCOLS
from runner.v3_analysis import analyze_trial, compare_trial_summaries
from runner.v3_gate import (
    DESIGN_NAMES,
    PrerequisiteGateError,
    build_gate_policy_identity,
    build_root_prerequisite_receipt,
    validate_prerequisite_receipt,
    verify_and_build_prerequisite_receipt,
)
from runner.v3_orchestrator import (
    OrchestrationError,
    OrchestratorConfig,
    build_plan,
    controlled_app_server_session,
    derive_effective_seed,
    derive_trial_identity,
    orchestrate,
)
from runner.worktrees import (
    FrozenBase,
    WorktreeError,
    freeze_base,
    remove_detached_worktree,
    verify_candidate_patch_snapshot,
    verify_detached_worktree_absent,
)

_SCHEMA_VERSION = 1
_DESIGN_KIND = "screening"
_CELL_NAMESPACE = "keynespatch-v3-quixbugs-cell-v1"
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,127}\Z")
_GIT_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")
_TRANSPORT_PROXY_POLICY = "require-lowercase-http-and-https"
_TRANSPORT_PROXY_KEYS = ("http_proxy", "https_proxy")
_FROZEN_CODEX_VERSION = "codex-cli 0.149.0"
_FROZEN_CODEX_SHA256 = "bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827"
_PRODUCTION_PROFILE_LOCK_FACTORY = locked_oauth_profile
_PRODUCTION_SESSION_FACTORY = controlled_app_server_session
_PRODUCTION_ORCHESTRATOR = orchestrate
_DISABLED_DESIGN_NAMES = frozenset({"quixbugs-v3-stage1"})
_PUBLIC_EXECUTION_FILES = (
    "manifest.json",
    "candidate-checkpoints.jsonl",
    "selection.json",
    "trial.json",
)
_PUBLIC_ABORTED_EXECUTION_FILES = (
    "manifest.json",
    "candidate-checkpoints.jsonl",
    "trial.json",
)
_COMPLETED_CELL_REQUIRED_FILES = frozenset(
    {
        "cell.json",
        "grade.json",
        "analysis.json",
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
        "patches",
        "retention-plan.json",
        "retention.json",
    }
)
_ABORTED_CELL_BASE_FILES = frozenset(
    {
        "cell.json",
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "trial.json",
    }
)
_ABORT_ROLES = frozenset(
    {
        "poison_origin",
        "peer_completed_before_abort",
        "peer_aborted",
        "not_started",
    }
)
_ABORT_TRAJECTORY_STATES = frozenset(
    {
        "raised",
        "returned_failure",
        "returned_before_abort",
        "returned_after_abort",
        "raised_after_abort",
        "not_started",
    }
)
_ABORT_REASONS = frozenset({"shared_app_server_poisoned"})
_ABORT_CAUSE_CODES = frozenset(
    {
        "app_server_child_exit",
        "app_server_lifecycle",
        "app_server_rpc_rejected",
        "app_server_timeout",
        "app_server_transport",
        "candidate_exception",
        "candidate_failed",
        "execution_identity_mismatch",
        "formal_evidence_integrity_failed",
        "observable_stream_integrity_unavailable",
        "observable_stream_lost",
        "preflight_policy_rejected",
        "preflight_transport_failed",
        "project_trust_cleanup_failed",
        "project_trust_install_failed",
        "protocol_attestation_failed",
        "thread_history_reused",
        "thread_surface_audit_failed",
    }
)
_ABORT_CAUSE_STAGES = frozenset(
    {
        "configuration",
        "candidate_batch",
        "final_answer",
        "formal_evidence",
        "execution_identity",
        "loaded_thread_surface",
        "orchestrator_projection",
        "patch_export",
        "preflight",
        "protocol_attestation",
        "runtime_config",
        "thread_start",
        "trajectory",
        "turn_completion",
        "turn_start",
        "usage",
    }
)
_ABORT_CONNECTION_STATES = frozenset(
    {
        "connection_uncertain",
        "rpc_response_observed",
        "terminal_observed",
    }
)
_RETENTION_PLAN_FILE = "retention-plan.json"
_RETENTION_EVIDENCE_FILE = "retention.json"
_TOKEN_FIELDS = ("total_tokens", "input_tokens", "output_tokens", "reasoning_tokens")
_MANAGED_EXECUTION_MODE = "managed_shared_controlled_clean"
_INJECTED_EXECUTION_MODE = "injected_test_only"
_IDENTITY_PENDING = "formal_execution_pending"
_IDENTITY_FORMAL = "formal_execution_bound"
_IDENTITY_DIAGNOSTIC = "diagnostic_nonformal"
_PIPELINE_POLICY = {
    "schema_version": 1,
    "kind": "keynespatch_v3_pilot_pipeline_policy",
    "revision": "pilot-pipeline-identity-2",
    "cell_order": "serial_frozen_ordinal",
    "candidate_order": "preallocated_trial_ordinal",
    "selection": {
        "timing": "offline_after_all_candidate_turns",
        "implementation": "nested_prefix_telemetry",
        "prefixes": list(PREFIX_SIZES),
        "tie_policy": "deterministic_hash_from_trial_candidate_and_seed_shared_across_selectors",
    },
    "grading": "all_assigned_candidates_before_analysis",
    "retention": {
        "timing": "after_public_execution_grade_and_analysis_hashes",
        "policy": "all_vanilla_or_union_of_nested_selector_winners",
        "evidence": "immutable_plan_then_final_receipt",
    },
    "formal_evidence": {
        "preflight": "strict_sanitized_formal_preflight",
        "candidate_threads": "strict_sanitized_loaded_thread_coverage",
        "instruction_sources": "empty_for_every_candidate_including_failures",
    },
    "abort": "durable_terminal_verify_only_never_replay",
    "identity": "science_then_credential_epoch_plus_verified_prerequisite",
}
_FORBIDDEN_PUBLIC_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "auth",
        "auth_json",
        "auth_path",
        "authorization",
        "command",
        "commands",
        "codex_home",
        "credential_value",
        "final_summary",
        "http_proxy",
        "https_proxy",
        "id_token",
        "oauth_profile_path",
        "profile_root",
        "prompt",
        "proxy_url",
        "proxy_value",
        "raw_output",
        "refresh_token",
        "reasoning_content",
        "stderr",
        "stdout",
        "summary",
        "task_prompt",
        "thread_id",
        "tool_output",
        "turn_id",
        "workspace",
        "workspace_path",
    }
)
_FORBIDDEN_PUBLIC_KEY_COMPACT = frozenset(key.replace("_", "") for key in _FORBIDDEN_PUBLIC_KEYS)
_DESIGN_KEYS = frozenset(
    {
        "schema_version",
        "benchmark",
        "design_name",
        "design_kind",
        "description",
        "model",
        "effort",
        "physical_concurrency",
        "turn_timeout_seconds",
        "usage_timeout_seconds",
        "grade_timeout_seconds",
        "transport_proxy_policy",
        "prerequisite",
        "cells",
    }
)
_CELL_KEYS = frozenset({"task_id", "protocol", "M", "pool_size", "seed", "replicate"})
_CELL_PERSISTED_IDENTITY_FIELDS = (
    "protocol_attestation",
    "scientific_plan_id",
    "formal_execution_run_id",
    "execution_policy_sha256",
    "credential_epoch_binding_sha256",
    "pipeline_identity_sha256",
)
_ORCHESTRATOR_ARTIFACT_IDENTITY_FIELDS = (
    "protocol_attestation",
    "protocol_suite_revision",
    "execution_policy_sha256",
    "scientific_plan_id",
    "formal_execution_run_id",
    "run_id",
    "credential_epoch_binding_sha256",
    "pipeline_identity_sha256",
)
_ROOT_IDENTITY_FIELDS = (
    "scientific_identity",
    "formal_execution_identity",
    "scientific_plan_id",
    "formal_execution_run_id",
    "run_id",
    "credential_epoch_binding",
    "execution_policy",
    "protocol_suite_revision",
    "pipeline_identity_sha256",
    "prerequisite_policy_identity",
    "prerequisite_receipt",
)


class PilotError(RuntimeError):
    """Raised when a batch invariant or immutable checkpoint is invalid."""


@dataclass(frozen=True, slots=True)
class PilotConfig:
    """Runtime inputs whose scientific parameters come from a frozen design."""

    design_path: Path = field(repr=False)
    tasks_path: Path = field(repr=False)
    base_repo: Path = field(repr=False)
    output_dir: Path = field(repr=False)
    work_dir: Path | None = field(default=None, repr=False)
    oauth_profile: Path | None = field(default=None, repr=False)
    prerequisite: Path | None = field(default=None, repr=False)
    codex: str = field(default="codex", repr=False)
    expected_codex_sha256: str | None = None
    expected_codex_version: str | None = None
    transport_proxy_policy: str = _TRANSPORT_PROXY_POLICY
    dry_run: bool = False
    resume: bool = True


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _pipeline_identity_sha256() -> str:
    """Hash the frozen, observation-free pilot pipeline policy."""

    return _sha256_bytes(_canonical_json(_PIPELINE_POLICY))


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PilotError(f"duplicate JSON key {key!r} is forbidden")
        result[key] = value
    return result


def _json_document(path: Path, *, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_strict_object)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PilotError(f"cannot read {label} JSON") from exc
    if not isinstance(value, dict):
        raise PilotError(f"{label} JSON must be an object")
    return value


def _positive_number(value: object, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PilotError(f"{field_name} must be a positive finite number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise PilotError(f"{field_name} must be a positive finite number")
    return result


def _integer(value: object, *, field_name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise PilotError(f"{field_name} must be an integer >= {minimum}")
    return value


def load_pilot_design(path: str | Path) -> dict[str, Any]:
    """Load a strict schema-v1 cell design without accepting hidden knobs."""

    source = Path(path)
    document = _json_document(source, label="pilot design")
    unknown = set(document) - _DESIGN_KEYS
    if unknown:
        raise PilotError(f"pilot design contains unknown fields: {', '.join(sorted(unknown))}")
    if document.get("design_name") in _DISABLED_DESIGN_NAMES:
        raise PilotError("pilot design is superseded and execution-disabled")
    required = _DESIGN_KEYS - {"description"}
    missing = required - set(document)
    if missing:
        raise PilotError(f"pilot design is missing fields: {', '.join(sorted(missing))}")
    if document.get("schema_version") != _SCHEMA_VERSION:
        raise PilotError("pilot design must use schema version 1")
    if document.get("benchmark") != "QuixBugs":
        raise PilotError("pilot design benchmark must be QuixBugs")
    if document.get("design_kind") != _DESIGN_KIND:
        raise PilotError("pilot design must be labelled as a screening design")
    if document.get("transport_proxy_policy") != _TRANSPORT_PROXY_POLICY:
        raise PilotError(f"pilot design transport_proxy_policy must be {_TRANSPORT_PROXY_POLICY!r}")
    for name in ("design_name", "model", "effort"):
        value = document.get(name)
        if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
            raise PilotError(f"pilot design {name} must be a safe identifier")
    roles = [role for role, name in DESIGN_NAMES.items() if name == document["design_name"]]
    if len(roles) != 1:
        raise PilotError("pilot design_name is not a frozen v3 stage identity")
    try:
        build_gate_policy_identity(roles[0], document)
    except PrerequisiteGateError as exc:
        raise PilotError("pilot design prerequisite contract is invalid") from exc
    description = document.get("description")
    if description is not None and (not isinstance(description, str) or not description.strip()):
        raise PilotError("pilot design description must be non-empty text when present")

    _integer(document.get("physical_concurrency"), field_name="physical_concurrency", minimum=1)
    for name in ("turn_timeout_seconds", "usage_timeout_seconds", "grade_timeout_seconds"):
        _positive_number(document.get(name), field_name=name)

    cells = document.get("cells")
    if not isinstance(cells, list) or not cells:
        raise PilotError("pilot design cells must be a non-empty list")
    seen: set[tuple[object, ...]] = set()
    for ordinal, cell in enumerate(cells):
        if not isinstance(cell, dict) or set(cell) != _CELL_KEYS:
            raise PilotError(f"cell {ordinal} must contain exactly {sorted(_CELL_KEYS)}")
        task_id = cell.get("task_id")
        protocol = cell.get("protocol")
        maximum = cell.get("M")
        pool_size = cell.get("pool_size")
        if not isinstance(task_id, str) or not _SAFE_ID.fullmatch(task_id):
            raise PilotError(f"cell {ordinal} task_id must be a safe identifier")
        if protocol not in TRAJECTORY_PROTOCOLS:
            raise PilotError(f"cell {ordinal} protocol is unsupported")
        if isinstance(maximum, bool) or maximum not in SUPPORTED_MAXIMA:
            raise PilotError(f"cell {ordinal} M must be one of {SUPPORTED_MAXIMA}")
        if isinstance(pool_size, bool) or pool_size not in PREFIX_SIZES:
            raise PilotError(f"cell {ordinal} pool_size must be one of {PREFIX_SIZES}")
        seed = _integer(cell.get("seed"), field_name=f"cell {ordinal} seed")
        replicate = _integer(cell.get("replicate"), field_name=f"cell {ordinal} replicate")
        identity = (task_id, protocol, maximum, pool_size, seed, replicate)
        if identity in seen:
            raise PilotError(f"cell {ordinal} duplicates an earlier scientific cell")
        seen.add(identity)
    return document


def _design_role(design: Mapping[str, Any]) -> str:
    matches = [role for role, name in DESIGN_NAMES.items() if name == design.get("design_name")]
    if len(matches) != 1:
        raise PilotError("pilot design does not identify one frozen v3 stage")
    return matches[0]


def _formal_prerequisite_receipt(
    config: PilotConfig,
    design: Mapping[str, Any],
    *,
    credential_epoch_binding: Mapping[str, Any],
    execution_policy: Mapping[str, Any],
    tasks_sha256: str,
    base_commit: str,
    grader_runtime: Mapping[str, Any],
) -> dict[str, Any]:
    """Resolve the serial root or verify one direct finalized predecessor."""

    role = _design_role(design)
    try:
        if role == "serial":
            if config.prerequisite is not None:
                raise PilotError("serial root design must not receive a prerequisite run")
            receipt = build_root_prerequisite_receipt(role, design)
        else:
            if config.prerequisite is None:
                raise PilotError("this staged design requires --prerequisite before execution")
            receipt = verify_and_build_prerequisite_receipt(
                role,
                design,
                config.prerequisite,
                expected_credential_epoch_binding=credential_epoch_binding,
                expected_execution_policy=execution_policy,
                expected_tasks_sha256=tasks_sha256,
                expected_base_commit=base_commit,
                expected_grader_runtime=grader_runtime,
                expected_codex_sha256=_FROZEN_CODEX_SHA256,
                expected_codex_version=_FROZEN_CODEX_VERSION,
                expected_pipeline_identity_sha256=_pipeline_identity_sha256(),
            )
        policy = build_gate_policy_identity(role, design)
        validate_prerequisite_receipt(receipt, expected_policy_identity=policy)
    except PrerequisiteGateError as exc:
        raise PilotError("formal prerequisite run failed its frozen gate") from exc
    _assert_public(receipt)
    return receipt


def _validate_runtime_config(
    config: PilotConfig, *, require_auth: bool
) -> OAuthProfileStatus | None:
    for flag, name in ((config.dry_run, "dry_run"), (config.resume, "resume")):
        if not isinstance(flag, bool):
            raise TypeError(f"{name} must be a boolean")
    if config.expected_codex_sha256 is not None and not _SHA256.fullmatch(
        config.expected_codex_sha256
    ):
        raise PilotError("expected_codex_sha256 must be a lowercase SHA-256 digest")
    if config.expected_codex_version is not None and not _SAFE_VERSION.fullmatch(
        config.expected_codex_version
    ):
        raise PilotError("expected_codex_version must be a safe version string")
    if config.transport_proxy_policy != _TRANSPORT_PROXY_POLICY:
        raise PilotError(f"transport_proxy_policy must be frozen to {_TRANSPORT_PROXY_POLICY!r}")
    if require_auth:
        if config.expected_codex_sha256 is None or config.expected_codex_version is None:
            raise PilotError("real pilots require both Codex SHA-256 and version pins")
        if config.oauth_profile is None:
            raise PilotError("a dedicated oauth_profile is required for a real pilot")
        try:
            return validate_oauth_profile(config.oauth_profile, require_auth=True)
        except (OSError, RuntimeError, ValueError) as exc:
            raise PilotError("oauth_profile is not a valid dedicated experiment profile") from exc
    return None


def _require_frozen_codex_pins(config: PilotConfig) -> None:
    """Reject a non-preregistered Codex before output, lease, or App Server work."""

    if (
        config.expected_codex_sha256 != _FROZEN_CODEX_SHA256
        or config.expected_codex_version != _FROZEN_CODEX_VERSION
    ):
        raise PilotError("real pilots require the exact frozen Codex SHA-256 and version pins")


def _require_canonical_frozen_tasks(tasks: Mapping[str, Any]) -> None:
    """Require the shipped upstream revision and deterministic sanitized base."""

    provenance = tasks.get("source_provenance")
    if not isinstance(provenance, Mapping) or (
        provenance.get("canonical") is not True
        or provenance.get("commit_verified") is not True
        or provenance.get("working_tree_clean") is not True
        or provenance.get("expected_sanitized_base_commit") != tasks.get("base_commit")
        or tasks.get("pilot_manifest_sha256") != _sha256_file(DEFAULT_PILOT_MANIFEST)
    ):
        raise PilotError("real pilots require canonical frozen QuixBugs source provenance")


def _require_transport_proxy_environment(*, production: bool) -> None:
    """Require both lower-case transport proxy keys without retaining values."""

    if not production:
        return
    missing = [name for name in _TRANSPORT_PROXY_KEYS if not os.environ.get(name)]
    if missing:
        raise PilotError(
            "production pilot requires non-empty lower-case http_proxy and https_proxy"
        )


def _credential_binding(status: OAuthProfileStatus) -> dict[str, Any]:
    """Project a public epoch binding without reading private status fields."""

    try:
        binding = build_credential_epoch_binding(status)
        verify_credential_epoch_binding(binding, expected=binding)
    except CredentialIdentityError as exc:
        raise PilotError("OAuth credential epoch is not formally attested") from exc
    _assert_public(binding)
    return binding


def _revalidate_credential_binding(
    config: PilotConfig,
    expected: Mapping[str, Any],
) -> OAuthProfileStatus:
    """Re-open only public profile metadata and reject any credential rotation."""

    if config.oauth_profile is None:
        raise PilotError("formal execution requires a dedicated OAuth profile")
    try:
        status = validate_oauth_profile(config.oauth_profile, require_auth=True)
        actual = build_credential_epoch_binding(status)
        verify_credential_epoch_binding(actual, expected=expected)
    except (OSError, RuntimeError, ValueError, CredentialIdentityError) as exc:
        raise PilotError("formal OAuth credential epoch changed or became ineligible") from exc
    return status


def _revalidate_execution_policy(expected: Mapping[str, Any]) -> None:
    try:
        verify_execution_policy_identity(expected=expected, actual=expected)
    except ExecutionPolicyError as exc:
        raise PilotError("execution policy changed during the pilot") from exc


def _grader_runtime() -> dict[str, Any]:
    runtime = preflight_grader_runtime().to_public_dict()
    _assert_public(runtime)
    return runtime


def _find_task(tasks: Mapping[str, Any], task_id: str) -> dict[str, Any]:
    raw_tasks = tasks.get("tasks")
    if not isinstance(raw_tasks, list):
        raise PilotError("frozen tasks document has no task list")
    for task in raw_tasks:
        if isinstance(task, dict) and task.get("task_id") == task_id:
            return task
    raise PilotError(f"design refers to unknown frozen task {task_id}")


def _cell_descriptor(cell: Mapping[str, Any], *, ordinal: int) -> dict[str, Any]:
    return {
        "ordinal": ordinal,
        "task_id": cell["task_id"],
        "protocol": cell["protocol"],
        "M": cell["M"],
        "pool_size": cell["pool_size"],
        "seed": cell["seed"],
        "replicate": cell["replicate"],
    }


def _cell_id(descriptor: Mapping[str, Any]) -> str:
    digest = _sha256_bytes(_canonical_json({"namespace": _CELL_NAMESPACE, "cell": descriptor}))
    return f"cell-{descriptor['ordinal']:03d}-{digest[:16]}"


def _effective_seed(
    descriptor: Mapping[str, Any],
    *,
    runtime_identity: Mapping[str, Any] | None = None,
) -> int:
    """Derive an independent non-negative execution seed for each replicate."""

    return derive_effective_seed(
        seed=descriptor["seed"],
        replicate=descriptor["replicate"],
        runtime_identity=runtime_identity,
    )


def _task_arm_attestations(
    design: Mapping[str, Any],
    tasks: Mapping[str, Any],
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for ordinal, raw_cell in enumerate(design["cells"]):
        descriptor = _cell_descriptor(raw_cell, ordinal=ordinal)
        task = _find_task(tasks, descriptor["task_id"])
        try:
            attestation = build_protocol_attestation(
                task=task["task_prompt"],
                protocol=descriptor["protocol"],
                maximum=descriptor["M"],
                candidate_count=descriptor["pool_size"],
            )
            validate_protocol_attestation(attestation)
        except (KeyError, TypeError, ValueError, ProtocolAttestationError) as exc:
            raise PilotError("pilot task-arm protocol attestation is invalid") from exc
        if attestation.get("task_sha256") != task.get("task_prompt_sha256"):
            raise PilotError("pilot task hash differs from its protocol attestation")
        result.append(
            {
                "ordinal": ordinal,
                "task_id": descriptor["task_id"],
                "protocol": descriptor["protocol"],
                "maximum": descriptor["M"],
                "pool_size": descriptor["pool_size"],
                "seed": descriptor["seed"],
                "replicate": descriptor["replicate"],
                "attestation": attestation,
            }
        )
    return result


def _identity_context(
    design: Mapping[str, Any],
    tasks: Mapping[str, Any],
    *,
    design_sha256: str,
    tasks_sha256: str,
    identity_mode: str,
    execution_mode: str,
    credential_epoch_binding: Mapping[str, Any] | None,
    prerequisite_receipt: Mapping[str, Any] | None,
    grader_runtime: Mapping[str, Any],
    execution_policy_identity: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if identity_mode not in {_IDENTITY_PENDING, _IDENTITY_FORMAL, _IDENTITY_DIAGNOSTIC}:
        raise PilotError("pilot execution identity mode is invalid")
    base_commit = tasks.get("base_commit")
    if not isinstance(base_commit, str):
        raise PilotError("frozen tasks document has no base commit")
    execution_policy = dict(
        execution_policy_identity
        if execution_policy_identity is not None
        else build_execution_policy_identity()
    )
    try:
        verify_execution_policy_identity(execution_policy)
        prerequisite_policy = build_gate_policy_identity(_design_role(design), design)
        scientific_identity = build_scientific_plan_identity(
            {
                "design_sha256": design_sha256,
                "tasks_sha256": tasks_sha256,
                "base_commit": base_commit,
                "task_arm_attestations": _task_arm_attestations(design, tasks),
                "model": design["model"],
                "effort": design["effort"],
                "codex": {
                    "sha256": _FROZEN_CODEX_SHA256,
                    "version": _FROZEN_CODEX_VERSION,
                },
                "grader": dict(grader_runtime),
                "execution_policy": execution_policy,
                "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
                "pipeline_identity_sha256": _pipeline_identity_sha256(),
                "prerequisite_policy_identity": prerequisite_policy,
            }
        )
        verify_scientific_plan_identity(scientific_identity)
    except (
        ExecutionPolicyError,
        PrerequisiteGateError,
        RunIdentityError,
    ) as exc:
        raise PilotError("pilot scientific identity could not be frozen") from exc

    formal_identity: dict[str, Any] | None = None
    run_id: str | None = None
    persisted_credential: dict[str, Any] | None = None
    persisted_receipt: dict[str, Any] | None = None
    if identity_mode == _IDENTITY_FORMAL:
        if credential_epoch_binding is None or prerequisite_receipt is None:
            raise PilotError(
                "formal execution identity requires credential and prerequisite evidence"
            )
        try:
            verify_credential_epoch_binding(
                credential_epoch_binding,
                expected=credential_epoch_binding,
            )
            validate_prerequisite_receipt(
                prerequisite_receipt,
                expected_policy_identity=prerequisite_policy,
            )
            formal_identity = build_formal_execution_identity(
                scientific_identity=scientific_identity,
                credential_epoch_binding=credential_epoch_binding,
                prerequisite_receipt=prerequisite_receipt,
                execution_policy=execution_policy,
                protocol_suite_revision=PROTOCOL_SUITE_REVISION,
                pipeline_identity_sha256=_pipeline_identity_sha256(),
            )
            verify_formal_execution_identity(
                formal_identity,
                scientific_identity=scientific_identity,
            )
        except (
            CredentialIdentityError,
            PrerequisiteGateError,
            RunIdentityError,
        ) as exc:
            raise PilotError("pilot formal execution identity is invalid") from exc
        run_id = formal_identity["formal_execution_run_id"]
        persisted_credential = dict(credential_epoch_binding)
        persisted_receipt = dict(prerequisite_receipt)
    elif identity_mode == _IDENTITY_DIAGNOSTIC:
        run_id = build_diagnostic_run_id(
            diagnostic_kind="injected-pilot",
            input_sha256=_sha256_bytes(
                _canonical_json(
                    {
                        "scientific_plan_id": scientific_identity["scientific_plan_id"],
                        "pipeline_identity_sha256": _pipeline_identity_sha256(),
                        "execution_mode": execution_mode,
                    }
                )
            ),
        )

    context = {
        "scientific_identity": scientific_identity,
        "formal_execution_identity": formal_identity,
        "scientific_plan_id": scientific_identity["scientific_plan_id"],
        "formal_execution_run_id": (
            formal_identity["formal_execution_run_id"] if formal_identity is not None else None
        ),
        "run_id": run_id,
        "credential_epoch_binding": persisted_credential,
        "execution_policy": execution_policy,
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "pipeline_identity_sha256": _pipeline_identity_sha256(),
        "prerequisite_policy_identity": prerequisite_policy,
        "prerequisite_receipt": persisted_receipt,
    }
    _assert_public(context)
    return context


def _cell_execution_bindings(identity: Mapping[str, Any]) -> dict[str, Any]:
    execution_policy = identity.get("execution_policy")
    credential = identity.get("credential_epoch_binding")
    return {
        "scientific_plan_id": identity.get("scientific_plan_id"),
        "formal_execution_run_id": identity.get("formal_execution_run_id"),
        "execution_policy_sha256": (
            execution_policy.get("execution_policy_sha256")
            if isinstance(execution_policy, Mapping)
            else None
        ),
        "credential_epoch_binding_sha256": (
            credential.get("credential_epoch_binding_sha256")
            if isinstance(credential, Mapping)
            else None
        ),
        "pipeline_identity_sha256": identity.get("pipeline_identity_sha256"),
    }


def _root_identity_projection(identity: Mapping[str, Any]) -> dict[str, Any]:
    if any(field not in identity for field in _ROOT_IDENTITY_FIELDS):
        raise PilotError("run identity projection is incomplete")
    result = {field: identity[field] for field in _ROOT_IDENTITY_FIELDS}
    _assert_public(result)
    return result


def _cell_artifact_identity(cell_plan: Mapping[str, Any]) -> dict[str, Any]:
    result = {
        "protocol_attestation": cell_plan.get("protocol_attestation"),
        **{
            field: cell_plan.get(field)
            for field in _CELL_PERSISTED_IDENTITY_FIELDS
            if field != "protocol_attestation"
        },
    }
    try:
        validate_protocol_attestation(result["protocol_attestation"])
    except (ProtocolAttestationError, TypeError) as exc:
        raise PilotError("cell protocol attestation is invalid") from exc
    if result["scientific_plan_id"] != cell_plan.get("scientific_plan_id"):
        raise PilotError("cell scientific identity is inconsistent")
    _assert_public(result)
    return result


def _orchestrator_config(
    config: PilotConfig,
    design: Mapping[str, Any],
    task: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    *,
    identity: Mapping[str, Any],
    output_dir: Path,
    dry_run: bool,
    preview: bool = False,
) -> OrchestratorConfig:
    runtime_identity = {
        "model": design["model"],
        "effort": design["effort"],
        "turn_timeout_seconds": float(design["turn_timeout_seconds"]),
        "usage_timeout_seconds": float(design["usage_timeout_seconds"]),
        "expected_codex_sha256": _FROZEN_CODEX_SHA256,
        "expected_codex_version": _FROZEN_CODEX_VERSION,
        "transport_proxy_policy": config.transport_proxy_policy,
        "scientific_plan_id": identity["scientific_plan_id"],
        "pipeline_identity_sha256": identity["pipeline_identity_sha256"],
    }
    bindings = _cell_execution_bindings(identity)
    orchestrator_identity = {
        "scientific_plan_id": bindings["scientific_plan_id"],
        "formal_execution_run_id": bindings["formal_execution_run_id"],
        "credential_epoch_binding_sha256": bindings["credential_epoch_binding_sha256"],
        "pipeline_identity_sha256": bindings["pipeline_identity_sha256"],
    }
    if preview:
        orchestrator_identity["formal_execution_run_id"] = None
        orchestrator_identity["credential_epoch_binding_sha256"] = None
    supported_fields = set(getattr(OrchestratorConfig, "__dataclass_fields__", {}))
    missing_identity_fields = set(orchestrator_identity) - supported_fields
    if identity["formal_execution_run_id"] is not None and missing_identity_fields:
        raise PilotError("orchestrator does not support the frozen formal identity contract")
    identity_arguments = {
        key: value for key, value in orchestrator_identity.items() if key in supported_fields
    }
    return OrchestratorConfig(
        base_repo=config.base_repo,
        base_commit=task["base_commit"],
        task_id=descriptor["task_id"],
        task_prompt=task["task_prompt"],
        protocol=descriptor["protocol"],
        output_dir=output_dir,
        oauth_profile=config.oauth_profile,
        maximum=descriptor["M"],
        pool_size=descriptor["pool_size"],
        physical_concurrency=min(design["physical_concurrency"], descriptor["pool_size"]),
        seed=_effective_seed(descriptor, runtime_identity=runtime_identity),
        model=design["model"],
        effort=design["effort"],
        codex=config.codex,
        timeout=float(design["turn_timeout_seconds"]),
        usage_timeout=float(design["usage_timeout_seconds"]),
        cleanup_losers=False,
        dry_run=dry_run,
        expected_codex_sha256=config.expected_codex_sha256,
        expected_codex_version=config.expected_codex_version,
        **identity_arguments,
    )


def _work_root_path(config: PilotConfig) -> Path:
    if config.work_dir is not None:
        return Path(config.work_dir)
    output = Path(config.output_dir)
    return output.parent / f".{output.name}.keynespatch-private"


def _assert_public(value: object) -> None:
    """Fail closed if a JSON artifact contains a known private-content field."""

    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PilotError("public artifacts require string keys")
            if key.casefold() == "reasoning":
                # Item-type counts are essential observable-depth telemetry;
                # the reasoning payload itself remains forbidden.
                if isinstance(item, bool) or not isinstance(item, (int, float)):
                    raise PilotError("reasoning content reached a public artifact")
                _assert_public(item)
                continue
            normalized_key = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
            # ``workspace`` is also an app-server scope label.  Only a scalar,
            # non-negative count is public; a path or nested payload remains
            # forbidden below.  Formal-evidence verification applies the exact
            # schema after this content-only boundary check.
            safe_workspace_scope_count = (
                normalized_key == "workspace"
                and not isinstance(item, bool)
                and isinstance(item, (int, float))
                and math.isfinite(float(item))
                and item >= 0
            )
            if not safe_workspace_scope_count and (
                normalized_key in _FORBIDDEN_PUBLIC_KEYS
                or normalized_key.replace("_", "") in _FORBIDDEN_PUBLIC_KEY_COMPACT
            ):
                raise PilotError(f"private field {key!r} reached a public artifact")
            _assert_public(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_public(item)
        return
    if isinstance(value, str):
        if value.startswith("/") or _WINDOWS_ABSOLUTE.match(value):
            raise PilotError("absolute path reached a public artifact")
        if "\x00" in value:
            raise PilotError("NUL byte reached a public artifact")
    elif isinstance(value, float) and not math.isfinite(value):
        raise PilotError("non-finite number reached a public artifact")


def _build_plan_from_documents(
    config: PilotConfig,
    design: Mapping[str, Any],
    tasks: Mapping[str, Any],
    *,
    design_sha256: str,
    tasks_sha256: str,
    plan_builder: Callable[[OrchestratorConfig], Mapping[str, Any]],
    execution_mode: str,
    identity_mode: str,
    credential_epoch_binding: Mapping[str, Any] | None = None,
    prerequisite_receipt: Mapping[str, Any] | None = None,
    execution_policy_identity: Mapping[str, Any] | None = None,
    grader_runtime_identity: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if execution_mode not in {_MANAGED_EXECUTION_MODE, _INJECTED_EXECUTION_MODE}:
        raise PilotError("pilot execution mode is invalid")
    managed_execution = execution_mode == _MANAGED_EXECUTION_MODE
    base_commit = tasks.get("base_commit")
    if not isinstance(base_commit, str) or not base_commit:
        raise PilotError("frozen tasks document has no base commit")
    grader_runtime = dict(
        grader_runtime_identity if grader_runtime_identity is not None else _grader_runtime()
    )
    identity = _identity_context(
        design,
        tasks,
        design_sha256=design_sha256,
        tasks_sha256=tasks_sha256,
        identity_mode=identity_mode,
        execution_mode=execution_mode,
        credential_epoch_binding=credential_epoch_binding,
        prerequisite_receipt=prerequisite_receipt,
        grader_runtime=grader_runtime,
        execution_policy_identity=execution_policy_identity,
    )
    cell_bindings = _cell_execution_bindings(identity)
    task_arm_attestations = identity["scientific_identity"]["scientific_payload"][
        "task_arm_attestations"
    ]
    planned_cells: list[dict[str, Any]] = []
    for ordinal, raw_cell in enumerate(design["cells"]):
        descriptor = _cell_descriptor(raw_cell, ordinal=ordinal)
        task = _find_task(tasks, descriptor["task_id"])
        if task.get("base_commit") != base_commit:
            raise PilotError("frozen task base commit is inconsistent")
        cell_id = _cell_id(descriptor)
        trial_dir = _work_root_path(config) / "cells" / cell_id / "orchestration"
        trial_config = _orchestrator_config(
            config,
            design,
            task,
            descriptor,
            identity=identity,
            output_dir=trial_dir,
            dry_run=True,
            preview=True,
        )
        preview = dict(plan_builder(trial_config))
        preview_base = preview.get("base")
        candidate_ids = preview.get("candidate_ids")
        trial_id = preview.get("trial_id")
        if identity_mode == _IDENTITY_FORMAL:
            formal_derivation = derive_trial_identity(
                base_commit=base_commit,
                task_id=descriptor["task_id"],
                protocol_attestation=task_arm_attestations[ordinal]["attestation"],
                pool_size=descriptor["pool_size"],
                physical_concurrency=trial_config.physical_concurrency,
                seed=trial_config.seed,
                model=design["model"],
                effort=design["effort"],
                execution_policy_sha256=identity["execution_policy"]["execution_policy_sha256"],
                scientific_plan_id=identity["scientific_plan_id"],
                formal_execution_run_id=identity["formal_execution_run_id"],
                credential_epoch_binding_sha256=cell_bindings["credential_epoch_binding_sha256"],
                pipeline_identity_sha256=identity["pipeline_identity_sha256"],
            )
            candidate_ids = formal_derivation["candidate_ids"]
            trial_id = formal_derivation["trial_id"]
        expected_prefixes = [size for size in PREFIX_SIZES if size <= descriptor["pool_size"]]
        if not isinstance(preview_base, Mapping) or preview_base.get("commit") != base_commit:
            raise PilotError("base repository does not match the frozen task commit")
        if not isinstance(trial_id, str) or not _SAFE_ID.fullmatch(trial_id):
            raise PilotError("orchestrator plan returned an invalid trial identity")
        if (
            not isinstance(candidate_ids, list)
            or len(candidate_ids) != descriptor["pool_size"]
            or len(set(candidate_ids)) != len(candidate_ids)
            or any(
                not isinstance(item, str) or not _SAFE_ID.fullmatch(item) for item in candidate_ids
            )
        ):
            raise PilotError("orchestrator plan returned invalid candidate identities")
        if preview.get("nested_prefix_sizes") != expected_prefixes:
            raise PilotError("orchestrator plan returned invalid nested prefixes")
        if (
            preview.get("protocol_attestation") != task_arm_attestations[ordinal]["attestation"]
            or preview.get("execution_policy") != identity["execution_policy"]
            or preview.get("scientific_plan_id") != identity["scientific_plan_id"]
            or preview.get("pipeline_identity_sha256") != identity["pipeline_identity_sha256"]
            or preview.get("formal_execution_run_id") is not None
            or preview.get("credential_epoch_binding_sha256") is not None
        ):
            raise PilotError("orchestrator plan identity differs from the frozen pilot")
        preview_task = preview.get("task")
        if (
            not isinstance(preview_task, Mapping)
            or preview_task.get("prompt_sha256") != task.get("task_prompt_sha256")
            or preview.get("protocol") != descriptor["protocol"]
            or preview.get("maximum") != descriptor["M"]
            or preview.get("pool_size") != descriptor["pool_size"]
            or preview.get("seed") != trial_config.seed
        ):
            raise PilotError("orchestrator plan does not match the frozen cell")
        cell_plan = {
            **descriptor,
            "cell_id": cell_id,
            "physical_concurrency": trial_config.physical_concurrency,
            "trial_id": trial_id,
            "candidate_ids": candidate_ids,
            "nested_prefix_sizes": expected_prefixes,
            "task_prompt_sha256": task.get("task_prompt_sha256"),
            "effective_seed": trial_config.seed,
            "protocol_attestation": dict(task_arm_attestations[ordinal]["attestation"]),
            **cell_bindings,
        }
        _assert_public(cell_plan)
        planned_cells.append(cell_plan)

    result = {
        "schema_version": _SCHEMA_VERSION,
        **identity,
        "status": "planned",
        "benchmark": "QuixBugs",
        "design": {
            "name": design["design_name"],
            "kind": design["design_kind"],
            "sha256": design_sha256,
            "description_sha256": (
                _sha256_bytes(design["description"].encode("utf-8"))
                if design.get("description") is not None
                else None
            ),
        },
        "frozen_tasks": {
            "sha256": tasks_sha256,
            "base_commit": base_commit,
            "task_count": tasks.get("sample_size"),
        },
        "runtime": {
            "model": design["model"],
            "effort": design["effort"],
            "execution_mode": execution_mode,
            "formal_trial_required": managed_execution,
            "cell_execution": "serial_in_frozen_order",
            "candidate_execution": (
                "orchestrator_bounded_semaphore"
                if managed_execution
                else "injected_test_runner_defined"
            ),
            "app_server_processes_per_invocation_cap": 1 if managed_execution else 0,
            "app_server_processes_max_concurrent": 1 if managed_execution else 0,
            "app_server_reused_across_cells_per_invocation": managed_execution,
            "physical_concurrency_cap": design["physical_concurrency"],
            "turn_timeout_seconds": float(design["turn_timeout_seconds"]),
            "usage_timeout_seconds": float(design["usage_timeout_seconds"]),
            "grade_timeout_seconds": float(design["grade_timeout_seconds"]),
            "expected_codex_sha256": config.expected_codex_sha256,
            "expected_codex_version": config.expected_codex_version,
            "grader_runtime": grader_runtime,
            "transport_proxy": {
                "policy": _TRANSPORT_PROXY_POLICY,
                "applicable": managed_execution,
                "required_keys": list(_TRANSPORT_PROXY_KEYS) if managed_execution else [],
                "values_recorded": False,
                "values_hashed": False,
                "exposed_to_model_shell": False,
            },
            "oauth": {
                "applicable": managed_execution,
                "profile_required": managed_execution,
                "profile_usage_policy": (
                    "required_at_execution" if managed_execution else "not_used"
                ),
                "profile_kind": ("dedicated_experiment_codex_home" if managed_execution else None),
                "provenance_seal_required": managed_execution,
                "credential_store": "file" if managed_execution else None,
                "forced_login_method": "chatgpt" if managed_execution else None,
                "account_read_preflight": (
                    "required_chatgpt_fail_closed"
                    if managed_execution
                    else "not_performed_in_injected_test_path"
                ),
                "profile_path_recorded": False,
                "credential_content_read_by_harness": False,
                "credential_content_copied_by_harness": False,
                "daily_codex_profile_allowed": False,
                "exclusive_profile_lock_scope": (
                    "entire_batch" if managed_execution else "not_applicable"
                ),
                "refresh_writer_processes_per_invocation_cap": 1 if managed_execution else 0,
            },
        },
        "cell_count": len(planned_cells),
        "generation_turn_count": sum(cell["pool_size"] for cell in planned_cells),
        "cells": planned_cells,
        "content_policy": {
            "absolute_paths_recorded": False,
            "prompts_recorded": False,
            "summaries_recorded": False,
            "reasoning_recorded": False,
            "subprocess_output_recorded": False,
        },
    }
    _assert_public(result)
    return result


def build_pilot_plan(
    config: PilotConfig,
    *,
    frozen_loader: Callable[[str | Path], Mapping[str, Any]] = load_frozen_tasks,
    plan_builder: Callable[[OrchestratorConfig], Mapping[str, Any]] = build_plan,
) -> dict[str, Any]:
    """Return a deterministic, write-free plan for every frozen cell."""

    _validate_runtime_config(config, require_auth=False)
    design_path = Path(config.design_path)
    tasks_path = Path(config.tasks_path)
    design_sha256 = _sha256_file(design_path)
    tasks_sha256 = _sha256_file(tasks_path)
    design = load_pilot_design(design_path)
    strict_tasks = _json_document(tasks_path, label="frozen tasks")
    tasks = dict(frozen_loader(tasks_path))
    if tasks != strict_tasks:
        raise PilotError("frozen task loader result differs from the strict JSON document")
    if _sha256_file(design_path) != design_sha256 or _sha256_file(tasks_path) != tasks_sha256:
        raise PilotError("frozen design or task input changed while it was being loaded")
    return _build_plan_from_documents(
        config,
        design,
        tasks,
        design_sha256=design_sha256,
        tasks_sha256=tasks_sha256,
        plan_builder=plan_builder,
        execution_mode=_MANAGED_EXECUTION_MODE,
        identity_mode=_IDENTITY_PENDING,
    )


def _safe_root(path: Path, *, label: str) -> Path:
    absolute = Path(os.path.abspath(os.fspath(path)))
    if absolute.is_symlink():
        raise PilotError(f"{label} must not be a symbolic link")
    resolved = absolute.resolve(strict=False)
    if resolved != absolute:
        raise PilotError(f"{label} may not traverse symbolic links")
    if absolute.exists() and not absolute.is_dir():
        raise PilotError(f"{label} must be a directory")
    return absolute


def _reject_root_overlap(
    *,
    base_repo: Path,
    public_root: Path,
    work_root: Path,
    oauth_profile: Path | None,
    immutable_inputs: Sequence[Path] = (),
) -> None:
    try:
        base = Path(base_repo).expanduser().resolve(strict=True)
    except OSError as exc:
        raise PilotError("base_repo must exist before a pilot starts") from exc
    roots = (("public output", public_root), ("private work", work_root))
    for label, root in roots:
        if root == base or root.is_relative_to(base) or base.is_relative_to(root):
            raise PilotError(f"{label} directory overlaps the frozen base repository")
    if (
        public_root == work_root
        or public_root.is_relative_to(work_root)
        or work_root.is_relative_to(public_root)
    ):
        raise PilotError("public output and private work directories must be disjoint")
    if oauth_profile is not None:
        try:
            profile = Path(oauth_profile).expanduser().resolve(strict=True)
        except OSError as exc:
            raise PilotError("oauth_profile must exist before a pilot starts") from exc
        protected_roots = (
            ("frozen base repository", base),
            ("public output directory", public_root),
            ("private work directory", work_root),
        )
        for label, root in protected_roots:
            if profile == root or profile.is_relative_to(root) or root.is_relative_to(profile):
                raise PilotError(f"oauth_profile must be disjoint from the {label}")
        for input_path in immutable_inputs:
            try:
                resolved_input = Path(input_path).expanduser().resolve(strict=True)
            except OSError as exc:
                raise PilotError("immutable pilot input must exist before a run") from exc
            if resolved_input == profile or resolved_input.is_relative_to(profile):
                raise PilotError("oauth_profile must not contain an immutable pilot input")


def _reject_managed_symlink_traversal(path: Path, *, label: str) -> None:
    absolute = Path(os.path.abspath(os.fspath(path)))
    if absolute.resolve(strict=False) != absolute or absolute.is_symlink():
        raise PilotError(f"{label} may not traverse a symbolic link")


def _validate_public_inventory(
    output_root: Path,
    cell_ids: Sequence[str],
    *,
    require_complete: bool,
) -> None:
    allowed_root = {"run-manifest.json", "cells", "aggregate.json", "index.json"}
    actual_root = {path.name for path in output_root.iterdir()}
    if not actual_root <= allowed_root:
        raise PilotError("public output contains an unexpected artifact")
    cells_root = output_root / "cells"
    if cells_root.exists():
        if cells_root.is_symlink() or not cells_root.is_dir():
            raise PilotError("public cells root is unsafe")
        expected_ids = set(cell_ids)
        actual_ids = {path.name for path in cells_root.iterdir()}
        if not actual_ids <= expected_ids:
            raise PilotError("public cells root contains an unknown cell")
        completed_allowed = set(_COMPLETED_CELL_REQUIRED_FILES) | {"preflight.json"}
        aborted_allowed = set(_ABORTED_CELL_BASE_FILES) | {"preflight.json", "patches"}
        partial_allowed = completed_allowed | aborted_allowed
        for path in cells_root.iterdir():
            if path.is_symlink() or not path.is_dir():
                raise PilotError("public cell entry is unsafe")
            names = {item.name for item in path.iterdir()}
            if not names <= partial_allowed:
                raise PilotError("public cell contains an unexpected artifact")
            record_path = path / "cell.json"
            record = (
                _json_document(record_path, label="cell checkpoint")
                if record_path.is_file() and not record_path.is_symlink()
                else None
            )
            status = record.get("status") if isinstance(record, Mapping) else None
            if status == "aborted":
                artifacts = record.get("artifacts")
                bundle = (
                    artifacts.get("execution_bundle") if isinstance(artifacts, Mapping) else None
                )
                bundle_files = bundle.get("files") if isinstance(bundle, Mapping) else None
                bundle_patches = bundle.get("patches") if isinstance(bundle, Mapping) else None
                if not isinstance(bundle_files, list) or not isinstance(bundle_patches, list):
                    raise PilotError("aborted public cell checkpoint is malformed")
                published_files = {
                    item.get("file")
                    for item in bundle_files
                    if isinstance(item, Mapping) and isinstance(item.get("file"), str)
                }
                allowed_published = set(_PUBLIC_ABORTED_EXECUTION_FILES) | {"preflight.json"}
                if (
                    len(published_files) != len(bundle_files)
                    or not set(_PUBLIC_ABORTED_EXECUTION_FILES) <= published_files
                    or not published_files <= allowed_published
                ):
                    raise PilotError("aborted public execution inventory is malformed")
                expected_names = {"cell.json", *published_files}
                if any(
                    isinstance(item, Mapping) and isinstance(item.get("patch_file"), str)
                    for item in bundle_patches
                ):
                    expected_names.add("patches")
                if names != expected_names:
                    raise PilotError("aborted public cell inventory is not exact")
                if require_complete:
                    raise PilotError("public output contains an aborted cell")
            elif status == "completed":
                expected_names = set(_COMPLETED_CELL_REQUIRED_FILES)
                if "preflight.json" in names:
                    expected_names.add("preflight.json")
                if names != expected_names:
                    raise PilotError("completed public cell inventory is not exact")
            elif record is not None:
                raise PilotError("public cell checkpoint has an unsupported status")
            patch_root = path / "patches"
            if patch_root.exists() and (patch_root.is_symlink() or not patch_root.is_dir()):
                raise PilotError("public patch bundle is unsafe")
            if status == "completed" and require_complete and not any(patch_root.glob("*.json")):
                raise PilotError("public patch bundle is incomplete")
        if require_complete and actual_ids != expected_ids:
            raise PilotError("public output is missing a completed cell")
    elif require_complete:
        raise PilotError("public output is missing its cells root")
    if require_complete and actual_root != allowed_root:
        raise PilotError("public output inventory is incomplete")


def _validate_private_inventory(work_root: Path, cell_ids: Sequence[str]) -> None:
    actual_root = {path.name for path in work_root.iterdir()}
    if not actual_root <= {"run-manifest.json", "cells"}:
        raise PilotError("private work root contains an unexpected artifact")
    cells_root = work_root / "cells"
    if not cells_root.exists():
        return
    if cells_root.is_symlink() or not cells_root.is_dir():
        raise PilotError("private cells root is unsafe")
    expected_ids = set(cell_ids)
    for path in cells_root.iterdir():
        if path.name not in expected_ids or path.is_symlink() or not path.is_dir():
            raise PilotError("private cells root contains an unknown cell")
        children = list(path.iterdir())
        if len(children) != 1 or children[0].name != "orchestration" or children[0].is_symlink():
            raise PilotError("private cell contains an unexpected artifact")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_json_exclusive(path: Path, value: Mapping[str, Any]) -> str:
    _assert_public(value)
    content = (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
            allow_nan=False,
        ).encode("utf-8")
        + b"\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise PilotError(f"refusing to overwrite {path.name}")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as exc:
            raise PilotError(f"refusing to overwrite {path.name}") from exc
        _fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
    return _sha256_bytes(content)


def _write_bytes_exclusive(path: Path, content: bytes) -> str:
    """Publish immutable non-JSON bytes without following an existing link."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise PilotError(f"refusing to overwrite {path.name}")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as exc:
            raise PilotError(f"refusing to overwrite {path.name}") from exc
        _fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
    return _sha256_bytes(content)


def _publish_exact_file(
    source: Path,
    destination: Path,
    *,
    label: str,
    create_missing: bool,
) -> str:
    if source.is_symlink() or not source.is_file():
        raise PilotError(f"private {label} is not a regular file")
    try:
        content = source.read_bytes()
    except OSError as exc:
        raise PilotError(f"cannot read private {label}") from exc
    if destination.exists() and not destination.is_symlink():
        if not destination.is_file() or destination.read_bytes() != content:
            raise PilotError(f"existing public {label} differs from private execution evidence")
        return _sha256_bytes(content)
    if os.path.lexists(destination):
        raise PilotError(f"public {label} path is unsafe")
    if not create_missing:
        raise PilotError(f"completed public cell is missing {label}")
    return _write_bytes_exclusive(destination, content)


def _publish_execution_bundle(
    cell_root: Path,
    trial_dir: Path,
    trial: Mapping[str, Any],
    *,
    create_missing: bool,
) -> dict[str, Any]:
    """Publish only the already-audited, content-safe execution evidence."""

    files: list[dict[str, Any]] = []
    names = list(_PUBLIC_EXECUTION_FILES)
    if (trial_dir / "preflight.json").is_file():
        names.append("preflight.json")
    for name in names:
        digest = _publish_exact_file(
            trial_dir / name,
            cell_root / name,
            label=name,
            create_missing=create_missing,
        )
        files.append({"file": name, "sha256": digest})

    public_patches = cell_root / "patches"
    if os.path.lexists(public_patches) and (
        public_patches.is_symlink() or not public_patches.is_dir()
    ):
        raise PilotError("public patch directory is unsafe")
    if not public_patches.exists() and not create_missing:
        raise PilotError("completed public cell is missing its patch bundle")
    public_patches.mkdir(parents=True, exist_ok=True)
    patch_records: list[dict[str, Any]] = []
    by_id = {
        candidate["candidate_id"]: candidate
        for candidate in trial["candidates"]
        if isinstance(candidate, Mapping)
    }
    for candidate_id in trial["candidate_order"]:
        candidate = by_id[candidate_id]
        artifact = candidate["artifact"]
        patch_name = f"{candidate_id}.patch"
        metadata_name = f"{candidate_id}.json"
        patch_digest = _publish_exact_file(
            trial_dir / "patches" / patch_name,
            public_patches / patch_name,
            label="candidate patch",
            create_missing=create_missing,
        )
        metadata_digest = _publish_exact_file(
            trial_dir / "patches" / metadata_name,
            public_patches / metadata_name,
            label="candidate patch metadata",
            create_missing=create_missing,
        )
        if patch_digest != artifact["patch_sha256"]:
            raise PilotError("published candidate patch digest does not match the trial")
        patch_records.append(
            {
                "candidate_id": candidate_id,
                "patch_file": f"patches/{patch_name}",
                "patch_sha256": patch_digest,
                "metadata_file": f"patches/{metadata_name}",
                "metadata_sha256": metadata_digest,
            }
        )
    expected_patch_names = {
        Path(record[field]).name
        for record in patch_records
        for field in ("patch_file", "metadata_file")
    }
    if {path.name for path in public_patches.iterdir()} != expected_patch_names:
        raise PilotError("public patch bundle inventory is not exact")
    bundle = {
        "schema_version": 1,
        "storage": "public_cell",
        "files": files,
        "patches": patch_records,
    }
    _assert_public(bundle)
    return bundle


def _publish_aborted_execution_bundle(
    cell_root: Path,
    trial_dir: Path,
    trial: Mapping[str, Any],
    *,
    create_missing: bool,
) -> dict[str, Any]:
    """Publish only exact, path-free evidence from a verified aborted trial."""

    files: list[dict[str, Any]] = []
    names = list(_PUBLIC_ABORTED_EXECUTION_FILES)
    if (trial_dir / "preflight.json").is_file():
        names.append("preflight.json")
    for name in names:
        digest = _publish_exact_file(
            trial_dir / name,
            cell_root / name,
            label=f"aborted {name}",
            create_missing=create_missing,
        )
        files.append({"file": name, "sha256": digest})

    by_id = {
        candidate["candidate_id"]: candidate
        for candidate in trial["candidates"]
        if isinstance(candidate, Mapping)
    }
    public_patches = cell_root / "patches"
    patch_records: list[dict[str, Any]] = []
    expected_patch_names: set[str] = set()
    for candidate_id in trial["candidate_order"]:
        candidate = by_id[candidate_id]
        artifact = candidate["artifact"]
        if artifact.get("ok") is True:
            if os.path.lexists(public_patches) and (
                public_patches.is_symlink() or not public_patches.is_dir()
            ):
                raise PilotError("aborted public patch directory is unsafe")
            if not public_patches.exists() and not create_missing:
                raise PilotError("aborted public cell is missing a durable patch bundle")
            public_patches.mkdir(parents=True, exist_ok=True)
            patch_name = f"{candidate_id}.patch"
            metadata_name = f"{candidate_id}.json"
            patch_digest = _publish_exact_file(
                trial_dir / "patches" / patch_name,
                public_patches / patch_name,
                label="aborted candidate patch",
                create_missing=create_missing,
            )
            metadata_digest = _publish_exact_file(
                trial_dir / "patches" / metadata_name,
                public_patches / metadata_name,
                label="aborted candidate patch metadata",
                create_missing=create_missing,
            )
            if patch_digest != artifact["patch_sha256"]:
                raise PilotError("aborted public patch digest differs from private evidence")
            expected_patch_names.update({patch_name, metadata_name})
            patch_records.append(
                {
                    "candidate_id": candidate_id,
                    "status": "durable",
                    "patch_file": f"patches/{patch_name}",
                    "patch_sha256": patch_digest,
                    "metadata_file": f"patches/{metadata_name}",
                    "metadata_sha256": metadata_digest,
                }
            )
        else:
            patch_records.append(
                {
                    "candidate_id": candidate_id,
                    "status": "unavailable",
                    "error": dict(artifact["error"]),
                }
            )
    if public_patches.exists():
        if public_patches.is_symlink() or not public_patches.is_dir():
            raise PilotError("aborted public patch directory is unsafe")
        if {path.name for path in public_patches.iterdir()} != expected_patch_names:
            raise PilotError("aborted public patch directory inventory is not exact")
        if not expected_patch_names:
            raise PilotError("suppressed aborted patches must not create a public directory")
    elif expected_patch_names:
        raise PilotError("aborted public patch bundle is incomplete")
    bundle = {
        "schema_version": 1,
        "status": "aborted",
        "storage": "public_cell",
        "patch_export_performed": trial["abort"]["patch_export_performed"],
        "files": files,
        "patches": patch_records,
    }
    _assert_public(bundle)
    return bundle


def _retention_roles(
    *,
    protocol: str,
    candidate_ids: Sequence[str],
    selection: Mapping[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    """Return the predeclared path-free reason for each retained candidate."""

    if not candidate_ids:
        raise PilotError("retention requires at least one candidate")
    reasons: dict[str, list[dict[str, Any]]] = {candidate_id: [] for candidate_id in candidate_ids}
    if protocol == "vanilla":
        reasons[candidate_ids[0]].append(
            {
                "kind": "vanilla_reference",
                "candidate_order_position": 0,
            }
        )
        applied_rule = {
            "kind": "vanilla_reference",
            "rule": "candidate_order_first",
            "selector_applicable": False,
        }
        return reasons, applied_rule

    prefixes = selection.get("prefixes")
    if not isinstance(prefixes, list):
        raise PilotError("structured retention requires nested selector telemetry")
    known_ids = set(candidate_ids)
    for prefix in prefixes:
        if not isinstance(prefix, Mapping):
            raise PilotError("structured retention prefix is invalid")
        n = prefix.get("n")
        selectors = prefix.get("selectors")
        if isinstance(n, bool) or not isinstance(n, int) or not isinstance(selectors, Mapping):
            raise PilotError("structured retention prefix is invalid")
        for selector_name in ("minimum", "beauty"):
            selector = selectors.get(selector_name)
            if not isinstance(selector, Mapping):
                raise PilotError("structured retention selector is invalid")
            winner = selector.get("winner")
            if winner is None:
                continue
            candidate_id = winner.get("candidate_id") if isinstance(winner, Mapping) else None
            if not isinstance(candidate_id, str) or candidate_id not in known_ids:
                raise PilotError("structured retention winner is not in candidate_order")
            reasons[candidate_id].append(
                {
                    "kind": "nested_selector_winner",
                    "n": n,
                    "selector": selector_name,
                }
            )
    applied_rule = {
        "kind": "structured_selector_union",
        "rule": "union_of_all_nested_minimum_and_beauty_winners",
        "selector_applicable": True,
    }
    return reasons, applied_rule


def _retention_plan(
    *,
    trial: Mapping[str, Any],
    base_commit: str,
    protocol: str,
    selection: Mapping[str, Any],
    trial_sha256: str,
    grade_sha256: str,
    analysis_sha256: str,
    execution_bundle: Mapping[str, Any],
) -> dict[str, Any]:
    candidate_ids = trial.get("candidate_order")
    candidate_records = trial.get("candidates")
    if not isinstance(candidate_ids, list) or not isinstance(candidate_records, list):
        raise PilotError("retention requires a complete ordered candidate pool")
    if any(not isinstance(candidate_id, str) for candidate_id in candidate_ids):
        raise PilotError("retention candidate IDs are invalid")
    by_id = {
        record.get("candidate_id"): record
        for record in candidate_records
        if isinstance(record, Mapping) and isinstance(record.get("candidate_id"), str)
    }
    patch_records = execution_bundle.get("patches")
    if not isinstance(patch_records, list):
        raise PilotError("retention requires a published execution patch bundle")
    bundle_by_id = {
        record.get("candidate_id"): record
        for record in patch_records
        if isinstance(record, Mapping) and isinstance(record.get("candidate_id"), str)
    }
    if set(by_id) != set(candidate_ids) or set(bundle_by_id) != set(candidate_ids):
        raise PilotError("retention candidate bindings are incomplete")

    reasons, applied_rule = _retention_roles(
        protocol=protocol,
        candidate_ids=candidate_ids,
        selection=selection,
    )
    candidates: list[dict[str, Any]] = []
    retained_ids: list[str] = []
    removed_ids: list[str] = []
    for candidate_id in candidate_ids:
        record = by_id[candidate_id]
        artifact = record.get("artifact")
        bundle_record = bundle_by_id[candidate_id]
        if not isinstance(artifact, Mapping):
            raise PilotError("retention candidate is missing patch metadata")
        if (
            artifact.get("base_commit") != base_commit
            or not isinstance(artifact.get("head_commit"), str)
            or not isinstance(artifact.get("patch_sha256"), str)
            or not _SHA256.fullmatch(artifact["patch_sha256"])
            or bundle_record.get("patch_sha256") != artifact.get("patch_sha256")
            or not isinstance(bundle_record.get("metadata_sha256"), str)
            or not _SHA256.fullmatch(bundle_record["metadata_sha256"])
        ):
            raise PilotError("retention patch bindings are inconsistent")
        disposition = "retain" if reasons[candidate_id] else "remove"
        (retained_ids if disposition == "retain" else removed_ids).append(candidate_id)
        candidates.append(
            {
                "candidate_id": candidate_id,
                "disposition": disposition,
                "roles": reasons[candidate_id],
                "base_commit": artifact.get("base_commit"),
                "head_commit": artifact.get("head_commit"),
                "patch_sha256": artifact.get("patch_sha256"),
                "metadata_sha256": bundle_record["metadata_sha256"],
            }
        )

    plan = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_plan",
        "status": "ready",
        "trial_id": trial.get("trial_id"),
        "protocol": protocol,
        "candidate_order": candidate_ids,
        "policy": {
            "scope": "per_cell_after_all_candidates",
            "timing": "after_patch_export_grader_analysis_and_public_execution_bundle",
            "cleanup_before_grading_allowed": False,
            "structured_arms": "union_of_all_nested_minimum_and_beauty_winners",
            "vanilla": "candidate_order_first_auditable_reference",
            "applied_rule": applied_rule,
        },
        "prerequisites": {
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
            "analysis": {
                "complete": True,
                "analysis_sha256": analysis_sha256,
            },
            "public_execution_bundle": {
                "published": True,
                "bundle_sha256": _sha256_bytes(_canonical_json(execution_bundle)),
                "private_public_hashes_equal": True,
            },
        },
        "precleanup": {
            "all_candidate_worktrees_verified": True,
            "verified_candidate_count": len(candidate_ids),
        },
        "retained_candidate_ids": retained_ids,
        "removed_candidate_ids": removed_ids,
        "candidates": candidates,
        "absolute_paths_recorded": False,
    }
    _assert_public(plan)
    return plan


def _verify_live_retention_candidate(
    base: FrozenBase,
    *,
    trial_dir: Path,
    candidate: Mapping[str, Any],
) -> None:
    try:
        verify_candidate_patch_snapshot(
            base,
            candidate_id=candidate["candidate_id"],
            path=trial_dir / "worktrees" / candidate["candidate_id"],
            expected_head_commit=candidate["head_commit"],
            expected_patch_sha256=candidate["patch_sha256"],
        )
    except (KeyError, TypeError, WorktreeError) as exc:
        raise PilotError("candidate worktree failed retention verification") from exc


def _retention_evidence(plan: Mapping[str, Any], *, plan_sha256: str) -> dict[str, Any]:
    candidates = [
        {
            **dict(candidate),
            "precleanup_verified": True,
            "final_state": (
                "retained_verified"
                if candidate["disposition"] == "retain"
                else "removed_verified_absent"
            ),
        }
        for candidate in plan["candidates"]
    ]
    evidence = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_evidence",
        "status": "completed",
        "trial_id": plan["trial_id"],
        "protocol": plan["protocol"],
        "plan": {
            "file": _RETENTION_PLAN_FILE,
            "sha256": plan_sha256,
            "public_private_content_equal": True,
        },
        "policy": plan["policy"],
        "prerequisites": plan["prerequisites"],
        "retained_candidate_ids": plan["retained_candidate_ids"],
        "removed_candidate_ids": plan["removed_candidate_ids"],
        "candidates": candidates,
        "resume_verification": {
            "retained_worktrees_reverified": True,
            "removed_worktrees_absent_and_unregistered": True,
        },
        "absolute_paths_recorded": False,
    }
    _assert_public(evidence)
    return evidence


def _finalize_worktree_retention(
    *,
    base_repo: Path,
    base_commit: str,
    cell_root: Path,
    trial_dir: Path,
    trial: Mapping[str, Any],
    protocol: str,
    selection: Mapping[str, Any],
    trial_sha256: str,
    grade_sha256: str,
    analysis_sha256: str,
    execution_bundle: Mapping[str, Any],
    create_missing: bool,
) -> dict[str, Any]:
    """Finalize exact worktree retention after every durable cell artifact exists."""

    plan = _retention_plan(
        trial=trial,
        base_commit=base_commit,
        protocol=protocol,
        selection=selection,
        trial_sha256=trial_sha256,
        grade_sha256=grade_sha256,
        analysis_sha256=analysis_sha256,
        execution_bundle=execution_bundle,
    )
    base = freeze_base(base_repo, base_commit)
    private_plan_path = trial_dir / _RETENTION_PLAN_FILE
    public_plan_path = cell_root / _RETENTION_PLAN_FILE
    if private_plan_path.exists() and not private_plan_path.is_symlink():
        stored_plan = _json_document(private_plan_path, label="retention plan")
        if stored_plan != plan:
            raise PilotError("retention plan does not match the durable cell evidence")
    else:
        if os.path.lexists(private_plan_path) or not create_missing:
            raise PilotError("retention plan is missing or unsafe")
        # This is the only transition into cleanup: every worktree is verified
        # first, then the immutable path-free plan is persisted in both roots.
        for candidate in plan["candidates"]:
            _verify_live_retention_candidate(base, trial_dir=trial_dir, candidate=candidate)
        _write_json_exclusive(private_plan_path, plan)
    plan_sha256 = _sha256_file(private_plan_path)
    public_plan_sha256 = _publish_exact_file(
        private_plan_path,
        public_plan_path,
        label="retention plan",
        create_missing=create_missing,
    )
    if public_plan_sha256 != plan_sha256:
        raise PilotError("public and private retention plan hashes differ")

    for candidate in plan["candidates"]:
        candidate_id = candidate["candidate_id"]
        worktree = trial_dir / "worktrees" / candidate_id
        if candidate["disposition"] == "retain":
            _verify_live_retention_candidate(base, trial_dir=trial_dir, candidate=candidate)
            continue
        try:
            if os.path.lexists(worktree):
                _verify_live_retention_candidate(
                    base,
                    trial_dir=trial_dir,
                    candidate=candidate,
                )
                remove_detached_worktree(
                    base,
                    candidate_id=candidate_id,
                    path=worktree,
                    expected_head_commit=candidate["head_commit"],
                )
            verify_detached_worktree_absent(
                base,
                candidate_id=candidate_id,
                path=worktree,
            )
        except WorktreeError as exc:
            raise PilotError("candidate worktree cleanup failed closed") from exc

    # Reverify retained candidates after all destructive operations, then seal
    # the completed state.  A resume performs these checks again.
    for candidate in plan["candidates"]:
        if candidate["disposition"] == "retain":
            _verify_live_retention_candidate(base, trial_dir=trial_dir, candidate=candidate)

    evidence = _retention_evidence(plan, plan_sha256=plan_sha256)
    private_evidence_path = trial_dir / _RETENTION_EVIDENCE_FILE
    public_evidence_path = cell_root / _RETENTION_EVIDENCE_FILE
    if private_evidence_path.exists() and not private_evidence_path.is_symlink():
        stored_evidence = _json_document(private_evidence_path, label="retention evidence")
        if stored_evidence != evidence:
            raise PilotError("retention evidence does not match the verified worktree state")
    else:
        if os.path.lexists(private_evidence_path) or not create_missing:
            raise PilotError("retention evidence is missing or unsafe")
        _write_json_exclusive(private_evidence_path, evidence)
    evidence_sha256 = _sha256_file(private_evidence_path)
    public_evidence_sha256 = _publish_exact_file(
        private_evidence_path,
        public_evidence_path,
        label="retention evidence",
        create_missing=create_missing,
    )
    if public_evidence_sha256 != evidence_sha256:
        raise PilotError("public and private retention evidence hashes differ")
    return {
        "schema_version": 1,
        "plan": {
            "file": _RETENTION_PLAN_FILE,
            "sha256": plan_sha256,
            "storage": "public_cell_and_private_execution_root",
        },
        "evidence": {
            "file": _RETENTION_EVIDENCE_FILE,
            "sha256": evidence_sha256,
            "storage": "public_cell_and_private_execution_root",
        },
        "public_private_hashes_equal": True,
    }


def _publish_or_verify(path: Path, value: Mapping[str, Any]) -> str:
    _assert_public(value)
    if path.exists() and not path.is_symlink():
        existing = _json_document(path, label=path.name)
        if existing != dict(value):
            raise PilotError(f"existing {path.name} does not match the frozen run")
        return _sha256_file(path)
    if os.path.lexists(path):
        raise PilotError(f"unsafe existing artifact {path.name}")
    return _write_json_exclusive(path, value)


def _selection_core(
    trial: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    *,
    effective_seed: int,
) -> dict[str, Any]:
    candidate_ids = trial.get("candidate_order")
    records = trial.get("candidates")
    if not isinstance(candidate_ids, list) or not isinstance(records, list):
        raise PilotError("trial is missing ordered candidates")
    by_id = {
        record.get("candidate_id"): record
        for record in records
        if isinstance(record, Mapping) and isinstance(record.get("candidate_id"), str)
    }
    if len(by_id) != len(candidate_ids) or set(by_id) != set(candidate_ids):
        raise PilotError("trial candidate records do not match candidate order")
    numbers: list[int | None] = []
    for candidate_id in candidate_ids:
        record = by_id[candidate_id]
        number = record.get("number") if record.get("ok") is True else None
        numbers.append(number if descriptor["protocol"] != "vanilla" else None)
    expected = nested_prefix_telemetry(
        numbers,
        maximum=descriptor["M"],
        trial_id=trial["trial_id"],
        candidate_ids=candidate_ids,
        tie_seed=effective_seed,
    )
    stored = trial.get("selection")
    if not isinstance(stored, Mapping):
        raise PilotError("trial is missing offline selection telemetry")
    for key, expected_value in expected.items():
        if stored.get(key) != expected_value:
            raise PilotError("trial offline selection does not match candidate numbers")
    return expected


def _flatten_usage_counters(value: Mapping[str, Any], prefix: str = "") -> dict[str, float]:
    counters: dict[str, float] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            continue
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(item, bool):
            continue
        if isinstance(item, (int, float)):
            counters[name] = float(item)
        elif isinstance(item, Mapping):
            counters.update(_flatten_usage_counters(item, name))
    return counters


def _expected_aborted_token_usage(candidates: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    sums: dict[str, float] = {}
    reports: dict[str, int] = {}
    reported_candidates = 0
    for candidate in candidates:
        trajectory = candidate.get("trajectory")
        usage = trajectory.get("token_usage") if isinstance(trajectory, Mapping) else None
        total = usage.get("total") if isinstance(usage, Mapping) else None
        if not isinstance(total, Mapping):
            continue
        reported_candidates += 1
        for name, value in _flatten_usage_counters(total).items():
            sums[name] = sums.get(name, 0.0) + value
            reports[name] = reports.get(name, 0) + 1
    normalized_sums = {
        key: int(value) if value.is_integer() else value for key, value in sorted(sums.items())
    }
    return {
        "candidate_count": len(candidates),
        "reported_candidates": reported_candidates,
        "sum_by_counter": normalized_sums,
        "mean_by_counter": {key: sums[key] / reports[key] for key in sorted(sums)},
        "reported_by_counter": dict(sorted(reports.items())),
    }


def _verify_execution_artifact_identity(
    artifact: Mapping[str, Any],
    *,
    cell_plan: Mapping[str, Any],
    require_formal_runtime: bool,
    label: str,
) -> None:
    """Verify the protocol and five flattened bindings on formal artifacts."""

    expected = _cell_artifact_identity(cell_plan)
    identity_present = "protocol_attestation" in artifact
    formal_bound = (
        expected["formal_execution_run_id"] is not None
        and expected["credential_epoch_binding_sha256"] is not None
    )
    if require_formal_runtime and cell_plan.get("formal_execution_run_id") is not None:
        if not formal_bound:
            raise PilotError("formal cell plan has an incomplete execution binding")
    if formal_bound or identity_present:
        if any(artifact.get(field) != value for field, value in expected.items()):
            raise PilotError(f"{label} execution identity differs from the frozen cell")
        if artifact.get("run_id") != expected["formal_execution_run_id"]:
            raise PilotError(f"{label} run alias is invalid")
        if artifact.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION:
            raise PilotError(f"{label} protocol suite revision is invalid")
    elif artifact.get("formal_execution_run_id") is not None or artifact.get("run_id") is not None:
        raise PilotError(f"{label} cannot claim a formal identity in a diagnostic run")


def _verify_orchestrator_trial_identity(
    manifest: Mapping[str, Any],
    *,
    cell_plan: Mapping[str, Any],
) -> None:
    base = manifest.get("base")
    if not isinstance(base, Mapping):
        raise PilotError("orchestrator manifest base identity is invalid")
    try:
        expected = derive_trial_identity(
            base_commit=base.get("commit"),
            task_id=cell_plan["task_id"],
            protocol_attestation=cell_plan["protocol_attestation"],
            pool_size=cell_plan["pool_size"],
            physical_concurrency=cell_plan["physical_concurrency"],
            seed=cell_plan["effective_seed"],
            model=manifest.get("model"),
            effort=manifest.get("effort"),
            execution_policy_sha256=cell_plan["execution_policy_sha256"],
            scientific_plan_id=cell_plan["scientific_plan_id"],
            formal_execution_run_id=cell_plan["formal_execution_run_id"],
            credential_epoch_binding_sha256=cell_plan["credential_epoch_binding_sha256"],
            pipeline_identity_sha256=cell_plan["pipeline_identity_sha256"],
        )
    except (KeyError, TypeError, ValueError, ProtocolAttestationError) as exc:
        raise PilotError("orchestrator trial identity inputs are invalid") from exc
    if (
        manifest.get("trial_identity") != expected
        or manifest.get("trial_id") != expected["trial_id"]
        or manifest.get("candidate_ids") != expected["candidate_ids"]
        or manifest.get("candidate_order") != expected["candidate_order"]
        or cell_plan["trial_id"] != expected["trial_id"]
        or cell_plan["candidate_ids"] != expected["candidate_ids"]
    ):
        raise PilotError("orchestrator trial identity does not recompute exactly")


def _verify_aborted_trial(
    trial: Mapping[str, Any],
    *,
    cell_plan: Mapping[str, Any],
    trial_dir: Path,
    require_formal_runtime: bool,
) -> None:
    """Verify a durable poison abort without treating it as completed work."""

    _reject_managed_symlink_traversal(trial_dir, label="trial directory")
    _assert_public(trial)
    expected_trial_keys = {
        "schema_version",
        "trial_id",
        "status",
        "manifest",
        "checkpoint",
        "abort",
        "candidate_order",
        "candidates",
        "candidate_counts",
        "token_usage",
        "runtime",
        *_ORCHESTRATOR_ARTIFACT_IDENTITY_FIELDS,
    }
    if set(trial) != expected_trial_keys or trial.get("schema_version") != 1:
        raise PilotError("aborted trial schema is invalid")
    if trial.get("status") != "aborted" or trial.get("trial_id") != cell_plan["trial_id"]:
        raise PilotError("aborted trial identity is invalid")
    _verify_execution_artifact_identity(
        trial,
        cell_plan=cell_plan,
        require_formal_runtime=require_formal_runtime,
        label="aborted trial",
    )
    candidate_ids = trial.get("candidate_order")
    candidates = trial.get("candidates")
    if (
        candidate_ids != cell_plan["candidate_ids"]
        or not isinstance(candidates, list)
        or len(candidates) != cell_plan["pool_size"]
        or any(not isinstance(candidate, Mapping) for candidate in candidates)
    ):
        raise PilotError("aborted trial candidate pool is invalid")
    if "selection" in trial or "selection_artifact" in trial:
        raise PilotError("aborted trial must not contain selection evidence")
    expected_counts = {
        "requested": len(candidate_ids),
        "complete": 0,
        "failed": len(candidate_ids),
        "aborted": len(candidate_ids),
    }
    if trial.get("candidate_counts") != expected_counts:
        raise PilotError("aborted trial candidate counts are invalid")
    if trial.get("token_usage") != _expected_aborted_token_usage(candidates):
        raise PilotError("aborted trial token usage is inconsistent")

    manifest_reference = trial.get("manifest")
    manifest_path = trial_dir / "manifest.json"
    if (
        not isinstance(manifest_reference, Mapping)
        or set(manifest_reference) != {"file", "sha256"}
        or manifest_reference.get("file") != "manifest.json"
        or manifest_path.is_symlink()
        or not manifest_path.is_file()
        or manifest_reference.get("sha256") != _sha256_file(manifest_path)
    ):
        raise PilotError("aborted trial manifest hash verification failed")
    manifest = _json_document(manifest_path, label="orchestrator manifest")
    _assert_public(manifest)
    expected_manifest_keys = {
        "schema_version",
        "trial_id",
        "dry_run",
        "base",
        "task",
        "protocol",
        "maximum",
        "pool_size",
        "candidate_count",
        "physical_concurrency",
        "seed",
        "model",
        "effort",
        "candidate_order",
        "candidate_ids",
        "candidate_order_policy",
        "terminal_outcomes",
        "nested_prefix_sizes",
        "selectors",
        "isolation",
        "storage",
        "retention",
        "audit_content_policy",
        "trial_identity",
        "protocol_attestation",
        "protocol_suite_revision",
        "execution_policy",
        "execution_policy_sha256",
        "execution_binding",
        "scientific_plan_id",
        "formal_execution_run_id",
        "run_id",
        "credential_epoch_binding_sha256",
        "pipeline_identity_sha256",
    }
    manifest_order = manifest.get("candidate_order")
    expected_manifest_order = [
        {"position": position, "candidate_id": candidate_id}
        for position, candidate_id in enumerate(candidate_ids)
    ]
    terminal_outcomes = manifest.get("terminal_outcomes")
    manifest_task = manifest.get("task")
    manifest_base = manifest.get("base")
    candidate_order_policy = manifest.get("candidate_order_policy")
    storage = manifest.get("storage")
    retention = manifest.get("retention")
    content_policy = manifest.get("audit_content_policy")
    if (
        set(manifest) != expected_manifest_keys
        or manifest.get("schema_version") != 1
        or manifest.get("trial_id") != trial["trial_id"]
        or manifest.get("dry_run") is not False
        or not isinstance(manifest_base, Mapping)
        or set(manifest_base) != {"commit"}
        or not isinstance(manifest_base.get("commit"), str)
        or not _GIT_OID.fullmatch(manifest_base["commit"])
        or manifest.get("candidate_ids") != candidate_ids
        or manifest_order != expected_manifest_order
        or manifest.get("candidate_count") != len(candidate_ids)
        or manifest.get("physical_concurrency") != cell_plan["physical_concurrency"]
        or manifest.get("seed") != cell_plan["effective_seed"]
        or manifest.get("protocol") != cell_plan["protocol"]
        or manifest.get("maximum") != cell_plan["M"]
        or manifest.get("pool_size") != cell_plan["pool_size"]
        or manifest.get("nested_prefix_sizes") != cell_plan["nested_prefix_sizes"]
        or manifest.get("selectors") != ["minimum", "beauty"]
        or not isinstance(manifest_task, Mapping)
        or set(manifest_task) != {"id", "prompt_bytes", "prompt_sha256", "text_recorded"}
        or manifest_task.get("id") != cell_plan["task_id"]
        or manifest_task.get("prompt_sha256") != cell_plan["task_prompt_sha256"]
        or isinstance(manifest_task.get("prompt_bytes"), bool)
        or not isinstance(manifest_task.get("prompt_bytes"), int)
        or manifest_task.get("prompt_bytes", 0) <= 0
        or manifest_task.get("text_recorded") is not False
        or candidate_order_policy
        != {
            "algorithm": "sha256_stable_order",
            "namespace": "keynespatch-v3-candidate-order-v1",
            "fixed_before_execution": True,
        }
        or storage
        != {
            "checkpoint": "candidate-checkpoints.jsonl",
            "patch_directory": "patches",
            "preflight": "preflight.json",
            "selection": "selection.json",
            "trial": "trial.json",
            "worktree_directory": "worktrees",
        }
        or retention
        != {
            "cleanup_losers_requested": False,
            "selector_winners_always_retained": True,
        }
        or content_policy
        != {
            "absolute_private_paths_recorded": False,
            "auth_recorded": False,
            "final_summary_recorded": False,
            "raw_commands_recorded": False,
            "raw_tool_output_recorded": False,
            "reasoning_recorded": False,
            "task_prompt_recorded": False,
        }
        or not isinstance(terminal_outcomes, Mapping)
        or set(terminal_outcomes)
        != {
            "statuses",
            "abort_roles",
            "all_assigned_candidates_checkpointed",
            "aborted_selection_eligible",
            "aborted_patch_export_barrier",
            "aborted_resume_allowed",
        }
        or terminal_outcomes.get("statuses") != ["completed", "aborted"]
        or terminal_outcomes.get("abort_roles")
        != [
            "poison_origin",
            "peer_completed_before_abort",
            "peer_aborted",
            "not_started",
        ]
        or terminal_outcomes.get("all_assigned_candidates_checkpointed") is not True
        or terminal_outcomes.get("aborted_selection_eligible") is not False
        or terminal_outcomes.get("aborted_patch_export_barrier") != "app_server_close_completed"
        or terminal_outcomes.get("aborted_resume_allowed") is not False
    ):
        raise PilotError("aborted trial manifest does not match the frozen cell")
    _verify_execution_artifact_identity(
        manifest,
        cell_plan=cell_plan,
        require_formal_runtime=require_formal_runtime,
        label="aborted orchestrator manifest",
    )
    _verify_orchestrator_trial_identity(manifest, cell_plan=cell_plan)
    try:
        verify_execution_policy_identity(manifest["execution_policy"])
    except (ExecutionPolicyError, TypeError) as exc:
        raise PilotError("aborted orchestrator execution policy is invalid") from exc
    if (
        manifest["execution_policy"]["execution_policy_sha256"]
        != cell_plan["execution_policy_sha256"]
    ):
        raise PilotError("aborted orchestrator execution policy changed")

    checkpoint_reference = trial.get("checkpoint")
    checkpoint_path = trial_dir / "candidate-checkpoints.jsonl"
    if (
        not isinstance(checkpoint_reference, Mapping)
        or set(checkpoint_reference) != {"file", "sha256", "record_count", "append_only"}
        or checkpoint_reference.get("file") != "candidate-checkpoints.jsonl"
        or checkpoint_reference.get("record_count") != len(candidate_ids)
        or checkpoint_reference.get("append_only") is not True
        or checkpoint_path.is_symlink()
        or not checkpoint_path.is_file()
        or checkpoint_reference.get("sha256") != _sha256_file(checkpoint_path)
    ):
        raise PilotError("aborted candidate checkpoint reference is invalid")
    try:
        checkpoint_items = [
            json.loads(line, object_pairs_hook=_strict_object)
            for line in checkpoint_path.read_text(encoding="utf-8").splitlines()
        ]
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PilotError("aborted candidate checkpoint is invalid") from exc
    if any(not isinstance(item, dict) for item in checkpoint_items):
        raise PilotError("aborted candidate checkpoint is invalid")
    for item in checkpoint_items:
        _assert_public(item)
    checkpoint_by_id = {item.get("candidate_id"): item for item in checkpoint_items}
    trial_by_id = {item.get("candidate_id"): item for item in candidates}
    if (
        len(checkpoint_items) != len(candidate_ids)
        or len(checkpoint_by_id) != len(candidate_ids)
        or checkpoint_by_id != trial_by_id
        or set(checkpoint_by_id) != set(candidate_ids)
    ):
        raise PilotError("aborted candidate checkpoints do not match the frozen pool")

    abort = trial.get("abort")
    runtime = trial.get("runtime")
    if not isinstance(abort, Mapping) or not isinstance(runtime, Mapping):
        raise PilotError("aborted trial lifecycle evidence is invalid")
    expected_abort_keys = {
        "reason",
        "origin",
        "selection_performed",
        "app_server_closed_before_patch_export",
        "patch_export_performed",
        "all_patches_durable",
        "unverified_patch_candidate_ids",
        "role_counts",
    }
    if (
        set(abort) != expected_abort_keys
        or abort.get("reason") not in _ABORT_REASONS
        or abort.get("selection_performed") is not False
        or not isinstance(abort.get("app_server_closed_before_patch_export"), bool)
        or not isinstance(abort.get("patch_export_performed"), bool)
        or not isinstance(abort.get("all_patches_durable"), bool)
        or "formal_trial_eligible" in runtime
    ):
        raise PilotError("aborted trial lifecycle evidence is invalid")
    patch_export_performed = abort["patch_export_performed"]
    app_server_closed = abort["app_server_closed_before_patch_export"]
    if patch_export_performed is not app_server_closed:
        raise PilotError("aborted patch export did not respect the close barrier")
    unverified = abort.get("unverified_patch_candidate_ids")
    if unverified != ([] if patch_export_performed else candidate_ids):
        raise PilotError("aborted trial unverified patch set is inconsistent")

    role_counts = abort.get("role_counts")
    expected_role_counts = {role: 0 for role in _ABORT_ROLES}
    completion_ordinals: set[int] = set()
    successful_patch_ids: list[str] = []
    expected_patch_names: set[str] = set()
    for position, candidate_id in enumerate(candidate_ids):
        candidate = trial_by_id[candidate_id]
        candidate_abort = candidate.get("abort")
        trajectory = candidate.get("trajectory")
        artifact = candidate.get("artifact")
        completion_ordinal = candidate.get("completion_ordinal")
        expected_candidate_keys = {
            "schema_version",
            "event",
            "candidate_id",
            "candidate_position",
            "trial_ordinal",
            "completion_ordinal",
            "ok",
            "trajectory",
            "artifact",
            "status",
            "abort",
            *_ORCHESTRATOR_ARTIFACT_IDENTITY_FIELDS,
        }
        if cell_plan["protocol"] != "vanilla":
            expected_candidate_keys.add("number")
        if isinstance(trajectory, Mapping):
            expected_candidate_keys.update(
                key for key in ("token_usage", "item_type_counts", "wall_s") if key in trajectory
            )
        if isinstance(artifact, Mapping) and artifact.get("ok") is True:
            expected_candidate_keys.update({"patch_file", "patch_sha256", "patch_bytes"})
        if (
            set(candidate) != expected_candidate_keys
            or candidate.get("schema_version") != 1
            or candidate.get("event") != "candidate_aborted"
            or candidate.get("status") != "aborted"
            or candidate.get("ok") is not False
            or candidate.get("candidate_position") != position
            or candidate.get("trial_ordinal") != position
            or isinstance(completion_ordinal, bool)
            or not isinstance(completion_ordinal, int)
            or not 0 <= completion_ordinal < len(candidate_ids)
            or completion_ordinal in completion_ordinals
            or not isinstance(candidate_abort, Mapping)
            or set(candidate_abort) != {"role", "trajectory_state", "accepted_for_selection"}
            or candidate_abort.get("role") not in _ABORT_ROLES
            or candidate_abort.get("trajectory_state") not in _ABORT_TRAJECTORY_STATES
            or candidate_abort.get("accepted_for_selection") is not False
            or not isinstance(trajectory, Mapping)
            or trajectory.get("protocol") != cell_plan["protocol"]
            or trajectory.get("maximum")
            != (cell_plan["M"] if cell_plan["protocol"] != "vanilla" else None)
            or any(
                candidate.get(key) != trajectory.get(key)
                for key in ("token_usage", "item_type_counts", "wall_s")
                if key in candidate or key in trajectory
            )
        ):
            raise PilotError("aborted candidate record is invalid")
        _verify_execution_artifact_identity(
            candidate,
            cell_plan=cell_plan,
            require_formal_runtime=require_formal_runtime,
            label="aborted candidate checkpoint",
        )
        completion_ordinals.add(completion_ordinal)
        expected_role_counts[candidate_abort["role"]] += 1
        if cell_plan["protocol"] != "vanilla" and candidate.get("number") is not None:
            raise PilotError("aborted structured candidate must have number null")
        if cell_plan["protocol"] == "vanilla" and candidate.get("number") is not None:
            raise PilotError("aborted vanilla candidate must not contain a number")

        if not isinstance(artifact, Mapping):
            raise PilotError("aborted candidate artifact is invalid")
        if artifact.get("ok") is True:
            expected_patch_file = f"patches/{candidate_id}.patch"
            expected_metadata_file = f"patches/{candidate_id}.json"
            digest = artifact.get("patch_sha256")
            byte_count = artifact.get("patch_bytes")
            if (
                not patch_export_performed
                or set(artifact)
                != {
                    "ok",
                    "patch_file",
                    "metadata_file",
                    "patch_sha256",
                    "patch_bytes",
                    "base_commit",
                    "head_commit",
                }
                or artifact.get("patch_file") != expected_patch_file
                or artifact.get("metadata_file") != expected_metadata_file
                or artifact.get("base_commit") != manifest_base["commit"]
                or artifact.get("head_commit") != manifest_base["commit"]
                or candidate.get("patch_file") != expected_patch_file
                or candidate.get("patch_sha256") != digest
                or candidate.get("patch_bytes") != byte_count
                or not isinstance(digest, str)
                or not _SHA256.fullmatch(digest)
                or isinstance(byte_count, bool)
                or not isinstance(byte_count, int)
                or byte_count < 0
            ):
                raise PilotError("aborted candidate patch reference is invalid")
            patch_path = trial_dir / expected_patch_file
            metadata_path = trial_dir / expected_metadata_file
            if (
                patch_path.is_symlink()
                or metadata_path.is_symlink()
                or not patch_path.is_file()
                or not metadata_path.is_file()
                or _sha256_file(patch_path) != digest
                or patch_path.stat().st_size != byte_count
            ):
                raise PilotError("aborted candidate patch payload is invalid")
            metadata = _json_document(metadata_path, label="aborted patch metadata")
            if metadata != {
                "schema_version": 1,
                "candidate_id": candidate_id,
                "base_commit": artifact.get("base_commit"),
                "head_commit": artifact.get("head_commit"),
                "patch": {
                    "file": f"{candidate_id}.patch",
                    "sha256": digest,
                    "bytes": byte_count,
                },
            }:
                raise PilotError("aborted candidate patch metadata is invalid")
            _assert_public(metadata)
            successful_patch_ids.append(candidate_id)
            expected_patch_names.update({patch_path.name, metadata_path.name})
        else:
            error = artifact.get("error")
            expected_code = (
                "patch_export_failed" if patch_export_performed else "patch_export_suppressed"
            )
            if (
                set(artifact) != {"ok", "error"}
                or not isinstance(error, Mapping)
                or dict(error) != {"code": expected_code, "stage": "patch_export"}
            ):
                raise PilotError("aborted candidate patch failure is invalid")

    if completion_ordinals != set(range(len(candidate_ids))):
        raise PilotError("aborted candidate completion ordinals are incomplete")
    if role_counts != expected_role_counts or expected_role_counts["poison_origin"] != 1:
        raise PilotError("aborted candidate role counts are inconsistent")
    origin = abort.get("origin")
    origin_position = origin.get("candidate_position") if isinstance(origin, Mapping) else None
    origin_error = origin.get("error") if isinstance(origin, Mapping) else None
    origin_candidate = (
        trial_by_id.get(origin.get("candidate_id")) if isinstance(origin, Mapping) else None
    )
    origin_trajectory = (
        origin_candidate.get("trajectory") if isinstance(origin_candidate, Mapping) else None
    )
    origin_error_keys = set(origin_error) if isinstance(origin_error, Mapping) else set()
    origin_connection_state = (
        origin_error.get("connection_state") if isinstance(origin_error, Mapping) else None
    )
    if (
        not isinstance(origin, Mapping)
        or set(origin) != {"candidate_id", "candidate_position", "error"}
        or isinstance(origin_position, bool)
        or not isinstance(origin_position, int)
        or not 0 <= origin_position < len(candidate_ids)
        or origin.get("candidate_id") != candidate_ids[origin_position]
        or not isinstance(origin_candidate, Mapping)
        or not isinstance(origin_candidate.get("abort"), Mapping)
        or origin_candidate["abort"].get("role") != "poison_origin"
        or not isinstance(origin_error, Mapping)
        or origin_error_keys
        not in (
            {"code", "stage"},
            {"code", "stage", "connection_state"},
        )
        or (
            "connection_state" in origin_error_keys
            and origin_connection_state not in _ABORT_CONNECTION_STATES
        )
        or origin_error.get("code") not in _ABORT_CAUSE_CODES
        or origin_error.get("stage") not in _ABORT_CAUSE_STAGES
        or (
            origin_error.get("code") in {"preflight_policy_rejected", "preflight_transport_failed"}
            and origin_error.get("stage") != "preflight"
        )
        or (
            origin_error.get("code") == "thread_surface_audit_failed"
            and origin_error.get("stage") != "loaded_thread_surface"
        )
        or (
            origin_error.get("code")
            in {"project_trust_install_failed", "project_trust_cleanup_failed"}
            and origin_error.get("stage") != "runtime_config"
        )
        or (
            origin_error.get("code") == "formal_evidence_integrity_failed"
            and origin_error.get("stage") != "formal_evidence"
        )
        or (
            origin_error.get("code") == "execution_identity_mismatch"
            and origin_error.get("stage") != "execution_identity"
        )
        or (
            origin_error.get("code") == "thread_history_reused"
            and origin_error.get("stage") != "loaded_thread_surface"
        )
        or (
            origin_error.get("code")
            in {"observable_stream_integrity_unavailable", "observable_stream_lost"}
            and origin_error.get("stage")
            not in {"loaded_thread_surface", "turn_completion", "usage"}
        )
        or not isinstance(origin_trajectory, Mapping)
        or origin_trajectory.get("error") != origin_error
    ):
        raise PilotError("aborted trial origin evidence is invalid")
    preflight_abort = origin_error.get("code") in {
        "preflight_policy_rejected",
        "preflight_transport_failed",
    }
    if preflight_abort and (
        origin_position != 0
        or expected_role_counts
        != {
            "poison_origin": 1,
            "peer_completed_before_abort": 0,
            "peer_aborted": 0,
            "not_started": len(candidate_ids) - 1,
        }
        or any(
            candidate["abort"]["trajectory_state"] != "not_started"
            or candidate["abort"]["role"] != ("poison_origin" if position == 0 else "not_started")
            for position, candidate in enumerate(candidates)
        )
    ):
        raise PilotError("aborted preflight candidate lifecycle is invalid")
    all_patches_durable = len(successful_patch_ids) == len(candidate_ids)
    if abort.get("all_patches_durable") is not all_patches_durable:
        raise PilotError("aborted trial patch durability evidence is inconsistent")

    candidate_batch = runtime.get("candidate_batch")
    if (
        not isinstance(candidate_batch, Mapping)
        or set(candidate_batch)
        != {
            "status",
            "reason",
            "app_server_poisoned",
            "app_server_closed",
            "reusable",
            "patch_export_performed",
        }
        or candidate_batch.get("status") != "aborted"
        or candidate_batch.get("reason") != abort.get("reason")
        or candidate_batch.get("app_server_poisoned") is not True
        or candidate_batch.get("app_server_closed") is not app_server_closed
        or candidate_batch.get("reusable") is not False
        or candidate_batch.get("patch_export_performed") is not patch_export_performed
    ):
        raise PilotError("aborted runtime lifecycle evidence is inconsistent")

    preflight_path = trial_dir / "preflight.json"
    preflight_reference = runtime.get("preflight")
    preflight_document: Mapping[str, Any] | None = None
    if preflight_path.exists():
        if (
            preflight_path.is_symlink()
            or not isinstance(preflight_reference, Mapping)
            or set(preflight_reference) != {"required", "performed", "ok", "file", "sha256"}
            or preflight_reference.get("required") is not True
            or preflight_reference.get("performed") is not True
            or preflight_reference.get("ok") is not True
            or preflight_reference.get("file") != "preflight.json"
            or preflight_reference.get("sha256") != _sha256_file(preflight_path)
        ):
            raise PilotError("aborted trial preflight reference is invalid")
        preflight_document = _json_document(preflight_path, label="aborted preflight")
        _assert_public(preflight_document)
        if preflight_abort:
            raise PilotError("preflight-aborted trial cannot contain a successful preflight")
    elif preflight_abort:
        if preflight_reference != {
            "required": True,
            "performed": True,
            "ok": False,
            "error": dict(origin_error),
        }:
            raise PilotError("aborted preflight failure evidence is invalid")
    elif preflight_reference != {"required": False, "performed": False}:
        raise PilotError("aborted trial preflight evidence is incomplete")
    if require_formal_runtime and (
        runtime.get("mode") != _MANAGED_EXECUTION_MODE
        or runtime.get("client_injected") is not True
        or runtime.get("client_origin") != "orchestrator_managed_session"
        or runtime.get("controlled_clean_guarantee") is not True
        or runtime.get("production_components") is not True
    ):
        raise PilotError("formal aborted trial is missing managed runtime evidence")
    if require_formal_runtime and not preflight_abort and not preflight_path.is_file():
        raise PilotError("formal aborted trial is missing managed runtime evidence")
    if require_formal_runtime and preflight_document is not None:
        account = preflight_document.get("account")
        account_count = account.get("count") if isinstance(account, Mapping) else None
        instruction_sources = preflight_document.get("instruction_sources")
        instruction_count = (
            instruction_sources.get("count") if isinstance(instruction_sources, Mapping) else None
        )
        if (
            preflight_document.get("schema_version") != FORMAL_EVIDENCE_SCHEMA_VERSION
            or preflight_document.get("ok") is not True
            or not isinstance(account, Mapping)
            or account.get("available") is not True
            or isinstance(account_count, bool)
            or not isinstance(account_count, int)
            or account_count != 1
            or account.get("type_verified") is not True
            or not isinstance(instruction_sources, Mapping)
            or isinstance(instruction_count, bool)
            or not isinstance(instruction_count, int)
            or instruction_count != 0
            or instruction_sources.get("files") not in (None, [])
        ):
            raise PilotError("formal aborted preflight evidence is invalid")

    patch_dir = trial_dir / "patches"
    if patch_dir.exists():
        if patch_dir.is_symlink() or not patch_dir.is_dir():
            raise PilotError("aborted patch directory is unsafe")
        if {path.name for path in patch_dir.iterdir()} != expected_patch_names:
            raise PilotError("aborted patch directory inventory is not exact")
    elif expected_patch_names:
        raise PilotError("aborted patch directory is missing")
    worktrees = trial_dir / "worktrees"
    if worktrees.is_symlink() or not worktrees.is_dir():
        raise PilotError("aborted worktree directory is missing or unsafe")
    worktree_entries = list(worktrees.iterdir())
    if {path.name for path in worktree_entries} != set(candidate_ids) or any(
        path.is_symlink() or not path.is_dir() for path in worktree_entries
    ):
        raise PilotError("aborted worktree inventory does not match the frozen pool")
    expected_top_level = {
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "trial.json",
        "worktrees",
    }
    if preflight_path.exists():
        expected_top_level.add("preflight.json")
    if patch_dir.exists():
        expected_top_level.add("patches")
    if {path.name for path in trial_dir.iterdir()} != expected_top_level:
        raise PilotError("aborted private trial inventory is not exact")


def _verify_trial(
    trial: Mapping[str, Any],
    *,
    cell_plan: Mapping[str, Any],
    trial_dir: Path,
    require_formal_runtime: bool,
) -> None:
    _reject_managed_symlink_traversal(trial_dir, label="trial directory")
    _assert_public(trial)
    if trial.get("schema_version") != 1 or trial.get("status") != "completed":
        raise PilotError("trial is not a completed schema-v1 trial")
    if trial.get("trial_id") != cell_plan["trial_id"]:
        raise PilotError("trial identity does not match the frozen cell")
    _verify_execution_artifact_identity(
        trial,
        cell_plan=cell_plan,
        require_formal_runtime=require_formal_runtime,
        label="trial",
    )
    if trial.get("candidate_order") != cell_plan["candidate_ids"]:
        raise PilotError("trial candidate order does not match the frozen cell")
    if len(trial.get("candidates", [])) != cell_plan["pool_size"]:
        raise PilotError("trial candidate count does not match the frozen cell")
    expected_top_level = {
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
        "preflight.json",
        "patches",
        "worktrees",
        "grader-core.json",
        _RETENTION_PLAN_FILE,
        _RETENTION_EVIDENCE_FILE,
    }
    unexpected = {path.name for path in trial_dir.iterdir()} - expected_top_level
    if unexpected:
        raise PilotError("private trial directory contains an unexpected artifact")
    references = (
        ("manifest", "manifest.json"),
        ("checkpoint", "candidate-checkpoints.jsonl"),
        ("selection_artifact", "selection.json"),
    )
    for field_name, expected_file in references:
        reference = trial.get(field_name)
        if not isinstance(reference, Mapping) or reference.get("file") != expected_file:
            raise PilotError(f"trial has an invalid {field_name} reference")
        artifact = trial_dir / expected_file
        digest = reference.get("sha256")
        if artifact.is_symlink() or not artifact.is_file() or digest != _sha256_file(artifact):
            raise PilotError(f"trial {field_name} hash verification failed")
    execution_manifest = _json_document(trial_dir / "manifest.json", label="orchestrator manifest")
    _verify_execution_artifact_identity(
        execution_manifest,
        cell_plan=cell_plan,
        require_formal_runtime=require_formal_runtime,
        label="orchestrator manifest",
    )
    _verify_orchestrator_trial_identity(execution_manifest, cell_plan=cell_plan)
    if require_formal_runtime:
        try:
            verify_execution_policy_identity(execution_manifest.get("execution_policy"))
        except (ExecutionPolicyError, TypeError) as exc:
            raise PilotError("orchestrator manifest execution policy is invalid") from exc
        if (
            execution_manifest["execution_policy"]["execution_policy_sha256"]
            != cell_plan["execution_policy_sha256"]
        ):
            raise PilotError("orchestrator manifest execution policy changed")
    preflight_path = trial_dir / "preflight.json"
    runtime = trial.get("runtime")
    preflight_reference = runtime.get("preflight") if isinstance(runtime, Mapping) else None
    if require_formal_runtime:
        if (
            not isinstance(runtime, Mapping)
            or runtime.get("mode") != _MANAGED_EXECUTION_MODE
            or runtime.get("formal_trial_eligible") is not True
            or not isinstance(preflight_reference, Mapping)
            or preflight_reference.get("required") is not True
            or preflight_reference.get("performed") is not True
            or preflight_reference.get("ok") is not True
        ):
            raise PilotError(
                "production cell requires a formally eligible managed shared runtime preflight"
            )
    if preflight_path.exists():
        if (
            preflight_path.is_symlink()
            or not isinstance(preflight_reference, Mapping)
            or preflight_reference.get("file") != "preflight.json"
            or preflight_reference.get("sha256") != _sha256_file(preflight_path)
        ):
            raise PilotError("trial preflight hash verification failed")
        preflight_document = _json_document(preflight_path, label="preflight")
        if require_formal_runtime:
            account = preflight_document.get("account")
            account_count = account.get("count") if isinstance(account, Mapping) else None
            instruction_sources = preflight_document.get("instruction_sources")
            instruction_count = (
                instruction_sources.get("count")
                if isinstance(instruction_sources, Mapping)
                else None
            )
            if (
                preflight_document.get("schema_version") != FORMAL_EVIDENCE_SCHEMA_VERSION
                or preflight_document.get("ok") is not True
                or not isinstance(account, Mapping)
                or account.get("available") is not True
                or isinstance(account_count, bool)
                or not isinstance(account_count, int)
                or account_count != 1
                or account.get("type_verified") is not True
                or not isinstance(instruction_sources, Mapping)
                or isinstance(instruction_count, bool)
                or not isinstance(instruction_count, int)
                or instruction_count != 0
                or instruction_sources.get("files") not in (None, [])
            ):
                raise PilotError(
                    "formal production preflight must verify ChatGPT OAuth and no instructions"
                )
    elif isinstance(runtime, Mapping) and runtime.get("mode") in {
        "controlled_clean",
        _MANAGED_EXECUTION_MODE,
    }:
        raise PilotError("controlled-clean trial is missing its preflight artifact")
    # The orchestrator owns these files, but the batch boundary re-audits its
    # complete public JSON surface before adding references to the run index.
    for path in sorted(trial_dir.glob("*.json")):
        if path.is_symlink():
            raise PilotError("orchestrator JSON artifact must not be a symbolic link")
        _assert_public(_json_document(path, label="orchestrator artifact"))
    checkpoint = trial_dir / "candidate-checkpoints.jsonl"
    if checkpoint.is_symlink():
        raise PilotError("candidate checkpoint must not be a symbolic link")
    try:
        lines = checkpoint.read_text(encoding="utf-8").splitlines()
        checkpoint_items: list[dict[str, Any]] = []
        for line in lines:
            item = json.loads(line, object_pairs_hook=_strict_object)
            if not isinstance(item, dict):
                raise PilotError("candidate checkpoint lines must be objects")
            _assert_public(item)
            checkpoint_items.append(item)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PilotError("candidate checkpoint is not valid safe JSONL") from exc
    trial_candidates = trial["candidates"]
    if any(not isinstance(item, Mapping) for item in trial_candidates):
        raise PilotError("trial candidate records must be objects")
    for candidate in trial_candidates:
        _verify_execution_artifact_identity(
            candidate,
            cell_plan=cell_plan,
            require_formal_runtime=require_formal_runtime,
            label="candidate checkpoint",
        )
        if require_formal_runtime:
            trajectory = candidate.get("trajectory")
            if not isinstance(trajectory, Mapping) or trajectory.get("instruction_sources") != []:
                raise PilotError(
                    "formal production candidates require an empty instruction-source set"
                )
    checkpoint_by_id = {item.get("candidate_id"): item for item in checkpoint_items}
    trial_by_id = {item.get("candidate_id"): item for item in trial_candidates}
    if (
        len(checkpoint_items) != len(trial_candidates)
        or len(checkpoint_by_id) != len(trial_candidates)
        or checkpoint_by_id != trial_by_id
    ):
        raise PilotError("candidate checkpoint does not match trial candidate records")
    patch_dir = trial_dir / "patches"
    if patch_dir.is_symlink() or not patch_dir.is_dir():
        raise PilotError("patch directory must not be a symbolic link")
    for path in sorted(patch_dir.glob("*.json")):
        if path.is_symlink():
            raise PilotError("patch metadata must not be a symbolic link")
        _assert_public(_json_document(path, label="patch metadata"))
    expected_patch_names: set[str] = set()
    for candidate in trial_candidates:
        candidate_id = candidate["candidate_id"]
        artifact = candidate.get("artifact")
        if not isinstance(artifact, Mapping) or artifact.get("ok") is not True:
            raise PilotError("every candidate must have a durable patch artifact")
        expected_patch_file = f"patches/{candidate_id}.patch"
        expected_metadata_file = f"patches/{candidate_id}.json"
        digest = artifact.get("patch_sha256")
        byte_count = artifact.get("patch_bytes")
        if (
            artifact.get("patch_file") != expected_patch_file
            or artifact.get("metadata_file") != expected_metadata_file
            or candidate.get("patch_file") != expected_patch_file
            or candidate.get("patch_sha256") != digest
            or candidate.get("patch_bytes") != byte_count
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or byte_count < 0
        ):
            raise PilotError("candidate patch references are inconsistent")
        patch_path = patch_dir / f"{candidate_id}.patch"
        metadata_path = patch_dir / f"{candidate_id}.json"
        if patch_path.is_symlink() or metadata_path.is_symlink():
            raise PilotError("candidate patch artifacts must not be symbolic links")
        if (
            not patch_path.is_file()
            or not metadata_path.is_file()
            or _sha256_file(patch_path) != digest
            or patch_path.stat().st_size != byte_count
        ):
            raise PilotError("candidate patch payload failed digest verification")
        metadata = _json_document(metadata_path, label="patch metadata")
        if metadata != {
            "schema_version": 1,
            "candidate_id": candidate_id,
            "base_commit": artifact.get("base_commit"),
            "head_commit": artifact.get("head_commit"),
            "patch": {
                "file": f"{candidate_id}.patch",
                "sha256": digest,
                "bytes": byte_count,
            },
        }:
            raise PilotError("candidate patch metadata is inconsistent")
        expected_patch_names.update({patch_path.name, metadata_path.name})
    actual_patch_names = {path.name for path in patch_dir.iterdir()}
    if actual_patch_names != expected_patch_names:
        raise PilotError("patch directory inventory is not exact")


def _verify_grade(
    grade: Mapping[str, Any],
    *,
    task: Mapping[str, Any],
    candidate_ids: Sequence[str],
    expected_grader: Mapping[str, Any],
    cell_plan: Mapping[str, Any] | None,
) -> None:
    _assert_public(grade)
    expected_keys = {
        "schema_version",
        "benchmark",
        "task_id",
        "base_commit",
        "task_prompt_sha256",
        "candidate_count",
        "candidate_ids",
        "all_candidates_graded",
        "timeout_seconds",
        "grader",
        "status_counts",
        "results",
    }
    if cell_plan is not None:
        expected_keys.update(_CELL_PERSISTED_IDENTITY_FIELDS)
    if (
        set(grade) != expected_keys
        or grade.get("schema_version") != 2
        or grade.get("benchmark") != "QuixBugs"
        or grade.get("all_candidates_graded") is not True
        or grade.get("candidate_count") != len(candidate_ids)
        or grade.get("candidate_ids") != list(candidate_ids)
        or grade.get("task_id") != task["task_id"]
        or grade.get("base_commit") != task["base_commit"]
        or grade.get("task_prompt_sha256") != task["task_prompt_sha256"]
    ):
        raise PilotError("grade checkpoint does not cover the frozen candidate pool")
    if cell_plan is not None and any(
        grade.get(field) != expected
        for field, expected in _cell_artifact_identity(cell_plan).items()
    ):
        raise PilotError("grade checkpoint execution identity is invalid")
    results = grade.get("results")
    if not isinstance(results, list) or any(not isinstance(item, Mapping) for item in results):
        raise PilotError("grade results are incomplete or out of order")
    if [item.get("candidate_id") for item in results] != list(candidate_ids):
        raise PilotError("grade results are incomplete or out of order")
    timeout_seconds = grade.get("timeout_seconds")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise PilotError("grade timeout is invalid")
    grader = grade.get("grader")
    grader_keys = {
        "name",
        "version",
        "protocol_sha256",
        "python_executable_basename",
        "python_executable_sha256",
        "python_version",
        "pytest_version",
    }
    if not isinstance(grader, Mapping) or set(grader) != grader_keys:
        raise PilotError("grade protocol identity is invalid")
    if dict(grader) != dict(expected_grader):
        raise PilotError("grade runtime differs from the run-level grader pin")
    if (
        not isinstance(grader.get("name"), str)
        or not _SAFE_ID.fullmatch(grader["name"])
        or isinstance(grader.get("version"), bool)
        or not isinstance(grader.get("version"), int)
        or not isinstance(grader.get("protocol_sha256"), str)
        or not _SHA256.fullmatch(grader["protocol_sha256"])
        or not isinstance(grader.get("python_executable_basename"), str)
        or not _SAFE_ID.fullmatch(grader["python_executable_basename"])
        or not isinstance(grader.get("python_executable_sha256"), str)
        or not _SHA256.fullmatch(grader["python_executable_sha256"])
        or not isinstance(grader.get("python_version"), str)
        or not _SAFE_VERSION.fullmatch(grader["python_version"])
        or not isinstance(grader.get("pytest_version"), str)
        or not _SAFE_VERSION.fullmatch(grader["pytest_version"])
    ):
        raise PilotError("grade protocol identity is invalid")
    observed_counts = {status: 0 for status in ("pass", "fail", "timeout", "infra")}
    result_keys = {
        "candidate_id",
        "task_id",
        "status",
        "returncode",
        "duration_seconds",
        "timeout",
        "timeout_seconds",
        "grader",
    }
    for item in results:
        status = item.get("status")
        duration = item.get("duration_seconds")
        returncode = item.get("returncode")
        returncode_shape_valid = returncode is None or (
            not isinstance(returncode, bool) and isinstance(returncode, int)
        )
        status_returncode_valid = (
            (status == "pass" and returncode == 0)
            or (status == "fail" and returncode in {1, 2})
            # A timed-out process is killed and reaped, so the producer
            # exposes the resulting integer status (commonly -9).
            or (status == "timeout" and returncode_shape_valid and returncode is not None)
            # Infrastructure failures can happen before spawn (None) or after
            # a process exits, including integrity failures after pytest.
            or (status == "infra" and returncode_shape_valid)
        )
        if (
            set(item) != result_keys
            or item.get("task_id") != task["task_id"]
            or status not in observed_counts
            or item.get("timeout") is not (status == "timeout")
            or item.get("timeout_seconds") != timeout_seconds
            or item.get("grader") != grader
            or isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(duration)
            or duration < 0
            or not status_returncode_valid
        ):
            raise PilotError("grade result is internally inconsistent")
        observed_counts[status] += 1
    if grade.get("status_counts") != observed_counts:
        raise PilotError("grade status counts are inconsistent")


def _verify_patch_payloads(trial_dir: Path, forbidden_values: Sequence[bytes]) -> None:
    tokens = tuple(value for value in forbidden_values if value and value != b"/")
    for path in sorted((trial_dir / "patches").glob("*.patch")):
        if path.is_symlink():
            raise PilotError("candidate patch must not be a symbolic link")
        try:
            payload = path.read_bytes()
        except OSError as exc:
            raise PilotError("cannot audit candidate patch payload") from exc
        if any(token in payload for token in tokens):
            raise PilotError("candidate patch contains prompt text or an absolute private path")


def _verify_analysis_shape(
    analysis: Mapping[str, Any],
    *,
    cell_plan: Mapping[str, Any],
    protocol: str,
    trial_id: str,
    candidate_count: int,
    maximum: int,
) -> None:
    expected = {
        "schema_version",
        "trial_id",
        "protocol",
        "maximum",
        "analysis_population",
        "candidate_count",
        "candidates",
        "running_number_series",
        "number_distribution",
        "token_usage",
        "tools",
        "elapsed_seconds",
        "completeness",
        "outcomes",
        "prefixes",
    }
    if protocol != "vanilla":
        expected.update({"selector_agreement", "selector_outcomes"})
    if protocol == "self-risk":
        expected.add("self_risk")
    expected.update(_CELL_PERSISTED_IDENTITY_FIELDS)
    if (
        set(analysis) != expected
        or analysis.get("schema_version") != 1
        or analysis.get("trial_id") != trial_id
        or analysis.get("protocol") != protocol
        or analysis.get("maximum") != maximum
        or analysis.get("candidate_count") != candidate_count
    ):
        raise PilotError("analysis artifact does not match the frozen cell schema")
    if any(
        analysis.get(field) != value for field, value in _cell_artifact_identity(cell_plan).items()
    ):
        raise PilotError("analysis artifact execution identity is invalid")
    _assert_public(analysis)


def _cell_record(
    cell_plan: Mapping[str, Any],
    *,
    trial: Mapping[str, Any],
    trial_sha256: str,
    grade_sha256: str,
    analysis_sha256: str,
    execution_bundle: Mapping[str, Any],
    worktree_retention: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "status": "completed",
        "cell": {
            key: cell_plan[key]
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
                *_CELL_PERSISTED_IDENTITY_FIELDS,
            )
        },
        "candidate_count": len(trial["candidate_order"]),
        "all_candidates_graded": True,
        "selection_timing": "offline_after_all_candidate_turns",
        "artifacts": {
            "trial": {
                "published": True,
                "file": "trial.json",
                "sha256": trial_sha256,
                "storage": "public_cell_and_private_execution_root",
            },
            "grade": {"file": "grade.json", "sha256": grade_sha256},
            "analysis": {"file": "analysis.json", "sha256": analysis_sha256},
            "execution_bundle": dict(execution_bundle),
            "worktree_retention": dict(worktree_retention),
        },
    }


def _aborted_cell_record(
    cell_plan: Mapping[str, Any],
    *,
    trial: Mapping[str, Any],
    trial_sha256: str,
    execution_bundle: Mapping[str, Any],
) -> dict[str, Any]:
    record = {
        "schema_version": 1,
        "status": "aborted",
        "cell": {
            key: cell_plan[key]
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
                *_CELL_PERSISTED_IDENTITY_FIELDS,
            )
        },
        "candidate_count": len(trial["candidate_order"]),
        "all_candidates_graded": False,
        "terminal_policy": "verify_only_never_replay",
        "post_generation": {
            "grader_run": False,
            "analysis_run": False,
            "retention_run": False,
            "completed_aggregate_eligible": False,
        },
        "abort": {
            "reason": trial["abort"]["reason"],
            "origin": dict(trial["abort"]["origin"]),
        },
        "artifacts": {
            "trial": {
                "published": True,
                "file": "trial.json",
                "sha256": trial_sha256,
                "storage": "public_cell_and_private_execution_root",
            },
            "execution_bundle": dict(execution_bundle),
        },
    }
    record["checkpoint"] = {
        "algorithm": "sha256",
        "scope": "canonical_cell_record_without_checkpoint",
        "sha256": _sha256_bytes(_canonical_json(record)),
    }
    return record


def _finalize_aborted_cell(
    cell_root: Path,
    *,
    trial_dir: Path,
    cell_plan: Mapping[str, Any],
    trial: Mapping[str, Any],
    forbidden_patch_values: Sequence[bytes],
    require_formal_runtime: bool,
    create_missing: bool,
) -> None:
    """Publish or verify one terminal aborted cell, then fail the batch closed."""

    _verify_aborted_trial(
        trial,
        cell_plan=cell_plan,
        trial_dir=trial_dir,
        require_formal_runtime=require_formal_runtime,
    )
    _verify_patch_payloads(trial_dir, forbidden_patch_values)
    execution_bundle = _publish_aborted_execution_bundle(
        cell_root,
        trial_dir,
        trial,
        create_missing=create_missing,
    )
    trial_sha256 = _sha256_file(trial_dir / "trial.json")
    expected_record = _aborted_cell_record(
        cell_plan,
        trial=trial,
        trial_sha256=trial_sha256,
        execution_bundle=execution_bundle,
    )
    record_path = cell_root / "cell.json"
    expected_public_names = {
        item["file"]
        for item in execution_bundle["files"]
        if isinstance(item, Mapping) and isinstance(item.get("file"), str)
    }
    if any(
        isinstance(item, Mapping) and isinstance(item.get("patch_file"), str)
        for item in execution_bundle["patches"]
    ):
        expected_public_names.add("patches")
    names_before_record = {path.name for path in cell_root.iterdir()}
    allowed_before_record = set(expected_public_names)
    if record_path.is_file() and not record_path.is_symlink():
        allowed_before_record.add("cell.json")
    if names_before_record != allowed_before_record:
        raise PilotError("aborted public cell inventory is not exact")
    if record_path.is_file() and not record_path.is_symlink():
        if _json_document(record_path, label="aborted cell checkpoint") != expected_record:
            raise PilotError("aborted public cell checkpoint differs from private evidence")
    elif os.path.lexists(record_path):
        raise PilotError("aborted public cell checkpoint path is unsafe")
    elif create_missing:
        _write_json_exclusive(record_path, expected_record)
    else:
        raise PilotError("aborted public cell checkpoint is missing")
    # Re-read after publication so the exact bytes are part of resume evidence.
    if _json_document(record_path, label="aborted cell checkpoint") != expected_record:
        raise PilotError("aborted public cell checkpoint hash verification failed")
    if {path.name for path in cell_root.iterdir()} != {"cell.json", *expected_public_names}:
        raise PilotError("aborted public cell inventory is not exact")
    _sha256_file(record_path)
    raise PilotError("pilot stopped at a durable aborted cell")


@dataclass(frozen=True, slots=True)
class _CellOutcome:
    cell_plan: dict[str, Any]
    trial: dict[str, Any]
    grade: dict[str, Any]
    analysis: dict[str, Any]
    record: dict[str, Any]
    record_sha256: str
    resumed: bool


def _load_completed_cell(
    cell_root: Path,
    *,
    base_repo: Path,
    trial_dir: Path,
    cell_plan: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    task: Mapping[str, Any],
    forbidden_patch_values: Sequence[bytes],
    grader_runtime: Mapping[str, Any],
    analysis_runner: Callable[..., Mapping[str, Any]],
    require_formal_runtime: bool,
) -> _CellOutcome:
    record_path = cell_root / "cell.json"
    trial_path = trial_dir / "trial.json"
    grade_path = cell_root / "grade.json"
    analysis_path = cell_root / "analysis.json"
    for path in (record_path, trial_path, grade_path, analysis_path):
        if not path.is_file() or path.is_symlink():
            raise PilotError(f"cell {cell_plan['cell_id']} is partial and will not be overwritten")
    record = _json_document(record_path, label="cell checkpoint")
    trial = _json_document(trial_path, label="trial")
    grade = _json_document(grade_path, label="grade checkpoint")
    analysis = _json_document(analysis_path, label="analysis")
    _assert_public(record)
    _verify_trial(
        trial,
        cell_plan=cell_plan,
        trial_dir=trial_dir,
        require_formal_runtime=require_formal_runtime,
    )
    _verify_patch_payloads(trial_dir, forbidden_patch_values)
    execution_bundle = _publish_execution_bundle(
        cell_root,
        trial_dir,
        trial,
        create_missing=False,
    )
    stored_artifacts = record.get("artifacts")
    if (
        not isinstance(stored_artifacts, Mapping)
        or not isinstance(stored_artifacts.get("grade"), Mapping)
        or stored_artifacts["grade"].get("sha256") != _sha256_file(grade_path)
        or not isinstance(stored_artifacts.get("analysis"), Mapping)
        or stored_artifacts["analysis"].get("sha256") != _sha256_file(analysis_path)
    ):
        raise PilotError(f"cell {cell_plan['cell_id']} artifact hashes do not verify")
    _verify_grade(
        grade,
        task=task,
        candidate_ids=trial["candidate_order"],
        expected_grader=grader_runtime,
        cell_plan=cell_plan,
    )
    selection = _selection_core(trial, descriptor, effective_seed=cell_plan["effective_seed"])
    recomputed = dict(
        analysis_runner(
            trial["candidates"],
            selection,
            grade["results"],
            protocol=descriptor["protocol"],
            maximum=descriptor["M"],
        )
    )
    recomputed.update(_cell_artifact_identity(cell_plan))
    _verify_analysis_shape(
        recomputed,
        cell_plan=cell_plan,
        protocol=descriptor["protocol"],
        trial_id=trial["trial_id"],
        candidate_count=len(trial["candidate_order"]),
        maximum=descriptor["M"],
    )
    if recomputed != analysis:
        raise PilotError(f"cell {cell_plan['cell_id']} analysis does not recompute exactly")
    trial_sha256 = _sha256_file(trial_path)
    grade_sha256 = _sha256_file(grade_path)
    analysis_sha256 = _sha256_file(analysis_path)
    worktree_retention = _finalize_worktree_retention(
        base_repo=base_repo,
        base_commit=task["base_commit"],
        cell_root=cell_root,
        trial_dir=trial_dir,
        trial=trial,
        protocol=descriptor["protocol"],
        selection=selection,
        trial_sha256=trial_sha256,
        grade_sha256=grade_sha256,
        analysis_sha256=analysis_sha256,
        execution_bundle=execution_bundle,
        create_missing=False,
    )
    expected_cell = _cell_record(
        cell_plan,
        trial=trial,
        trial_sha256=trial_sha256,
        grade_sha256=grade_sha256,
        analysis_sha256=analysis_sha256,
        execution_bundle=execution_bundle,
        worktree_retention=worktree_retention,
    )
    if record != expected_cell:
        raise PilotError(f"cell {cell_plan['cell_id']} artifact hashes do not verify")
    return _CellOutcome(
        cell_plan=dict(cell_plan),
        trial=trial,
        grade=grade,
        analysis=analysis,
        record=record,
        record_sha256=_sha256_file(record_path),
        resumed=True,
    )


async def _call_maybe_async(
    callable_: Callable[..., object], *args: object, **kwargs: object
) -> Any:
    if inspect.iscoroutinefunction(callable_):
        return await callable_(*args, **kwargs)
    result = await asyncio.to_thread(callable_, *args, **kwargs)
    if inspect.isawaitable(result):
        return await result
    return result


async def _run_cell(
    config: PilotConfig,
    design: Mapping[str, Any],
    identity: Mapping[str, Any],
    cell_plan: Mapping[str, Any],
    task: Mapping[str, Any],
    *,
    cell_root: Path,
    trial_dir: Path,
    grader_runtime: Mapping[str, Any],
    orchestrator_runner: Callable[
        [OrchestratorConfig], Awaitable[Mapping[str, Any]] | Mapping[str, Any]
    ],
    grader_runner: Callable[..., Mapping[str, Any]],
    analysis_runner: Callable[..., Mapping[str, Any]],
    require_formal_runtime: bool,
) -> _CellOutcome:
    _reject_managed_symlink_traversal(cell_root, label="cell directory")
    _reject_managed_symlink_traversal(trial_dir, label="private trial directory")
    private_paths = {
        str(Path(config.base_repo).expanduser().absolute()),
        str(Path(config.output_dir).expanduser().absolute()),
        str(cell_root.absolute()),
    }
    if config.oauth_profile is not None:
        private_paths.add(str(Path(config.oauth_profile).expanduser().absolute()))
    forbidden_patch_values = (
        task["task_prompt"].encode("utf-8"),
        *(value.encode("utf-8") for value in sorted(private_paths)),
    )
    descriptor = {key: cell_plan[key] for key in _CELL_KEYS}
    record_path = cell_root / "cell.json"
    trial_path = trial_dir / "trial.json"
    grade_path = cell_root / "grade.json"
    analysis_path = cell_root / "analysis.json"
    if record_path.is_file() and config.resume:
        if record_path.is_symlink():
            raise PilotError("cell checkpoint path is unsafe")
        existing_record = _json_document(record_path, label="cell checkpoint")
        if existing_record.get("status") == "aborted":
            if not trial_path.is_file() or trial_path.is_symlink():
                raise PilotError("aborted private trial evidence is missing")
            _finalize_aborted_cell(
                cell_root,
                trial_dir=trial_dir,
                cell_plan=cell_plan,
                trial=_json_document(trial_path, label="aborted trial"),
                forbidden_patch_values=forbidden_patch_values,
                require_formal_runtime=require_formal_runtime,
                create_missing=False,
            )
        if existing_record.get("status") != "completed":
            raise PilotError("cell checkpoint has an unsupported terminal status")
        return _load_completed_cell(
            cell_root,
            base_repo=Path(config.base_repo),
            trial_dir=trial_dir,
            cell_plan=cell_plan,
            descriptor=descriptor,
            task=task,
            forbidden_patch_values=forbidden_patch_values,
            grader_runtime=grader_runtime,
            analysis_runner=analysis_runner,
            require_formal_runtime=require_formal_runtime,
        )
    if (os.path.lexists(cell_root) or os.path.lexists(trial_dir)) and not config.resume:
        raise PilotError(f"cell {cell_plan['cell_id']} already exists")
    if os.path.lexists(cell_root) and (cell_root.is_symlink() or not cell_root.is_dir()):
        raise PilotError(f"cell {cell_plan['cell_id']} public directory is unsafe")
    if os.path.lexists(trial_dir) and (trial_dir.is_symlink() or not trial_dir.is_dir()):
        raise PilotError(f"cell {cell_plan['cell_id']} private directory is unsafe")
    cell_root.mkdir(parents=True, exist_ok=True)

    resumed_partial = trial_path.is_file() and not trial_path.is_symlink()
    durable_abort_signal = False
    if resumed_partial:
        trial = _json_document(trial_path, label="trial")
    else:
        if os.path.lexists(trial_dir):
            raise PilotError(
                f"cell {cell_plan['cell_id']} has a partial candidate trial and cannot be replayed"
            )
        trial_config = _orchestrator_config(
            config,
            design,
            task,
            descriptor,
            identity=identity,
            output_dir=trial_dir,
            dry_run=False,
        )
        try:
            trial_result = await _call_maybe_async(orchestrator_runner, trial_config)
        except OrchestrationError as exc:
            if exc.artifact != "trial.json":
                raise
            durable_abort_signal = True
            trial_result = None
        if not trial_path.is_file() or trial_path.is_symlink():
            raise PilotError("orchestrator did not persist trial.json")
        trial = _json_document(trial_path, label="trial")
        if durable_abort_signal:
            if trial.get("status") != "aborted":
                raise PilotError("durable abort signal did not reference an aborted trial")
        elif not isinstance(trial_result, Mapping):
            raise PilotError("orchestrator did not return a trial object")
        elif trial != dict(trial_result):
            raise PilotError("orchestrator return value differs from persisted trial")
    if trial.get("status") == "aborted":
        if not resumed_partial and not durable_abort_signal:
            raise PilotError("orchestrator returned an aborted trial without a durable signal")
        _finalize_aborted_cell(
            cell_root,
            trial_dir=trial_dir,
            cell_plan=cell_plan,
            trial=trial,
            forbidden_patch_values=forbidden_patch_values,
            require_formal_runtime=require_formal_runtime,
            create_missing=True,
        )
    _verify_trial(
        trial,
        cell_plan=cell_plan,
        trial_dir=trial_dir,
        require_formal_runtime=require_formal_runtime,
    )
    _verify_patch_payloads(trial_dir, forbidden_patch_values)

    candidate_ids = trial["candidate_order"]
    worktrees = {
        candidate_id: trial_dir / "worktrees" / candidate_id for candidate_id in candidate_ids
    }
    grader_core_path = trial_dir / "grader-core.json"
    if os.path.lexists(grader_core_path) and (
        grader_core_path.is_symlink() or not grader_core_path.is_file()
    ):
        raise PilotError("grader core checkpoint path is unsafe")
    if grade_path.is_file() and not grade_path.is_symlink():
        grade = _json_document(grade_path, label="grade checkpoint")
        if grader_core_path.is_file() and not grader_core_path.is_symlink():
            grader_core = _json_document(grader_core_path, label="grader core checkpoint")
            if {
                key: value
                for key, value in grade.items()
                if key not in _CELL_PERSISTED_IDENTITY_FIELDS
            } != grader_core:
                raise PilotError("persisted grader core differs from the bound grade checkpoint")
            grader_core_path.unlink()
    else:
        if os.path.lexists(grade_path):
            raise PilotError("grade checkpoint path is unsafe")
        if grader_core_path.is_file() and not grader_core_path.is_symlink():
            grader_core = _json_document(grader_core_path, label="grader core checkpoint")
        else:
            if os.path.lexists(grader_core_path):
                raise PilotError("grader core checkpoint path is unsafe")
            grade_result = await _call_maybe_async(
                grader_runner,
                worktrees,
                task,
                grader_core_path,
                timeout_seconds=float(design["grade_timeout_seconds"]),
            )
            if not isinstance(grade_result, Mapping) or not grader_core_path.is_file():
                raise PilotError("grader did not persist a complete checkpoint")
            grader_core = _json_document(grader_core_path, label="grader core checkpoint")
            if grader_core != dict(grade_result):
                raise PilotError("grader return value differs from persisted checkpoint")
        _verify_grade(
            grader_core,
            task=task,
            candidate_ids=candidate_ids,
            expected_grader=grader_runtime,
            cell_plan=None,
        )
        grade = {**grader_core, **_cell_artifact_identity(cell_plan)}
        _write_json_exclusive(grade_path, grade)
        grader_core_path.unlink()
    _verify_grade(
        grade,
        task=task,
        candidate_ids=candidate_ids,
        expected_grader=grader_runtime,
        cell_plan=cell_plan,
    )

    selection = _selection_core(trial, descriptor, effective_seed=cell_plan["effective_seed"])
    recomputed_analysis = dict(
        analysis_runner(
            trial["candidates"],
            selection,
            grade["results"],
            protocol=descriptor["protocol"],
            maximum=descriptor["M"],
        )
    )
    recomputed_analysis.update(_cell_artifact_identity(cell_plan))
    _verify_analysis_shape(
        recomputed_analysis,
        cell_plan=cell_plan,
        protocol=descriptor["protocol"],
        trial_id=trial["trial_id"],
        candidate_count=len(candidate_ids),
        maximum=descriptor["M"],
    )
    if analysis_path.is_file() and not analysis_path.is_symlink():
        analysis = _json_document(analysis_path, label="analysis")
        if analysis != recomputed_analysis:
            raise PilotError("partial cell analysis does not recompute exactly")
        analysis_sha256 = _sha256_file(analysis_path)
    else:
        if os.path.lexists(analysis_path):
            raise PilotError("analysis checkpoint path is unsafe")
        analysis = recomputed_analysis
        analysis_sha256 = _write_json_exclusive(analysis_path, analysis)
    execution_bundle = _publish_execution_bundle(
        cell_root,
        trial_dir,
        trial,
        create_missing=True,
    )
    trial_sha256 = _sha256_file(trial_path)
    grade_sha256 = _sha256_file(grade_path)
    worktree_retention = _finalize_worktree_retention(
        base_repo=Path(config.base_repo),
        base_commit=task["base_commit"],
        cell_root=cell_root,
        trial_dir=trial_dir,
        trial=trial,
        protocol=descriptor["protocol"],
        selection=selection,
        trial_sha256=trial_sha256,
        grade_sha256=grade_sha256,
        analysis_sha256=analysis_sha256,
        execution_bundle=execution_bundle,
        create_missing=True,
    )
    record = _cell_record(
        cell_plan,
        trial=trial,
        trial_sha256=trial_sha256,
        grade_sha256=grade_sha256,
        analysis_sha256=analysis_sha256,
        execution_bundle=execution_bundle,
        worktree_retention=worktree_retention,
    )
    if os.path.lexists(record_path):
        raise PilotError("cell checkpoint path is unsafe or incomplete")
    record_sha256 = _write_json_exclusive(record_path, record)
    return _CellOutcome(
        cell_plan=dict(cell_plan),
        trial=trial,
        grade=grade,
        analysis=analysis,
        record=record,
        record_sha256=record_sha256,
        resumed=resumed_partial,
    )


def _aggregate(outcomes: Sequence[_CellOutcome], *, run_id: str) -> dict[str, Any]:
    running: list[dict[str, Any]] = []
    stratum_sums: dict[tuple[str, int], int] = defaultdict(int)
    stratum_counts: dict[tuple[str, int], int] = defaultdict(int)
    previous_stratum_means: dict[tuple[str, int], float | None] = {}
    token_sums = {field: 0 for field in _TOKEN_FIELDS}
    token_counts = {field: 0 for field in _TOKEN_FIELDS}
    previous_token_means: dict[str, float | None] = {field: None for field in _TOKEN_FIELDS}
    groups: dict[tuple[str, int, int], dict[str, Any]] = {}
    selector_groups: dict[tuple[str, int, int], dict[str, Any]] = {}
    cell_summaries: list[dict[str, Any]] = []

    for outcome in outcomes:
        plan = outcome.cell_plan
        analysis = outcome.analysis
        cell_summaries.append(
            {
                "cell_id": plan["cell_id"],
                "ordinal": plan["ordinal"],
                "task_id": plan["task_id"],
                "protocol": plan["protocol"],
                "M": plan["M"],
                "pool_size": plan["pool_size"],
                "seed": plan["seed"],
                "replicate": plan["replicate"],
                "trial_id": analysis["trial_id"],
                "candidate_count": analysis["candidate_count"],
                "grader_pass_rate_itt": analysis["outcomes"]["grader_pass_rate_itt"],
                "number_mean": analysis["number_distribution"]["mean"],
                "total_tokens": analysis["token_usage"]["total_tokens"]["sum"],
                "self_risk_brier_score": (
                    analysis["self_risk"]["brier_score"]
                    if plan["protocol"] == "self-risk"
                    else None
                ),
                "self_risk_predicted_failure_mean": (
                    analysis["self_risk"]["predicted_failure_mean"]
                    if plan["protocol"] == "self-risk"
                    else None
                ),
                "self_risk_observed_failure_rate": (
                    analysis["self_risk"]["observed_failure_rate"]
                    if plan["protocol"] == "self-risk"
                    else None
                ),
            }
        )
        for item in analysis["running_number_series"]:
            number = item["number"]
            stratum = (plan["protocol"], plan["M"])
            if number is not None:
                stratum_sums[stratum] += number
                stratum_counts[stratum] += 1
            stratum_count = stratum_counts[stratum]
            stratum_mean = stratum_sums[stratum] / stratum_count if stratum_count else None
            previous_stratum_mean = previous_stratum_means.get(stratum)
            stratum_mean_delta = (
                stratum_mean - previous_stratum_mean
                if stratum_mean is not None and previous_stratum_mean is not None
                else None
            )
            assigned_count = len(running) + 1
            cell_token_usage = item.get("cumulative_token_usage")
            if not isinstance(cell_token_usage, Mapping):
                raise PilotError("cell analysis is missing cumulative token telemetry")
            cumulative_token_usage: dict[str, dict[str, Any]] = {}
            for token_field in _TOKEN_FIELDS:
                cell_counter = cell_token_usage.get(token_field)
                if not isinstance(cell_counter, Mapping):
                    raise PilotError("cell analysis token telemetry is incomplete")
                reported_value = cell_counter.get("reported_value")
                if reported_value is not None and (
                    isinstance(reported_value, bool)
                    or not isinstance(reported_value, int)
                    or reported_value < 0
                ):
                    raise PilotError("cell analysis token telemetry is invalid")
                if reported_value is not None:
                    token_sums[token_field] += reported_value
                    token_counts[token_field] += 1
                reported_count = token_counts[token_field]
                current_mean = token_sums[token_field] / reported_count if reported_count else None
                previous_mean = previous_token_means[token_field]
                cumulative_token_usage[token_field] = {
                    "reported_value": reported_value,
                    "reported_count": reported_count,
                    "missing_count": assigned_count - reported_count,
                    "cumulative_sum": token_sums[token_field] if reported_count else None,
                    "running_mean": current_mean,
                    "mean_delta": (
                        current_mean - previous_mean
                        if current_mean is not None and previous_mean is not None
                        else None
                    ),
                    "cell": dict(cell_counter),
                }
                previous_token_means[token_field] = current_mean
            running.append(
                {
                    "global_ordinal": len(running),
                    "cell_ordinal": plan["ordinal"],
                    "trial_ordinal": item["trial_ordinal"],
                    "cell_id": plan["cell_id"],
                    "candidate_id": item["candidate_id"],
                    "protocol": plan["protocol"],
                    "M": plan["M"],
                    "number": number,
                    "normalized_number": number / plan["M"] if number is not None else None,
                    "cell_cumulative_number_count": item["cumulative_number_count"],
                    "cell_cumulative_number_sum": item["cumulative_number_sum"],
                    "cell_cumulative_number_mean": item["cumulative_number_mean"],
                    "cell_normalized_cumulative_number_mean": item[
                        "normalized_cumulative_number_mean"
                    ],
                    "cell_mean_delta": item["mean_delta"],
                    "cell_normalized_mean_delta": item["normalized_mean_delta"],
                    "stratum_cumulative_number_count": stratum_count,
                    "stratum_cumulative_number_sum": (
                        stratum_sums[stratum] if stratum_count else None
                    ),
                    "stratum_cumulative_number_mean": stratum_mean,
                    "stratum_normalized_cumulative_number_mean": (
                        stratum_mean / plan["M"] if stratum_mean is not None else None
                    ),
                    "stratum_mean_delta": stratum_mean_delta,
                    "stratum_normalized_mean_delta": (
                        stratum_mean_delta / plan["M"] if stratum_mean_delta is not None else None
                    ),
                    "cumulative_token_usage": cumulative_token_usage,
                }
            )
            previous_stratum_means[stratum] = stratum_mean

        group_key = (plan["protocol"], plan["M"], plan["pool_size"])
        group = groups.setdefault(
            group_key,
            {
                "protocol": plan["protocol"],
                "M": plan["M"],
                "pool_size": plan["pool_size"],
                "cell_count": 0,
                "candidate_count": 0,
                "grader_pass_count": 0,
                "total_tokens": 0,
                "reported_token_candidates": 0,
            },
        )
        group["cell_count"] += 1
        group["candidate_count"] += analysis["candidate_count"]
        group["grader_pass_count"] += analysis["outcomes"]["grader_pass_count"]
        token_summary = analysis["token_usage"]["total_tokens"]
        group["total_tokens"] += token_summary["sum"]
        group["reported_token_candidates"] += token_summary["reported_count"]

        if plan["protocol"] != "vanilla":
            for prefix in analysis["prefixes"]:
                key = (plan["protocol"], plan["M"], prefix["n"])
                selector = selector_groups.setdefault(
                    key,
                    {
                        "protocol": plan["protocol"],
                        "M": plan["M"],
                        "n": prefix["n"],
                        "cell_count": 0,
                        "comparable_count": 0,
                        "agreement_count": 0,
                        "minimum_pass_count_itt": 0,
                        "beauty_pass_count_itt": 0,
                    },
                )
                selector["cell_count"] += 1
                if prefix["selectors_agree"] is not None:
                    selector["comparable_count"] += 1
                    selector["agreement_count"] += int(prefix["selectors_agree"])
                selector["minimum_pass_count_itt"] += int(
                    prefix["minimum"]["winner"] is not None
                    and prefix["minimum"]["winner"]["grade_passed"] is True
                )
                selector["beauty_pass_count_itt"] += int(
                    prefix["beauty"]["winner"] is not None
                    and prefix["beauty"]["winner"]["grade_passed"] is True
                )

    group_list: list[dict[str, Any]] = []
    for key in sorted(groups):
        group = groups[key]
        group["grader_pass_rate_itt"] = group["grader_pass_count"] / group["candidate_count"]
        group["mean_total_tokens_reported"] = (
            group["total_tokens"] / group["reported_token_candidates"]
            if group["reported_token_candidates"]
            else None
        )
        group_list.append(group)
    selector_list: list[dict[str, Any]] = []
    for key in sorted(selector_groups):
        group = selector_groups[key]
        group["agreement_rate"] = (
            group["agreement_count"] / group["comparable_count"]
            if group["comparable_count"]
            else None
        )
        group["minimum_pass_rate_itt"] = group["minimum_pass_count_itt"] / group["cell_count"]
        group["beauty_pass_rate_itt"] = group["beauty_pass_count_itt"] / group["cell_count"]
        selector_list.append(group)

    vanilla_by_pair: dict[tuple[str, int, int, int, int], _CellOutcome] = {}
    for outcome in outcomes:
        plan = outcome.cell_plan
        if plan["protocol"] != "vanilla":
            continue
        key = (
            plan["task_id"],
            plan["replicate"],
            plan["seed"],
            plan["M"],
            plan["pool_size"],
        )
        if key in vanilla_by_pair:
            raise PilotError("ambiguous vanilla comparison cell")
        vanilla_by_pair[key] = outcome
    comparisons: list[dict[str, Any]] = []
    for outcome in outcomes:
        plan = outcome.cell_plan
        if plan["protocol"] != "primary":
            continue
        key = (
            plan["task_id"],
            plan["replicate"],
            plan["seed"],
            plan["M"],
            plan["pool_size"],
        )
        vanilla = vanilla_by_pair.get(key)
        if vanilla is None:
            continue
        comparison = compare_trial_summaries(outcome.analysis, vanilla.analysis)
        comparisons.append(
            {
                "task_id": plan["task_id"],
                "replicate": plan["replicate"],
                "seed": plan["seed"],
                "M": plan["M"],
                "pool_size": plan["pool_size"],
                "comparison": comparison,
            }
        )

    result = {
        "schema_version": 1,
        "run_id": run_id,
        "status": "completed",
        "analysis_order": "frozen_cell_ordinal_then_preallocated_trial_ordinal",
        "running_mean_policy": "separate_by_protocol_and_M_never_mix_probe_scales",
        "cell_count": len(outcomes),
        "candidate_count": sum(item.analysis["candidate_count"] for item in outcomes),
        "cells": cell_summaries,
        "running_number_series": running,
        "groups": group_list,
        "selector_groups": selector_list,
        "primary_vanilla_comparisons": comparisons,
    }
    _assert_public(result)
    return result


async def run_pilot_async(
    config: PilotConfig,
    *,
    frozen_loader: Callable[[str | Path], Mapping[str, Any]] = load_frozen_tasks,
    plan_builder: Callable[[OrchestratorConfig], Mapping[str, Any]] = build_plan,
    orchestrator_runner: Callable[
        [OrchestratorConfig], Awaitable[Mapping[str, Any]] | Mapping[str, Any]
    ]
    | None = None,
    grader_runner: Callable[..., Mapping[str, Any]] = grade_candidates_to_checkpoint,
    analysis_runner: Callable[..., Mapping[str, Any]] = analyze_trial,
    profile_lock_factory: Callable[..., Any] = locked_oauth_profile,
    session_factory: Callable[..., Any] = controlled_app_server_session,
) -> dict[str, Any]:
    """Execute or resume every cell, then publish an immutable run index.

    The production path is selected by leaving ``orchestrator_runner`` unset.
    It holds one exclusive lease on an explicitly dedicated OAuth profile and
    reuses exactly one controlled App Server process across every frozen cell.
    Supplying an orchestrator runner is an injected test path and never opens
    an OAuth profile or starts an App Server.
    """

    managed_execution_requested = orchestrator_runner is None
    managed_execution = not config.dry_run and managed_execution_requested
    execution_mode = (
        _MANAGED_EXECUTION_MODE if managed_execution_requested else _INJECTED_EXECUTION_MODE
    )
    production_session_requested = (
        managed_execution
        and profile_lock_factory is _PRODUCTION_PROFILE_LOCK_FACTORY
        and session_factory is _PRODUCTION_SESSION_FACTORY
        and orchestrate is _PRODUCTION_ORCHESTRATOR
    )
    formal_execution = (
        production_session_requested
        and frozen_loader is load_frozen_tasks
        and plan_builder is build_plan
        and grader_runner is grade_candidates_to_checkpoint
        and analysis_runner is analyze_trial
    )
    identity_mode = (
        _IDENTITY_PENDING
        if config.dry_run
        else (_IDENTITY_FORMAL if formal_execution else _IDENTITY_DIAGNOSTIC)
    )
    oauth_status = _validate_runtime_config(config, require_auth=managed_execution)
    design_path = Path(config.design_path)
    tasks_path = Path(config.tasks_path)
    design_sha256 = _sha256_file(design_path)
    tasks_sha256 = _sha256_file(tasks_path)
    design = load_pilot_design(design_path)
    _require_transport_proxy_environment(production=managed_execution)
    strict_tasks = _json_document(tasks_path, label="frozen tasks")
    tasks = dict(frozen_loader(tasks_path))
    if tasks != strict_tasks:
        raise PilotError("frozen task loader result differs from the strict JSON document")
    if _sha256_file(design_path) != design_sha256 or _sha256_file(tasks_path) != tasks_sha256:
        raise PilotError("frozen design or task input changed while it was being loaded")
    execution_policy = build_execution_policy_identity()
    try:
        verify_execution_policy_identity(execution_policy)
    except ExecutionPolicyError as exc:
        raise PilotError("current execution policy identity is invalid") from exc
    credential_epoch_binding: dict[str, Any] | None = None
    prerequisite_receipt: dict[str, Any] | None = None
    grader_runtime_identity: dict[str, Any] | None = None
    if formal_execution:
        _require_frozen_codex_pins(config)
        _require_canonical_frozen_tasks(tasks)
        if oauth_status is None:
            raise PilotError("formal execution is missing OAuth profile status")
        credential_epoch_binding = _credential_binding(oauth_status)
        _revalidate_credential_binding(config, credential_epoch_binding)
        grader_runtime_identity = _grader_runtime()
        prerequisite_receipt = _formal_prerequisite_receipt(
            config,
            design,
            credential_epoch_binding=credential_epoch_binding,
            execution_policy=execution_policy,
            tasks_sha256=tasks_sha256,
            base_commit=tasks["base_commit"],
            grader_runtime=grader_runtime_identity,
        )
    plan = _build_plan_from_documents(
        config,
        design,
        tasks,
        design_sha256=design_sha256,
        tasks_sha256=tasks_sha256,
        plan_builder=plan_builder,
        execution_mode=execution_mode,
        identity_mode=identity_mode,
        credential_epoch_binding=credential_epoch_binding,
        prerequisite_receipt=prerequisite_receipt,
        execution_policy_identity=execution_policy,
        grader_runtime_identity=grader_runtime_identity,
    )
    if config.dry_run:
        return plan

    output_root = _safe_root(Path(config.output_dir), label="output_dir")
    work_root = _safe_root(_work_root_path(config), label="work_dir")
    _reject_root_overlap(
        base_repo=Path(config.base_repo),
        public_root=output_root,
        work_root=work_root,
        oauth_profile=config.oauth_profile if managed_execution else None,
        immutable_inputs=(design_path, tasks_path),
    )
    if production_session_requested and not formal_execution:
        _require_frozen_codex_pins(config)
        _require_canonical_frozen_tasks(tasks)
        raise PilotError("real managed sessions forbid injected pilot components")
    # Dependency-injected sessions are an offline test seam and cannot launch
    # the real Codex process.  The production session must be frozen before we
    # create either public/private run state or acquire the OAuth lease.
    if formal_execution:
        _revalidate_credential_binding(config, plan["credential_epoch_binding"])
    _revalidate_execution_policy(plan["execution_policy"])
    manifest = {
        **plan,
        "status": "frozen",
        "manifest_role": "immutable_run_plan_not_runtime_state",
    }
    private_runtime_binding = {
        "execution_mode": execution_mode,
        "credential_epoch_binding_sha256": (
            plan["credential_epoch_binding"]["credential_epoch_binding_sha256"]
            if formal_execution
            else None
        ),
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }
    private_manifest = {
        **manifest,
        "private_runtime_binding": private_runtime_binding,
    }
    manifest_path = output_root / "run-manifest.json"
    private_manifest_path = work_root / "run-manifest.json"
    for root, path, label, expected_manifest in (
        (output_root, manifest_path, "output_dir", manifest),
        (work_root, private_manifest_path, "work_dir", private_manifest),
    ):
        if not root.exists():
            continue
        if path.exists():
            if not config.resume:
                raise PilotError(f"{label} already contains a run manifest")
            _publish_or_verify(path, expected_manifest)
        elif any(root.iterdir()):
            raise PilotError(f"non-empty {label} has no matching run manifest")
    output_root.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)
    if not manifest_path.exists():
        _write_json_exclusive(manifest_path, manifest)
    if not private_manifest_path.exists():
        _write_json_exclusive(private_manifest_path, private_manifest)
    manifest_sha256 = _sha256_file(manifest_path)
    _validate_public_inventory(
        output_root,
        [cell["cell_id"] for cell in plan["cells"]],
        require_complete=False,
    )
    _validate_private_inventory(work_root, [cell["cell_id"] for cell in plan["cells"]])

    async def execute_cells(
        active_orchestrator: Callable[
            [OrchestratorConfig], Awaitable[Mapping[str, Any]] | Mapping[str, Any]
        ],
    ) -> list[_CellOutcome]:
        completed: list[_CellOutcome] = []
        for cell_plan in plan["cells"]:
            _revalidate_execution_policy(plan["execution_policy"])
            if formal_execution:
                _revalidate_credential_binding(config, plan["credential_epoch_binding"])
            task = _find_task(tasks, cell_plan["task_id"])
            outcome = await _run_cell(
                config,
                design,
                plan,
                cell_plan,
                task,
                cell_root=output_root / "cells" / cell_plan["cell_id"],
                trial_dir=work_root / "cells" / cell_plan["cell_id"] / "orchestration",
                grader_runtime=plan["runtime"]["grader_runtime"],
                orchestrator_runner=active_orchestrator,
                grader_runner=grader_runner,
                analysis_runner=analysis_runner,
                require_formal_runtime=managed_execution,
            )
            if formal_execution:
                _revalidate_credential_binding(config, plan["credential_epoch_binding"])
            _revalidate_execution_policy(plan["execution_policy"])
            completed.append(outcome)
        return completed

    if orchestrator_runner is not None:
        # Explicit dependency injection is reserved for offline tests.  It is
        # intentionally unable to borrow or mutate the production profile.
        outcomes = await execute_cells(orchestrator_runner)
    else:
        assert config.oauth_profile is not None
        frozen_base = freeze_base(config.base_repo, plan["frozen_tasks"]["base_commit"])
        if formal_execution:
            _revalidate_credential_binding(config, plan["credential_epoch_binding"])
        with profile_lock_factory(
            config.oauth_profile,
            require_auth=True,
            blocking=False,
        ) as oauth_lease:
            lease_status = getattr(oauth_lease, "status", None)
            if not isinstance(lease_status, OAuthProfileStatus):
                raise PilotError("batch OAuth lease does not match the private run binding")
            if formal_execution:
                lease_binding = _credential_binding(lease_status)
                try:
                    verify_credential_epoch_binding(
                        lease_binding,
                        expected=plan["credential_epoch_binding"],
                    )
                except CredentialIdentityError as exc:
                    raise PilotError(
                        "batch OAuth lease does not match the formal credential epoch"
                    ) from exc
            async with session_factory(
                oauth_lease,
                read_only_paths=(frozen_base.common_git_dir,),
                project_trust_target=frozen_base.checkout,
                codex=config.codex,
                expected_codex_sha256=config.expected_codex_sha256,
                expected_codex_version=config.expected_codex_version,
            ) as session:

                async def shared_orchestrator(
                    cell_config: OrchestratorConfig,
                ) -> Mapping[str, Any]:
                    if (
                        cell_config.oauth_profile is None
                        or Path(cell_config.oauth_profile).expanduser().resolve(strict=True)
                        != oauth_lease.root
                    ):
                        raise PilotError(
                            "cell OAuth profile does not match the batch profile lease"
                        )
                    cell_base = freeze_base(cell_config.base_repo, cell_config.base_commit)
                    if (
                        cell_base.commit != frozen_base.commit
                        or cell_base.common_git_dir != frozen_base.common_git_dir
                    ):
                        raise PilotError(
                            "cell repository does not match the batch controlled-session root"
                        )
                    result = await orchestrate(
                        cell_config,
                        client=session.client,
                        controlled_runtime_audit=session.controlled_runtime_audit,
                        preflight_required=True,
                    )
                    if not isinstance(result, Mapping):
                        raise PilotError("orchestrator did not return a trial object")
                    return result

                outcomes = await execute_cells(shared_orchestrator)

    if formal_execution:
        _revalidate_credential_binding(config, plan["credential_epoch_binding"])
    _revalidate_execution_policy(plan["execution_policy"])
    aggregate = _aggregate(outcomes, run_id=plan["run_id"])
    aggregate_sha256 = _publish_or_verify(output_root / "aggregate.json", aggregate)
    index = {
        "schema_version": 1,
        **_root_identity_projection(plan),
        "status": "completed",
        "benchmark": "QuixBugs",
        "design_sha256": plan["design"]["sha256"],
        "tasks_sha256": plan["frozen_tasks"]["sha256"],
        "base_commit": plan["frozen_tasks"]["base_commit"],
        "cell_count": len(outcomes),
        "candidate_count": sum(item.analysis["candidate_count"] for item in outcomes),
        "cells": [
            {
                "ordinal": item.cell_plan["ordinal"],
                "cell_id": item.cell_plan["cell_id"],
                "task_id": item.cell_plan["task_id"],
                "protocol": item.cell_plan["protocol"],
                "M": item.cell_plan["M"],
                "pool_size": item.cell_plan["pool_size"],
                "seed": item.cell_plan["seed"],
                "replicate": item.cell_plan["replicate"],
                "trial_id": item.trial["trial_id"],
                "task_prompt_sha256": item.cell_plan["task_prompt_sha256"],
                "effective_seed": item.cell_plan["effective_seed"],
                "physical_concurrency": item.cell_plan["physical_concurrency"],
                **{field: item.cell_plan[field] for field in _CELL_PERSISTED_IDENTITY_FIELDS},
                "resumed": item.resumed,
                "checkpoint": {
                    "file": f"cells/{item.cell_plan['cell_id']}/cell.json",
                    "sha256": item.record_sha256,
                },
            }
            for item in outcomes
        ],
        "manifest": {"file": "run-manifest.json", "sha256": manifest_sha256},
        "aggregate": {"file": "aggregate.json", "sha256": aggregate_sha256},
        "all_candidates_graded": True,
        "selection_timing": "offline_after_all_candidate_turns_per_cell",
        "transport_proxy": {
            "policy": _TRANSPORT_PROXY_POLICY,
            "presence_checked": managed_execution,
            "keys_present": list(_TRANSPORT_PROXY_KEYS) if managed_execution else [],
            "values_recorded": False,
            "values_hashed": False,
            "exposed_to_model_shell": False,
        },
    }
    # ``resumed`` is operational metadata and would make a second invocation
    # differ.  The immutable index records completion, not how it was reached.
    for item in index["cells"]:
        item.pop("resumed")
    if formal_execution:
        _revalidate_credential_binding(config, plan["credential_epoch_binding"])
    _revalidate_execution_policy(plan["execution_policy"])
    _publish_or_verify(output_root / "index.json", index)
    _validate_public_inventory(
        output_root,
        [cell["cell_id"] for cell in plan["cells"]],
        require_complete=True,
    )
    _validate_private_inventory(work_root, [cell["cell_id"] for cell in plan["cells"]])
    return index


def run_pilot(config: PilotConfig, **kwargs: Any) -> dict[str, Any]:
    """Synchronous batch entry point."""

    return asyncio.run(run_pilot_async(config, **kwargs))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run or plan a frozen, resumable KeynesPatch v3 QuixBugs pilot."
    )
    parser.add_argument("--design", type=Path, required=True)
    parser.add_argument("--tasks", type=Path, required=True)
    parser.add_argument("--base-repo", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--work-dir",
        type=Path,
        help="private worktree root (defaults to a hidden sibling of --output-dir)",
    )
    parser.add_argument(
        "--oauth-profile",
        type=Path,
        help="dedicated KeynesPatch OAuth profile directory (never the daily Codex profile)",
    )
    parser.add_argument(
        "--prerequisite",
        type=Path,
        help="finalized direct-predecessor public run root (not used by the serial root)",
    )
    parser.add_argument("--codex", default="codex")
    parser.add_argument("--expected-codex-sha256")
    parser.add_argument("--expected-codex-version")
    parser.add_argument(
        "--transport-proxy-policy",
        choices=(_TRANSPORT_PROXY_POLICY,),
        default=_TRANSPORT_PROXY_POLICY,
        help="frozen App Server transport policy; proxy values are never recorded",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-resume", dest="resume", action="store_false")
    parser.set_defaults(resume=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config = PilotConfig(
        design_path=args.design,
        tasks_path=args.tasks,
        base_repo=args.base_repo,
        output_dir=args.output_dir,
        work_dir=args.work_dir,
        oauth_profile=args.oauth_profile,
        prerequisite=args.prerequisite,
        codex=args.codex,
        expected_codex_sha256=args.expected_codex_sha256,
        expected_codex_version=args.expected_codex_version,
        transport_proxy_policy=args.transport_proxy_policy,
        dry_run=args.dry_run,
        resume=args.resume,
    )
    try:
        result = run_pilot(config)
    except Exception as exc:
        error = {
            "ok": False,
            "error": {
                "code": "pilot_failed",
                "exception_type": type(exc).__name__,
            },
        }
        print(
            json.dumps(error, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
            file=sys.stderr,
        )
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "PilotConfig",
    "PilotError",
    "build_pilot_plan",
    "load_pilot_design",
    "run_pilot",
    "run_pilot_async",
]
