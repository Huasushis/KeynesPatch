"""Public, content-free identities for scientific plans and formal executions.

The scientific identity contains only information fixed before execution.  A
formal identity adds the credential generation and prerequisite receipt that
were actually used.  Diagnostic invocations live in a third namespace and can
never be mistaken for either kind of formal artifact.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from runner.credential_identity import (
    CredentialIdentityError,
    verify_credential_epoch_binding,
)
from runner.execution_policy import (
    ExecutionPolicyError,
    verify_execution_policy_identity,
)
from runner.protocol_attestation import (
    PROTOCOL_SUITE_REVISION,
    ProtocolAttestationError,
    validate_protocol_attestation,
)
from runner.v3_gate import (
    GATE_POLICY_IDENTITY_FIELDS,
    PREREQUISITE_RECEIPT_FIELDS,
    PrerequisiteGateError,
    validate_gate_policy_identity,
    validate_prerequisite_receipt,
)

SCIENTIFIC_IDENTITY_SCHEMA_VERSION = 1
FORMAL_EXECUTION_IDENTITY_SCHEMA_VERSION = 1

SCIENTIFIC_PLAN_IDENTITY_KIND = "keynespatch_v3_scientific_plan_identity"
FORMAL_EXECUTION_IDENTITY_KIND = "keynespatch_v3_formal_execution_identity"

SCIENTIFIC_PLAN_ID_PREFIX = "science-"
FORMAL_EXECUTION_RUN_ID_PREFIX = "formal-"
DIAGNOSTIC_RUN_ID_PREFIX = "diagnostic-"

SCIENTIFIC_PAYLOAD_FIELDS = frozenset(
    {
        "design_sha256",
        "tasks_sha256",
        "base_commit",
        "task_arm_attestations",
        "model",
        "effort",
        "codex",
        "grader",
        "execution_policy",
        "protocol_suite_revision",
        "pipeline_identity_sha256",
        "prerequisite_policy_identity",
    }
)
SCIENTIFIC_PLAN_IDENTITY_FIELDS = frozenset(
    {"schema_version", "kind", "scientific_plan_id", "scientific_payload"}
)
FORMAL_EXECUTION_IDENTITY_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "scientific_plan_id",
        "formal_execution_run_id",
        "run_id",
        "credential_epoch_binding",
        "prerequisite_receipt",
        "execution_policy",
        "protocol_suite_revision",
        "pipeline_identity_sha256",
    }
)

_SCIENCE_NAMESPACE = "keynespatch-v3-scientific-plan-v1"
_FORMAL_NAMESPACE = "keynespatch-v3-formal-execution-v1"
_DIAGNOSTIC_NAMESPACE = "keynespatch-v3-diagnostic-run-v1"

_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GIT_OBJECT_ID = re.compile(r"[0-9a-f]{40,64}\Z")
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")
_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")

_TASK_ARM_FIELDS = frozenset(
    {
        "ordinal",
        "task_id",
        "protocol",
        "maximum",
        "pool_size",
        "seed",
        "replicate",
        "attestation",
    }
)
_CODEX_FIELDS = frozenset({"sha256", "version"})
_GRADER_FIELDS = frozenset(
    {
        "name",
        "version",
        "protocol_sha256",
        "python_executable_basename",
        "python_executable_sha256",
        "python_version",
        "pytest_version",
    }
)

# None of these observations may affect the pre-execution scientific identity.
# The check is recursive so adding an extensible nested mapping cannot silently
# create a credential- or outcome-dependent plan identity later.
_FORBIDDEN_SCIENTIFIC_KEYS = frozenset(
    {
        "credential_epoch",
        "credential_epoch_binding",
        "credential_epoch_binding_sha256",
        "credential_epoch_sha256",
        "credential_generation",
        "formal_execution_run_id",
        "gate_result",
        "index_sha256",
        "manifest_sha256",
        "observed_prerequisite",
        "oauth_profile",
        "predecessor",
        "profile_uuid",
        "profile_uuid_sha256",
        "prerequisite_receipt",
        "receipt_sha256",
        "run_id",
    }
)
_FORBIDDEN_CONTENT_KEYS = frozenset(
    {
        "final_summary",
        "prompt",
        "raw_output",
        "reasoning",
        "summary",
        "task_prompt",
        "tool_output",
    }
)


class RunIdentityError(RuntimeError):
    """A scientific, formal, or diagnostic identity is unsafe or inconsistent."""


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RunIdentityError("run identity is not canonical JSON") from exc


def _plain_json(value: object) -> Any:
    """Snapshot validated JSON values into ordinary dict/list containers."""

    return json.loads(_canonical_json(value))


def _digest(value: object) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _exact_mapping(value: object, fields: frozenset[str], *, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise RunIdentityError(f"{label} has an invalid field set")
    return value


def _sha256(value: object, *, label: str) -> str:
    if not isinstance(value, str) or _SHA256.fullmatch(value) is None:
        raise RunIdentityError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _safe_id(value: object, *, label: str) -> str:
    if not isinstance(value, str) or _SAFE_ID.fullmatch(value) is None:
        raise RunIdentityError(f"{label} must be a safe identifier")
    return value


def _safe_text(value: object, *, label: str, maximum: int = 512) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or value.startswith("/")
        or _WINDOWS_ABSOLUTE.match(value) is not None
        or "/" in value
        or "\\" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise RunIdentityError(f"{label} must be short, path-free public text")
    return value


def _assert_scientific_boundary(value: object) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise RunIdentityError("scientific identity keys must be text")
            if key in _FORBIDDEN_SCIENTIFIC_KEYS:
                raise RunIdentityError(
                    f"observed field {key!r} is forbidden in scientific identity"
                )
            if key in _FORBIDDEN_CONTENT_KEYS:
                raise RunIdentityError(f"content field {key!r} is forbidden in public identity")
            _assert_scientific_boundary(item)
        return
    if isinstance(value, list):
        for item in value:
            _assert_scientific_boundary(item)
        return
    if isinstance(value, str) and (
        value.startswith("/") or _WINDOWS_ABSOLUTE.match(value) is not None or "\x00" in value
    ):
        raise RunIdentityError("filesystem content is forbidden in public identity")


def _normalize_codex(value: object) -> dict[str, Any]:
    mapping = _exact_mapping(value, _CODEX_FIELDS, label="Codex identity")
    return {
        "sha256": _sha256(mapping["sha256"], label="Codex binary hash"),
        "version": _safe_text(mapping["version"], label="Codex version"),
    }


def _normalize_grader(value: object) -> dict[str, Any]:
    mapping = _exact_mapping(value, _GRADER_FIELDS, label="grader identity")
    version = mapping["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise RunIdentityError("grader version must be a positive integer")
    basename = _safe_text(
        mapping["python_executable_basename"],
        label="grader Python executable basename",
    )
    if "/" in basename or "\\" in basename:
        raise RunIdentityError("grader Python executable basename must not contain a path")
    return {
        "name": _safe_id(mapping["name"], label="grader name"),
        "version": version,
        "protocol_sha256": _sha256(mapping["protocol_sha256"], label="grader protocol hash"),
        "python_executable_basename": basename,
        "python_executable_sha256": _sha256(
            mapping["python_executable_sha256"],
            label="grader Python executable hash",
        ),
        "python_version": _safe_text(mapping["python_version"], label="grader Python version"),
        "pytest_version": _safe_text(mapping["pytest_version"], label="grader pytest version"),
    }


def _normalize_task_arm_attestations(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise RunIdentityError("task-arm attestations must be a non-empty list")
    normalized: list[dict[str, Any]] = []
    for expected_ordinal, raw in enumerate(value):
        item = _exact_mapping(raw, _TASK_ARM_FIELDS, label="task-arm attestation entry")
        ordinal = item["ordinal"]
        if isinstance(ordinal, bool) or not isinstance(ordinal, int) or ordinal != expected_ordinal:
            raise RunIdentityError("task-arm ordinals must be contiguous and ordered")
        task_id = _safe_id(item["task_id"], label="task identity")
        attestation = item["attestation"]
        try:
            validate_protocol_attestation(attestation)
        except (ProtocolAttestationError, TypeError) as exc:
            raise RunIdentityError("task-arm protocol attestation is invalid") from exc
        protocol = item["protocol"]
        maximum = item["maximum"]
        if protocol != attestation["protocol"] or maximum != attestation["maximum"]:
            raise RunIdentityError("task-arm descriptor does not match its attestation")
        for field, minimum in (("pool_size", 1), ("seed", 0), ("replicate", 0)):
            number = item[field]
            if isinstance(number, bool) or not isinstance(number, int) or number < minimum:
                raise RunIdentityError(f"task-arm {field} must be an integer >= {minimum}")
        normalized.append(
            {
                "ordinal": ordinal,
                "task_id": task_id,
                "protocol": protocol,
                "maximum": maximum,
                "pool_size": item["pool_size"],
                "seed": item["seed"],
                "replicate": item["replicate"],
                "attestation": _plain_json(attestation),
            }
        )
    return normalized


def _normalize_execution_policy(value: object) -> dict[str, Any]:
    try:
        verify_execution_policy_identity(value)
    except (ExecutionPolicyError, TypeError) as exc:
        raise RunIdentityError("execution policy identity is invalid") from exc
    return _plain_json(value)


def _normalize_credential_binding(value: object) -> dict[str, Any]:
    try:
        verify_credential_epoch_binding(value, expected=value)
    except (CredentialIdentityError, TypeError) as exc:
        raise RunIdentityError("credential epoch binding is invalid") from exc
    return _plain_json(value)


def _normalize_prerequisite_policy(value: object) -> dict[str, Any]:
    """Normalize through the v3 gate module's single authoritative validator."""

    mapping = _exact_mapping(
        value,
        GATE_POLICY_IDENTITY_FIELDS,
        label="prerequisite gate policy identity",
    )
    try:
        validate_gate_policy_identity(mapping)
    except PrerequisiteGateError as exc:
        raise RunIdentityError("prerequisite gate policy identity is invalid") from exc
    return _plain_json(mapping)


def _normalize_prerequisite_receipt(
    value: object,
    *,
    expected_policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Normalize root and observed receipts through the shared gate contract."""

    mapping = _exact_mapping(
        value,
        PREREQUISITE_RECEIPT_FIELDS,
        label="prerequisite receipt",
    )
    try:
        validate_prerequisite_receipt(mapping, expected_policy_identity=expected_policy)
    except PrerequisiteGateError as exc:
        raise RunIdentityError("prerequisite receipt is invalid") from exc
    return _plain_json(mapping)


def _normalize_scientific_payload(payload: object) -> dict[str, Any]:
    _assert_scientific_boundary(payload)
    mapping = _exact_mapping(payload, SCIENTIFIC_PAYLOAD_FIELDS, label="scientific payload")
    base_commit = mapping["base_commit"]
    if not isinstance(base_commit, str) or _GIT_OBJECT_ID.fullmatch(base_commit) is None:
        raise RunIdentityError("base commit must be a lowercase Git object identity")
    protocol_revision = mapping["protocol_suite_revision"]
    if protocol_revision != PROTOCOL_SUITE_REVISION:
        raise RunIdentityError("protocol suite revision is not the frozen revision")

    normalized = {
        "design_sha256": _sha256(mapping["design_sha256"], label="design hash"),
        "tasks_sha256": _sha256(mapping["tasks_sha256"], label="tasks hash"),
        "base_commit": base_commit,
        "task_arm_attestations": _normalize_task_arm_attestations(mapping["task_arm_attestations"]),
        "model": _safe_id(mapping["model"], label="model"),
        "effort": _safe_id(mapping["effort"], label="reasoning effort"),
        "codex": _normalize_codex(mapping["codex"]),
        "grader": _normalize_grader(mapping["grader"]),
        "execution_policy": _normalize_execution_policy(mapping["execution_policy"]),
        "protocol_suite_revision": protocol_revision,
        "pipeline_identity_sha256": _sha256(
            mapping["pipeline_identity_sha256"],
            label="pipeline identity",
        ),
        "prerequisite_policy_identity": _normalize_prerequisite_policy(
            mapping["prerequisite_policy_identity"]
        ),
    }
    _assert_scientific_boundary(normalized)
    return normalized


def build_scientific_plan_identity(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Build a deterministic identity from predeclared scientific inputs only."""

    normalized = _normalize_scientific_payload(payload)
    scientific_plan_id = SCIENTIFIC_PLAN_ID_PREFIX + _digest(
        {"namespace": _SCIENCE_NAMESPACE, "scientific_payload": normalized}
    )
    return {
        "schema_version": SCIENTIFIC_IDENTITY_SCHEMA_VERSION,
        "kind": SCIENTIFIC_PLAN_IDENTITY_KIND,
        "scientific_plan_id": scientific_plan_id,
        "scientific_payload": normalized,
    }


def verify_scientific_plan_identity(
    actual: object,
    *,
    expected: Mapping[str, Any] | None = None,
) -> None:
    """Exact-check a scientific identity and recompute it from its frozen payload."""

    mapping = _exact_mapping(
        actual,
        SCIENTIFIC_PLAN_IDENTITY_FIELDS,
        label="scientific plan identity",
    )
    if (
        mapping["schema_version"] != SCIENTIFIC_IDENTITY_SCHEMA_VERSION
        or isinstance(mapping["schema_version"], bool)
        or mapping["kind"] != SCIENTIFIC_PLAN_IDENTITY_KIND
    ):
        raise RunIdentityError("scientific plan identity header is invalid")
    rebuilt = build_scientific_plan_identity(mapping["scientific_payload"])
    if _plain_json(mapping) != rebuilt:
        raise RunIdentityError("scientific plan identity does not verify")
    if expected is not None:
        verify_scientific_plan_identity(expected)
        if _plain_json(mapping) != _plain_json(expected):
            raise RunIdentityError("scientific plan identity changed")


def build_formal_execution_identity(
    *,
    scientific_identity: Mapping[str, Any],
    credential_epoch_binding: Mapping[str, Any],
    prerequisite_receipt: Mapping[str, Any],
    execution_policy: Mapping[str, Any],
    protocol_suite_revision: str,
    pipeline_identity_sha256: str,
) -> dict[str, Any]:
    """Bind one eligible formal execution to its actual credentials and gate."""

    verify_scientific_plan_identity(scientific_identity)
    science = scientific_identity["scientific_payload"]
    normalized_execution_policy = _normalize_execution_policy(execution_policy)
    if normalized_execution_policy != science["execution_policy"]:
        raise RunIdentityError("formal execution policy differs from the scientific plan")
    if protocol_suite_revision != science["protocol_suite_revision"]:
        raise RunIdentityError("formal protocol suite differs from the scientific plan")
    pipeline_hash = _sha256(pipeline_identity_sha256, label="pipeline identity")
    if pipeline_hash != science["pipeline_identity_sha256"]:
        raise RunIdentityError("formal pipeline differs from the scientific plan")

    normalized_credential = _normalize_credential_binding(credential_epoch_binding)
    normalized_receipt = _normalize_prerequisite_receipt(
        prerequisite_receipt,
        expected_policy=science["prerequisite_policy_identity"],
    )
    formal_payload = {
        "scientific_plan_id": scientific_identity["scientific_plan_id"],
        "credential_epoch_binding": normalized_credential,
        "prerequisite_receipt": normalized_receipt,
        "execution_policy": normalized_execution_policy,
        "protocol_suite_revision": protocol_suite_revision,
        "pipeline_identity_sha256": pipeline_hash,
    }
    formal_id = FORMAL_EXECUTION_RUN_ID_PREFIX + _digest(
        {"namespace": _FORMAL_NAMESPACE, **formal_payload}
    )
    return {
        "schema_version": FORMAL_EXECUTION_IDENTITY_SCHEMA_VERSION,
        "kind": FORMAL_EXECUTION_IDENTITY_KIND,
        **formal_payload,
        "formal_execution_run_id": formal_id,
        "run_id": formal_id,
    }


def verify_formal_execution_identity(
    actual: object,
    *,
    scientific_identity: Mapping[str, Any],
    expected: Mapping[str, Any] | None = None,
) -> None:
    """Exact-check a formal identity against its complete scientific identity."""

    mapping = _exact_mapping(
        actual,
        FORMAL_EXECUTION_IDENTITY_FIELDS,
        label="formal execution identity",
    )
    if (
        mapping["schema_version"] != FORMAL_EXECUTION_IDENTITY_SCHEMA_VERSION
        or isinstance(mapping["schema_version"], bool)
        or mapping["kind"] != FORMAL_EXECUTION_IDENTITY_KIND
    ):
        raise RunIdentityError("formal execution identity header is invalid")
    rebuilt = build_formal_execution_identity(
        scientific_identity=scientific_identity,
        credential_epoch_binding=mapping["credential_epoch_binding"],
        prerequisite_receipt=mapping["prerequisite_receipt"],
        execution_policy=mapping["execution_policy"],
        protocol_suite_revision=mapping["protocol_suite_revision"],
        pipeline_identity_sha256=mapping["pipeline_identity_sha256"],
    )
    if _plain_json(mapping) != rebuilt:
        raise RunIdentityError("formal execution identity does not verify")
    if expected is not None:
        verify_formal_execution_identity(expected, scientific_identity=scientific_identity)
        if _plain_json(mapping) != _plain_json(expected):
            raise RunIdentityError("formal execution identity changed")


def build_diagnostic_run_id(*, diagnostic_kind: str, input_sha256: str) -> str:
    """Build a non-formal identifier that cannot alias a scientific/formal ID."""

    kind = _safe_id(diagnostic_kind, label="diagnostic kind")
    input_hash = _sha256(input_sha256, label="diagnostic input")
    return DIAGNOSTIC_RUN_ID_PREFIX + _digest(
        {"namespace": _DIAGNOSTIC_NAMESPACE, "kind": kind, "input_sha256": input_hash}
    )


def verify_diagnostic_run_id(
    actual: object,
    *,
    diagnostic_kind: str,
    input_sha256: str,
) -> None:
    """Exact-check a diagnostic identifier in its separate namespace."""

    if actual != build_diagnostic_run_id(
        diagnostic_kind=diagnostic_kind,
        input_sha256=input_sha256,
    ):
        raise RunIdentityError("diagnostic run identity does not verify")
