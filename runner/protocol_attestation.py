"""Content-free protocol attestations for formal same-turn experiments.

The helpers in this module receive prompt text only long enough to hash the exact
bytes that the trajectory layer must send.  Returned documents contain no prompt,
summary, reasoning, tool, credential, or filesystem content.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from runner.number_protocol import (
    FROZEN_SELF_RISK_PROMPT_SHA256,
    FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256,
    SUPPORTED_MAXIMA,
    number_prompt,
    prompt_sha256,
    schema_for_protocol,
    schema_sha256,
)

ATTESTATION_SCHEMA_VERSION = 1
PROTOCOL_SUITE_REVISION = "same-turn-v3-self-risk-3"
EXPERIMENT_PROTOCOLS = ("vanilla", "primary", "self-risk")

ARM_REVISIONS = MappingProxyType(
    {
        "vanilla": "vanilla-no-schema-1",
        "primary": "primary-schema-only-1",
        "self-risk": "self-risk-3",
    }
)

EFFECTIVE_PROMPT_COMPOSITIONS = MappingProxyType(
    {
        "vanilla": "task-identity",
        "primary": "task-identity",
        "self-risk": "task+two-newlines+self-risk-suffix",
    }
)

RAW_HASH_FIELDS = (
    "task_sha256",
    "effective_prompt_sha256",
    "protocol_prompt_sha256",
    "output_schema_sha256",
)

_ATTESTATION_FIELDS = (
    "schema_version",
    "suite_revision",
    "arm_revision",
    "protocol",
    "maximum",
    "effective_prompt_composition",
    *RAW_HASH_FIELDS,
    "arm_fingerprint_sha256",
    "attestation_sha256",
)
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_ARM_FINGERPRINT_NAMESPACE = "keynespatch-arm-protocol-fingerprint-v1"
_ATTESTATION_NAMESPACE = "keynespatch-task-protocol-attestation-v1"


class ProtocolAttestationError(RuntimeError):
    """A content-free formal protocol-integrity failure."""

    def __init__(self, field: str, reason: str) -> None:
        if field not in {
            "attestation",
            "schema_version",
            "protocol",
            "maximum",
            *RAW_HASH_FIELDS,
        }:
            field = "attestation"
        if reason not in {"invalid", "mismatch", "missing"}:
            reason = "invalid"
        self.field = field
        self.reason = reason
        super().__init__(f"formal protocol attestation {field} is {reason}")


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _document_sha256(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _validate_candidate_count(candidate_count: int) -> None:
    if (
        isinstance(candidate_count, bool)
        or not isinstance(candidate_count, int)
        or candidate_count < 1
    ):
        raise ValueError("candidate_count must be a positive integer")


def _validate_protocol_and_maximum(protocol: str, maximum: int) -> None:
    if protocol not in EXPERIMENT_PROTOCOLS:
        raise ValueError("protocol must be vanilla, primary, or self-risk")
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum not in SUPPORTED_MAXIMA:
        raise ValueError("maximum must be one of 100, 1000, or 10000")


def _arm_fingerprint_payload(
    *,
    protocol: str,
    maximum: int,
    protocol_prompt_sha256: str | None,
    output_schema_sha256: str | None,
) -> dict[str, Any]:
    return {
        "namespace": _ARM_FINGERPRINT_NAMESPACE,
        "suite_revision": PROTOCOL_SUITE_REVISION,
        "arm_revision": ARM_REVISIONS[protocol],
        "protocol": protocol,
        "maximum": maximum,
        "effective_prompt_composition": EFFECTIVE_PROMPT_COMPOSITIONS[protocol],
        "protocol_prompt_sha256": protocol_prompt_sha256,
        "output_schema_sha256": output_schema_sha256,
    }


def arm_protocol_fingerprint(
    *,
    protocol: str,
    maximum: int,
    protocol_prompt_sha256: str | None,
    output_schema_sha256: str | None,
) -> str:
    """Hash one arm's revision, M, composition, suffix, and ordered schema."""

    _validate_protocol_and_maximum(protocol, maximum)
    expected_protocol_prompt_hash: str | None = None
    if protocol in {"vanilla", "primary"}:
        if protocol_prompt_sha256 is not None:
            raise ValueError("vanilla and primary protocol prompts must be null")
    else:
        expected_protocol_prompt_hash = FROZEN_SELF_RISK_PROMPT_SHA256[maximum]
        if protocol_prompt_sha256 != expected_protocol_prompt_hash:
            raise ValueError("self-risk protocol prompt hash does not match the frozen suffix")

    expected_output_schema_hash: str | None = None
    if protocol == "vanilla":
        if output_schema_sha256 is not None:
            raise ValueError("vanilla output schema hash must be null")
    else:
        expected_output_schema_hash = FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256[maximum]
        if output_schema_sha256 != expected_output_schema_hash:
            raise ValueError("output schema hash does not match the frozen ordered schema")

    return _document_sha256(
        _arm_fingerprint_payload(
            protocol=protocol,
            maximum=maximum,
            protocol_prompt_sha256=protocol_prompt_sha256,
            output_schema_sha256=output_schema_sha256,
        )
    )


def build_protocol_attestation(
    *,
    task: str,
    protocol: str,
    maximum: int,
    candidate_count: int,
) -> dict[str, Any]:
    """Build the exact path-free protocol contract for one task and arm."""

    if not isinstance(task, str) or not task.strip():
        raise ValueError("task must be non-empty text")
    _validate_protocol_and_maximum(protocol, maximum)
    _validate_candidate_count(candidate_count)

    task_hash = prompt_sha256(task)
    protocol_prompt_hash: str | None = None
    output_schema_hash: str | None = None
    effective_prompt = task

    if protocol == "primary":
        output_schema_hash = schema_sha256(schema_for_protocol("primary", maximum))
    elif protocol == "self-risk":
        suffix = number_prompt(candidate_count, "self-risk", maximum)
        effective_prompt = f"{task}\n\n{suffix}"
        protocol_prompt_hash = prompt_sha256(suffix)
        output_schema_hash = schema_sha256(schema_for_protocol("self-risk", maximum))
    else:
        # Validate the same range without creating a schema treatment for vanilla.
        schema_for_protocol("primary", maximum)

    arm_fingerprint = arm_protocol_fingerprint(
        protocol=protocol,
        maximum=maximum,
        protocol_prompt_sha256=protocol_prompt_hash,
        output_schema_sha256=output_schema_hash,
    )
    unsigned: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "suite_revision": PROTOCOL_SUITE_REVISION,
        "arm_revision": ARM_REVISIONS[protocol],
        "protocol": protocol,
        "maximum": maximum,
        "effective_prompt_composition": EFFECTIVE_PROMPT_COMPOSITIONS[protocol],
        "task_sha256": task_hash,
        "effective_prompt_sha256": prompt_sha256(effective_prompt),
        "protocol_prompt_sha256": protocol_prompt_hash,
        "output_schema_sha256": output_schema_hash,
        "arm_fingerprint_sha256": arm_fingerprint,
    }
    return {
        **unsigned,
        "attestation_sha256": _document_sha256({"namespace": _ATTESTATION_NAMESPACE, **unsigned}),
    }


def validate_protocol_attestation(attestation: Mapping[str, Any]) -> None:
    """Validate a persisted path-free attestation against the frozen protocol suite."""

    if not isinstance(attestation, Mapping) or set(attestation) != set(_ATTESTATION_FIELDS):
        raise ProtocolAttestationError("attestation", "invalid")
    protocol = attestation.get("protocol")
    maximum = attestation.get("maximum")
    if protocol not in EXPERIMENT_PROTOCOLS:
        raise ProtocolAttestationError("protocol", "invalid")
    if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum not in SUPPORTED_MAXIMA:
        raise ProtocolAttestationError("maximum", "invalid")
    if (
        attestation.get("schema_version") != ATTESTATION_SCHEMA_VERSION
        or isinstance(attestation.get("schema_version"), bool)
        or attestation.get("suite_revision") != PROTOCOL_SUITE_REVISION
        or attestation.get("arm_revision") != ARM_REVISIONS[protocol]
        or attestation.get("effective_prompt_composition")
        != EFFECTIVE_PROMPT_COMPOSITIONS[protocol]
    ):
        raise ProtocolAttestationError("attestation", "mismatch")

    for field in ("task_sha256", "effective_prompt_sha256"):
        value = attestation.get(field)
        if not isinstance(value, str) or not _HEX_64.fullmatch(value):
            raise ProtocolAttestationError(field, "invalid")
    protocol_prompt_hash = attestation.get("protocol_prompt_sha256")
    output_schema_hash = attestation.get("output_schema_sha256")
    if protocol in {"vanilla", "primary"}:
        if protocol_prompt_hash is not None:
            raise ProtocolAttestationError("protocol_prompt_sha256", "mismatch")
    else:
        expected_protocol_prompt_hash = FROZEN_SELF_RISK_PROMPT_SHA256[maximum]
        if protocol_prompt_hash != expected_protocol_prompt_hash:
            raise ProtocolAttestationError("protocol_prompt_sha256", "mismatch")
    if protocol == "vanilla":
        if output_schema_hash is not None:
            raise ProtocolAttestationError("output_schema_sha256", "mismatch")
        if attestation["effective_prompt_sha256"] != attestation["task_sha256"]:
            raise ProtocolAttestationError("effective_prompt_sha256", "mismatch")
    else:
        expected_output_schema_hash = FROZEN_SUMMARY_NUMBER_SCHEMA_SHA256[maximum]
        if output_schema_hash != expected_output_schema_hash:
            raise ProtocolAttestationError("output_schema_sha256", "mismatch")
        if protocol == "primary" and (
            attestation["effective_prompt_sha256"] != attestation["task_sha256"]
        ):
            raise ProtocolAttestationError("effective_prompt_sha256", "mismatch")
        if protocol == "self-risk" and (
            attestation["effective_prompt_sha256"] == attestation["task_sha256"]
        ):
            raise ProtocolAttestationError("effective_prompt_sha256", "mismatch")

    expected_arm_fingerprint = arm_protocol_fingerprint(
        protocol=protocol,
        maximum=maximum,
        protocol_prompt_sha256=protocol_prompt_hash,
        output_schema_sha256=output_schema_hash,
    )
    if attestation.get("arm_fingerprint_sha256") != expected_arm_fingerprint:
        raise ProtocolAttestationError("attestation", "mismatch")
    unsigned = {field: attestation[field] for field in _ATTESTATION_FIELDS[:-1]}
    expected_attestation_hash = _document_sha256({"namespace": _ATTESTATION_NAMESPACE, **unsigned})
    if attestation.get("attestation_sha256") != expected_attestation_hash:
        raise ProtocolAttestationError("attestation", "mismatch")


def verify_raw_trajectory_attestation(
    raw: Mapping[str, Any],
    *,
    expected: Mapping[str, Any],
) -> None:
    """Exact-check every raw trajectory, including unsuccessful trajectories."""

    validate_protocol_attestation(expected)
    if not isinstance(raw, Mapping):
        raise ProtocolAttestationError("attestation", "invalid")

    raw_contract = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "protocol": expected["protocol"],
        "maximum": (
            expected["maximum"] if expected["protocol"] in {"primary", "self-risk"} else None
        ),
        **{field: expected[field] for field in RAW_HASH_FIELDS},
    }
    for field, expected_value in raw_contract.items():
        if field not in raw:
            raise ProtocolAttestationError(field, "missing")
        raw_value = raw[field]
        if field == "schema_version" and isinstance(raw_value, bool):
            raise ProtocolAttestationError(field, "invalid")
        if raw_value != expected_value:
            raise ProtocolAttestationError(field, "mismatch")


def verify_persisted_protocol_attestation(
    actual: Mapping[str, Any],
    *,
    expected: Mapping[str, Any],
) -> None:
    """Exact-check a manifest/checkpoint attestation during publish or resume."""

    validate_protocol_attestation(expected)
    validate_protocol_attestation(actual)
    if dict(actual) != dict(expected):
        raise ProtocolAttestationError("attestation", "mismatch")
