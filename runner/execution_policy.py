"""Content-free identity for the code and policies that execute a v3 run.

The identity is computed from the exact bytes of a closed set of runner modules
and from the policy constants those modules expose.  Experiment artifacts may
publish the aggregate digest and the safe component labels, but never local
paths or individual source digests.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from runner.codex_isolation import FEATURE_POLICY_SHA256, ISOLATION_POLICY_VERSION
from runner.codex_preflight import (
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
)
from runner.codex_preflight import (
    SCHEMA_VERSION as PREFLIGHT_SCHEMA_VERSION,
)
from runner.codex_system_skills import CODEX_0_149_SYSTEM_SKILLS_SHA256
from runner.protocol_attestation import (
    ATTESTATION_SCHEMA_VERSION,
    PROTOCOL_SUITE_REVISION,
)
from runner.quixbugs import GRADER_NAME, GRADER_VERSION
from runner.selectors import PREFIX_SIZES

EXECUTION_POLICY_SCHEMA_VERSION = 1

_NAMESPACE = "keynespatch-v3-execution-policy-v1"
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_RUNNER_ROOT = Path(__file__).resolve().parent

# Keep this closed and explicit.  The labels are safe to publish; filenames and
# per-file hashes are deliberately confined to the private derivation payload.
_SOURCE_COMPONENTS: tuple[tuple[str, str], ...] = (
    ("execution-policy", "execution_policy.py"),
    ("isolation", "codex_isolation.py"),
    ("preflight", "codex_preflight.py"),
    ("codex-system-skills", "codex_system_skills.py"),
    ("number-protocol", "number_protocol.py"),
    ("protocol-attestation", "protocol_attestation.py"),
    ("appserver", "appserver.py"),
    ("trajectory", "trajectory.py"),
    ("selectors", "selectors.py"),
    ("worktrees", "worktrees.py"),
    ("orchestrator", "v3_orchestrator.py"),
    ("grader", "quixbugs.py"),
    ("analysis", "v3_analysis.py"),
    ("pilot", "v3_pilot.py"),
    ("consolidator", "v3_consolidate.py"),
    ("oauth-profile", "oauth_profile.py"),
    ("credential-identity", "credential_identity.py"),
    ("formal-evidence", "formal_evidence.py"),
    ("run-identity", "run_identity.py"),
    ("v3-gate", "v3_gate.py"),
)


class ExecutionPolicyError(RuntimeError):
    """Raised when an execution-policy identity is absent or inconsistent."""


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _read_source_bytes(filename: str) -> bytes:
    if not isinstance(filename, str) or not filename or Path(filename).name != filename:
        raise ExecutionPolicyError("invalid execution-policy component")
    candidate = _RUNNER_ROOT / filename
    if candidate.is_symlink():
        raise ExecutionPolicyError("execution-policy component must not be a symlink")
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ExecutionPolicyError("execution-policy component is missing") from exc
    if resolved.parent != _RUNNER_ROOT or not resolved.is_file():
        raise ExecutionPolicyError("invalid execution-policy component")
    try:
        return resolved.read_bytes()
    except OSError as exc:
        raise ExecutionPolicyError("execution-policy component is unreadable") from exc


def _derivation_payload() -> dict[str, Any]:
    component_labels = [label for label, _filename in _SOURCE_COMPONENTS]
    if len(component_labels) != len(set(component_labels)):
        raise ExecutionPolicyError("duplicate execution-policy component label")
    source_components = [
        {"label": label, "source_sha256": _sha256_bytes(_read_source_bytes(filename))}
        for label, filename in _SOURCE_COMPONENTS
    ]
    return {
        "namespace": _NAMESPACE,
        "schema_version": EXECUTION_POLICY_SCHEMA_VERSION,
        "source_components": source_components,
        "frozen_policies": {
            "grader_name": GRADER_NAME,
            "grader_version": GRADER_VERSION,
            "isolation_feature_policy_sha256": FEATURE_POLICY_SHA256,
            "isolation_policy_version": ISOLATION_POLICY_VERSION,
            "preflight_codex_system_skills_sha256": CODEX_0_149_SYSTEM_SKILLS_SHA256,
            "preflight_config_allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
            "preflight_loaded_thread_surface_policy_sha256": (LOADED_THREAD_SURFACE_POLICY_SHA256),
            "preflight_schema_version": PREFLIGHT_SCHEMA_VERSION,
            "protocol_attestation_schema_version": ATTESTATION_SCHEMA_VERSION,
            "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
            "selector_prefix_sizes": list(PREFIX_SIZES),
        },
    }


def build_execution_policy_identity() -> dict[str, Any]:
    """Return the only execution-policy fields allowed in public artifacts."""

    payload = _derivation_payload()
    return {
        "schema_version": EXECUTION_POLICY_SCHEMA_VERSION,
        "execution_policy_sha256": _sha256_bytes(_canonical_json(payload)),
        "component_labels": [label for label, _filename in _SOURCE_COMPONENTS],
    }


def execution_policy_sha256() -> str:
    """Return the aggregate identity of the current runner implementation."""

    return str(build_execution_policy_identity()["execution_policy_sha256"])


def verify_execution_policy_identity(
    actual: object,
    *,
    expected: Mapping[str, Any] | None = None,
) -> None:
    """Fail closed unless ``actual`` identifies both expected and current policy."""

    current_identity = build_execution_policy_identity()
    expected_identity = dict(expected) if expected is not None else current_identity
    if not isinstance(actual, Mapping) or set(actual) != set(expected_identity):
        raise ExecutionPolicyError("execution-policy identity is malformed")
    if actual.get("schema_version") != EXECUTION_POLICY_SCHEMA_VERSION:
        raise ExecutionPolicyError("execution-policy schema version mismatch")
    digest = actual.get("execution_policy_sha256")
    labels = actual.get("component_labels")
    if not isinstance(digest, str) or _HEX_64.fullmatch(digest) is None:
        raise ExecutionPolicyError("execution-policy digest is malformed")
    if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
        raise ExecutionPolicyError("execution-policy labels are malformed")
    if expected_identity != current_identity or dict(actual) != expected_identity:
        raise ExecutionPolicyError("execution-policy identity mismatch")
