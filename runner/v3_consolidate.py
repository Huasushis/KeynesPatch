#!/usr/bin/env python3
"""Consolidate finalized KeynesPatch v3 screening stages without model access.

The stage runner intentionally publishes one immutable directory per design.
This module verifies the full serial→smoke→A→B→C→D public hash chain and joins
the frozen A/B/C/D stages at the task/replicate block level.  It never reads the private execution
root, prompts, summaries, commands, or reasoning text.  Patch bytes are streamed
only into SHA-256 verification and are never parsed, projected, or emitted.
Published retention documents are checked as immutable historical attestations;
the consolidator neither opens the private execution root nor claims that a
worktree is still present or absent when consolidation happens.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import statistics
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from runner.credential_identity import (
    CredentialIdentityError,
    verify_credential_epoch_binding,
)
from runner.execution_policy import (
    ExecutionPolicyError,
    verify_execution_policy_identity,
)
from runner.formal_evidence import (
    FormalEvidenceError,
    verify_candidate_evidence_coverage,
    verify_sanitized_formal_preflight,
)
from runner.protocol_attestation import (
    PROTOCOL_SUITE_REVISION,
    ProtocolAttestationError,
    validate_protocol_attestation,
    verify_persisted_protocol_attestation,
    verify_raw_trajectory_attestation,
)
from runner.run_identity import (
    RunIdentityError,
    build_formal_execution_identity,
    build_scientific_plan_identity,
    verify_formal_execution_identity,
    verify_scientific_plan_identity,
)
from runner.selectors import PREFIX_SIZES, nested_prefix_telemetry
from runner.v3_analysis import analyze_trial
from runner.v3_gate import (
    PrerequisiteGateError,
    build_gate_policy_identity,
    build_root_prerequisite_receipt,
    verify_and_build_prerequisite_receipt,
)
from runner.v3_orchestrator import (
    OrchestrationError,
    derive_effective_seed,
    verify_trial_identity,
)

SCHEMA_VERSION = 1
RUN_ROLES = ("serial", "smoke", "stage_a", "stage_b", "stage_c", "stage_d")
STAGE_ROLES = ("stage_a", "stage_b", "stage_c", "stage_d")
DEFAULT_STAGE_DESIGNS = {
    "serial": "quixbugs_serial_smoke.json",
    "smoke": "quixbugs_smoke.json",
    "stage_a": "quixbugs_stage_a_primary_core.json",
    "stage_b": "quixbugs_stage_b_schema_control.json",
    "stage_c": "quixbugs_stage_c_self_risk.json",
    "stage_d": "quixbugs_stage_d_range_mechanics.json",
}
_EXPECTED_DESIGN_NAMES = {
    "serial": "quixbugs-v3-serial-coding-smoke",
    "smoke": "quixbugs-v3-smoke",
    "stage_a": "quixbugs-v3-stage-a-primary-core",
    "stage_b": "quixbugs-v3-stage-b-schema-control",
    "stage_c": "quixbugs-v3-stage-c-self-risk",
    "stage_d": "quixbugs-v3-stage-d-range-mechanics",
}
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GIT_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_TOKEN_FIELDS = ("total_tokens", "input_tokens", "output_tokens", "reasoning_tokens")
_OBSERVABLES = (
    *_TOKEN_FIELDS,
    "tool_count",
    "file_change_count",
    "command_execution_count",
    "elapsed_seconds",
    "grade_passed",
)
_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")
_FILE_URI_ABSOLUTE = re.compile(r"file:/+", re.IGNORECASE)
_EMBEDDED_POSIX_ABSOLUTE = re.compile(r"(?:^|[\s'\"=(])/(?:[^/\s]+(?:/|$))")
_EMBEDDED_WINDOWS_ABSOLUTE = re.compile(r"(?:^|[\s'\"=(])[A-Za-z]:[\\/]")
_PUBLIC_EXECUTION_FILES = (
    "manifest.json",
    "candidate-checkpoints.jsonl",
    "selection.json",
    "trial.json",
    "preflight.json",
)
_RETENTION_PLAN_FILE = "retention-plan.json"
_RETENTION_EVIDENCE_FILE = "retention.json"
_REQUIRED_CELL_INVENTORY = {
    "cell.json",
    "grade.json",
    "analysis.json",
    *_PUBLIC_EXECUTION_FILES,
    "patches",
    _RETENTION_PLAN_FILE,
    _RETENTION_EVIDENCE_FILE,
}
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
_EXECUTION_BINDING_FIELDS = (
    "scientific_plan_id",
    "formal_execution_run_id",
    "execution_policy_sha256",
    "credential_epoch_binding_sha256",
    "pipeline_identity_sha256",
)
_USAGE_COUNTER_FIELDS = frozenset(
    {
        "cachedInputTokens",
        "inputTokens",
        "outputTokens",
        "reasoningOutputTokens",
        "totalTokens",
    }
)
_TOKEN_USAGE_FIELDS = frozenset(
    {
        "total",
        "last",
        "selected_event_sequence",
        "settle_window_ms",
        "collection_policy",
        "events",
    }
)
_SAFE_TRAJECTORY_ITEM_TYPES = frozenset(
    {
        "agentMessage",
        "collabAgentToolCall",
        "collabToolCall",
        "commandExecution",
        "dynamicToolCall",
        "fileChange",
        "mcpToolCall",
        "reasoning",
        "webSearch",
    }
)
_SAFE_TRAJECTORY_TOOL_STATUSES = frozenset(
    {"cancelled", "completed", "declined", "failed", "inProgress", "interrupted"}
)
_SAFE_TRAJECTORY_RPC_METHODS = frozenset(
    {
        "initialize",
        "item/completed",
        "item/tool/call",
        "thread/start",
        "thread/tokenUsage/updated",
        "turn/completed",
        "turn/start",
        "unknown",
    }
)
_TRAJECTORY_FIELDS = frozenset(
    {
        "schema_version",
        "ok",
        "protocol",
        "maximum",
        "model",
        "effort",
        "collaboration_mode",
        "number",
        "task_sha256",
        "effective_prompt_sha256",
        "protocol_prompt_sha256",
        "output_schema_sha256",
        "instruction_sources",
        "thread_surface_verified",
        "thread_surface_policy_sha256",
        "thread_surface",
        "observable_stream_integrity",
        "item_type_sequence",
        "item_type_counts",
        "tool_status_counts",
        "transport_telemetry",
        "token_usage",
        "duration_ms",
        "wall_s",
        "turn_status",
        "error",
    }
)
_CANDIDATE_CHECKPOINT_FIELDS = frozenset(
    {
        "schema_version",
        "event",
        "candidate_id",
        "candidate_position",
        "trial_ordinal",
        "completion_ordinal",
        "ok",
        "status",
        "abort",
        "trajectory",
        "number",
        "token_usage",
        "item_type_counts",
        "wall_s",
        "artifact",
        "patch_file",
        "patch_sha256",
        "patch_bytes",
        "protocol_attestation",
        "protocol_suite_revision",
        "execution_policy_sha256",
        "scientific_plan_id",
        "formal_execution_run_id",
        "run_id",
        "credential_epoch_binding_sha256",
        "pipeline_identity_sha256",
    }
)
_FORBIDDEN_OUTPUT_KEYS = frozenset(
    {
        "access_token",
        "auth",
        "auth_json",
        "auth_path",
        "command",
        "commands",
        "codex_home",
        "final_summary",
        "http_proxy",
        "https_proxy",
        "oauth_profile",
        "path",
        "prompt",
        "raw_output",
        "reasoning",
        "refresh_token",
        "stderr",
        "stdout",
        "summary",
        "task_prompt",
        "tool_output",
        "workspace",
    }
)
_FORBIDDEN_INPUT_KEYS = frozenset(
    {
        *_FORBIDDEN_OUTPUT_KEYS,
        "api_key",
        "authorization",
        "bearer_token",
        "content",
        "credential",
        "credential_value",
        "id_token",
        "input",
        "message",
        "oauth_profile_path",
        "profile_root",
        "profile_uuid",
        "prompt_content",
        "prompt_text",
        "proxy_url",
        "proxy_value",
        "raw",
        "raw_content",
        "result",
        "output",
        "reasoning_content",
        "response_text",
        "thread_id",
        "tool_response",
        "tool_result",
        "turn_id",
        "workspace_path",
    }
)
_FORBIDDEN_INPUT_KEY_COMPACT = frozenset(key.replace("_", "") for key in _FORBIDDEN_INPUT_KEYS)
_SAFE_TOKEN_KEY_COMPACT = frozenset(
    {
        "cachedinputtokens",
        "candidatetokenusage",
        "cumulativetokenusage",
        "inputtokens",
        "outputtokens",
        "reasoningoutputtokens",
        "reasoningtokens",
        "tokentotal",
        "tokens",
        "tokenusage",
        "totaltokens",
        "totaltokensreported",
        "winnertokenusage",
    }
)
_SAFE_PROMPT_METADATA_COMPACT = frozenset({"effectivepromptcomposition"})
_SAFE_CREDENTIAL_KEY_COMPACT = frozenset(
    {
        "credentialcontentcopiedbyharness",
        "credentialcontentreadbyharness",
        "credentialepochbinding",
        "credentialepochbindingsha256",
        "credentialepochrecorded",
        "credentialstore",
    }
)
_STAGE_LOCAL_RUNTIME_FIELDS = frozenset({"physical_concurrency_cap", "turn_timeout_seconds"})
_CLI_ERROR = "v3-consolidate: rejected (input_or_output_error)"


class ConsolidationError(RuntimeError):
    """A finalized stage is missing, inconsistent, or not the frozen design."""


@dataclass(frozen=True, slots=True)
class LoadedCell:
    descriptor: dict[str, Any]
    analysis: dict[str, Any]
    grade: dict[str, Any]


@dataclass(frozen=True, slots=True)
class LoadedStage:
    role: str
    root: Path = field(repr=False)
    design_path: Path = field(repr=False)
    index: dict[str, Any] = field(repr=False)
    manifest: dict[str, Any] = field(repr=False)
    design: dict[str, Any] = field(repr=False)
    index_sha256: str
    manifest_sha256: str
    design_sha256: str
    cells: tuple[LoadedCell, ...] = field(repr=False)


_DIRECTORY_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
)
_REGULAR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


def _open_absolute_directory(path: Path, *, label: str) -> int:
    """Open every absolute directory component without following symlinks."""

    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ConsolidationError("secure descriptor-relative input is unavailable")
    absolute = Path(os.path.abspath(os.fspath(path)))
    descriptor = -1
    try:
        descriptor = os.open(os.path.sep, _DIRECTORY_OPEN_FLAGS)
        for component in absolute.parts[1:]:
            replacement = os.open(
                component,
                _DIRECTORY_OPEN_FLAGS,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = replacement
        if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
            raise OSError("not a directory")
        return descriptor
    except OSError as exc:
        if descriptor >= 0:
            os.close(descriptor)
        raise ConsolidationError(f"{label} must be an existing non-symlink directory") from exc


def _open_regular_path(path: Path, *, label: str) -> int:
    """Open a standalone file through a no-symlink parent chain."""

    absolute = Path(os.path.abspath(os.fspath(path)))
    parent_descriptor = _open_absolute_directory(absolute.parent, label=label)
    try:
        descriptor = os.open(
            absolute.name,
            _REGULAR_OPEN_FLAGS,
            dir_fd=parent_descriptor,
        )
    except OSError as exc:
        raise ConsolidationError(f"cannot read {label}") from exc
    finally:
        os.close(parent_descriptor)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ConsolidationError(f"{label} must be a regular non-symlink file")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


@dataclass(slots=True)
class _AnchoredDirectory:
    """A directory tree bound to the inode opened at its trust boundary."""

    path: Path
    descriptor: int = field(repr=False)
    device: int = field(repr=False)
    inode: int = field(repr=False)
    regular_file_seals: dict[tuple[str, ...], tuple[int, int, int, int, int]] = field(
        default_factory=dict,
        repr=False,
    )
    directory_seals: dict[tuple[str, ...], tuple[int, int]] = field(
        default_factory=dict,
        repr=False,
    )

    def close(self) -> None:
        if self.descriptor >= 0:
            os.close(self.descriptor)
            self.descriptor = -1

    def _parts(self, path: Path, *, label: str, allow_root: bool = False) -> tuple[str, ...]:
        candidate = Path(path)
        if candidate.is_absolute():
            try:
                candidate = candidate.relative_to(self.path)
            except ValueError as exc:
                raise ConsolidationError(f"{label} escapes its anchored root") from exc
        parts = candidate.parts
        if any(part in {"", ".", ".."} or os.path.sep in part for part in parts):
            raise ConsolidationError(f"{label} has an unsafe relative path")
        if not parts and not allow_root:
            raise ConsolidationError(f"{label} has an empty relative path")
        return parts

    def _duplicate_root(self, *, label: str) -> int:
        if self.descriptor < 0:
            raise ConsolidationError(f"{label} anchored root is closed")
        try:
            descriptor = os.dup(self.descriptor)
            observed = os.fstat(descriptor)
        except OSError as exc:
            raise ConsolidationError(f"cannot access {label}") from exc
        if (observed.st_dev, observed.st_ino) != (self.device, self.inode):
            os.close(descriptor)
            raise ConsolidationError(f"{label} anchored root identity changed")
        return descriptor

    def _open_directory(self, path: Path, *, label: str) -> int:
        parts = self._parts(path, label=label, allow_root=True)
        descriptor = self._duplicate_root(label=label)
        try:
            for index, component in enumerate(parts, start=1):
                replacement = os.open(
                    component,
                    _DIRECTORY_OPEN_FLAGS,
                    dir_fd=descriptor,
                )
                os.close(descriptor)
                descriptor = replacement
                observed = os.fstat(descriptor)
                seal = (observed.st_dev, observed.st_ino)
                prefix = parts[:index]
                previous = self.directory_seals.setdefault(prefix, seal)
                if previous != seal:
                    raise ConsolidationError(f"{label} named directory identity changed")
            if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError("not a directory")
            return descriptor
        except ConsolidationError:
            os.close(descriptor)
            raise
        except OSError as exc:
            os.close(descriptor)
            raise ConsolidationError(f"{label} must be an existing non-symlink directory") from exc

    def open_regular(self, path: Path, *, label: str) -> int:
        parts = self._parts(path, label=label)
        parent = self._open_directory(Path(*parts[:-1]), label=label)
        try:
            descriptor = os.open(
                parts[-1],
                _REGULAR_OPEN_FLAGS,
                dir_fd=parent,
            )
        except OSError as exc:
            raise ConsolidationError(f"cannot read {label}") from exc
        finally:
            os.close(parent)
        try:
            observed = os.fstat(descriptor)
            if not stat.S_ISREG(observed.st_mode):
                raise ConsolidationError(f"{label} must be a regular non-symlink file")
            seal = (
                observed.st_dev,
                observed.st_ino,
                observed.st_size,
                observed.st_mtime_ns,
                observed.st_ctime_ns,
            )
            previous = self.regular_file_seals.setdefault(parts, seal)
            if previous != seal:
                raise ConsolidationError(f"{label} named file identity changed")
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def names(self, path: Path, *, label: str) -> set[str]:
        descriptor = self._open_directory(path, label=label)
        try:
            return set(os.listdir(descriptor))
        except OSError as exc:
            raise ConsolidationError(f"cannot list {label}") from exc
        finally:
            os.close(descriptor)

    def verify_named_bindings(self, *, label: str) -> None:
        """Re-open every named boundary and reject replacement after a snapshot."""

        reopened = _open_absolute_directory(self.path, label=label)
        try:
            observed_root = os.fstat(reopened)
            if (observed_root.st_dev, observed_root.st_ino) != (self.device, self.inode):
                raise ConsolidationError(f"{label} named root identity changed")
        finally:
            os.close(reopened)

        for parts, expected in self.directory_seals.items():
            descriptor = self._duplicate_root(label=label)
            try:
                for component in parts:
                    replacement = os.open(
                        component,
                        _DIRECTORY_OPEN_FLAGS,
                        dir_fd=descriptor,
                    )
                    os.close(descriptor)
                    descriptor = replacement
                observed = os.fstat(descriptor)
                if (
                    not stat.S_ISDIR(observed.st_mode)
                    or (
                        observed.st_dev,
                        observed.st_ino,
                    )
                    != expected
                ):
                    raise ConsolidationError(f"{label} named directory identity changed")
            except OSError as exc:
                raise ConsolidationError(f"{label} named directory identity changed") from exc
            finally:
                os.close(descriptor)

        for parts, expected in self.regular_file_seals.items():
            parent = self._open_directory(Path(*parts[:-1]), label=label)
            try:
                descriptor = os.open(parts[-1], _REGULAR_OPEN_FLAGS, dir_fd=parent)
            except OSError as exc:
                raise ConsolidationError(f"{label} named file identity changed") from exc
            finally:
                os.close(parent)
            try:
                observed = os.fstat(descriptor)
                actual = (
                    observed.st_dev,
                    observed.st_ino,
                    observed.st_size,
                    observed.st_mtime_ns,
                    observed.st_ctime_ns,
                )
                if not stat.S_ISREG(observed.st_mode) or actual != expected:
                    raise ConsolidationError(f"{label} named file identity changed")
            finally:
                os.close(descriptor)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _sha256_file(
    path: Path,
    *,
    label: str,
    anchor: _AnchoredDirectory | None = None,
) -> tuple[str, int]:
    digest = hashlib.sha256()
    byte_count = 0
    try:
        descriptor = (
            anchor.open_regular(path, label=label)
            if anchor is not None
            else _open_regular_path(path, label=label)
        )
        with os.fdopen(descriptor, "rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
                byte_count += len(chunk)
    except ConsolidationError:
        raise
    except (OSError, ValueError) as exc:
        raise ConsolidationError(f"cannot read {label}") from exc
    return digest.hexdigest(), byte_count


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ConsolidationError(f"duplicate JSON key {key!r} is forbidden")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise ConsolidationError(f"non-finite JSON constant {value!r} is forbidden")


def _read_regular_bytes(
    path: Path,
    *,
    label: str,
    anchor: _AnchoredDirectory | None = None,
) -> bytes:
    try:
        descriptor = (
            anchor.open_regular(path, label=label)
            if anchor is not None
            else _open_regular_path(path, label=label)
        )
        with os.fdopen(descriptor, "rb") as handle:
            return handle.read()
    except ConsolidationError:
        raise
    except (OSError, ValueError) as exc:
        raise ConsolidationError(f"cannot read {label}") from exc


def _json_document_snapshot(
    path: Path,
    *,
    label: str,
    expected_sha256: object | None = None,
    anchor: _AnchoredDirectory | None = None,
) -> tuple[dict[str, Any], str]:
    payload = _read_regular_bytes(path, label=label, anchor=anchor)
    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 is not None:
        expected = _sha256(expected_sha256, field_name=f"{label} hash")
        if digest != expected:
            raise ConsolidationError(f"{label} hash does not verify")
    try:
        text = payload.decode("utf-8")
        value = json.loads(
            text,
            object_pairs_hook=_strict_object,
            parse_constant=_reject_json_constant,
        )
    except ConsolidationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConsolidationError(f"cannot read {label} JSON") from exc
    if not isinstance(value, dict):
        raise ConsolidationError(f"{label} JSON must be an object")
    _assert_input_content_free(value)
    return value, digest


def _json_document(
    path: Path,
    *,
    label: str,
    anchor: _AnchoredDirectory | None = None,
) -> dict[str, Any]:
    value, _ = _json_document_snapshot(path, label=label, anchor=anchor)
    return value


def _safe_root(path: str | Path, *, label: str) -> _AnchoredDirectory:
    absolute = Path(os.path.abspath(os.fspath(path)))
    descriptor = _open_absolute_directory(absolute, label=label)
    identity = os.fstat(descriptor)
    return _AnchoredDirectory(
        path=absolute,
        descriptor=descriptor,
        device=identity.st_dev,
        inode=identity.st_ino,
    )


def _safe_id(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
        raise ConsolidationError(f"{field_name} must be a safe identifier")
    return value


def _sha256(value: object, *, field_name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ConsolidationError(f"{field_name} must be a lowercase SHA-256 digest")
    return value


def _integer(value: object, *, field_name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ConsolidationError(f"{field_name} must be an integer >= {minimum}")
    return value


def _finite(value: object, *, field_name: str, allow_none: bool = False) -> float | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConsolidationError(f"{field_name} must be a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ConsolidationError(f"{field_name} must be a finite number")
    return result


def _count_only_tree(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return value >= 0
    if isinstance(value, float):
        return math.isfinite(value) and value >= 0
    if isinstance(value, Mapping):
        return all(isinstance(key, str) and _count_only_tree(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return all(_count_only_tree(item) for item in value)
    return False


def _token_metadata_tree(value: object) -> bool:
    if value == "required-event-plus-bounded-grace-max-total":
        return True
    if isinstance(value, Mapping):
        return all(
            isinstance(key, str) and _token_metadata_tree(item) for key, item in value.items()
        )
    if isinstance(value, (list, tuple)):
        return all(_token_metadata_tree(item) for item in value)
    return _count_only_tree(value)


def _assert_input_content_free(value: object) -> None:
    """Reject private payloads recursively at every parsed JSON/JSONL boundary."""

    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ConsolidationError("public input keys must be strings")
            normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
            compact = normalized.replace("_", "")
            safe_scope_counter = normalized == "workspace" and _count_only_tree(item)
            safe_reasoning_counter = normalized == "reasoning" and (
                not isinstance(item, bool)
                and isinstance(item, (int, float))
                and math.isfinite(float(item))
                and item >= 0
            )
            if not (safe_scope_counter or safe_reasoning_counter) and (
                normalized in _FORBIDDEN_INPUT_KEYS or compact in _FORBIDDEN_INPUT_KEY_COMPACT
            ):
                raise ConsolidationError("private content field reached a public input")

            if compact != "oauth" and (
                compact.startswith("auth") or compact.endswith("auth") or "authorization" in compact
            ):
                raise ConsolidationError("raw authentication field reached a public input")

            sensitive_recording_declaration = compact.endswith("recorded") and any(
                marker in compact for marker in ("path", "prompt", "reasoning", "summary", "output")
            )
            if sensitive_recording_declaration:
                if item is not False:
                    raise ConsolidationError("private content recording declaration is unsafe")
                continue

            if "prompt" in compact:
                if compact.endswith("sha256"):
                    if item is not None and (
                        not isinstance(item, str) or not _SHA256.fullmatch(item)
                    ):
                        raise ConsolidationError("prompt hash metadata is invalid")
                elif compact.endswith("bytes"):
                    if isinstance(item, bool) or not isinstance(item, int) or item < 0:
                        raise ConsolidationError("prompt size metadata is invalid")
                elif compact in _SAFE_PROMPT_METADATA_COMPACT:
                    _safe_id(item, field_name="prompt composition metadata")
                else:
                    raise ConsolidationError("raw prompt field reached a public input")

            if "summary" in compact:
                if not compact.endswith("sha256"):
                    raise ConsolidationError("raw summary field reached a public input")
                if item is not None and (not isinstance(item, str) or not _SHA256.fullmatch(item)):
                    raise ConsolidationError("summary hash metadata is invalid")

            if "reasoning" in compact:
                if safe_reasoning_counter:
                    pass
                elif compact in _SAFE_TOKEN_KEY_COMPACT:
                    if not _count_only_tree(item):
                        raise ConsolidationError("reasoning token metadata is invalid")
                elif compact.endswith("sha256"):
                    if item is not None and (
                        not isinstance(item, str) or not _SHA256.fullmatch(item)
                    ):
                        raise ConsolidationError("reasoning hash metadata is invalid")
                else:
                    raise ConsolidationError("raw reasoning field reached a public input")

            if "token" in compact:
                if compact not in _SAFE_TOKEN_KEY_COMPACT or not _token_metadata_tree(item):
                    raise ConsolidationError("raw token field reached a public input")

            if "credential" in compact:
                if compact not in _SAFE_CREDENTIAL_KEY_COMPACT:
                    raise ConsolidationError("raw credential field reached a public input")
                if compact == "credentialepochbinding":
                    try:
                        if not isinstance(item, Mapping):
                            raise CredentialIdentityError("credential binding is malformed")
                        verify_credential_epoch_binding(item, expected=item)
                    except CredentialIdentityError as exc:
                        raise ConsolidationError(
                            "credential epoch binding is not hash-only"
                        ) from exc
                elif compact == "credentialepochbindingsha256":
                    if not isinstance(item, str) or not _SHA256.fullmatch(item):
                        raise ConsolidationError("credential binding hash is invalid")
                elif compact in {
                    "credentialcontentcopiedbyharness",
                    "credentialcontentreadbyharness",
                    "credentialepochrecorded",
                }:
                    if item is not False:
                        raise ConsolidationError("credential content declaration is unsafe")
                elif compact == "credentialstore" and item not in {"file", None}:
                    raise ConsolidationError("credential store metadata is invalid")

            if "tooloutput" in compact or "toolresponse" in compact:
                if not compact.endswith("sha256"):
                    raise ConsolidationError("raw tool output field reached a public input")
                if item is not None and (not isinstance(item, str) or not _SHA256.fullmatch(item)):
                    raise ConsolidationError("tool output hash metadata is invalid")
            _assert_input_content_free(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_input_content_free(item)
        return
    if isinstance(value, str):
        if (
            value.startswith(("/", "\\"))
            or _WINDOWS_ABSOLUTE.match(value)
            or _FILE_URI_ABSOLUTE.match(value)
            or _EMBEDDED_POSIX_ABSOLUTE.search(value)
            or _EMBEDDED_WINDOWS_ABSOLUTE.search(value)
            or "\x00" in value
        ):
            raise ConsolidationError("absolute or unsafe path reached a public input")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ConsolidationError("non-finite value reached a public input")


def _allowed_mapping(
    value: object,
    allowed: frozenset[str],
    *,
    label: str,
    required: frozenset[str] = frozenset(),
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConsolidationError(f"{label} must be an object")
    fields = set(value)
    if fields - allowed or required - fields:
        raise ConsolidationError(f"{label} contains fields outside its persisted schema")
    return value


def _validate_nonnegative_count(value: object, *, label: str) -> int:
    return _integer(value, field_name=label)


def _validate_usage_counter(value: object, *, label: str) -> Mapping[str, Any]:
    counter = _allowed_mapping(
        value,
        _USAGE_COUNTER_FIELDS,
        label=label,
        required=_USAGE_COUNTER_FIELDS,
    )
    for name in _USAGE_COUNTER_FIELDS:
        _validate_nonnegative_count(counter[name], label=f"{label} {name}")
    return counter


def _validate_token_usage_schema(value: object, *, label: str) -> Mapping[str, Any]:
    usage = _allowed_mapping(
        value,
        _TOKEN_USAGE_FIELDS,
        label=label,
        required=_TOKEN_USAGE_FIELDS,
    )
    for counter_name in ("total", "last"):
        _validate_usage_counter(
            usage.get(counter_name),
            label=f"{label} {counter_name}",
        )
    selected_sequence = _validate_nonnegative_count(
        usage.get("selected_event_sequence"),
        label=f"{label} selected_event_sequence",
    )
    if "settle_window_ms" in usage:
        settle_window = _finite(
            usage["settle_window_ms"],
            field_name=f"{label} settle_window_ms",
        )
        if settle_window is None or settle_window < 0:
            raise ConsolidationError(f"{label} settle_window_ms must be non-negative")
    if "collection_policy" in usage and usage["collection_policy"] != (
        "required-event-plus-bounded-grace-max-total"
    ):
        raise ConsolidationError(f"{label} collection policy is invalid")
    if "events" in usage:
        events = usage["events"]
        if not isinstance(events, list) or not events:
            raise ConsolidationError(f"{label} events must be a non-empty list")
        for ordinal, event in enumerate(events):
            event_mapping = _allowed_mapping(
                event,
                frozenset({"sequence", "total", "last"}),
                label=f"{label} event",
                required=frozenset({"sequence", "total", "last"}),
            )
            event_sequence = _validate_nonnegative_count(
                event_mapping.get("sequence"),
                label=f"{label} event sequence",
            )
            if event_sequence != ordinal:
                raise ConsolidationError(f"{label} event sequence is not contiguous")
            for counter_name in ("total", "last"):
                _validate_usage_counter(
                    event_mapping.get(counter_name),
                    label=f"{label} event {counter_name}",
                )
        if selected_sequence >= len(events):
            raise ConsolidationError(f"{label} selected event is out of range")
        selected = events[selected_sequence]
        if selected.get("total") != usage["total"] or selected.get("last") != usage["last"]:
            raise ConsolidationError(f"{label} selected event does not match total/last")
    return usage


def _validate_count_mapping(
    value: object,
    *,
    allowed: frozenset[str],
    label: str,
) -> Mapping[str, Any]:
    counts = _allowed_mapping(value, allowed, label=label)
    for name, count in counts.items():
        _validate_nonnegative_count(count, label=f"{label} {name}")
    return counts


def _validate_persisted_trajectory_schema(
    value: object,
    *,
    protocol: str,
    maximum: int,
    model: str,
    effort: str,
) -> Mapping[str, Any]:
    trajectory = _allowed_mapping(
        value,
        _TRAJECTORY_FIELDS,
        label="candidate trajectory schema",
        required=frozenset(
            {
                "ok",
                "protocol",
                "maximum",
                "model",
                "effort",
                "collaboration_mode",
                "task_sha256",
                "effective_prompt_sha256",
                "protocol_prompt_sha256",
                "output_schema_sha256",
                "instruction_sources",
                "thread_surface_verified",
                "thread_surface_policy_sha256",
                "thread_surface",
                "observable_stream_integrity",
                "item_type_sequence",
                "item_type_counts",
                "tool_status_counts",
                "token_usage",
                "wall_s",
                "turn_status",
            }
        ),
    )
    if (
        "schema_version" in trajectory
        and _integer(
            trajectory["schema_version"],
            field_name="candidate trajectory schema_version",
            minimum=1,
        )
        != SCHEMA_VERSION
    ):
        raise ConsolidationError("candidate trajectory schema version is invalid")
    expected_maximum = None if protocol == "vanilla" else maximum
    if (
        trajectory.get("ok") is not True
        or trajectory.get("protocol") != protocol
        or trajectory.get("maximum") != expected_maximum
        or trajectory.get("model") != model
        or trajectory.get("effort") != effort
        or trajectory.get("collaboration_mode") != "default"
        or trajectory.get("thread_surface_verified") is not True
        or not isinstance(trajectory.get("instruction_sources"), list)
        or not isinstance(trajectory.get("thread_surface"), Mapping)
        or "error" in trajectory
    ):
        raise ConsolidationError("completed candidate trajectory semantics are invalid")
    _sha256(
        trajectory.get("thread_surface_policy_sha256"),
        field_name="candidate thread surface policy SHA-256",
    )
    for field_name in (
        "task_sha256",
        "effective_prompt_sha256",
        "protocol_prompt_sha256",
        "output_schema_sha256",
    ):
        value_or_none = trajectory.get(field_name)
        if value_or_none is not None:
            _sha256(value_or_none, field_name=f"candidate trajectory {field_name}")
    if protocol == "vanilla":
        if "number" in trajectory:
            raise ConsolidationError("vanilla trajectory must not persist a number")
    else:
        number = _integer(
            trajectory.get("number"),
            field_name="candidate trajectory number",
        )
        if number > maximum:
            raise ConsolidationError("candidate trajectory number exceeds its maximum")

    stream = _allowed_mapping(
        trajectory["observable_stream_integrity"],
        frozenset(
            {
                "ok",
                "invalid_json_lines",
                "invalid_rpc_messages",
                "notification_dropped_count",
                "notification_buffer_truncated",
            }
        ),
        label="candidate observable stream integrity schema",
        required=frozenset(
            {
                "ok",
                "invalid_json_lines",
                "invalid_rpc_messages",
                "notification_dropped_count",
                "notification_buffer_truncated",
            }
        ),
    )
    for name in ("invalid_json_lines", "invalid_rpc_messages", "notification_dropped_count"):
        _validate_nonnegative_count(
            stream[name],
            label=f"candidate observable stream {name}",
        )
    if stream.get("notification_buffer_truncated") is not False or stream.get("ok") is not True:
        raise ConsolidationError("completed candidate observable stream is not intact")
    if any(
        stream[name] != 0
        for name in ("invalid_json_lines", "invalid_rpc_messages", "notification_dropped_count")
    ):
        raise ConsolidationError("completed candidate observable stream counters are nonzero")

    sequence = trajectory["item_type_sequence"]
    if (
        not isinstance(sequence, list)
        or not sequence
        or any(item not in _SAFE_TRAJECTORY_ITEM_TYPES for item in sequence)
    ):
        raise ConsolidationError("candidate item telemetry schema is invalid")
    counts = _validate_count_mapping(
        trajectory["item_type_counts"],
        allowed=_SAFE_TRAJECTORY_ITEM_TYPES,
        label="candidate item count schema",
    )
    observed_counts = {name: sequence.count(name) for name in set(sequence)}
    if dict(counts) != dict(sorted(observed_counts.items())):
        raise ConsolidationError("candidate item counts do not match its item sequence")
    status_mapping = _allowed_mapping(
        trajectory["tool_status_counts"],
        _SAFE_TRAJECTORY_ITEM_TYPES,
        label="candidate tool status schema",
    )
    for status_counts in status_mapping.values():
        _validate_count_mapping(
            status_counts,
            allowed=_SAFE_TRAJECTORY_TOOL_STATUSES,
            label="candidate tool status count schema",
        )
    transport = trajectory.get("transport_telemetry")
    if transport is not None:
        transport_mapping = _allowed_mapping(
            transport,
            frozenset({"client_requests", "notifications"}),
            label="candidate transport telemetry schema",
        )
        for method_counts in transport_mapping.values():
            _validate_count_mapping(
                method_counts,
                allowed=_SAFE_TRAJECTORY_RPC_METHODS,
                label="candidate transport method schema",
            )
    _validate_token_usage_schema(
        trajectory["token_usage"],
        label="candidate trajectory token usage schema",
    )
    for name in ("duration_ms", "wall_s"):
        if name in trajectory:
            duration = _finite(trajectory[name], field_name=f"candidate trajectory {name}")
            if duration is None or duration < 0:
                raise ConsolidationError(f"candidate trajectory {name} must be non-negative")
    if trajectory["turn_status"] != "completed":
        raise ConsolidationError("completed candidate turn status is invalid")
    return trajectory


def _validate_persisted_candidate_schema(
    value: object,
    *,
    candidate_id: str,
    position: int,
    descriptor: Mapping[str, Any],
    runtime: Mapping[str, Any],
    execution_bindings: Mapping[str, str],
    base_commit: str,
) -> None:
    candidate = _allowed_mapping(
        value,
        _CANDIDATE_CHECKPOINT_FIELDS,
        label="candidate checkpoint schema",
        required=frozenset(
            {
                "schema_version",
                "event",
                "candidate_id",
                "candidate_position",
                "trial_ordinal",
                "completion_ordinal",
                "ok",
                "trajectory",
                "token_usage",
                "item_type_counts",
                "wall_s",
                "artifact",
                "patch_file",
                "patch_sha256",
                "patch_bytes",
                "protocol_attestation",
                "protocol_suite_revision",
                "run_id",
                *_EXECUTION_BINDING_FIELDS,
            }
        ),
    )
    schema_version = _integer(
        candidate.get("schema_version"),
        field_name="candidate checkpoint schema_version",
        minimum=1,
    )
    candidate_position = _integer(
        candidate.get("candidate_position"),
        field_name="candidate checkpoint candidate_position",
    )
    trial_ordinal = _integer(
        candidate.get("trial_ordinal"),
        field_name="candidate checkpoint trial_ordinal",
    )
    if (
        schema_version != SCHEMA_VERSION
        or candidate.get("event") != "candidate_completed"
        or candidate.get("candidate_id") != candidate_id
        or candidate_position != position
        or trial_ordinal != position
        or candidate.get("ok") is not True
        or "status" in candidate
        or "abort" in candidate
        or candidate.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION
        or candidate.get("run_id") != descriptor["formal_execution_run_id"]
    ):
        raise ConsolidationError("completed candidate checkpoint semantics are invalid")
    _integer(
        candidate.get("completion_ordinal"),
        field_name="candidate completion_ordinal",
    )
    _validate_execution_bindings(
        candidate,
        expected=execution_bindings,
        label=f"candidate checkpoint {candidate_id}",
    )
    trajectory = _validate_persisted_trajectory_schema(
        candidate["trajectory"],
        protocol=descriptor["protocol"],
        maximum=descriptor["M"],
        model=runtime["model"],
        effort=runtime["effort"],
    )
    artifact = _allowed_mapping(
        candidate["artifact"],
        frozenset(
            {
                "ok",
                "patch_file",
                "metadata_file",
                "patch_sha256",
                "patch_bytes",
                "base_commit",
                "head_commit",
            }
        ),
        label="candidate artifact schema",
        required=frozenset(
            {
                "ok",
                "patch_file",
                "metadata_file",
                "patch_sha256",
                "patch_bytes",
                "base_commit",
                "head_commit",
            }
        ),
    )
    if artifact.get("ok") is not True:
        raise ConsolidationError("candidate artifact is not finalized")
    expected_patch_file = f"patches/{candidate_id}.patch"
    expected_metadata_file = f"patches/{candidate_id}.json"
    patch_sha256 = _sha256(
        artifact.get("patch_sha256"),
        field_name="candidate artifact patch_sha256",
    )
    patch_bytes = _integer(
        artifact.get("patch_bytes"),
        field_name="candidate artifact patch_bytes",
    )
    outer_patch_bytes = _integer(
        candidate.get("patch_bytes"),
        field_name="candidate checkpoint patch_bytes",
    )
    if (
        artifact.get("patch_file") != expected_patch_file
        or artifact.get("metadata_file") != expected_metadata_file
        or artifact.get("base_commit") != base_commit
        or artifact.get("head_commit") != base_commit
        or candidate.get("patch_file") != expected_patch_file
        or candidate.get("patch_sha256") != patch_sha256
        or outer_patch_bytes != patch_bytes
    ):
        raise ConsolidationError("candidate artifact projection is inconsistent")

    if descriptor["protocol"] == "vanilla":
        if "number" in candidate:
            raise ConsolidationError("vanilla candidate must not persist a number")
    else:
        outer_number = _integer(
            candidate.get("number"),
            field_name="candidate checkpoint number",
        )
        if outer_number > descriptor["M"] or outer_number != trajectory.get("number"):
            raise ConsolidationError("candidate number differs from its trajectory")

    if candidate.get("token_usage") != trajectory.get("token_usage"):
        raise ConsolidationError("candidate token usage differs from its trajectory")
    _validate_token_usage_schema(
        candidate.get("token_usage"),
        label="candidate checkpoint token usage schema",
    )
    for field_name in ("item_type_counts", "wall_s"):
        if candidate.get(field_name) != trajectory.get(field_name):
            raise ConsolidationError(
                f"candidate checkpoint {field_name} differs from its trajectory"
            )
    if "item_type_counts" in candidate:
        _validate_count_mapping(
            candidate["item_type_counts"],
            allowed=_SAFE_TRAJECTORY_ITEM_TYPES,
            label="candidate checkpoint item count schema",
        )
    if "wall_s" in candidate:
        wall_s = _finite(candidate["wall_s"], field_name="candidate checkpoint wall_s")
        if wall_s is None or wall_s < 0:
            raise ConsolidationError("candidate checkpoint wall_s must be non-negative")


def _verify_hash(
    path: Path,
    expected: object,
    *,
    label: str,
    anchor: _AnchoredDirectory | None = None,
) -> str:
    digest = _sha256(expected, field_name=f"{label} hash")
    observed, _ = _sha256_file(path, label=label, anchor=anchor)
    if observed != digest:
        raise ConsolidationError(f"{label} hash does not verify")
    return digest


def _validate_root_identity(
    manifest: Mapping[str, Any],
    index: Mapping[str, Any],
    *,
    role: str,
) -> dict[str, Any]:
    """Validate the public hash-only identity shared by a stage root pair."""

    if any(manifest.get(field) != index.get(field) for field in _ROOT_IDENTITY_FIELDS):
        raise ConsolidationError(f"{role} root execution identity is inconsistent")
    scientific_plan_id = _safe_id(
        manifest.get("scientific_plan_id"), field_name=f"{role} scientific_plan_id"
    )
    formal_execution_run_id = _safe_id(
        manifest.get("formal_execution_run_id"),
        field_name=f"{role} formal_execution_run_id",
    )
    run_id = _safe_id(manifest.get("run_id"), field_name=f"{role} run_id")
    if (
        not scientific_plan_id.startswith("science-")
        or not formal_execution_run_id.startswith("formal-")
        or run_id != formal_execution_run_id
    ):
        raise ConsolidationError(f"{role} formal run identity is invalid")

    credential = manifest.get("credential_epoch_binding")
    execution_policy = manifest.get("execution_policy")
    try:
        if not isinstance(credential, Mapping):
            raise CredentialIdentityError("credential binding is malformed")
        verify_credential_epoch_binding(credential, expected=credential)
    except CredentialIdentityError as exc:
        raise ConsolidationError(f"{role} credential epoch identity is invalid") from exc
    try:
        verify_execution_policy_identity(execution_policy)
    except ExecutionPolicyError as exc:
        raise ConsolidationError(f"{role} execution-policy identity is invalid") from exc
    if manifest.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION:
        raise ConsolidationError(f"{role} protocol suite revision is not frozen")
    pipeline_sha256 = _sha256(
        manifest.get("pipeline_identity_sha256"),
        field_name=f"{role} pipeline_identity_sha256",
    )
    scientific_identity = manifest.get("scientific_identity")
    formal_identity = manifest.get("formal_execution_identity")
    try:
        if not isinstance(scientific_identity, Mapping):
            raise RunIdentityError("scientific plan identity is missing")
        verify_scientific_plan_identity(scientific_identity)
        if not isinstance(formal_identity, Mapping):
            raise RunIdentityError("formal execution identity is missing")
        verify_formal_execution_identity(
            formal_identity,
            scientific_identity=scientific_identity,
        )
    except RunIdentityError as exc:
        raise ConsolidationError(f"{role} public run identity does not verify") from exc
    if (
        scientific_identity.get("scientific_plan_id") != scientific_plan_id
        or formal_identity.get("scientific_plan_id") != scientific_plan_id
        or formal_identity.get("formal_execution_run_id") != formal_execution_run_id
        or formal_identity.get("run_id") != run_id
        or formal_identity.get("credential_epoch_binding") != credential
        or formal_identity.get("prerequisite_receipt") != manifest.get("prerequisite_receipt")
        or formal_identity.get("execution_policy") != execution_policy
        or formal_identity.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION
        or formal_identity.get("pipeline_identity_sha256") != pipeline_sha256
    ):
        raise ConsolidationError(f"{role} public run identity projection is inconsistent")
    return {
        "scientific_identity": dict(scientific_identity),
        "formal_execution_identity": dict(formal_identity),
        "scientific_plan_id": scientific_plan_id,
        "formal_execution_run_id": formal_execution_run_id,
        "run_id": run_id,
        "credential_epoch_binding": dict(credential),
        "execution_policy": dict(execution_policy),
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "pipeline_identity_sha256": pipeline_sha256,
        "prerequisite_policy_identity": dict(manifest["prerequisite_policy_identity"]),
        "prerequisite_receipt": dict(manifest["prerequisite_receipt"]),
    }


def _execution_bindings(root_identity: Mapping[str, Any]) -> dict[str, str]:
    credential = root_identity["credential_epoch_binding"]
    execution_policy = root_identity["execution_policy"]
    assert isinstance(credential, Mapping)
    assert isinstance(execution_policy, Mapping)
    return {
        "scientific_plan_id": str(root_identity["scientific_plan_id"]),
        "formal_execution_run_id": str(root_identity["formal_execution_run_id"]),
        "execution_policy_sha256": str(execution_policy["execution_policy_sha256"]),
        "credential_epoch_binding_sha256": str(credential["credential_epoch_binding_sha256"]),
        "pipeline_identity_sha256": str(root_identity["pipeline_identity_sha256"]),
    }


def _validate_execution_bindings(
    value: object,
    *,
    expected: Mapping[str, str],
    label: str,
) -> None:
    if not isinstance(value, Mapping) or any(
        value.get(field) != expected[field] for field in _EXECUTION_BINDING_FIELDS
    ):
        raise ConsolidationError(f"{label} execution identity does not match its stage")


def _validate_cell_protocol_attestation(
    actual: object,
    *,
    protocol: str,
    maximum: int,
    task_prompt_sha256: str,
    label: str,
    expected: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(actual, Mapping):
        raise ConsolidationError(f"{label} protocol attestation is missing")
    try:
        validate_protocol_attestation(actual)
        if expected is not None:
            verify_persisted_protocol_attestation(actual, expected=expected)
    except ProtocolAttestationError as exc:
        raise ConsolidationError(f"{label} protocol attestation is invalid") from exc
    if (
        actual.get("protocol") != protocol
        or actual.get("maximum") != maximum
        or actual.get("task_sha256") != task_prompt_sha256
    ):
        raise ConsolidationError(f"{label} protocol attestation does not match its cell")
    return dict(actual)


def _verify_run_identity_derivation(
    manifest: Mapping[str, Any],
    index: Mapping[str, Any],
    *,
    design_sha256: str,
    design: Mapping[str, Any],
    tasks_sha256: str,
    base_commit: str,
    manifest_cells: Sequence[Mapping[str, Any]],
    runtime: Mapping[str, Any],
    role: str,
) -> None:
    """Rebuild both public IDs from the exact frozen scientific inputs."""

    task_arm_attestations = [
        {
            "ordinal": ordinal,
            "task_id": cell.get("task_id"),
            "protocol": cell.get("protocol"),
            "maximum": cell.get("M"),
            "pool_size": cell.get("pool_size"),
            "seed": cell.get("seed"),
            "replicate": cell.get("replicate"),
            "attestation": cell.get("protocol_attestation"),
        }
        for ordinal, cell in enumerate(manifest_cells)
    ]
    try:
        prerequisite_policy_identity = build_gate_policy_identity(role, design)
        if (
            manifest.get("prerequisite_policy_identity") != prerequisite_policy_identity
            or index.get("prerequisite_policy_identity") != prerequisite_policy_identity
        ):
            raise RunIdentityError("prerequisite policy identity does not match the design")
        scientific_identity = build_scientific_plan_identity(
            {
                "design_sha256": design_sha256,
                "tasks_sha256": tasks_sha256,
                "base_commit": base_commit,
                "task_arm_attestations": task_arm_attestations,
                "model": runtime.get("model"),
                "effort": runtime.get("effort"),
                "codex": {
                    "sha256": runtime.get("expected_codex_sha256"),
                    "version": runtime.get("expected_codex_version"),
                },
                "grader": runtime.get("grader_runtime"),
                "execution_policy": manifest.get("execution_policy"),
                "protocol_suite_revision": manifest.get("protocol_suite_revision"),
                "pipeline_identity_sha256": manifest.get("pipeline_identity_sha256"),
                "prerequisite_policy_identity": prerequisite_policy_identity,
            }
        )
        formal_identity = build_formal_execution_identity(
            scientific_identity=scientific_identity,
            credential_epoch_binding=manifest.get("credential_epoch_binding"),
            prerequisite_receipt=manifest.get("prerequisite_receipt"),
            execution_policy=manifest.get("execution_policy"),
            protocol_suite_revision=manifest.get("protocol_suite_revision"),
            pipeline_identity_sha256=manifest.get("pipeline_identity_sha256"),
        )
        verify_scientific_plan_identity(
            manifest.get("scientific_identity"),
            expected=scientific_identity,
        )
        verify_formal_execution_identity(
            manifest.get("formal_execution_identity"),
            scientific_identity=scientific_identity,
            expected=formal_identity,
        )
    except (PrerequisiteGateError, RunIdentityError, TypeError) as exc:
        raise ConsolidationError(f"{role} run identity derivation is invalid") from exc
    for document in (manifest, index):
        if (
            document.get("scientific_identity") != scientific_identity
            or document.get("formal_execution_identity") != formal_identity
            or document.get("scientific_plan_id") != scientific_identity["scientific_plan_id"]
            or document.get("formal_execution_run_id") != formal_identity["formal_execution_run_id"]
            or document.get("run_id") != formal_identity["run_id"]
        ):
            raise ConsolidationError(f"{role} run identity derivation does not match its root")


def _expected_design_paths() -> dict[str, Path]:
    root = Path(__file__).resolve().parents[1] / "experiments"
    return {role: root / name for role, name in DEFAULT_STAGE_DESIGNS.items()}


def _validate_design(role: str, design: Mapping[str, Any]) -> None:
    if (
        design.get("schema_version") != 1
        or design.get("benchmark") != "QuixBugs"
        or design.get("design_kind") != "screening"
        or design.get("design_name") != _EXPECTED_DESIGN_NAMES[role]
    ):
        raise ConsolidationError(f"{role} is not the expected frozen screening design")
    cells = design.get("cells")
    if not isinstance(cells, list) or not cells:
        raise ConsolidationError(f"{role} design must contain cells")

    observed_arms = [
        (cell.get("protocol"), cell.get("M"), cell.get("pool_size"))
        for cell in cells
        if isinstance(cell, Mapping)
    ]
    if role == "serial" and observed_arms != [("primary", 1000, 1)]:
        raise ConsolidationError("serial must contain the frozen primary/M=1000/pool1 cell")
    if role == "smoke" and observed_arms != [
        ("vanilla", 1000, 1),
        ("primary", 1000, 2),
        ("self-risk", 1000, 1),
    ]:
        raise ConsolidationError("smoke must contain the frozen three-arm four-turn design")

    for ordinal, cell in enumerate(cells):
        if not isinstance(cell, Mapping):
            raise ConsolidationError(f"{role} design cell {ordinal} must be an object")
        protocol = cell.get("protocol")
        maximum = cell.get("M")
        pool_size = cell.get("pool_size")
        _safe_id(cell.get("task_id"), field_name=f"{role} task_id")
        _integer(cell.get("replicate"), field_name=f"{role} replicate")
        _integer(cell.get("seed"), field_name=f"{role} seed")
        if role == "stage_a" and (protocol, maximum, pool_size) != ("primary", 1000, 8):
            raise ConsolidationError("stage_a must contain only primary/M=1000/pool8 cells")
        if role == "stage_b" and (protocol, maximum, pool_size) != ("vanilla", 1000, 4):
            raise ConsolidationError("stage_b must contain only vanilla/M=1000/pool4 cells")
        if role == "stage_c" and (protocol, maximum, pool_size) != ("self-risk", 1000, 8):
            raise ConsolidationError("stage_c must contain only self-risk/M=1000/pool8 cells")
        if role == "stage_d" and (
            protocol != "primary" or maximum not in {100, 10000} or pool_size != 4
        ):
            raise ConsolidationError("stage_d must contain primary/pool4 range cells")


def _validate_stage_runtime_binding(
    role: str,
    *,
    design: Mapping[str, Any],
    runtime: Mapping[str, Any],
) -> None:
    """Bind stage-local timeout/concurrency and all shared policy to its design."""

    if runtime.get("model") != design.get("model") or runtime.get("effort") != design.get("effort"):
        raise ConsolidationError(f"{role} runtime model/effort differs from its design")
    design_concurrency = _integer(
        design.get("physical_concurrency"),
        field_name=f"{role} design physical_concurrency",
        minimum=1,
    )
    runtime_concurrency = _integer(
        runtime.get("physical_concurrency_cap"),
        field_name=f"{role} runtime physical_concurrency_cap",
        minimum=1,
    )
    if runtime_concurrency != design_concurrency:
        raise ConsolidationError(f"{role} runtime concurrency differs from its design")
    for field_name in (
        "turn_timeout_seconds",
        "usage_timeout_seconds",
        "grade_timeout_seconds",
    ):
        raw_runtime_value = runtime.get(field_name)
        if not isinstance(raw_runtime_value, float):
            raise ConsolidationError(f"{role} runtime {field_name} must be a finite float")
        design_value = _finite(
            design.get(field_name),
            field_name=f"{role} design {field_name}",
        )
        runtime_value = _finite(
            raw_runtime_value,
            field_name=f"{role} runtime {field_name}",
        )
        if design_value is None or runtime_value is None or design_value <= 0:
            raise ConsolidationError(f"{role} {field_name} must be positive")
        if runtime_value != design_value:
            raise ConsolidationError(f"{role} runtime {field_name} differs from its design")
    transport_policy = design.get("transport_proxy_policy")
    transport_proxy = runtime.get("transport_proxy")
    expected_transport_proxy = {
        "policy": transport_policy,
        "applicable": True,
        "required_keys": ["http_proxy", "https_proxy"],
        "values_recorded": False,
        "values_hashed": False,
        "exposed_to_model_shell": False,
    }
    if (
        not isinstance(transport_policy, str)
        or not transport_policy
        or not isinstance(transport_proxy, Mapping)
        or dict(transport_proxy) != expected_transport_proxy
    ):
        raise ConsolidationError(f"{role} runtime transport policy differs from its design")


def _effective_seed_runtime_identity(
    runtime: Mapping[str, Any],
    root_identity: Mapping[str, Any],
) -> dict[str, Any]:
    transport_proxy = runtime.get("transport_proxy")
    if not isinstance(transport_proxy, Mapping):
        raise ConsolidationError("runtime transport proxy identity is missing")
    return {
        "model": runtime.get("model"),
        "effort": runtime.get("effort"),
        "turn_timeout_seconds": runtime.get("turn_timeout_seconds"),
        "usage_timeout_seconds": runtime.get("usage_timeout_seconds"),
        "expected_codex_sha256": runtime.get("expected_codex_sha256"),
        "expected_codex_version": runtime.get("expected_codex_version"),
        "transport_proxy_policy": transport_proxy.get("policy"),
        "scientific_plan_id": root_identity.get("scientific_plan_id"),
        "pipeline_identity_sha256": root_identity.get("pipeline_identity_sha256"),
    }


def _validate_effective_seed(
    descriptor: Mapping[str, Any],
    *,
    runtime: Mapping[str, Any],
    root_identity: Mapping[str, Any],
) -> int:
    effective_seed = _integer(
        descriptor.get("effective_seed"),
        field_name="cell effective_seed",
    )
    try:
        expected = derive_effective_seed(
            seed=_integer(descriptor.get("seed"), field_name="cell seed"),
            replicate=_integer(descriptor.get("replicate"), field_name="cell replicate"),
            runtime_identity=_effective_seed_runtime_identity(runtime, root_identity),
        )
    except (OrchestrationError, TypeError, ValueError) as exc:
        raise ConsolidationError("cell effective seed derivation is invalid") from exc
    if effective_seed != expected:
        raise ConsolidationError("cell effective seed does not match its frozen derivation")
    return effective_seed


def _design_cell_key(cell: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        cell.get("task_id"),
        cell.get("protocol"),
        cell.get("M"),
        cell.get("pool_size"),
        cell.get("seed"),
        cell.get("replicate"),
    )


def _validate_candidate(candidate: Mapping[str, Any], *, protocol: str, maximum: int) -> None:
    _safe_id(candidate.get("candidate_id"), field_name="analysis candidate_id")
    _integer(candidate.get("trial_ordinal"), field_name="analysis trial_ordinal")
    for name in ("candidate_complete", "trajectory_ok"):
        if candidate.get(name) is not True:
            raise ConsolidationError(f"formal analysis candidate {name} must be true")
    number = candidate.get("number")
    selection_number = candidate.get("selection_number")
    for name, value in (("number", number), ("selection_number", selection_number)):
        if value is not None and (
            isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum
        ):
            raise ConsolidationError(f"analysis candidate {name} is invalid")
    if protocol == "vanilla" and (number is not None or selection_number is not None):
        raise ConsolidationError("vanilla analysis must not contain candidate numbers")
    if selection_number is not None and candidate.get("candidate_complete") is not True:
        raise ConsolidationError("an incomplete candidate cannot contribute a selection number")
    if (
        protocol != "vanilla"
        and candidate.get("candidate_complete") is True
        and selection_number is None
    ):
        raise ConsolidationError(
            "a complete structured candidate must contribute a selection number"
        )

    tokens = candidate.get("tokens")
    if not isinstance(tokens, Mapping):
        raise ConsolidationError("analysis candidate tokens must be an object")
    for field_name in _TOKEN_FIELDS:
        value = tokens.get(field_name)
        if value is not None:
            _integer(value, field_name=f"candidate token {field_name}")
    _integer(candidate.get("tool_count"), field_name="candidate tool_count")
    elapsed = candidate.get("elapsed_seconds")
    if elapsed is not None and (_finite(elapsed, field_name="candidate elapsed_seconds") or 0) < 0:
        raise ConsolidationError("candidate elapsed_seconds must be non-negative")
    patch_hash = candidate.get("patch_sha256")
    if patch_hash is not None:
        _sha256(patch_hash, field_name="candidate patch_sha256")
    grade = candidate.get("grade")
    if grade is not None:
        if not isinstance(grade, Mapping):
            raise ConsolidationError("analysis candidate grade must be an object or null")
        if grade.get("status") not in {"pass", "fail", "timeout"}:
            raise ConsolidationError("analysis candidate grade status is invalid")
        if grade.get("passed") is not True and grade.get("passed") is not False:
            raise ConsolidationError("analysis candidate grade passed value is invalid")
        if grade.get("evaluable") is not True:
            raise ConsolidationError("analysis candidate grade must be evaluable")
    tool_type_counts = candidate.get("tool_type_counts")
    if not isinstance(tool_type_counts, Mapping):
        raise ConsolidationError("analysis candidate tool_type_counts must be an object")
    for name, value in tool_type_counts.items():
        if not isinstance(name, str):
            raise ConsolidationError("analysis tool type names must be strings")
        _integer(value, field_name=f"analysis tool count {name}")


def _verify_prefixes(
    analysis: Mapping[str, Any],
    *,
    protocol: str,
    maximum: int,
    trial_id: str,
    effective_seed: int,
) -> None:
    candidates = analysis.get("candidates")
    if not isinstance(candidates, list):
        raise ConsolidationError("analysis candidates must be a list")
    if [item["trial_ordinal"] for item in candidates] != list(range(len(candidates))):
        raise ConsolidationError("analysis candidates must remain in frozen trial order")
    ordered = candidates
    if [item["trial_ordinal"] for item in ordered] != list(range(len(ordered))):
        raise ConsolidationError("analysis candidate ordinals must be contiguous from zero")
    candidate_ids = [item["candidate_id"] for item in ordered]
    if len(set(candidate_ids)) != len(candidate_ids):
        raise ConsolidationError("analysis candidate IDs must be unique")
    selection_numbers = [
        item["selection_number"] if protocol != "vanilla" else None for item in ordered
    ]
    expected = nested_prefix_telemetry(
        selection_numbers,
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=effective_seed,
    )
    prefixes = analysis.get("prefixes")
    if not isinstance(prefixes, list) or len(prefixes) != len(expected["prefixes"]):
        raise ConsolidationError("analysis nested prefixes are incomplete")
    by_n = {prefix.get("n"): prefix for prefix in prefixes if isinstance(prefix, Mapping)}
    if list(sorted(by_n)) != expected["nested_prefix_sizes"]:
        raise ConsolidationError("analysis nested prefix sizes do not match the frozen pool")
    for raw in expected["prefixes"]:
        observed = by_n[raw["n"]]
        required = {
            "complete_count": raw["complete_count"],
            "failed_count": raw["failed_count"],
            "number_mean": raw["mean"],
            "normalized_number_mean": raw["normalized_mean"],
        }
        if any(observed.get(key) != value for key, value in required.items()):
            raise ConsolidationError("analysis prefix statistics do not recompute")
        if protocol == "vanilla":
            if any(name in observed for name in ("minimum", "beauty", "selectors_agree")):
                raise ConsolidationError("vanilla prefixes must remain selector-free")
            continue
        minimum = observed.get("minimum")
        beauty = observed.get("beauty")
        if not isinstance(minimum, Mapping) or not isinstance(beauty, Mapping):
            raise ConsolidationError("structured prefix is missing selector records")
        expected_minimum = raw["selectors"]["minimum"]["winner"]
        expected_beauty = raw["selectors"]["beauty"]["winner"]
        observed_minimum = minimum.get("winner")
        observed_beauty = beauty.get("winner")
        for expected_winner, observed_winner in (
            (expected_minimum, observed_minimum),
            (expected_beauty, observed_beauty),
        ):
            expected_id = expected_winner.get("candidate_id") if expected_winner else None
            observed_id = observed_winner.get("candidate_id") if observed_winner else None
            if observed_id != expected_id:
                raise ConsolidationError("analysis selector winner does not recompute")
        expected_agreement = (
            expected_minimum["candidate_id"] == expected_beauty["candidate_id"]
            if expected_minimum is not None and expected_beauty is not None
            else None
        )
        if (
            minimum.get("tie_count") != raw["selectors"]["minimum"]["tie_count"]
            or beauty.get("tie_count") != raw["selectors"]["beauty"]["tie_count"]
            or observed.get("selectors_agree") is not expected_agreement
        ):
            raise ConsolidationError("analysis selector telemetry does not recompute")


def _validate_grade(
    grade: Mapping[str, Any],
    analysis: Mapping[str, Any],
    *,
    descriptor: Mapping[str, Any],
    base_commit: str,
    task_prompt_sha256: str,
    runtime: Mapping[str, Any],
) -> None:
    candidates = analysis["candidates"]
    candidate_ids = [candidate["candidate_id"] for candidate in candidates]
    expected_fields = {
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
        "protocol_attestation",
        *_EXECUTION_BINDING_FIELDS,
    }
    timeout_seconds = runtime.get("grade_timeout_seconds")
    grader = runtime.get("grader_runtime")
    grade_schema_version = _integer(
        grade.get("schema_version"),
        field_name="grade schema_version",
        minimum=1,
    )
    grade_candidate_count = _integer(
        grade.get("candidate_count"),
        field_name="grade candidate_count",
        minimum=1,
    )
    observed_timeout = _finite(
        grade.get("timeout_seconds"),
        field_name="grade timeout_seconds",
    )
    if observed_timeout is None or observed_timeout <= 0:
        raise ConsolidationError("grade timeout_seconds must be positive")
    if (
        set(grade) != expected_fields
        or grade_schema_version != 2
        or grade.get("benchmark") != "QuixBugs"
        or grade.get("task_id") != descriptor["task_id"]
        or grade.get("base_commit") != base_commit
        or grade.get("task_prompt_sha256") != task_prompt_sha256
        or grade_candidate_count != len(candidate_ids)
        or grade.get("candidate_ids") != candidate_ids
        or grade.get("all_candidates_graded") is not True
        or grade.get("timeout_seconds") != timeout_seconds
        or grade.get("grader") != grader
    ):
        raise ConsolidationError("grade checkpoint does not match its finalized cell")
    expected_bindings = {field: descriptor[field] for field in _EXECUTION_BINDING_FIELDS}
    _validate_execution_bindings(
        grade,
        expected=expected_bindings,
        label="grade checkpoint",
    )
    _validate_cell_protocol_attestation(
        grade.get("protocol_attestation"),
        protocol=descriptor["protocol"],
        maximum=descriptor["M"],
        task_prompt_sha256=descriptor["task_prompt_sha256"],
        label="grade checkpoint",
        expected=descriptor["protocol_attestation"],
    )
    results = grade.get("results")
    if not isinstance(results, list) or len(results) != len(candidate_ids):
        raise ConsolidationError("grade checkpoint does not cover every candidate")
    status_counts = grade.get("status_counts")
    if not isinstance(status_counts, Mapping) or set(status_counts) != {
        "pass",
        "fail",
        "timeout",
        "infra",
    }:
        raise ConsolidationError("grade status counts are invalid")
    for status, count in status_counts.items():
        _integer(count, field_name=f"grade status count {status}")
    observed_counts = {status: 0 for status in ("pass", "fail", "timeout", "infra")}
    result_fields = {
        "candidate_id",
        "task_id",
        "status",
        "returncode",
        "duration_seconds",
        "timeout",
        "timeout_seconds",
        "grader",
    }
    for candidate, result in zip(candidates, results, strict=True):
        if (
            not isinstance(result, Mapping)
            or set(result) != result_fields
            or result.get("candidate_id") != candidate["candidate_id"]
            or result.get("task_id") != descriptor["task_id"]
            or result.get("timeout_seconds") != timeout_seconds
            or result.get("grader") != grader
        ):
            raise ConsolidationError("grade result order does not match analysis candidates")
        status = result.get("status")
        duration = result.get("duration_seconds")
        returncode = result.get("returncode")
        invalid_returncode = isinstance(returncode, bool) or (
            returncode is not None and not isinstance(returncode, int)
        )
        if (
            status not in observed_counts
            or result.get("timeout") is not (status == "timeout")
            or (_finite(duration, field_name="grade result duration_seconds") or 0) < 0
            or invalid_returncode
            or (status == "pass" and returncode != 0)
            or (status == "fail" and returncode not in {1, 2})
            or (status == "timeout" and not isinstance(returncode, int))
        ):
            raise ConsolidationError("grade result is internally inconsistent")
        observed_counts[status] += 1
        expected_passed = True if status == "pass" else False
        candidate_grade = candidate.get("grade")
        if (
            status not in {"pass", "fail", "timeout"}
            or not isinstance(candidate_grade, Mapping)
            or candidate_grade.get("status") != status
            or candidate_grade.get("passed") is not expected_passed
            or candidate_grade.get("evaluable") is not True
            or candidate_grade.get("duration_seconds") != duration
        ):
            raise ConsolidationError("analysis grade projection does not match grade checkpoint")
    if dict(status_counts) != observed_counts:
        raise ConsolidationError("grade status counts are inconsistent")


def _jsonl_documents_snapshot(
    path: Path,
    *,
    label: str,
    expected_sha256: object | None = None,
    anchor: _AnchoredDirectory | None = None,
) -> tuple[list[dict[str, Any]], str]:
    payload = _read_regular_bytes(path, label=label, anchor=anchor)
    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 is not None:
        expected = _sha256(expected_sha256, field_name=f"{label} hash")
        if digest != expected:
            raise ConsolidationError(f"{label} hash does not verify")
    try:
        lines = payload.decode("utf-8").splitlines()
        if not lines or any(not line.strip() for line in lines):
            raise ConsolidationError(f"{label} must contain only non-empty JSON lines")
        records = [
            json.loads(
                line,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_json_constant,
            )
            for line in lines
        ]
    except ConsolidationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConsolidationError(f"cannot read {label} JSONL") from exc
    if any(not isinstance(record, dict) for record in records):
        raise ConsolidationError(f"{label} lines must be JSON objects")
    _assert_input_content_free(records)
    return records, digest


def _jsonl_documents(
    path: Path,
    *,
    label: str,
    anchor: _AnchoredDirectory | None = None,
) -> list[dict[str, Any]]:
    records, _ = _jsonl_documents_snapshot(path, label=label, anchor=anchor)
    return records


def _validate_execution_manifest(
    manifest: Mapping[str, Any],
    *,
    descriptor: Mapping[str, Any],
    candidate_ids: Sequence[str],
    base_commit: str,
    runtime: Mapping[str, Any],
    execution_bindings: Mapping[str, str],
    protocol_attestation: Mapping[str, Any],
) -> None:
    task = manifest.get("task")
    base = manifest.get("base")
    expected_order = [
        {"position": position, "candidate_id": candidate_id}
        for position, candidate_id in enumerate(candidate_ids)
    ]
    expected_prefixes = [size for size in PREFIX_SIZES if size <= descriptor["pool_size"]]
    if (
        manifest.get("schema_version") != 1
        or manifest.get("trial_id") != descriptor["trial_id"]
        or manifest.get("dry_run") is not False
        or not isinstance(base, Mapping)
        or base.get("commit") != base_commit
        or not isinstance(task, Mapping)
        or task.get("id") != descriptor["task_id"]
        or task.get("prompt_sha256") != descriptor["task_prompt_sha256"]
        or task.get("text_recorded") is not False
        or manifest.get("protocol") != descriptor["protocol"]
        or manifest.get("maximum") != descriptor["M"]
        or manifest.get("pool_size") != descriptor["pool_size"]
        or manifest.get("candidate_count") != descriptor["pool_size"]
        or manifest.get("physical_concurrency") != descriptor["physical_concurrency"]
        or manifest.get("seed") != descriptor["effective_seed"]
        or manifest.get("model") != runtime.get("model")
        or manifest.get("effort") != runtime.get("effort")
        or manifest.get("candidate_ids") != list(candidate_ids)
        or manifest.get("candidate_order") != expected_order
        or manifest.get("nested_prefix_sizes") != expected_prefixes
    ):
        raise ConsolidationError("published execution manifest does not match the finalized cell")
    _validate_execution_bindings(
        manifest,
        expected=execution_bindings,
        label="published execution manifest",
    )
    _validate_cell_protocol_attestation(
        manifest.get("protocol_attestation"),
        protocol=descriptor["protocol"],
        maximum=descriptor["M"],
        task_prompt_sha256=descriptor["task_prompt_sha256"],
        label="published execution manifest",
        expected=protocol_attestation,
    )
    trial_identity = manifest.get("trial_identity")
    try:
        verify_trial_identity(
            trial_identity,
            base_commit=base_commit,
            task_id=descriptor["task_id"],
            protocol_attestation=protocol_attestation,
            pool_size=descriptor["pool_size"],
            physical_concurrency=descriptor["physical_concurrency"],
            seed=descriptor["effective_seed"],
            model=runtime["model"],
            effort=runtime["effort"],
            execution_policy_sha256=execution_bindings["execution_policy_sha256"],
            scientific_plan_id=execution_bindings["scientific_plan_id"],
            formal_execution_run_id=execution_bindings["formal_execution_run_id"],
            credential_epoch_binding_sha256=execution_bindings["credential_epoch_binding_sha256"],
            pipeline_identity_sha256=execution_bindings["pipeline_identity_sha256"],
        )
    except (OrchestrationError, TypeError, ValueError) as exc:
        raise ConsolidationError("published trial identity does not recompute") from exc
    if not isinstance(trial_identity, Mapping) or (
        trial_identity.get("trial_id") != manifest.get("trial_id")
        or trial_identity.get("candidate_ids") != manifest.get("candidate_ids")
        or trial_identity.get("candidate_order") != manifest.get("candidate_order")
    ):
        raise ConsolidationError("published trial identity projection is inconsistent")


def _validate_selection_document(
    selection: Mapping[str, Any],
    *,
    trial: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    candidate_ids: Sequence[str],
) -> dict[str, Any]:
    candidates = trial.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != len(candidate_ids):
        raise ConsolidationError("published trial candidate inventory is invalid")
    numbers: list[int | None] = []
    for ordinal, (candidate_id, candidate) in enumerate(
        zip(candidate_ids, candidates, strict=True)
    ):
        if not isinstance(candidate, Mapping):
            raise ConsolidationError("published trial candidates must be objects")
        if (
            candidate.get("candidate_id") != candidate_id
            or candidate.get("trial_ordinal") != ordinal
            or candidate.get("candidate_position", ordinal) != ordinal
            or candidate.get("ok") is not True
        ):
            raise ConsolidationError("published trial candidates are not in frozen order")
        raw_number = candidate.get("number")
        if raw_number is not None and (
            isinstance(raw_number, bool)
            or not isinstance(raw_number, int)
            or not 0 <= raw_number <= descriptor["M"]
        ):
            raise ConsolidationError("published trial candidate number is invalid")
        if descriptor["protocol"] == "vanilla" and raw_number is not None:
            raise ConsolidationError("vanilla trial must not contain candidate numbers")
        numbers.append(
            raw_number if descriptor["protocol"] != "vanilla" and candidate["ok"] is True else None
        )
    expected = nested_prefix_telemetry(
        numbers,
        maximum=descriptor["M"],
        trial_id=descriptor["trial_id"],
        candidate_ids=candidate_ids,
        tie_seed=descriptor["effective_seed"],
    )
    if any(selection.get(key) != value for key, value in expected.items()):
        raise ConsolidationError("published selection does not recompute from the trial")
    applicable = descriptor["protocol"] != "vanilla"
    if (
        selection.get("protocol") != descriptor["protocol"]
        or selection.get("selection_applicable") is not applicable
        or selection.get("unavailable_reason") != (None if applicable else "vanilla_has_no_number")
    ):
        raise ConsolidationError("published selection protocol metadata is inconsistent")
    return expected


def _validate_patch_bundle(
    cell_root: Path,
    *,
    anchor: _AnchoredDirectory,
    bundle: Mapping[str, Any],
    trial: Mapping[str, Any],
    analysis: Mapping[str, Any],
    candidate_ids: Sequence[str],
    base_commit: str,
) -> None:
    patch_root = cell_root / "patches"
    anchor.names(patch_root, label="published patch bundle directory")
    bundle_patches = bundle.get("patches")
    if not isinstance(bundle_patches, list) or len(bundle_patches) != len(candidate_ids):
        raise ConsolidationError("execution bundle patch inventory is invalid")
    trial_candidates = trial["candidates"]
    analysis_candidates = analysis["candidates"]
    expected_names: set[str] = set()
    for candidate_id, bundle_patch, trial_candidate, analysis_candidate in zip(
        candidate_ids,
        bundle_patches,
        trial_candidates,
        analysis_candidates,
        strict=True,
    ):
        if not all(
            isinstance(value, Mapping)
            for value in (bundle_patch, trial_candidate, analysis_candidate)
        ):
            raise ConsolidationError("candidate patch bindings must be objects")
        patch_name = f"{candidate_id}.patch"
        metadata_name = f"{candidate_id}.json"
        patch_file = f"patches/{patch_name}"
        metadata_file = f"patches/{metadata_name}"
        if set(bundle_patch) != {
            "candidate_id",
            "patch_file",
            "patch_sha256",
            "metadata_file",
            "metadata_sha256",
        } or (
            bundle_patch.get("candidate_id") != candidate_id
            or bundle_patch.get("patch_file") != patch_file
            or bundle_patch.get("metadata_file") != metadata_file
        ):
            raise ConsolidationError("execution bundle patch binding is not canonical")
        patch_digest = _sha256(
            bundle_patch.get("patch_sha256"),
            field_name="execution bundle patch_sha256",
        )
        metadata_digest = _sha256(
            bundle_patch.get("metadata_sha256"),
            field_name="execution bundle metadata_sha256",
        )
        artifact = trial_candidate.get("artifact")
        byte_count = artifact.get("patch_bytes") if isinstance(artifact, Mapping) else None
        if (
            not isinstance(artifact, Mapping)
            or artifact.get("ok") is not True
            or artifact.get("patch_file") != patch_file
            or artifact.get("metadata_file") != metadata_file
            or artifact.get("patch_sha256") != patch_digest
            or artifact.get("base_commit") != base_commit
            or not isinstance(artifact.get("head_commit"), str)
            or not _GIT_COMMIT.fullmatch(artifact["head_commit"])
            or isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or byte_count < 0
            or trial_candidate.get("patch_file") != patch_file
            or trial_candidate.get("patch_sha256") != patch_digest
            or trial_candidate.get("patch_bytes") != byte_count
            or analysis_candidate.get("candidate_id") != candidate_id
            or analysis_candidate.get("patch_sha256") != patch_digest
        ):
            raise ConsolidationError("trial, analysis, and patch bindings disagree")
        patch_path = patch_root / patch_name
        metadata_path = patch_root / metadata_name
        observed_patch_digest, observed_patch_bytes = _sha256_file(
            patch_path,
            label="candidate patch",
            anchor=anchor,
        )
        if observed_patch_digest != patch_digest:
            raise ConsolidationError("candidate patch hash does not verify")
        if observed_patch_bytes != byte_count:
            raise ConsolidationError("candidate patch byte count does not verify")
        metadata, _ = _json_document_snapshot(
            metadata_path,
            label="candidate patch metadata",
            expected_sha256=metadata_digest,
            anchor=anchor,
        )
        if metadata != {
            "schema_version": 1,
            "candidate_id": candidate_id,
            "base_commit": base_commit,
            "head_commit": artifact["head_commit"],
            "patch": {
                "file": patch_name,
                "sha256": patch_digest,
                "bytes": byte_count,
            },
        }:
            raise ConsolidationError("candidate patch metadata is inconsistent")
        expected_names.update({patch_name, metadata_name})
    if anchor.names(patch_root, label="published patch bundle directory") != expected_names:
        raise ConsolidationError("published patch bundle inventory is not exact")


def _expected_retention_roles(
    *,
    protocol: str,
    candidate_ids: Sequence[str],
    selection: Mapping[str, Any],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, Any]]:
    roles: dict[str, list[dict[str, Any]]] = {candidate_id: [] for candidate_id in candidate_ids}
    if protocol == "vanilla":
        roles[candidate_ids[0]].append({"kind": "vanilla_reference", "candidate_order_position": 0})
        return roles, {
            "kind": "vanilla_reference",
            "rule": "candidate_order_first",
            "selector_applicable": False,
        }
    for prefix in selection["prefixes"]:
        for selector_name in ("minimum", "beauty"):
            winner = prefix["selectors"][selector_name]["winner"]
            if winner is None:
                continue
            candidate_id = winner["candidate_id"]
            if candidate_id not in roles:
                raise ConsolidationError("retention selector winner is outside candidate_order")
            roles[candidate_id].append(
                {
                    "kind": "nested_selector_winner",
                    "n": prefix["n"],
                    "selector": selector_name,
                }
            )
    return roles, {
        "kind": "structured_selector_union",
        "rule": "union_of_all_nested_minimum_and_beauty_winners",
        "selector_applicable": True,
    }


def _validate_retention_artifacts(
    cell_root: Path,
    *,
    anchor: _AnchoredDirectory,
    artifacts: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    trial: Mapping[str, Any],
    selection: Mapping[str, Any],
    bundle: Mapping[str, Any],
    trial_sha256: str,
) -> None:
    """Verify published retention claims, never the current private filesystem state."""

    binding = artifacts.get("worktree_retention")
    if (
        not isinstance(binding, Mapping)
        or set(binding)
        != {
            "schema_version",
            "plan",
            "evidence",
            "public_private_hashes_equal",
        }
        or binding.get("schema_version") != 1
        or binding.get("public_private_hashes_equal") is not True
    ):
        raise ConsolidationError("cell worktree-retention binding is invalid")
    expected_storage = "public_cell_and_private_execution_root"
    plan_binding = binding.get("plan")
    evidence_binding = binding.get("evidence")
    if (
        not isinstance(plan_binding, Mapping)
        or set(plan_binding) != {"file", "sha256", "storage"}
        or plan_binding.get("file") != _RETENTION_PLAN_FILE
        or plan_binding.get("storage") != expected_storage
        or not isinstance(evidence_binding, Mapping)
        or set(evidence_binding) != {"file", "sha256", "storage"}
        or evidence_binding.get("file") != _RETENTION_EVIDENCE_FILE
        or evidence_binding.get("storage") != expected_storage
    ):
        raise ConsolidationError("worktree-retention artifact paths are not canonical")
    plan, plan_sha256 = _json_document_snapshot(
        cell_root / _RETENTION_PLAN_FILE,
        label="worktree retention plan",
        expected_sha256=plan_binding.get("sha256"),
        anchor=anchor,
    )
    evidence, _ = _json_document_snapshot(
        cell_root / _RETENTION_EVIDENCE_FILE,
        label="worktree retention evidence",
        expected_sha256=evidence_binding.get("sha256"),
        anchor=anchor,
    )

    candidate_ids = trial["candidate_order"]
    roles, applied_rule = _expected_retention_roles(
        protocol=descriptor["protocol"],
        candidate_ids=candidate_ids,
        selection=selection,
    )
    trial_by_id = {candidate["candidate_id"]: candidate for candidate in trial["candidates"]}
    bundle_by_id = {candidate["candidate_id"]: candidate for candidate in bundle["patches"]}
    retained_ids = [candidate_id for candidate_id in candidate_ids if roles[candidate_id]]
    removed_ids = [candidate_id for candidate_id in candidate_ids if not roles[candidate_id]]
    plan_candidates = []
    for candidate_id in candidate_ids:
        artifact = trial_by_id[candidate_id]["artifact"]
        patch_binding = bundle_by_id[candidate_id]
        plan_candidates.append(
            {
                "candidate_id": candidate_id,
                "disposition": "retain" if roles[candidate_id] else "remove",
                "roles": roles[candidate_id],
                "base_commit": artifact["base_commit"],
                "head_commit": artifact["head_commit"],
                "patch_sha256": artifact["patch_sha256"],
                "metadata_sha256": patch_binding["metadata_sha256"],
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
            "grade_sha256": artifacts["grade"]["sha256"],
        },
        "analysis": {
            "complete": True,
            "analysis_sha256": artifacts["analysis"]["sha256"],
        },
        "public_execution_bundle": {
            "published": True,
            "bundle_sha256": hashlib.sha256(_canonical_json(bundle)).hexdigest(),
            "private_public_hashes_equal": True,
        },
    }
    expected_plan = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_plan",
        "status": "ready",
        "trial_id": descriptor["trial_id"],
        "protocol": descriptor["protocol"],
        "candidate_order": candidate_ids,
        "policy": policy,
        "prerequisites": prerequisites,
        "precleanup": {
            "all_candidate_worktrees_verified": True,
            "verified_candidate_count": len(candidate_ids),
        },
        "retained_candidate_ids": retained_ids,
        "removed_candidate_ids": removed_ids,
        "candidates": plan_candidates,
        "absolute_paths_recorded": False,
    }
    if plan != expected_plan:
        raise ConsolidationError(
            "published retention plan does not match the finalized public evidence"
        )

    evidence_candidates = [
        {
            **candidate,
            "precleanup_verified": True,
            "final_state": (
                "retained_verified"
                if candidate["disposition"] == "retain"
                else "removed_verified_absent"
            ),
        }
        for candidate in plan_candidates
    ]
    expected_evidence = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_evidence",
        "status": "completed",
        "trial_id": descriptor["trial_id"],
        "protocol": descriptor["protocol"],
        "plan": {
            "file": _RETENTION_PLAN_FILE,
            "sha256": plan_sha256,
            "public_private_content_equal": True,
        },
        "policy": policy,
        "prerequisites": prerequisites,
        "retained_candidate_ids": retained_ids,
        "removed_candidate_ids": removed_ids,
        "candidates": evidence_candidates,
        "resume_verification": {
            "retained_worktrees_reverified": True,
            "removed_worktrees_absent_and_unregistered": True,
        },
        "absolute_paths_recorded": False,
    }
    if evidence != expected_evidence:
        raise ConsolidationError(
            "published retention evidence does not match its plan and final-state declarations"
        )


def _validate_execution_bundle(
    cell_root: Path,
    *,
    anchor: _AnchoredDirectory,
    artifacts: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    manifest_cell: Mapping[str, Any],
    base_commit: str,
    runtime: Mapping[str, Any],
    analysis: Mapping[str, Any],
    grade: Mapping[str, Any],
    execution_bindings: Mapping[str, str],
    protocol_attestation: Mapping[str, Any],
) -> None:
    if set(artifacts) != {
        "trial",
        "grade",
        "analysis",
        "execution_bundle",
        "worktree_retention",
    }:
        raise ConsolidationError("cell artifact bindings are not exact")
    bundle = artifacts.get("execution_bundle")
    if (
        not isinstance(bundle, Mapping)
        or set(bundle) != {"schema_version", "storage", "files", "patches"}
        or bundle.get("schema_version") != 1
        or bundle.get("storage") != "public_cell"
    ):
        raise ConsolidationError("cell execution bundle binding is invalid")
    file_records = bundle.get("files")
    if not isinstance(file_records, list) or any(
        not isinstance(record, Mapping) or set(record) != {"file", "sha256"}
        for record in file_records
    ):
        raise ConsolidationError("execution bundle file bindings are invalid")
    file_names = [record["file"] for record in file_records]
    if file_names != list(_PUBLIC_EXECUTION_FILES):
        raise ConsolidationError("execution bundle file inventory is not canonical")
    expected_inventory = set(_REQUIRED_CELL_INVENTORY)
    if anchor.names(cell_root, label="finalized cell directory") != expected_inventory:
        raise ConsolidationError("finalized cell execution bundle inventory is not exact")

    file_digests: dict[str, str] = {}
    documents: dict[str, dict[str, Any]] = {}
    jsonl_documents: dict[str, list[dict[str, Any]]] = {}
    for record in file_records:
        name = record["file"]
        path = cell_root / name
        label = f"execution bundle {name}"
        if name.endswith(".json"):
            document, digest = _json_document_snapshot(
                path,
                label=label,
                expected_sha256=record["sha256"],
                anchor=anchor,
            )
            documents[name] = document
        elif name.endswith(".jsonl"):
            records, digest = _jsonl_documents_snapshot(
                path,
                label=label,
                expected_sha256=record["sha256"],
                anchor=anchor,
            )
            jsonl_documents[name] = records
        else:
            raise ConsolidationError("execution bundle contains an unsupported file type")
        file_digests[name] = digest

    trial_binding = artifacts.get("trial")
    if not isinstance(trial_binding, Mapping) or dict(trial_binding) != {
        "published": True,
        "file": "trial.json",
        "sha256": file_digests["trial.json"],
        "storage": "public_cell_and_private_execution_root",
    }:
        raise ConsolidationError("cell trial binding is not the published execution artifact")
    trial = documents["trial.json"]
    candidate_ids = manifest_cell.get("candidate_ids")
    if not isinstance(candidate_ids, list) or any(
        not isinstance(candidate_id, str) for candidate_id in candidate_ids
    ):
        raise ConsolidationError("run manifest candidate inventory is invalid")
    if (
        trial.get("schema_version") != 1
        or trial.get("status") != "completed"
        or trial.get("trial_id") != descriptor["trial_id"]
        or trial.get("candidate_order") != candidate_ids
        or len(candidate_ids) != descriptor["pool_size"]
    ):
        raise ConsolidationError("published trial does not match the finalized cell")
    _validate_execution_bindings(
        trial,
        expected=execution_bindings,
        label="published trial",
    )
    _validate_cell_protocol_attestation(
        trial.get("protocol_attestation"),
        protocol=descriptor["protocol"],
        maximum=descriptor["M"],
        task_prompt_sha256=descriptor["task_prompt_sha256"],
        label="published trial",
        expected=protocol_attestation,
    )

    references = {
        "manifest": "manifest.json",
        "checkpoint": "candidate-checkpoints.jsonl",
        "selection_artifact": "selection.json",
    }
    for field_name, file_name in references.items():
        reference = trial.get(field_name)
        if (
            not isinstance(reference, Mapping)
            or reference.get("file") != file_name
            or reference.get("sha256") != file_digests[file_name]
        ):
            raise ConsolidationError(f"published trial {field_name} binding does not verify")

    _validate_execution_manifest(
        documents["manifest.json"],
        descriptor=descriptor,
        candidate_ids=candidate_ids,
        base_commit=base_commit,
        runtime=runtime,
        execution_bindings=execution_bindings,
        protocol_attestation=protocol_attestation,
    )
    checkpoint = jsonl_documents["candidate-checkpoints.jsonl"]
    trial_candidates = trial.get("candidates")
    checkpoint_reference = trial["checkpoint"]
    if (
        not isinstance(trial_candidates, list)
        or checkpoint_reference.get("record_count") != len(candidate_ids)
        or checkpoint_reference.get("append_only") is not True
        or len(checkpoint) != len(candidate_ids)
    ):
        raise ConsolidationError("candidate checkpoint metadata is inconsistent")
    checkpoint_by_id = {
        item.get("candidate_id"): item for item in checkpoint if isinstance(item, Mapping)
    }
    trial_by_id = {
        item.get("candidate_id"): item for item in trial_candidates if isinstance(item, Mapping)
    }
    if (
        len(checkpoint_by_id) != len(candidate_ids)
        or len(trial_by_id) != len(candidate_ids)
        or checkpoint_by_id != trial_by_id
    ):
        raise ConsolidationError("candidate checkpoints do not match the published trial")

    try:
        verify_sanitized_formal_preflight(documents["preflight.json"])
        verify_candidate_evidence_coverage(
            checkpoint,
            expected_candidate_order=candidate_ids,
        )
    except FormalEvidenceError as exc:
        raise ConsolidationError("formal execution evidence is invalid") from exc
    completion_ordinals: list[int] = []
    for position, (candidate_id, candidate) in enumerate(
        zip(candidate_ids, checkpoint, strict=True)
    ):
        _validate_persisted_candidate_schema(
            candidate,
            candidate_id=candidate_id,
            position=position,
            descriptor=descriptor,
            runtime=runtime,
            execution_bindings=execution_bindings,
            base_commit=base_commit,
        )
        completion_ordinals.append(candidate["completion_ordinal"])
        _validate_cell_protocol_attestation(
            candidate.get("protocol_attestation"),
            protocol=descriptor["protocol"],
            maximum=descriptor["M"],
            task_prompt_sha256=descriptor["task_prompt_sha256"],
            label=f"candidate checkpoint {candidate_id}",
            expected=protocol_attestation,
        )
        trajectory = candidate.get("trajectory")
        try:
            if not isinstance(trajectory, Mapping):
                raise ProtocolAttestationError("attestation", "missing")
            verify_raw_trajectory_attestation(
                {"schema_version": SCHEMA_VERSION, **trajectory},
                expected=protocol_attestation,
            )
        except ProtocolAttestationError as exc:
            raise ConsolidationError(
                f"candidate checkpoint {candidate_id} raw protocol attestation is invalid"
            ) from exc
    if sorted(completion_ordinals) != list(range(len(candidate_ids))):
        raise ConsolidationError("candidate completion ordinals are not an exact permutation")

    selection = documents["selection.json"]
    if trial.get("selection") != selection:
        raise ConsolidationError("selection artifact differs from the published trial")
    expected_selection = _validate_selection_document(
        selection,
        trial=trial,
        descriptor=descriptor,
        candidate_ids=candidate_ids,
    )
    selection_reference = trial["selection_artifact"]
    if selection_reference.get("applicable") is not (
        descriptor["protocol"] != "vanilla"
    ) or selection_reference.get("protected_candidate_ids") != selection.get(
        "protected_candidate_ids"
    ):
        raise ConsolidationError("selection artifact metadata is inconsistent")

    trial_runtime = trial.get("runtime")
    if (
        not isinstance(trial_runtime, Mapping)
        or trial_runtime.get("mode") != "managed_shared_controlled_clean"
        or trial_runtime.get("formal_trial_eligible") is not True
    ):
        raise ConsolidationError("published trial is not a formal managed execution")
    preflight_reference = trial_runtime.get("preflight")
    if (
        not isinstance(preflight_reference, Mapping)
        or set(preflight_reference) != {"required", "performed", "ok", "file", "sha256"}
        or preflight_reference.get("required") is not True
        or preflight_reference.get("performed") is not True
        or preflight_reference.get("ok") is not True
        or preflight_reference.get("file") != "preflight.json"
        or preflight_reference.get("sha256") != file_digests["preflight.json"]
    ):
        raise ConsolidationError("published preflight binding does not verify")

    _validate_patch_bundle(
        cell_root,
        anchor=anchor,
        bundle=bundle,
        trial=trial,
        analysis=analysis,
        candidate_ids=candidate_ids,
        base_commit=base_commit,
    )
    try:
        recomputed_analysis = analyze_trial(
            trial_candidates,
            expected_selection,
            grade["results"],
            protocol=descriptor["protocol"],
            maximum=descriptor["M"],
        )
        recomputed_analysis.update(
            {
                "protocol_attestation": dict(protocol_attestation),
                **dict(execution_bindings),
            }
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConsolidationError("published analysis cannot be recomputed from its bundle") from exc
    if recomputed_analysis != analysis:
        raise ConsolidationError("published analysis differs from its execution bundle")
    _validate_retention_artifacts(
        cell_root,
        anchor=anchor,
        artifacts=artifacts,
        descriptor=descriptor,
        trial=trial,
        selection=selection,
        bundle=bundle,
        trial_sha256=file_digests["trial.json"],
    )


def _load_cell(
    root: Path,
    *,
    anchor: _AnchoredDirectory,
    index_cell: Mapping[str, Any],
    manifest_cell: Mapping[str, Any],
    base_commit: str,
    runtime: Mapping[str, Any],
    root_identity: Mapping[str, Any],
) -> LoadedCell:
    cell_id = _safe_id(index_cell.get("cell_id"), field_name="index cell_id")
    checkpoint = index_cell.get("checkpoint")
    expected_file = f"cells/{cell_id}/cell.json"
    if not isinstance(checkpoint, Mapping) or checkpoint.get("file") != expected_file:
        raise ConsolidationError("index cell checkpoint path is not canonical")
    cell_root = root / "cells" / cell_id
    anchor.names(cell_root, label="finalized cell directory")
    record_path = cell_root / "cell.json"
    record, _ = _json_document_snapshot(
        record_path,
        label="cell checkpoint",
        expected_sha256=checkpoint.get("sha256"),
        anchor=anchor,
    )
    descriptor = record.get("cell")
    if not isinstance(descriptor, dict):
        raise ConsolidationError("cell checkpoint has no descriptor")
    for key in ("task_id", "protocol", "M", "pool_size", "seed", "replicate", "trial_id"):
        if descriptor.get(key) != index_cell.get(key) or descriptor.get(key) != manifest_cell.get(
            key
        ):
            raise ConsolidationError(f"cell descriptor {key} disagrees with the finalized run")
    for key in (
        "cell_id",
        "effective_seed",
        "physical_concurrency",
        "task_prompt_sha256",
    ):
        if descriptor.get(key) != manifest_cell.get(key) or descriptor.get(key) != index_cell.get(
            key
        ):
            raise ConsolidationError(f"cell descriptor {key} disagrees with the finalized run")
    if descriptor.get("cell_id") != cell_id or record.get("status") != "completed":
        raise ConsolidationError("cell checkpoint is not finalized")
    if record.get("all_candidates_graded") is not True:
        raise ConsolidationError("cell checkpoint does not grade every candidate")
    pool_size = _integer(descriptor.get("pool_size"), field_name="cell pool_size", minimum=1)
    maximum = _integer(descriptor.get("M"), field_name="cell M", minimum=1)
    effective_seed = _validate_effective_seed(
        descriptor,
        runtime=runtime,
        root_identity=root_identity,
    )
    expected_physical_concurrency = min(
        pool_size,
        _integer(
            runtime.get("physical_concurrency_cap"),
            field_name="runtime physical_concurrency_cap",
            minimum=1,
        ),
    )
    if descriptor.get("physical_concurrency") != expected_physical_concurrency:
        raise ConsolidationError("cell physical concurrency differs from its stage runtime")
    trial_id = _safe_id(descriptor.get("trial_id"), field_name="cell trial_id")
    protocol = descriptor.get("protocol")
    if protocol not in {"vanilla", "primary", "self-risk"}:
        raise ConsolidationError("cell protocol is unsupported")
    prompt_hash = _sha256(
        descriptor.get("task_prompt_sha256"), field_name="cell task_prompt_sha256"
    )
    execution_bindings = _execution_bindings(root_identity)
    for label, value in (
        ("run index cell", index_cell),
        ("run manifest cell", manifest_cell),
        ("cell checkpoint descriptor", descriptor),
    ):
        _validate_execution_bindings(value, expected=execution_bindings, label=label)
    manifest_attestation = _validate_cell_protocol_attestation(
        manifest_cell.get("protocol_attestation"),
        protocol=protocol,
        maximum=maximum,
        task_prompt_sha256=prompt_hash,
        label="run manifest cell",
    )
    _validate_cell_protocol_attestation(
        index_cell.get("protocol_attestation"),
        protocol=protocol,
        maximum=maximum,
        task_prompt_sha256=prompt_hash,
        label="run index cell",
        expected=manifest_attestation,
    )
    _validate_cell_protocol_attestation(
        descriptor.get("protocol_attestation"),
        protocol=protocol,
        maximum=maximum,
        task_prompt_sha256=prompt_hash,
        label="cell checkpoint descriptor",
        expected=manifest_attestation,
    )

    artifacts = record.get("artifacts")
    if not isinstance(artifacts, Mapping):
        raise ConsolidationError("cell checkpoint has no artifact bindings")
    loaded: dict[str, dict[str, Any]] = {}
    for name in ("analysis", "grade"):
        binding = artifacts.get(name)
        expected_name = f"{name}.json"
        if (
            not isinstance(binding, Mapping)
            or set(binding) != {"file", "sha256"}
            or binding.get("file") != expected_name
        ):
            raise ConsolidationError(f"cell {name} binding is not canonical")
        path = cell_root / expected_name
        loaded[name], _ = _json_document_snapshot(
            path,
            label=f"cell {name}",
            expected_sha256=binding.get("sha256"),
            anchor=anchor,
        )
    analysis = loaded["analysis"]
    if (
        analysis.get("schema_version") != 1
        or analysis.get("trial_id") != trial_id
        or analysis.get("protocol") != protocol
        or analysis.get("maximum") != maximum
        or analysis.get("candidate_count") != pool_size
    ):
        raise ConsolidationError("analysis does not match its finalized cell")
    _validate_execution_bindings(
        analysis,
        expected=execution_bindings,
        label="analysis checkpoint",
    )
    _validate_cell_protocol_attestation(
        analysis.get("protocol_attestation"),
        protocol=protocol,
        maximum=maximum,
        task_prompt_sha256=prompt_hash,
        label="analysis checkpoint",
        expected=manifest_attestation,
    )
    candidates = analysis.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != pool_size:
        raise ConsolidationError("analysis candidate count is invalid")
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            raise ConsolidationError("analysis candidates must be objects")
        _validate_candidate(candidate, protocol=protocol, maximum=maximum)
    if [candidate["candidate_id"] for candidate in candidates] != manifest_cell.get(
        "candidate_ids"
    ):
        raise ConsolidationError("analysis candidate order differs from the run manifest")
    _verify_prefixes(
        analysis,
        protocol=protocol,
        maximum=maximum,
        trial_id=trial_id,
        effective_seed=effective_seed,
    )
    _validate_grade(
        loaded["grade"],
        analysis,
        descriptor=descriptor,
        base_commit=base_commit,
        task_prompt_sha256=prompt_hash,
        runtime=runtime,
    )
    _validate_execution_bundle(
        cell_root,
        anchor=anchor,
        artifacts=artifacts,
        descriptor=descriptor,
        manifest_cell=manifest_cell,
        base_commit=base_commit,
        runtime=runtime,
        analysis=analysis,
        grade=loaded["grade"],
        execution_bindings=execution_bindings,
        protocol_attestation=manifest_attestation,
    )
    return LoadedCell(descriptor=descriptor, analysis=analysis, grade=loaded["grade"])


def _load_stage(root: str | Path, *, role: str, design_path: str | Path) -> LoadedStage:
    if role not in RUN_ROLES:
        raise ConsolidationError(f"unknown stage role {role!r}")
    anchor = _safe_root(root, label=role)
    try:
        loaded = _load_anchored_stage(anchor, role=role, design_path=design_path)
        anchor.verify_named_bindings(label=f"{role} finalized artifact tree")
        return loaded
    finally:
        anchor.close()


def _load_anchored_stage(
    anchor: _AnchoredDirectory,
    *,
    role: str,
    design_path: str | Path,
) -> LoadedStage:
    stage_root = anchor.path
    expected_inventory = {"run-manifest.json", "index.json", "aggregate.json", "cells"}
    if anchor.names(stage_root, label=f"{role} public artifact root") != expected_inventory:
        raise ConsolidationError(f"{role} public artifact inventory is not finalized and exact")
    design_file = Path(os.path.abspath(os.fspath(design_path)))
    design, design_sha256 = _json_document_snapshot(design_file, label=f"{role} design")
    _validate_design(role, design)

    index_path = stage_root / "index.json"
    manifest_path = stage_root / "run-manifest.json"
    index, index_sha256 = _json_document_snapshot(
        index_path,
        label=f"{role} index",
        anchor=anchor,
    )
    manifest, manifest_sha256 = _json_document_snapshot(
        manifest_path,
        label=f"{role} run manifest",
        anchor=anchor,
    )
    manifest_binding = index.get("manifest")
    if (
        not isinstance(manifest_binding, Mapping)
        or set(manifest_binding) != {"file", "sha256"}
        or manifest_binding.get("file") != "run-manifest.json"
        or manifest_binding.get("sha256") != manifest_sha256
    ):
        raise ConsolidationError(f"{role} index does not bind its exact run manifest")
    if (
        index.get("schema_version") != 1
        or index.get("status") != "completed"
        or index.get("benchmark") != "QuixBugs"
        or index.get("all_candidates_graded") is not True
    ):
        raise ConsolidationError(f"{role} index is not a finalized QuixBugs run")
    _safe_id(index.get("run_id"), field_name=f"{role} run_id")
    _sha256(index.get("design_sha256"), field_name=f"{role} design_sha256")
    _sha256(index.get("tasks_sha256"), field_name=f"{role} tasks_sha256")
    if not isinstance(index.get("base_commit"), str) or not _GIT_COMMIT.fullmatch(
        index["base_commit"]
    ):
        raise ConsolidationError(f"{role} base_commit must be a full Git commit")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("status") != "frozen"
        or manifest.get("manifest_role") != "immutable_run_plan_not_runtime_state"
        or manifest.get("benchmark") != "QuixBugs"
        or manifest.get("run_id") != index.get("run_id")
    ):
        raise ConsolidationError(f"{role} run manifest does not match its index")
    root_identity = _validate_root_identity(manifest, index, role=role)
    if index.get("design_sha256") != design_sha256:
        raise ConsolidationError(f"{role} index does not use the frozen design hash")
    manifest_design = manifest.get("design")
    frozen_tasks = manifest.get("frozen_tasks")
    if (
        not isinstance(manifest_design, Mapping)
        or manifest_design.get("name") != design.get("design_name")
        or manifest_design.get("sha256") != design_sha256
        or not isinstance(frozen_tasks, Mapping)
        or frozen_tasks.get("sha256") != index.get("tasks_sha256")
        or frozen_tasks.get("base_commit") != index.get("base_commit")
    ):
        raise ConsolidationError(f"{role} manifest identities do not verify")
    runtime = manifest.get("runtime")
    if (
        not isinstance(runtime, Mapping)
        or runtime.get("execution_mode") != "managed_shared_controlled_clean"
        or runtime.get("formal_trial_required") is not True
    ):
        raise ConsolidationError(f"{role} is not a formal managed run")
    _validate_stage_runtime_binding(role, design=design, runtime=runtime)
    for field_name in ("model", "effort", "expected_codex_version"):
        value = runtime.get(field_name)
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 256
            or "\x00" in value
            or value.startswith(("/", "\\"))
            or _WINDOWS_ABSOLUTE.match(value)
        ):
            raise ConsolidationError(f"{role} runtime {field_name} is invalid")
    _sha256(
        runtime.get("expected_codex_sha256"),
        field_name=f"{role} expected_codex_sha256",
    )

    aggregate_binding = index.get("aggregate")
    if (
        not isinstance(aggregate_binding, Mapping)
        or aggregate_binding.get("file") != "aggregate.json"
    ):
        raise ConsolidationError(f"{role} aggregate binding is not canonical")
    aggregate, _ = _json_document_snapshot(
        stage_root / "aggregate.json",
        label=f"{role} aggregate",
        expected_sha256=aggregate_binding.get("sha256"),
        anchor=anchor,
    )
    if (
        aggregate.get("schema_version") != 1
        or aggregate.get("status") != "completed"
        or aggregate.get("run_id") != index.get("run_id")
        or aggregate.get("cell_count") != index.get("cell_count")
        or aggregate.get("candidate_count") != index.get("candidate_count")
    ):
        raise ConsolidationError(f"{role} aggregate does not match its finalized index")

    index_cells = index.get("cells")
    manifest_cells = manifest.get("cells")
    design_cells = design.get("cells")
    if not all(isinstance(value, list) for value in (index_cells, manifest_cells, design_cells)):
        raise ConsolidationError(f"{role} cell inventories are invalid")
    if not len(index_cells) == len(manifest_cells) == len(design_cells):
        raise ConsolidationError(f"{role} cell inventories have different sizes")
    if index.get("cell_count") != len(index_cells):
        raise ConsolidationError(f"{role} index cell count is invalid")

    _verify_run_identity_derivation(
        manifest,
        index,
        design_sha256=design_sha256,
        design=design,
        tasks_sha256=index["tasks_sha256"],
        base_commit=index["base_commit"],
        manifest_cells=manifest_cells,
        runtime=runtime,
        role=role,
    )

    loaded_cells: list[LoadedCell] = []
    for ordinal, (index_cell, manifest_cell, design_cell) in enumerate(
        zip(index_cells, manifest_cells, design_cells, strict=True)
    ):
        if not all(
            isinstance(value, Mapping) for value in (index_cell, manifest_cell, design_cell)
        ):
            raise ConsolidationError(f"{role} cell {ordinal} is invalid")
        if index_cell.get("ordinal") != ordinal or manifest_cell.get("ordinal") != ordinal:
            raise ConsolidationError(f"{role} cell order is not frozen")
        if _design_cell_key(index_cell) != _design_cell_key(design_cell):
            raise ConsolidationError(f"{role} cell {ordinal} differs from the frozen design")
        if _design_cell_key(manifest_cell) != _design_cell_key(design_cell):
            raise ConsolidationError(f"{role} manifest cell {ordinal} differs from the design")
        loaded_cells.append(
            _load_cell(
                stage_root,
                anchor=anchor,
                index_cell=index_cell,
                manifest_cell=manifest_cell,
                base_commit=index["base_commit"],
                runtime=runtime,
                root_identity=root_identity,
            )
        )
    cells_root = stage_root / "cells"
    if anchor.names(cells_root, label=f"{role} cells root") != {
        cell.descriptor["cell_id"] for cell in loaded_cells
    }:
        raise ConsolidationError(f"{role} cells root inventory does not match the index")
    expected_grader = runtime.get("grader_runtime")
    if any(cell.grade.get("grader") != expected_grader for cell in loaded_cells):
        raise ConsolidationError(f"{role} grader runtime differs from the run manifest")
    if index.get("candidate_count") != sum(cell.descriptor["pool_size"] for cell in loaded_cells):
        raise ConsolidationError(f"{role} candidate count is invalid")
    return LoadedStage(
        role=role,
        root=stage_root,
        design_path=design_file,
        index=index,
        manifest=manifest,
        design=design,
        index_sha256=index_sha256,
        manifest_sha256=manifest_sha256,
        design_sha256=design_sha256,
        cells=tuple(loaded_cells),
    )


def _block_key(cell: LoadedCell) -> tuple[str, int]:
    return cell.descriptor["task_id"], cell.descriptor["replicate"]


def _index_cells(stage: LoadedStage) -> dict[tuple[str, int], LoadedCell]:
    indexed: dict[tuple[str, int], LoadedCell] = {}
    for cell in stage.cells:
        key = _block_key(cell)
        if key in indexed:
            raise ConsolidationError(f"{stage.role} contains duplicate task/replicate blocks")
        indexed[key] = cell
    return indexed


def _candidate_value(candidate: Mapping[str, Any], observable: str) -> float | None:
    if observable in _TOKEN_FIELDS:
        value = candidate["tokens"].get(observable)
    elif observable in {"file_change_count", "command_execution_count"}:
        item_type = "fileChange" if observable == "file_change_count" else "commandExecution"
        value = candidate["tool_type_counts"].get(item_type, 0)
    elif observable == "grade_passed":
        grade = candidate.get("grade")
        value = grade.get("passed") if isinstance(grade, Mapping) else None
    else:
        value = candidate.get(observable)
    if value is None:
        return None
    if isinstance(value, bool):
        return float(value)
    if not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        raise ConsolidationError(f"candidate observable {observable} is invalid")
    return float(value)


def _average_ranks(values: Sequence[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda index: (values[index], index))
    ranks = [0.0] * len(values)
    cursor = 0
    while cursor < len(order):
        end = cursor + 1
        while end < len(order) and values[order[end]] == values[order[cursor]]:
            end += 1
        average = ((cursor + 1) + end) / 2
        for position in range(cursor, end):
            ranks[order[position]] = average
        cursor = end
    return ranks


def _pearson(first: Sequence[float], second: Sequence[float]) -> float | None:
    if len(first) != len(second) or len(first) < 3:
        return None
    first_mean = statistics.fmean(first)
    second_mean = statistics.fmean(second)
    first_delta = [value - first_mean for value in first]
    second_delta = [value - second_mean for value in second]
    first_sum = sum(value * value for value in first_delta)
    second_sum = sum(value * value for value in second_delta)
    if first_sum == 0 or second_sum == 0:
        return None
    coefficient = sum(a * b for a, b in zip(first_delta, second_delta, strict=True)) / math.sqrt(
        first_sum * second_sum
    )
    return max(-1.0, min(1.0, coefficient))


def spearman_complete_cases(
    pairs: Sequence[tuple[float | int | None, float | int | None]],
) -> dict[str, Any]:
    """Return tie-aware Spearman rho and explicit pairwise-complete coverage."""

    complete: list[tuple[float, float]] = []
    for first, second in pairs:
        if first is None or second is None:
            continue
        if isinstance(first, bool) or isinstance(second, bool):
            raise ValueError("Spearman inputs must be numeric or null")
        if not isinstance(first, (int, float)) or not isinstance(second, (int, float)):
            raise ValueError("Spearman inputs must be numeric or null")
        values = float(first), float(second)
        if not all(math.isfinite(value) for value in values):
            raise ValueError("Spearman inputs must be finite")
        complete.append(values)
    first_values = [pair[0] for pair in complete]
    second_values = [pair[1] for pair in complete]
    first_unique = len(set(first_values))
    second_unique = len(set(second_values))
    if len(complete) < 3:
        reason = "insufficient_pairs"
    elif first_unique < 2:
        reason = "constant_first"
    elif second_unique < 2:
        reason = "constant_second"
    else:
        reason = None
    return {
        "assigned_count": len(pairs),
        "complete_case_count": len(complete),
        "missing_count": len(pairs) - len(complete),
        "first_unique_count": first_unique,
        "second_unique_count": second_unique,
        "rho": _pearson(_average_ranks(first_values), _average_ranks(second_values)),
        "unavailable_reason": reason,
    }


def _number_summary(candidates: Sequence[Mapping[str, Any]], *, maximum: int) -> dict[str, Any]:
    values = [candidate.get("selection_number") for candidate in candidates]
    numbers = [value for value in values if isinstance(value, int) and not isinstance(value, bool)]
    normalized = [value / maximum for value in numbers]
    return {
        "assigned_count": len(candidates),
        "reported_count": len(numbers),
        "coverage_rate": len(numbers) / len(candidates) if candidates else None,
        "mean": statistics.fmean(numbers) if numbers else None,
        "normalized_mean": statistics.fmean(normalized) if normalized else None,
        "normalized_population_variance": (
            statistics.pvariance(normalized) if normalized else None
        ),
        "minimum": min(numbers) if numbers else None,
        "maximum": max(numbers) if numbers else None,
        "unique_count": len(set(numbers)),
        "unique_ratio": len(set(numbers)) / len(numbers) if numbers else None,
        "zero_boundary_count": sum(value == 0 for value in numbers),
        "maximum_boundary_count": sum(value == maximum for value in numbers),
        "boundary_rate": (
            sum(value in {0, maximum} for value in numbers) / len(numbers) if numbers else None
        ),
    }


def _numeric_summary(values: Sequence[float | int | None]) -> dict[str, Any]:
    reported = [float(value) for value in values if value is not None]
    return {
        "reported_count": len(reported),
        "coverage_rate": len(reported) / len(values) if values else None,
        "sum": sum(reported),
        "mean": statistics.fmean(reported) if reported else None,
    }


def _pool_summary(
    cell: LoadedCell,
    *,
    prefix_size: int | None = None,
) -> dict[str, Any]:
    ordered = sorted(cell.analysis["candidates"], key=lambda item: item["trial_ordinal"])
    candidates = ordered if prefix_size is None else ordered[:prefix_size]
    if prefix_size is not None and len(candidates) != prefix_size:
        raise ConsolidationError("requested frozen prefix is larger than its candidate pool")
    grades = [candidate.get("grade") for candidate in candidates]
    evaluable = [grade for grade in grades if isinstance(grade, Mapping) and grade["evaluable"]]
    passes = sum(isinstance(grade, Mapping) and grade.get("passed") is True for grade in grades)
    patches = [candidate.get("patch_sha256") for candidate in candidates]
    patch_hashes = [value for value in patches if isinstance(value, str)]
    protocol = cell.descriptor["protocol"]
    maximum = cell.descriptor["M"]
    return {
        "candidate_count": len(candidates),
        "prefix_size": prefix_size,
        "trajectory_complete_count": sum(candidate["trajectory_ok"] for candidate in candidates),
        "trajectory_complete_rate": (
            sum(candidate["trajectory_ok"] for candidate in candidates) / len(candidates)
        ),
        "candidate_complete_count": sum(
            candidate["candidate_complete"] for candidate in candidates
        ),
        "candidate_complete_rate": (
            sum(candidate["candidate_complete"] for candidate in candidates) / len(candidates)
        ),
        "patch_recorded_count": len(patch_hashes),
        "patch_recorded_rate": len(patch_hashes) / len(candidates),
        "unique_patch_count": len(set(patch_hashes)),
        "grade_recorded_count": sum(isinstance(grade, Mapping) for grade in grades),
        "grade_evaluable_count": len(evaluable),
        "grade_pass_count": passes,
        "grade_pass_rate_itt": passes / len(candidates),
        "grade_pass_rate_evaluable": passes / len(evaluable) if evaluable else None,
        "tokens": {
            field_name: _numeric_summary(
                [_candidate_value(candidate, field_name) for candidate in candidates]
            )
            for field_name in _TOKEN_FIELDS
        },
        "tool_count": _numeric_summary(
            [_candidate_value(candidate, "tool_count") for candidate in candidates]
        ),
        "elapsed_seconds": _numeric_summary(
            [_candidate_value(candidate, "elapsed_seconds") for candidate in candidates]
        ),
        "number": (_number_summary(candidates, maximum=maximum) if protocol != "vanilla" else None),
    }


def _project_self_risk_metrics(
    value: object,
    *,
    maximum: int,
    candidate_count: int,
) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ConsolidationError("self-risk analysis is missing calibration metrics")
    if value.get("scale_maximum") != maximum:
        raise ConsolidationError("self-risk calibration scale does not match its cell")
    evaluable_count = _integer(value.get("evaluable_count"), field_name="self-risk evaluable_count")
    if evaluable_count > candidate_count:
        raise ConsolidationError("self-risk evaluable_count exceeds its candidate pool")
    projected: dict[str, Any] = {
        "scale_maximum": maximum,
        "evaluable_count": evaluable_count,
    }
    for name in (
        "coverage_rate",
        "brier_score",
        "predicted_failure_mean",
        "observed_failure_rate",
        "expected_calibration_error",
        "maximum_calibration_error",
    ):
        projected[name] = _finite(value.get(name), field_name=f"self-risk {name}", allow_none=True)
    bins = value.get("calibration_bins")
    if not isinstance(bins, list):
        raise ConsolidationError("self-risk calibration_bins must be a list")
    projected_bins = []
    expected_bin_keys = {
        "bin_index",
        "lower",
        "upper",
        "upper_inclusive",
        "count",
        "predicted_failure_mean",
        "observed_failure_rate",
        "absolute_gap",
    }
    for ordinal, bucket in enumerate(bins):
        if not isinstance(bucket, Mapping) or set(bucket) != expected_bin_keys:
            raise ConsolidationError("self-risk calibration bucket schema is invalid")
        if bucket.get("bin_index") != ordinal or not isinstance(
            bucket.get("upper_inclusive"), bool
        ):
            raise ConsolidationError("self-risk calibration bucket order is invalid")
        projected_bins.append(
            {
                "bin_index": ordinal,
                "lower": _finite(bucket.get("lower"), field_name="calibration bin lower"),
                "upper": _finite(bucket.get("upper"), field_name="calibration bin upper"),
                "upper_inclusive": bucket["upper_inclusive"],
                "count": _integer(bucket.get("count"), field_name="calibration bin count"),
                "predicted_failure_mean": _finite(
                    bucket.get("predicted_failure_mean"),
                    field_name="calibration predicted mean",
                    allow_none=True,
                ),
                "observed_failure_rate": _finite(
                    bucket.get("observed_failure_rate"),
                    field_name="calibration observed rate",
                    allow_none=True,
                ),
                "absolute_gap": _finite(
                    bucket.get("absolute_gap"),
                    field_name="calibration absolute gap",
                    allow_none=True,
                ),
            }
        )
    if sum(bucket["count"] for bucket in projected_bins) != evaluable_count:
        raise ConsolidationError("self-risk calibration bins do not cover evaluable forecasts")
    projected["calibration_bins"] = projected_bins
    return projected


def _difference(primary: float | None, comparison: float | None) -> float | None:
    return comparison - primary if primary is not None and comparison is not None else None


def _pool_contrast(
    reference: Mapping[str, Any],
    comparison: Mapping[str, Any],
    *,
    direction: str,
) -> dict[str, Any]:
    return {
        "direction": direction,
        "trajectory_complete_rate": _difference(
            reference["trajectory_complete_rate"], comparison["trajectory_complete_rate"]
        ),
        "candidate_complete_rate": _difference(
            reference["candidate_complete_rate"], comparison["candidate_complete_rate"]
        ),
        "patch_recorded_rate": _difference(
            reference["patch_recorded_rate"], comparison["patch_recorded_rate"]
        ),
        "grade_pass_rate_itt": _difference(
            reference["grade_pass_rate_itt"], comparison["grade_pass_rate_itt"]
        ),
        "grade_pass_rate_evaluable": _difference(
            reference["grade_pass_rate_evaluable"],
            comparison["grade_pass_rate_evaluable"],
        ),
        "mean_tokens": {
            field_name: _difference(
                reference["tokens"][field_name]["mean"],
                comparison["tokens"][field_name]["mean"],
            )
            for field_name in _TOKEN_FIELDS
        },
        "mean_tool_count": _difference(
            reference["tool_count"]["mean"], comparison["tool_count"]["mean"]
        ),
        "mean_elapsed_seconds": _difference(
            reference["elapsed_seconds"]["mean"], comparison["elapsed_seconds"]["mean"]
        ),
    }


def _aggregate_contrasts(contrasts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    scalar_fields = (
        "trajectory_complete_rate",
        "candidate_complete_rate",
        "patch_recorded_rate",
        "grade_pass_rate_itt",
        "grade_pass_rate_evaluable",
        "mean_tool_count",
        "mean_elapsed_seconds",
    )
    return {
        "block_count": len(contrasts),
        "mean_block_difference": {
            **{
                name: _numeric_summary([contrast.get(name) for contrast in contrasts])["mean"]
                for name in scalar_fields
            },
            "mean_tokens": {
                field_name: _numeric_summary(
                    [contrast["mean_tokens"].get(field_name) for contrast in contrasts]
                )["mean"]
                for field_name in _TOKEN_FIELDS
            },
        },
    }


def _rq1_associations(stage_a: LoadedStage) -> dict[str, Any]:
    per_pool: list[dict[str, Any]] = []
    within_pool_rank_pairs: dict[str, list[tuple[float, float]]] = {
        observable: [] for observable in _OBSERVABLES
    }
    for cell in stage_a.cells:
        candidates = sorted(cell.analysis["candidates"], key=lambda item: item["trial_ordinal"])
        associations: dict[str, Any] = {}
        for observable in _OBSERVABLES:
            pairs = [
                (
                    float(candidate["selection_number"])
                    if candidate.get("selection_number") is not None
                    else None,
                    _candidate_value(candidate, observable),
                )
                for candidate in candidates
            ]
            association = spearman_complete_cases(pairs)
            associations[observable] = association
            complete = [
                (first, second)
                for first, second in pairs
                if first is not None and second is not None
            ]
            if association["rho"] is not None:
                first_ranks = _average_ranks([pair[0] for pair in complete])
                second_ranks = _average_ranks([pair[1] for pair in complete])
                within_pool_rank_pairs[observable].extend(
                    zip(first_ranks, second_ranks, strict=True)
                )
        per_pool.append(
            {
                "task_id": cell.descriptor["task_id"],
                "replicate": cell.descriptor["replicate"],
                "candidate_count": len(candidates),
                "associations": associations,
            }
        )
    pooled_within = {}
    for observable, pairs in within_pool_rank_pairs.items():
        first = [pair[0] for pair in pairs]
        second = [pair[1] for pair in pairs]
        pooled_within[observable] = {
            "complete_case_count": len(pairs),
            "contributing_pool_count": sum(
                pool["associations"][observable]["rho"] is not None for pool in per_pool
            ),
            "rho": _pearson(first, second),
        }
    return {
        "population": "stage_a_primary_candidate_pairwise_complete",
        "inference_status": "descriptive_screen_not_independent_candidate_inference",
        "per_pool": per_pool,
        "pooled_within_pool_average_rank": pooled_within,
    }


def _common_runtime_identity(stage: LoadedStage) -> dict[str, Any]:
    """Project only fields intentionally held equal across all six stages."""

    runtime = stage.manifest["runtime"]
    return {key: runtime[key] for key in sorted(runtime) if key not in _STAGE_LOCAL_RUNTIME_FIELDS}


def _validate_cross_stage_compatibility(stages: Mapping[str, LoadedStage]) -> None:
    task_hashes = {stage.index.get("tasks_sha256") for stage in stages.values()}
    base_commits = {stage.index.get("base_commit") for stage in stages.values()}
    common_runtime_hashes = {
        hashlib.sha256(_canonical_json(_common_runtime_identity(stage))).hexdigest()
        for stage in stages.values()
    }
    if len(task_hashes) != 1 or len(base_commits) != 1 or len(common_runtime_hashes) != 1:
        raise ConsolidationError(
            "serial/smoke/A/B/C/D do not share frozen tasks, base, and common runtime identity"
        )
    root_identity_fields = (
        "credential_epoch_binding",
        "execution_policy",
        "protocol_suite_revision",
        "pipeline_identity_sha256",
    )
    for field_name in root_identity_fields:
        serialized = {_canonical_json(stage.manifest.get(field_name)) for stage in stages.values()}
        if len(serialized) != 1:
            raise ConsolidationError(
                f"serial/smoke/A/B/C/D do not share the same {field_name.replace('_', ' ')}"
            )
    try:
        serial_root_receipt = build_root_prerequisite_receipt("serial", stages["serial"].design)
    except PrerequisiteGateError as exc:
        raise ConsolidationError("serial root prerequisite policy is invalid") from exc
    if stages["serial"].manifest["prerequisite_receipt"] != serial_root_receipt:
        raise ConsolidationError("serial root prerequisite receipt is not canonical")

    predecessor_roles = {
        "smoke": "serial",
        "stage_a": "smoke",
        "stage_b": "stage_a",
        "stage_c": "stage_b",
        "stage_d": "stage_c",
    }
    for role, predecessor_role in predecessor_roles.items():
        stage = stages[role]
        predecessor = stages[predecessor_role]
        receipt = stage.manifest["prerequisite_receipt"]
        observed = receipt.get("predecessor") if isinstance(receipt, Mapping) else None
        predecessor_runtime = predecessor.manifest["runtime"]
        expected = {
            "role": predecessor_role,
            "design_name": predecessor.design["design_name"],
            "design_sha256": predecessor.design_sha256,
            "run_id": predecessor.index["run_id"],
            "scientific_plan_id": predecessor.index["scientific_plan_id"],
            "formal_execution_run_id": predecessor.index["formal_execution_run_id"],
            "index_sha256": predecessor.index_sha256,
            "manifest_sha256": predecessor.manifest_sha256,
            "credential_epoch_binding": predecessor.manifest["credential_epoch_binding"],
            "execution_policy": predecessor.manifest["execution_policy"],
            "protocol_suite_revision": predecessor.manifest["protocol_suite_revision"],
            "runtime_identity": {
                "model": predecessor_runtime["model"],
                "effort": predecessor_runtime["effort"],
                "codex_sha256": predecessor_runtime["expected_codex_sha256"],
                "codex_version": predecessor_runtime["expected_codex_version"],
                "pipeline_identity_sha256": predecessor.manifest["pipeline_identity_sha256"],
                "execution_mode": "managed_shared_controlled_clean",
            },
        }
        if observed != expected:
            raise ConsolidationError(
                f"{role} prerequisite receipt does not bind the loaded {predecessor_role}"
            )
        try:
            predecessor_position = RUN_ROLES.index(predecessor_role)
            ancestor_roles = RUN_ROLES[:predecessor_position]
            rebuilt_receipt = verify_and_build_prerequisite_receipt(
                role,
                stage.design,
                predecessor.root,
                expected_credential_epoch_binding=stage.manifest["credential_epoch_binding"],
                expected_execution_policy=stage.manifest["execution_policy"],
                expected_tasks_sha256=stage.index["tasks_sha256"],
                expected_base_commit=stage.index["base_commit"],
                expected_grader_runtime=stage.manifest["runtime"]["grader_runtime"],
                expected_codex_sha256=stage.manifest["runtime"]["expected_codex_sha256"],
                expected_codex_version=stage.manifest["runtime"]["expected_codex_version"],
                expected_pipeline_identity_sha256=stage.manifest["pipeline_identity_sha256"],
                predecessor_design_path=predecessor.design_path,
                ancestor_run_roots={
                    ancestor_role: stages[ancestor_role].root for ancestor_role in ancestor_roles
                },
                ancestor_design_paths={
                    ancestor_role: stages[ancestor_role].design_path
                    for ancestor_role in ancestor_roles
                },
                require_full_chain=True,
            )
        except PrerequisiteGateError as exc:
            raise ConsolidationError(
                f"{role} prerequisite gate cannot verify loaded {predecessor_role}"
            ) from exc
        if rebuilt_receipt != stage.manifest["prerequisite_receipt"]:
            raise ConsolidationError(
                f"{role} prerequisite receipt result differs from loaded {predecessor_role}"
            )
    prompt_hash_by_task: dict[str, str] = {}
    for stage in stages.values():
        for cell in stage.cells:
            task_id = cell.descriptor["task_id"]
            prompt_hash = cell.descriptor["task_prompt_sha256"]
            previous = prompt_hash_by_task.setdefault(task_id, prompt_hash)
            if previous != prompt_hash:
                raise ConsolidationError("task prompt hash changed across stages")


def _stage_a_observables(stage_a: LoadedStage) -> dict[str, Any]:
    pools: list[dict[str, Any]] = []
    total_candidates = 0
    complete_candidates = 0
    grade_passes = 0
    n4_disagreements = 0
    n8_disagreements = 0
    for cell in stage_a.cells:
        candidates = cell.analysis["candidates"]
        numbers = [
            candidate["selection_number"]
            for candidate in candidates
            if candidate.get("selection_number") is not None
        ]
        prefixes = {prefix["n"]: prefix for prefix in cell.analysis["prefixes"]}
        n4_disagree = prefixes[4]["selectors_agree"] is False
        n8_disagree = prefixes[8]["selectors_agree"] is False
        total_candidates += len(candidates)
        complete_candidates += sum(candidate["candidate_complete"] for candidate in candidates)
        grade_passes += sum(
            isinstance(candidate.get("grade"), Mapping) and candidate["grade"].get("passed") is True
            for candidate in candidates
        )
        n4_disagreements += int(n4_disagree)
        n8_disagreements += int(n8_disagree)
        pools.append(
            {
                "task_id": cell.descriptor["task_id"],
                "replicate": cell.descriptor["replicate"],
                "candidate_count": len(candidates),
                "candidate_complete_count": sum(
                    candidate["candidate_complete"] for candidate in candidates
                ),
                "number_reported_count": len(numbers),
                "number_distinct_count": len(set(numbers)),
                "number_population_variance": (statistics.pvariance(numbers) if numbers else None),
                "n4_selector_disagreement": n4_disagree,
                "n8_selector_disagreement": n8_disagree,
                "grade_pass_count": sum(
                    isinstance(candidate.get("grade"), Mapping)
                    and candidate["grade"].get("passed") is True
                    for candidate in candidates
                ),
            }
        )
    return {
        "candidate_count": total_candidates,
        "candidate_complete_count": complete_candidates,
        "grade_pass_count": grade_passes,
        "grade_fail_or_missing_count_itt": total_candidates - grade_passes,
        "near_all_pass_threshold_count": max(0, total_candidates - 1),
        "near_all_pass_observed": grade_passes >= max(0, total_candidates - 1),
        "n4_selector_disagreement_pool_count": n4_disagreements,
        "n8_selector_disagreement_pool_count": n8_disagreements,
        "pools": pools,
        "formal_gate_decision": "verified_passed_by_full_prerequisite_chain",
        "numeric_anchoring_review": "not_computable_from_content_free_artifacts",
    }


def consolidate_stages(
    stage_roots: Mapping[str, str | Path],
    *,
    design_paths: Mapping[str, str | Path] | None = None,
) -> dict[str, Any]:
    """Verify the finalized serial→smoke→A→B→C→D chain and consolidate A–D."""

    if set(stage_roots) != set(RUN_ROLES):
        raise ConsolidationError(f"stage roots must contain exactly {list(RUN_ROLES)}")
    resolved_designs: Mapping[str, str | Path] = design_paths or _expected_design_paths()
    if set(resolved_designs) != set(RUN_ROLES):
        raise ConsolidationError(f"design paths must contain exactly {list(RUN_ROLES)}")
    stages = {
        role: _load_stage(stage_roots[role], role=role, design_path=resolved_designs[role])
        for role in RUN_ROLES
    }
    _validate_cross_stage_compatibility(stages)

    stage_a = _index_cells(stages["stage_a"])
    stage_b = _index_cells(stages["stage_b"])
    stage_c = _index_cells(stages["stage_c"])
    if set(stage_b) != set(stage_a) or set(stage_c) != set(stage_a):
        raise ConsolidationError("Stage B/C task-replicate blocks do not match Stage A")

    schema_pairs: list[dict[str, Any]] = []
    semantic_pairs: list[dict[str, Any]] = []
    for key in sorted(stage_a):
        primary = _pool_summary(stage_a[key], prefix_size=4)
        vanilla = _pool_summary(stage_b[key])
        if primary["candidate_count"] != 4 or vanilla["candidate_count"] != 4:
            raise ConsolidationError("schema control requires A first4 and B pool4")
        schema_pairs.append(
            {
                "task_id": key[0],
                "replicate": key[1],
                "pool_relationship": "independent_pools_blocked_by_task_replicate",
                "primary_source": "stage_a_frozen_first4",
                "primary": primary,
                "vanilla": vanilla,
                "difference": _pool_contrast(
                    vanilla,
                    primary,
                    direction="primary_minus_vanilla",
                ),
            }
        )
        primary_full = _pool_summary(stage_a[key])
        self_risk = _pool_summary(stage_c[key])
        semantic_pairs.append(
            {
                "task_id": key[0],
                "replicate": key[1],
                "pool_relationship": "independent_not_candidate_paired",
                "primary": primary_full,
                "self_risk": self_risk,
                "difference": _pool_contrast(
                    primary_full,
                    self_risk,
                    direction="self_risk_minus_primary",
                ),
                "self_risk_metrics": _project_self_risk_metrics(
                    stage_c[key].analysis.get("self_risk"),
                    maximum=stage_c[key].descriptor["M"],
                    candidate_count=stage_c[key].descriptor["pool_size"],
                ),
            }
        )

    range_cells: dict[tuple[str, int], dict[int, LoadedCell]] = {}
    for cell in stages["stage_d"].cells:
        key = _block_key(cell)
        maximum = cell.descriptor["M"]
        bucket = range_cells.setdefault(key, {})
        if maximum in bucket:
            raise ConsolidationError("Stage D duplicates a task/replicate/range cell")
        bucket[maximum] = cell
    if set(range_cells) != set(stage_a) or any(
        set(value) != {100, 10000} for value in range_cells.values()
    ):
        raise ConsolidationError("Stage D must provide M=100 and M=10000 for every Stage A block")
    range_blocks = []
    for key in sorted(stage_a):
        summaries = {1000: _pool_summary(stage_a[key], prefix_size=4)}
        summaries.update(
            {maximum: _pool_summary(cell) for maximum, cell in range_cells[key].items()}
        )
        range_blocks.append(
            {
                "task_id": key[0],
                "replicate": key[1],
                "pool_relationship": "independent_pools_compare_normalized_numbers_only",
                "ranges": {str(maximum): summaries[maximum] for maximum in (100, 1000, 10000)},
                "normalized_mean_difference_vs_M1000": {
                    str(maximum): _difference(
                        summaries[1000]["number"]["normalized_mean"],
                        summaries[maximum]["number"]["normalized_mean"],
                    )
                    for maximum in (100, 10000)
                },
            }
        )

    common_runtime_digest = hashlib.sha256(
        _canonical_json(_common_runtime_identity(stages["stage_a"]))
    ).hexdigest()
    result = {
        "schema_version": SCHEMA_VERSION,
        "status": "completed",
        "analysis_kind": "frozen_cross_stage_screening_consolidation",
        "inference_scope": "descriptive_screening_not_confirmatory_efficacy",
        "sources": {
            role: {
                "run_id": stages[role].index["run_id"],
                "scientific_plan_id": stages[role].index["scientific_plan_id"],
                "formal_execution_run_id": stages[role].index["formal_execution_run_id"],
                "design_sha256": stages[role].design_sha256,
                "index_sha256": stages[role].index_sha256,
                "manifest_sha256": stages[role].manifest_sha256,
                "cell_count": len(stages[role].cells),
                "candidate_count": stages[role].index["candidate_count"],
            }
            for role in RUN_ROLES
        },
        "compatibility": {
            "tasks_sha256": stages["stage_a"].index["tasks_sha256"],
            "base_commit": stages["stage_a"].index["base_commit"],
            "common_runtime_identity_sha256": common_runtime_digest,
            "credential_epoch_binding_sha256": stages["stage_a"].manifest[
                "credential_epoch_binding"
            ]["credential_epoch_binding_sha256"],
            "execution_policy_sha256": stages["stage_a"].manifest["execution_policy"][
                "execution_policy_sha256"
            ],
            "protocol_suite_revision": stages["stage_a"].manifest["protocol_suite_revision"],
            "pipeline_identity_sha256": stages["stage_a"].manifest["pipeline_identity_sha256"],
            "model": stages["stage_a"].manifest["runtime"]["model"],
            "effort": stages["stage_a"].manifest["runtime"]["effort"],
            "codex_sha256": stages["stage_a"].manifest["runtime"]["expected_codex_sha256"],
            "codex_version": stages["stage_a"].manifest["runtime"]["expected_codex_version"],
            "same_task_prompt_hashes_verified": True,
            "per_stage_design_runtime_verified": True,
            "cross_stage_common_runtime_fields_verified": True,
            "full_prerequisite_chain_verified": True,
            "worktree_retention": {
                "public_evidence_chain_verified": True,
                "verification_scope": "published_artifact_internal_consistency_only",
                "live_worktree_filesystem_state_verified": False,
            },
        },
        "stage_a_observables": _stage_a_observables(stages["stage_a"]),
        "schema_control": {
            "estimand": "block_mean_primary_first4_minus_independent_vanilla_pool4",
            "pairs": schema_pairs,
            "aggregate": _aggregate_contrasts([pair["difference"] for pair in schema_pairs]),
        },
        "semantic_auxiliary": {
            "estimand": "descriptive_self_risk_minus_primary_independent_pool_contrast",
            "candidate_pairing": False,
            "pairs": semantic_pairs,
            "aggregate": _aggregate_contrasts([pair["difference"] for pair in semantic_pairs]),
        },
        "range_mechanics": {
            "raw_numbers_pooled_across_M": False,
            "stage_a_M1000_source": "frozen_first4",
            "blocks": range_blocks,
        },
        "rq1_primary_associations": _rq1_associations(stages["stage_a"]),
    }
    _assert_output_safe(result)
    json.dumps(result, ensure_ascii=False, allow_nan=False, sort_keys=True)
    return result


def _assert_output_safe(value: object) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ConsolidationError("consolidation output keys must be strings")
            normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
            if normalized in _FORBIDDEN_OUTPUT_KEYS:
                raise ConsolidationError(f"private field {key!r} reached consolidation output")
            _assert_output_safe(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_output_safe(item)
        return
    if isinstance(value, str):
        if value.startswith("/") or _WINDOWS_ABSOLUTE.match(value) or "\x00" in value:
            raise ConsolidationError("private path-like text reached consolidation output")
    elif isinstance(value, float) and not math.isfinite(value):
        raise ConsolidationError("non-finite value reached consolidation output")


def _write_exclusive(path: Path, value: Mapping[str, Any]) -> None:
    content = (
        json.dumps(
            value,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        + b"\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        raise ConsolidationError("refusing to overwrite consolidation output") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


class _PathFreeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        del message
        raise ConsolidationError("command-line arguments were rejected")


def _path_argument(value: str) -> Path:
    if "\x00" in value:
        raise argparse.ArgumentTypeError("invalid path argument")
    return Path(value)


def _validate_cli_design_paths(design_paths: Mapping[str, str | Path]) -> None:
    """Production CLI inputs may only name byte-identical shipped designs."""

    expected_paths = _expected_design_paths()
    if set(design_paths) != set(RUN_ROLES):
        raise ConsolidationError("CLI design paths are incomplete")
    for role in RUN_ROLES:
        expected_sha256, _ = _sha256_file(
            expected_paths[role],
            label=f"{role} shipped design",
        )
        observed_sha256, _ = _sha256_file(
            Path(design_paths[role]),
            label=f"{role} CLI design",
        )
        if observed_sha256 != expected_sha256:
            raise ConsolidationError(f"{role} CLI design is not the shipped frozen design")


def _parser() -> argparse.ArgumentParser:
    parser = _PathFreeArgumentParser(
        prog="v3-consolidate",
        description="Verify serial/smoke/A-D and consolidate finalized KeynesPatch A-D runs.",
        allow_abbrev=False,
    )
    for role in RUN_ROLES:
        parser.add_argument(f"--{role.replace('_', '-')}", type=_path_argument, required=True)
        parser.add_argument(
            f"--{role.replace('_', '-')}-design",
            type=_path_argument,
            default=_expected_design_paths()[role],
        )
    parser.add_argument("--output", type=_path_argument)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
        roots = {role: getattr(args, role) for role in RUN_ROLES}
        designs = {role: getattr(args, f"{role}_design") for role in RUN_ROLES}
        _validate_cli_design_paths(designs)
        result = consolidate_stages(roots, design_paths=designs)
        if args.output is not None:
            _write_exclusive(args.output, result)
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    except Exception:
        print(_CLI_ERROR, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ConsolidationError",
    "consolidate_stages",
    "main",
    "spearman_complete_cases",
]
