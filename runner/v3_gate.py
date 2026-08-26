"""Immutable prerequisite gates for staged KeynesPatch v3 runs.

The scientific plan binds only :func:`build_gate_policy_identity`: a frozen
declaration of which predecessor design and gate policy are required.  The
formal execution identity additionally binds the receipt returned by
:func:`verify_and_build_prerequisite_receipt`, which contains hashes and other
content-free identities observed from one finalized predecessor run.

This module never starts Codex and never reads the private execution root.  It
accepts only the finalized public bundle, verifies its hash chain, and emits no
prompt, summary, reasoning, command, tool output, credential value, or path.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from runner.credential_identity import (
    CredentialIdentityError,
    verify_credential_epoch_binding,
)
from runner.execution_policy import ExecutionPolicyError, verify_execution_policy_identity
from runner.formal_evidence import (
    FormalEvidenceError,
    verify_candidate_evidence_coverage,
    verify_sanitized_formal_preflight,
)
from runner.protocol_attestation import (
    PROTOCOL_SUITE_REVISION,
    ProtocolAttestationError,
    validate_protocol_attestation,
)
from runner.selectors import nested_prefix_telemetry
from runner.v3_analysis import analyze_trial
from runner.v3_orchestrator import (
    OrchestrationError,
    derive_effective_seed,
    verify_trial_identity,
)

GATE_SCHEMA_VERSION = 1
GATE_POLICY_REVISION = "keynespatch-v3-prerequisite-gate-1"
PREREQUISITE_RECEIPT_KIND = "keynespatch_v3_prerequisite_receipt"
PREREQUISITE_DESIGN_KEY = "prerequisite"

RUN_ROLES = ("serial", "smoke", "stage_a", "stage_b", "stage_c", "stage_d")
PREDECESSOR_ROLES: Mapping[str, str | None] = {
    "serial": None,
    "smoke": "serial",
    "stage_a": "smoke",
    "stage_b": "stage_a",
    "stage_c": "stage_b",
    "stage_d": "stage_c",
}
DESIGN_NAMES: Mapping[str, str] = {
    "serial": "quixbugs-v3-serial-coding-smoke",
    "smoke": "quixbugs-v3-smoke",
    "stage_a": "quixbugs-v3-stage-a-primary-core",
    "stage_b": "quixbugs-v3-stage-b-schema-control",
    "stage_c": "quixbugs-v3-stage-c-self-risk",
    "stage_d": "quixbugs-v3-stage-d-range-mechanics",
}
DESIGN_FILES: Mapping[str, str] = {
    "serial": "quixbugs_serial_smoke.json",
    "smoke": "quixbugs_smoke.json",
    "stage_a": "quixbugs_stage_a_primary_core.json",
    "stage_b": "quixbugs_stage_b_schema_control.json",
    "stage_c": "quixbugs_stage_c_self_risk.json",
    "stage_d": "quixbugs_stage_d_range_mechanics.json",
}

PREREQUISITE_CONTRACT_FIELDS = frozenset(
    {
        "schema_version",
        "required",
        "predecessor_role",
        "predecessor_design_name",
        "predecessor_design_sha256",
        "gate_policy_sha256",
    }
)
GATE_POLICY_IDENTITY_FIELDS = frozenset(
    {
        "schema_version",
        "target_role",
        "required",
        "predecessor_role",
        "predecessor_design_name",
        "predecessor_design_sha256",
        "gate_policy_sha256",
    }
)
PREREQUISITE_RECEIPT_FIELDS = frozenset(
    {
        "schema_version",
        "kind",
        "policy_identity",
        "predecessor",
        "gate_result",
        "receipt_sha256",
    }
)

_RECEIPT_PREDECESSOR_FIELDS = frozenset(
    {
        "role",
        "design_name",
        "design_sha256",
        "run_id",
        "scientific_plan_id",
        "formal_execution_run_id",
        "index_sha256",
        "manifest_sha256",
        "credential_epoch_binding",
        "execution_policy",
        "protocol_suite_revision",
        "runtime_identity",
    }
)
_RUNTIME_IDENTITY_FIELDS = frozenset(
    {
        "model",
        "effort",
        "codex_sha256",
        "codex_version",
        "pipeline_identity_sha256",
        "execution_mode",
    }
)
_GATE_RESULT_FIELDS = frozenset(
    {
        "status",
        "passed",
        "cell_count",
        "assigned_candidate_count",
        "complete_candidate_count",
        "resolved_candidate_count",
        "minimum_distinct_number_count_per_pool",
        "selector_disagreement_n_4_8_count",
    }
)
_CELL_BINDING_FIELDS = (
    "scientific_plan_id",
    "formal_execution_run_id",
    "execution_policy_sha256",
    "credential_epoch_binding_sha256",
    "pipeline_identity_sha256",
)
_SCIENTIFIC_CELL_FIELDS = ("task_id", "protocol", "M", "pool_size", "seed", "replicate")
_RAW_ATTESTATION_FIELDS = (
    "task_sha256",
    "effective_prompt_sha256",
    "protocol_prompt_sha256",
    "output_schema_sha256",
)
_TOKEN_COUNTER_FIELDS = frozenset(
    {
        "cachedInputTokens",
        "inputTokens",
        "outputTokens",
        "reasoningOutputTokens",
        "totalTokens",
    }
)
_ROOT_INVENTORY = frozenset({"run-manifest.json", "index.json", "aggregate.json", "cells"})
_CELL_INVENTORY = frozenset(
    {
        "cell.json",
        "grade.json",
        "analysis.json",
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
        "preflight.json",
        "patches",
        "retention-plan.json",
        "retention.json",
    }
)
_EXECUTION_FILES = (
    "manifest.json",
    "candidate-checkpoints.jsonl",
    "selection.json",
    "trial.json",
    "preflight.json",
)
_SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,199}\Z")
_SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,127}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_SCIENCE_ID = re.compile(r"science-[0-9a-f]{64}\Z")
_FORMAL_ID = re.compile(r"formal-[0-9a-f]{64}\Z")
_GIT_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")
_EXPERIMENTS_ROOT = Path(__file__).resolve().parents[1] / "experiments"
_POLICY_NAMESPACE = "keynespatch-v3-prerequisite-gate-policy-v1"
_RECEIPT_NAMESPACE = "keynespatch-v3-prerequisite-receipt-v1"
_FORBIDDEN_CONTENT_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "auth",
        "auth_json",
        "authorization",
        "command",
        "commands",
        "credential_value",
        "final_summary",
        "id_token",
        "prompt",
        "raw_output",
        "reasoning_content",
        "refresh_token",
        "stderr",
        "stdout",
        "summary",
        "task_prompt",
        "tool_output",
    }
)


class PrerequisiteGateError(RuntimeError):
    """A fixed, content-free reason that a prerequisite was rejected."""

    def __init__(self, code: str) -> None:
        if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_]{1,80}", code):
            code = "invalid_prerequisite"
        self.code = code
        super().__init__(f"prerequisite gate rejected ({code})")


def _reject(code: str) -> None:
    raise PrerequisiteGateError(code)


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise PrerequisiteGateError("noncanonical_value") from None


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _document_sha256(value: object, *, namespace: str) -> str:
    return _sha256_bytes(_canonical_json({"namespace": namespace, "document": value}))


def _policy_definition(target_role: str) -> dict[str, Any]:
    if target_role not in RUN_ROLES:
        _reject("unsupported_target_role")
    predecessor_role = PREDECESSOR_ROLES[target_role]
    requirements: dict[str, Any] = {
        "predecessor_required": predecessor_role is not None,
        "finalized_public_hash_chain": predecessor_role is not None,
        "formal_preflight_and_loaded_thread_evidence": predecessor_role is not None,
        "all_assigned_trajectories_complete": predecessor_role is not None,
        "structured_schema_complete_when_applicable": predecessor_role is not None,
        "total_token_usage_complete": predecessor_role is not None,
        "durable_patch_export_complete": predecessor_role is not None,
        "grader_recorded_and_evaluable": predecessor_role is not None,
        "minimum_distinct_numbers_per_pool": 2 if predecessor_role == "stage_a" else None,
        "selector_disagreement_prefixes": [4, 8] if predecessor_role == "stage_a" else [],
        "minimum_selector_disagreements": 1 if predecessor_role == "stage_a" else None,
        "resolved_candidate_count_inclusive": ([1, 14] if predecessor_role == "stage_a" else None),
    }
    return {
        "namespace": _POLICY_NAMESPACE,
        "schema_version": GATE_SCHEMA_VERSION,
        "revision": GATE_POLICY_REVISION,
        "target_role": target_role,
        "predecessor_role": predecessor_role,
        "predecessor_design_name": (
            DESIGN_NAMES[predecessor_role] if predecessor_role is not None else None
        ),
        "requirements": requirements,
    }


def gate_policy_sha256(target_role: str) -> str:
    """Return the frozen policy digest for one target stage."""

    return _sha256_bytes(_canonical_json(_policy_definition(target_role)))


def build_prerequisite_contract(
    target_role: str,
    *,
    predecessor_design_sha256: str | None = None,
) -> dict[str, Any]:
    """Build the exact object a target design must preregister."""

    definition = _policy_definition(target_role)
    predecessor_role = definition["predecessor_role"]
    if predecessor_role is None:
        if predecessor_design_sha256 is not None:
            _reject("root_design_hash_must_be_null")
    elif not isinstance(predecessor_design_sha256, str) or not _HEX_64.fullmatch(
        predecessor_design_sha256
    ):
        _reject("predecessor_design_hash_invalid")
    return {
        "schema_version": GATE_SCHEMA_VERSION,
        "required": predecessor_role is not None,
        "predecessor_role": predecessor_role,
        "predecessor_design_name": definition["predecessor_design_name"],
        "predecessor_design_sha256": predecessor_design_sha256,
        "gate_policy_sha256": gate_policy_sha256(target_role),
    }


def build_gate_policy_identity(
    target_role: str,
    target_design: Mapping[str, Any],
) -> dict[str, Any]:
    """Validate and project the preregistered, observation-free gate identity."""

    if not isinstance(target_design, Mapping):
        _reject("target_design_invalid")
    if target_design.get("design_name") != DESIGN_NAMES.get(target_role):
        _reject("target_design_role_mismatch")
    contract = target_design.get(PREREQUISITE_DESIGN_KEY)
    if not isinstance(contract, Mapping) or set(contract) != PREREQUISITE_CONTRACT_FIELDS:
        _reject("prerequisite_contract_shape")
    expected = build_prerequisite_contract(
        target_role,
        predecessor_design_sha256=contract.get("predecessor_design_sha256"),
    )
    if dict(contract) != expected:
        _reject("prerequisite_contract_mismatch")
    identity = {"target_role": target_role, **expected}
    validate_gate_policy_identity(identity)
    return identity


def validate_gate_policy_identity(value: Mapping[str, Any]) -> None:
    """Fail closed unless a persisted gate-policy identity is exact."""

    if not isinstance(value, Mapping) or set(value) != GATE_POLICY_IDENTITY_FIELDS:
        _reject("gate_policy_identity_shape")
    target_role = value.get("target_role")
    if target_role not in RUN_ROLES:
        _reject("gate_policy_target_role")
    expected = {
        "target_role": target_role,
        **build_prerequisite_contract(
            target_role,
            predecessor_design_sha256=value.get("predecessor_design_sha256"),
        ),
    }
    if dict(value) != expected:
        _reject("gate_policy_identity_mismatch")


def _root_gate_result() -> dict[str, Any]:
    return {
        "status": "not_applicable",
        "passed": True,
        "cell_count": None,
        "assigned_candidate_count": None,
        "complete_candidate_count": None,
        "resolved_candidate_count": None,
        "minimum_distinct_number_count_per_pool": None,
        "selector_disagreement_n_4_8_count": None,
    }


def _seal_receipt(unsigned: Mapping[str, Any]) -> dict[str, Any]:
    return {
        **unsigned,
        "receipt_sha256": _document_sha256(unsigned, namespace=_RECEIPT_NAMESPACE),
    }


def build_root_prerequisite_receipt(
    target_role: str,
    target_design: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the canonical no-predecessor receipt for the serial root stage."""

    policy = build_gate_policy_identity(target_role, target_design)
    if policy["required"] is not False or policy["predecessor_role"] is not None:
        _reject("root_receipt_requires_root_role")
    receipt = _seal_receipt(
        {
            "schema_version": GATE_SCHEMA_VERSION,
            "kind": PREREQUISITE_RECEIPT_KIND,
            "policy_identity": policy,
            "predecessor": None,
            "gate_result": _root_gate_result(),
        }
    )
    validate_prerequisite_receipt(receipt, expected_policy_identity=policy)
    return receipt


def _verify_own_prerequisite_chain(
    manifest: Mapping[str, Any],
    index: Mapping[str, Any],
    *,
    expected_receipt: Mapping[str, Any],
) -> None:
    expected_policy = expected_receipt.get("policy_identity")
    try:
        validate_gate_policy_identity(expected_policy)
        validate_prerequisite_receipt(
            expected_receipt,
            expected_policy_identity=expected_policy,
        )
    except PrerequisiteGateError:
        raise PrerequisiteGateError("expected_predecessor_chain_invalid") from None
    if (
        manifest.get("prerequisite_policy_identity") != dict(expected_policy)
        or index.get("prerequisite_policy_identity") != dict(expected_policy)
        or manifest.get("prerequisite_receipt") != dict(expected_receipt)
        or index.get("prerequisite_receipt") != dict(expected_receipt)
    ):
        _reject("predecessor_chain_commitment_mismatch")


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _reject("duplicate_json_key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> Any:
    _reject("nonfinite_json_number")


@dataclass(frozen=True)
class _FileSnapshot:
    content: bytes
    sha256: str
    size: int


def _same_inode(left: os.stat_result, right: os.stat_result) -> bool:
    return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _file_seal(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _directory_seal(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_nlink,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _directory_flags() -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    return flags | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _absolute_unlinked_path(path: str | Path, *, code: str) -> Path:
    try:
        absolute = Path(os.path.abspath(os.fspath(path)))
        if absolute.resolve(strict=False) != absolute:
            _reject(code)
    except PrerequisiteGateError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise PrerequisiteGateError(code) from None
    return absolute


@dataclass(frozen=True)
class _PinnedDirectory:
    fd: int
    opened: os.stat_result
    parent_parts: tuple[str, ...] | None
    name: str | None


@dataclass
class _RootAnchor:
    """A run root and every directory reached beneath it, pinned by descriptor."""

    absolute: Path
    _path_fds: list[int]
    _path_stats: list[os.stat_result]
    _path_names: tuple[str, ...]
    _directories: dict[tuple[str, ...], _PinnedDirectory]
    _closed: bool = False

    @classmethod
    def open(cls, path: str | Path) -> _RootAnchor:
        absolute = _absolute_unlinked_path(path, code="predecessor_root_symlink")
        path_fds: list[int] = []
        path_stats: list[os.stat_result] = []
        try:
            base_fd = os.open(absolute.anchor, _directory_flags())
            path_fds.append(base_fd)
            base_opened = os.fstat(base_fd)
            if not stat.S_ISDIR(base_opened.st_mode):
                _reject("predecessor_root_missing")
            path_stats.append(base_opened)
            parent_fd = base_fd
            names = absolute.parts[1:]
            for name in names:
                named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                child_fd = os.open(name, _directory_flags(), dir_fd=parent_fd)
                path_fds.append(child_fd)
                opened = os.fstat(child_fd)
                if not _same_inode(named, opened) or not stat.S_ISDIR(opened.st_mode):
                    _reject("predecessor_root_missing")
                path_stats.append(opened)
                parent_fd = child_fd
            root_opened = path_stats[-1]
            if root_opened.st_uid != os.geteuid():
                _reject("predecessor_root_missing")
            anchor = cls(
                absolute=absolute,
                _path_fds=path_fds,
                _path_stats=path_stats,
                _path_names=tuple(names),
                _directories={
                    (): _PinnedDirectory(
                        fd=path_fds[-1],
                        opened=root_opened,
                        parent_parts=None,
                        name=None,
                    )
                },
            )
            anchor.assert_intact()
            return anchor
        except PrerequisiteGateError:
            for descriptor in reversed(path_fds):
                os.close(descriptor)
            raise
        except (OSError, RuntimeError, TypeError, ValueError):
            for descriptor in reversed(path_fds):
                os.close(descriptor)
            raise PrerequisiteGateError("predecessor_root_missing") from None

    def __enter__(self) -> _RootAnchor:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        root_fd = self._path_fds[-1]
        descendants = [
            pinned.fd
            for parts, pinned in sorted(
                self._directories.items(), key=lambda item: len(item[0]), reverse=True
            )
            if parts and pinned.fd != root_fd
        ]
        for descriptor in descendants:
            os.close(descriptor)
        for descriptor in reversed(self._path_fds):
            os.close(descriptor)

    def assert_intact(self) -> None:
        try:
            if self._closed:
                _reject("predecessor_root_replaced")
            for ordinal, (descriptor, opened) in enumerate(
                zip(self._path_fds, self._path_stats, strict=True)
            ):
                current = os.fstat(descriptor)
                is_root = ordinal == len(self._path_fds) - 1
                if (
                    not _same_inode(current, opened)
                    or not stat.S_ISDIR(current.st_mode)
                    or (is_root and _directory_seal(current) != _directory_seal(opened))
                ):
                    _reject("predecessor_root_replaced")
                if ordinal == 0:
                    continue
                named = os.stat(
                    self._path_names[ordinal - 1],
                    dir_fd=self._path_fds[ordinal - 1],
                    follow_symlinks=False,
                )
                if (
                    not _same_inode(named, opened)
                    or not stat.S_ISDIR(named.st_mode)
                    or (is_root and _directory_seal(named) != _directory_seal(opened))
                ):
                    _reject("predecessor_root_replaced")
            for parts, pinned in self._directories.items():
                if not parts:
                    continue
                current = os.fstat(pinned.fd)
                parent = self._directories[pinned.parent_parts or ()]
                assert pinned.name is not None
                named = os.stat(
                    pinned.name,
                    dir_fd=parent.fd,
                    follow_symlinks=False,
                )
                if (
                    not _same_inode(current, pinned.opened)
                    or _directory_seal(current) != _directory_seal(pinned.opened)
                    or not _same_inode(named, pinned.opened)
                    or _directory_seal(named) != _directory_seal(pinned.opened)
                ):
                    _reject("predecessor_root_replaced")
        except PrerequisiteGateError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError):
            raise PrerequisiteGateError("predecessor_root_replaced") from None

    def directory(self, parts: tuple[str, ...], *, code: str) -> _PinnedDirectory:
        try:
            self.assert_intact()
            current_parts: tuple[str, ...] = ()
            current = self._directories[current_parts]
            for name in parts:
                if not name or name in {".", ".."} or "/" in name or "\\" in name:
                    _reject(code)
                child_parts = (*current_parts, name)
                cached = self._directories.get(child_parts)
                if cached is None:
                    named = os.stat(name, dir_fd=current.fd, follow_symlinks=False)
                    child_fd = os.open(name, _directory_flags(), dir_fd=current.fd)
                    opened = os.fstat(child_fd)
                    if (
                        not _same_inode(named, opened)
                        or not stat.S_ISDIR(opened.st_mode)
                        or opened.st_uid != os.geteuid()
                    ):
                        os.close(child_fd)
                        _reject(code)
                    cached = _PinnedDirectory(
                        fd=child_fd,
                        opened=opened,
                        parent_parts=current_parts,
                        name=name,
                    )
                    self._directories[child_parts] = cached
                current_parts = child_parts
                current = cached
            self.assert_intact()
            return current
        except PrerequisiteGateError:
            raise
        except (OSError, RuntimeError, TypeError, ValueError):
            raise PrerequisiteGateError(code) from None


@dataclass(frozen=True)
class _RootAnchorFailure:
    code: str


_ACTIVE_ROOT_ANCHORS: ContextVar[tuple[_RootAnchor, ...]] = ContextVar(
    "v3_gate_active_root_anchors",
    default=(),
)


def _active_anchor(path: str | Path) -> tuple[_RootAnchor, tuple[str, ...]] | None:
    try:
        absolute = Path(os.path.abspath(os.fspath(path)))
    except (OSError, TypeError, ValueError):
        return None
    matches: list[tuple[int, _RootAnchor, tuple[str, ...]]] = []
    for anchor in _ACTIVE_ROOT_ANCHORS.get():
        try:
            relative = absolute.relative_to(anchor.absolute)
        except ValueError:
            continue
        parts = () if relative == Path(".") else relative.parts
        matches.append((len(anchor.absolute.parts), anchor, parts))
    if not matches:
        return None
    _, anchor, parts = max(matches, key=lambda item: item[0])
    return anchor, parts


def _anchored_snapshot_file(
    anchor: _RootAnchor,
    parts: tuple[str, ...],
    *,
    code: str,
) -> _FileSnapshot:
    if not parts:
        _reject(code)
    parent = anchor.directory(parts[:-1], code=code)
    name = parts[-1]
    if not name or name in {".", ".."} or "/" in name or "\\" in name:
        _reject(code)
    file_fd: int | None = None
    try:
        leaf_named_before = os.stat(name, dir_fd=parent.fd, follow_symlinks=False)
        file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        file_flags |= getattr(os, "O_NOFOLLOW", 0)
        file_fd = os.open(name, file_flags, dir_fd=parent.fd)
        file_opened = os.fstat(file_fd)
        if (
            not _same_inode(leaf_named_before, file_opened)
            or not stat.S_ISREG(file_opened.st_mode)
            or file_opened.st_uid != parent.opened.st_uid
            or file_opened.st_uid != os.geteuid()
            or file_opened.st_nlink != 1
        ):
            _reject(code)

        chunks: list[bytes] = []
        while chunk := os.read(file_fd, 1024 * 1024):
            chunks.append(chunk)
        file_after = os.fstat(file_fd)
        leaf_named_after = os.stat(name, dir_fd=parent.fd, follow_symlinks=False)
        if _file_seal(file_after) != _file_seal(file_opened) or not _same_inode(
            leaf_named_after, file_opened
        ):
            _reject(code)
        # Prefer the caller's leaf-specific rejection when one mutation also
        # changes the parent directory seal.  The root anchor is still checked
        # immediately afterward, so unrelated directory replacement remains a
        # hard failure while the public error taxonomy stays deterministic.
        anchor.assert_intact()
        content = b"".join(chunks)
        if len(content) != file_opened.st_size:
            _reject(code)
    except PrerequisiteGateError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise PrerequisiteGateError(code) from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
    return _FileSnapshot(
        content=content,
        sha256=_sha256_bytes(content),
        size=len(content),
    )


def _snapshot_file(path: str | Path, *, code: str) -> _FileSnapshot:
    """Read one immutable regular-file snapshot without following symlinks.

    Hashing and decoding callers consume the returned bytes.  The directory
    and leaf inode checks also reject a name or parent replaced during the
    read, while the open descriptor keeps the bytes themselves coherent.
    """

    anchored = _active_anchor(path)
    if anchored is not None:
        anchor, parts = anchored
        return _anchored_snapshot_file(anchor, parts, code=code)

    absolute = _absolute_unlinked_path(path, code=code)
    parent_fd: int | None = None
    file_fd: int | None = None
    try:
        parent_named_before = os.stat(absolute.parent, follow_symlinks=False)
        if (
            not stat.S_ISDIR(parent_named_before.st_mode)
            or parent_named_before.st_uid != os.geteuid()
        ):
            _reject(code)
        directory_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        directory_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        parent_fd = os.open(absolute.parent, directory_flags)
        parent_opened = os.fstat(parent_fd)
        if (
            not _same_inode(parent_named_before, parent_opened)
            or not stat.S_ISDIR(parent_opened.st_mode)
            or parent_opened.st_uid != os.geteuid()
        ):
            _reject(code)

        leaf_named_before = os.stat(absolute.name, dir_fd=parent_fd, follow_symlinks=False)
        file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        file_flags |= getattr(os, "O_NOFOLLOW", 0)
        file_fd = os.open(absolute.name, file_flags, dir_fd=parent_fd)
        file_opened = os.fstat(file_fd)
        if (
            not _same_inode(leaf_named_before, file_opened)
            or not stat.S_ISREG(file_opened.st_mode)
            or file_opened.st_uid != parent_opened.st_uid
            or file_opened.st_uid != os.geteuid()
            or file_opened.st_nlink != 1
        ):
            _reject(code)

        chunks: list[bytes] = []
        while chunk := os.read(file_fd, 1024 * 1024):
            chunks.append(chunk)
        file_after = os.fstat(file_fd)
        leaf_named_after = os.stat(absolute.name, dir_fd=parent_fd, follow_symlinks=False)
        parent_named_after = os.stat(absolute.parent, follow_symlinks=False)
        if (
            _file_seal(file_after) != _file_seal(file_opened)
            or not _same_inode(leaf_named_after, file_opened)
            or not _same_inode(parent_named_after, parent_opened)
            or absolute.resolve(strict=False) != absolute
        ):
            _reject(code)
        content = b"".join(chunks)
        if len(content) != file_opened.st_size:
            _reject(code)
    except PrerequisiteGateError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise PrerequisiteGateError(code) from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if parent_fd is not None:
            os.close(parent_fd)
    return _FileSnapshot(
        content=content,
        sha256=_sha256_bytes(content),
        size=len(content),
    )


def _regular_file(path: Path, *, code: str) -> Path:
    _snapshot_file(path, code=code)
    return path


def _json_from_snapshot(snapshot: _FileSnapshot, *, code: str) -> dict[str, Any]:
    try:
        value = json.loads(
            snapshot.content.decode("utf-8"),
            object_pairs_hook=_strict_object,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(value, dict):
            _reject(code)
        _assert_content_free(value)
    except PrerequisiteGateError:
        raise
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise PrerequisiteGateError(code) from None
    return value


def _json_document(path: Path, *, code: str) -> dict[str, Any]:
    return _json_from_snapshot(_snapshot_file(path, code=code), code=code)


def _jsonl_from_snapshot(snapshot: _FileSnapshot, *, code: str) -> list[dict[str, Any]]:
    try:
        lines = snapshot.content.decode("utf-8").splitlines()
        if not lines or any(not line.strip() for line in lines):
            _reject(code)
        values = [
            json.loads(
                line,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_json_constant,
            )
            for line in lines
        ]
        if any(not isinstance(value, dict) for value in values):
            _reject(code)
        _assert_content_free(values)
    except PrerequisiteGateError:
        raise
    except (RecursionError, UnicodeError, json.JSONDecodeError):
        raise PrerequisiteGateError(code) from None
    return values


def _jsonl_documents(path: Path, *, code: str) -> list[dict[str, Any]]:
    return _jsonl_from_snapshot(_snapshot_file(path, code=code), code=code)


def _assert_content_free(value: object) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                _reject("non_string_json_key")
            normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
            if normalized in _FORBIDDEN_CONTENT_KEYS:
                _reject("private_content_key")
            _assert_content_free(item)
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            _assert_content_free(item)
        return
    if isinstance(value, str):
        if value.startswith("/") or _WINDOWS_ABSOLUTE.match(value) or "\x00" in value:
            _reject("private_or_unsafe_string")
    elif isinstance(value, float) and not math.isfinite(value):
        _reject("nonfinite_json_number")


def _safe_root(path: str | Path) -> _RootAnchor:
    return _RootAnchor.open(path)


def _anchored_directory_inventory(
    anchor: _RootAnchor,
    parts: tuple[str, ...],
    *,
    code: str,
) -> set[str]:
    try:
        directory = anchor.directory(parts, code=code)
        names = os.listdir(directory.fd)
        if len(names) != len(set(names)):
            _reject(code)
        for name in names:
            entry = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
            if stat.S_ISLNK(entry.st_mode):
                _reject(code)
        anchor.assert_intact()
    except PrerequisiteGateError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise PrerequisiteGateError(code) from None
    return set(names)


def _directory_inventory(path: Path, *, code: str) -> set[str]:
    anchored = _active_anchor(path)
    if anchored is not None:
        anchor, parts = anchored
        return _anchored_directory_inventory(anchor, parts, code=code)

    absolute = _absolute_unlinked_path(path, code=code)
    directory_fd: int | None = None
    try:
        named_before = os.stat(absolute, follow_symlinks=False)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        directory_fd = os.open(absolute, flags)
        opened = os.fstat(directory_fd)
        if (
            not _same_inode(named_before, opened)
            or not stat.S_ISDIR(opened.st_mode)
            or opened.st_uid != os.geteuid()
        ):
            _reject(code)
        names = os.listdir(directory_fd)
        if len(names) != len(set(names)):
            _reject(code)
        for name in names:
            entry = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if stat.S_ISLNK(entry.st_mode):
                _reject(code)
        named_after = os.stat(absolute, follow_symlinks=False)
        if not _same_inode(named_after, opened) or absolute.resolve(strict=False) != absolute:
            _reject(code)
    except PrerequisiteGateError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise PrerequisiteGateError(code) from None
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
    return set(names)


def _sha256_file(path: Path, *, code: str) -> str:
    return _snapshot_file(path, code=code).sha256


def _verified_snapshot(path: Path, expected: object, *, code: str) -> _FileSnapshot:
    if not isinstance(expected, str) or not _HEX_64.fullmatch(expected):
        _reject(code)
    snapshot = _snapshot_file(path, code=code)
    if snapshot.sha256 != expected:
        _reject(code)
    return snapshot


def _verify_hash(path: Path, expected: object, *, code: str) -> str:
    return _verified_snapshot(path, expected, code=code).sha256


def _safe_id(value: object, *, code: str) -> str:
    if not isinstance(value, str) or not _SAFE_ID.fullmatch(value):
        _reject(code)
    return value


def _digest(value: object, *, code: str) -> str:
    if not isinstance(value, str) or not _HEX_64.fullmatch(value):
        _reject(code)
    return value


def _expected_target_inputs(
    *,
    expected_tasks_sha256: object,
    expected_base_commit: object,
    expected_grader_runtime: object,
) -> tuple[str, str, dict[str, Any]]:
    tasks_sha256 = _digest(expected_tasks_sha256, code="expected_tasks_sha256_invalid")
    if not isinstance(expected_base_commit, str) or not _GIT_COMMIT.fullmatch(expected_base_commit):
        _reject("expected_base_commit_invalid")
    if not isinstance(expected_grader_runtime, Mapping):
        _reject("expected_grader_runtime_invalid")
    try:
        _assert_content_free(expected_grader_runtime)
        canonical = _canonical_json(expected_grader_runtime)
        grader_runtime = json.loads(canonical)
    except (PrerequisiteGateError, RecursionError, json.JSONDecodeError):
        raise PrerequisiteGateError("expected_grader_runtime_invalid") from None
    if not isinstance(grader_runtime, dict):
        _reject("expected_grader_runtime_invalid")
    return tasks_sha256, expected_base_commit, grader_runtime


def _count(value: object, *, code: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _reject(code)
    return value


def _safe_relative(value: object, *, expected: str, code: str) -> str:
    if not isinstance(value, str):
        _reject(code)
    candidate = PurePosixPath(value)
    if (
        value != expected
        or candidate.is_absolute()
        or candidate.as_posix() != value
        or ".." in candidate.parts
        or "\\" in value
        or ":" in value
    ):
        _reject(code)
    return value


def _design_document(
    role: str,
    *,
    expected_sha256: str,
    predecessor_design_path: str | Path | None,
) -> dict[str, Any]:
    path = (
        predecessor_design_path
        if predecessor_design_path is not None
        else _EXPERIMENTS_ROOT / DESIGN_FILES[role]
    )
    absolute = _absolute_unlinked_path(path, code="predecessor_design_symlink")
    snapshot = _verified_snapshot(
        absolute,
        expected_sha256,
        code="predecessor_design_hash",
    )
    design = _json_from_snapshot(snapshot, code="predecessor_design_json")
    if (
        design.get("schema_version") != 1
        or design.get("benchmark") != "QuixBugs"
        or design.get("design_kind") != "screening"
        or design.get("design_name") != DESIGN_NAMES[role]
        or not isinstance(design.get("model"), str)
        or not isinstance(design.get("effort"), str)
        or isinstance(design.get("physical_concurrency"), bool)
        or not isinstance(design.get("physical_concurrency"), int)
        or design["physical_concurrency"] < 1
        or not isinstance(design.get("transport_proxy_policy"), str)
        or not _SAFE_ID.fullmatch(design["transport_proxy_policy"])
        or not isinstance(design.get("cells"), list)
        or not design["cells"]
    ):
        _reject("predecessor_design_identity")
    for field in (
        "turn_timeout_seconds",
        "usage_timeout_seconds",
        "grade_timeout_seconds",
    ):
        timeout = design.get(field)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            _reject("predecessor_design_identity")
    for cell in design["cells"]:
        if not isinstance(cell, Mapping) or any(
            field not in cell for field in _SCIENTIFIC_CELL_FIELDS
        ):
            _reject("predecessor_design_cells")
    return design


def _runtime_identity(
    manifest: Mapping[str, Any],
    index: Mapping[str, Any],
    *,
    expected_credential_epoch_binding: Mapping[str, Any],
    expected_execution_policy: Mapping[str, Any],
    expected_codex_sha256: str,
    expected_codex_version: str,
    expected_pipeline_identity_sha256: str,
    expected_grader_runtime: Mapping[str, Any],
    expected_model: str,
    expected_effort: str,
    predecessor_design: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    for field in (
        "run_id",
        "scientific_plan_id",
        "formal_execution_run_id",
        "credential_epoch_binding",
        "execution_policy",
        "protocol_suite_revision",
        "pipeline_identity_sha256",
        "prerequisite_policy_identity",
        "prerequisite_receipt",
        "scientific_identity",
        "formal_execution_identity",
    ):
        if manifest.get(field) != index.get(field):
            _reject("root_identity_mismatch")
    run_id = _safe_id(manifest.get("run_id"), code="run_id_invalid")
    scientific_plan_id = _safe_id(
        manifest.get("scientific_plan_id"), code="scientific_plan_id_invalid"
    )
    formal_execution_run_id = _safe_id(
        manifest.get("formal_execution_run_id"), code="formal_execution_run_id_invalid"
    )
    if run_id != formal_execution_run_id:
        _reject("formal_run_alias_mismatch")
    if manifest.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION:
        _reject("protocol_suite_revision_mismatch")
    if manifest.get("pipeline_identity_sha256") != expected_pipeline_identity_sha256:
        _reject("pipeline_identity_mismatch")
    _digest(expected_pipeline_identity_sha256, code="pipeline_identity_invalid")
    try:
        verify_credential_epoch_binding(
            expected_credential_epoch_binding,
            expected=expected_credential_epoch_binding,
        )
        verify_credential_epoch_binding(
            manifest.get("credential_epoch_binding"),
            expected=expected_credential_epoch_binding,
        )
    except CredentialIdentityError:
        raise PrerequisiteGateError("credential_identity_mismatch") from None
    try:
        verify_execution_policy_identity(expected_execution_policy)
        verify_execution_policy_identity(
            manifest.get("execution_policy"),
            expected=expected_execution_policy,
        )
    except ExecutionPolicyError:
        raise PrerequisiteGateError("execution_policy_mismatch") from None
    prerequisite_policy = manifest.get("prerequisite_policy_identity")
    prerequisite_receipt = manifest.get("prerequisite_receipt")
    try:
        validate_gate_policy_identity(prerequisite_policy)
        validate_prerequisite_receipt(
            prerequisite_receipt,
            expected_policy_identity=prerequisite_policy,
        )
    except PrerequisiteGateError:
        raise PrerequisiteGateError("predecessor_chain_identity") from None
    if prerequisite_policy.get("target_role") not in RUN_ROLES:
        _reject("predecessor_chain_role")
    receipt_predecessor = prerequisite_receipt.get("predecessor")
    if receipt_predecessor is not None:
        receipt_runtime = receipt_predecessor.get("runtime_identity")
        expected_receipt_runtime = {
            "model": expected_model,
            "effort": expected_effort,
            "codex_sha256": expected_codex_sha256,
            "codex_version": expected_codex_version,
            "pipeline_identity_sha256": expected_pipeline_identity_sha256,
            "execution_mode": "managed_shared_controlled_clean",
        }
        if (
            receipt_predecessor.get("credential_epoch_binding")
            != dict(expected_credential_epoch_binding)
            or receipt_predecessor.get("execution_policy") != dict(expected_execution_policy)
            or not isinstance(receipt_runtime, Mapping)
            or dict(receipt_runtime) != expected_receipt_runtime
        ):
            _reject("predecessor_chain_execution_identity")
    runtime = manifest.get("runtime")
    if not isinstance(runtime, Mapping):
        _reject("runtime_identity_missing")
    if runtime.get("grader_runtime") != dict(expected_grader_runtime):
        _reject("target_grader_runtime_mismatch")
    transport_proxy = runtime.get("transport_proxy")
    expected_transport_proxy = {
        "policy": predecessor_design["transport_proxy_policy"],
        "applicable": True,
        "required_keys": ["http_proxy", "https_proxy"],
        "values_recorded": False,
        "values_hashed": False,
        "exposed_to_model_shell": False,
    }
    if (
        runtime.get("model") != expected_model
        or runtime.get("effort") != expected_effort
        or runtime.get("execution_mode") != "managed_shared_controlled_clean"
        or runtime.get("formal_trial_required") is not True
        or runtime.get("expected_codex_sha256") != expected_codex_sha256
        or runtime.get("expected_codex_version") != expected_codex_version
        or runtime.get("turn_timeout_seconds") != float(predecessor_design["turn_timeout_seconds"])
        or runtime.get("usage_timeout_seconds")
        != float(predecessor_design["usage_timeout_seconds"])
        or runtime.get("grade_timeout_seconds")
        != float(predecessor_design["grade_timeout_seconds"])
        or runtime.get("physical_concurrency_cap") != predecessor_design["physical_concurrency"]
        or not isinstance(transport_proxy, Mapping)
        or dict(transport_proxy) != expected_transport_proxy
    ):
        _reject("runtime_identity_mismatch")
    for field in (
        "turn_timeout_seconds",
        "usage_timeout_seconds",
        "grade_timeout_seconds",
    ):
        timeout = runtime.get(field)
        if not isinstance(timeout, float) or not math.isfinite(timeout):
            _reject("runtime_identity_mismatch")
    if isinstance(runtime.get("physical_concurrency_cap"), bool) or not isinstance(
        runtime.get("physical_concurrency_cap"), int
    ):
        _reject("runtime_identity_mismatch")
    _digest(expected_codex_sha256, code="codex_hash_invalid")
    if not isinstance(expected_codex_version, str) or not _SAFE_VERSION.fullmatch(
        expected_codex_version
    ):
        _reject("codex_version_invalid")
    runtime_identity = {
        "model": expected_model,
        "effort": expected_effort,
        "codex_sha256": expected_codex_sha256,
        "codex_version": expected_codex_version,
        "pipeline_identity_sha256": expected_pipeline_identity_sha256,
        "execution_mode": "managed_shared_controlled_clean",
    }
    root_ids = {
        "run_id": run_id,
        "scientific_plan_id": scientific_plan_id,
        "formal_execution_run_id": formal_execution_run_id,
    }
    return root_ids, runtime_identity, dict(runtime)


def _verify_run_identity_derivation(
    manifest: Mapping[str, Any],
    index: Mapping[str, Any],
    *,
    design_sha256: str,
    tasks_sha256: str,
    base_commit: str,
    manifest_cells: Sequence[Mapping[str, Any]],
    runtime: Mapping[str, Any],
) -> None:
    # Deliberately lazy: run_identity imports this module's receipt validators.
    # At call time v3_gate is fully initialized, so the dependency is acyclic.
    from runner.run_identity import (  # noqa: PLC0415
        RunIdentityError,
        build_formal_execution_identity,
        build_scientific_plan_identity,
        verify_formal_execution_identity,
        verify_scientific_plan_identity,
    )

    task_arm_attestations: list[dict[str, Any]] = []
    for ordinal, cell in enumerate(manifest_cells):
        task_arm_attestations.append(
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
        )
    try:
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
                "prerequisite_policy_identity": manifest.get("prerequisite_policy_identity"),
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
    except (RunIdentityError, TypeError):
        raise PrerequisiteGateError("run_identity_derivation_invalid") from None
    if (
        scientific_identity["scientific_plan_id"] != manifest.get("scientific_plan_id")
        or scientific_identity["scientific_plan_id"] != index.get("scientific_plan_id")
        or formal_identity["formal_execution_run_id"] != manifest.get("formal_execution_run_id")
        or formal_identity["formal_execution_run_id"] != index.get("formal_execution_run_id")
        or formal_identity["run_id"] != manifest.get("run_id")
        or formal_identity["run_id"] != index.get("run_id")
    ):
        _reject("run_identity_derivation_mismatch")


def _cell_bindings(
    value: Mapping[str, Any],
    *,
    scientific_plan_id: str,
    formal_execution_run_id: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
) -> None:
    expected = {
        "scientific_plan_id": scientific_plan_id,
        "formal_execution_run_id": formal_execution_run_id,
        "execution_policy_sha256": execution_policy_sha256,
        "credential_epoch_binding_sha256": credential_epoch_binding_sha256,
        "pipeline_identity_sha256": pipeline_identity_sha256,
    }
    if any(value.get(field) != expected[field] for field in _CELL_BINDING_FIELDS):
        _reject("cell_execution_binding_mismatch")


def _verify_token_usage(value: object) -> None:
    if not isinstance(value, Mapping) or not {"total", "last"} <= set(value):
        _reject("candidate_usage_incomplete")
    for name in ("total", "last"):
        counter = value.get(name)
        if not isinstance(counter, Mapping) or set(counter) != _TOKEN_COUNTER_FIELDS:
            _reject("candidate_usage_incomplete")
        for item in counter.values():
            _count(item, code="candidate_usage_incomplete")


def _verify_stream_integrity(value: object) -> None:
    if not isinstance(value, Mapping):
        _reject("candidate_stream_integrity")
    expected = {
        "ok": True,
        "invalid_json_lines": 0,
        "invalid_rpc_messages": 0,
        "notification_dropped_count": 0,
        "notification_buffer_truncated": False,
    }
    if dict(value) != expected:
        _reject("candidate_stream_integrity")


def _verify_candidate(
    candidate: Mapping[str, Any],
    *,
    candidate_id: str,
    ordinal: int,
    protocol: str,
    maximum: int,
    model: str,
    effort: str,
    attestation: Mapping[str, Any],
    scientific_plan_id: str,
    formal_execution_run_id: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
) -> tuple[int | None, str]:
    if (
        candidate.get("schema_version") != 1
        or candidate.get("event") != "candidate_completed"
        or candidate.get("candidate_id") != candidate_id
        or candidate.get("candidate_position") != ordinal
        or candidate.get("trial_ordinal") != ordinal
        or candidate.get("ok") is not True
    ):
        _reject("candidate_trajectory_incomplete")
    if candidate.get("protocol_attestation") != dict(attestation):
        _reject("candidate_protocol_attestation_mismatch")
    _cell_bindings(
        candidate,
        scientific_plan_id=scientific_plan_id,
        formal_execution_run_id=formal_execution_run_id,
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    trajectory = candidate.get("trajectory")
    artifact = candidate.get("artifact")
    if not isinstance(trajectory, Mapping) or not isinstance(artifact, Mapping):
        _reject("candidate_shape")
    if (
        trajectory.get("ok") is not True
        or trajectory.get("protocol") != protocol
        or trajectory.get("maximum") != (None if protocol == "vanilla" else maximum)
        or trajectory.get("model") != model
        or trajectory.get("effort") != effort
    ):
        _reject("candidate_trajectory_incomplete")
    for field in _RAW_ATTESTATION_FIELDS:
        if field not in trajectory or trajectory[field] != attestation[field]:
            _reject("candidate_protocol_attestation_mismatch")
    _verify_token_usage(trajectory.get("token_usage"))
    if candidate.get("token_usage") != trajectory.get("token_usage"):
        _reject("candidate_usage_alias_mismatch")
    _verify_stream_integrity(trajectory.get("observable_stream_integrity"))
    if artifact.get("ok") is not True:
        _reject("candidate_patch_incomplete")
    patch_sha256 = _digest(artifact.get("patch_sha256"), code="candidate_patch_incomplete")
    _count(artifact.get("patch_bytes"), code="candidate_patch_incomplete")
    if candidate.get("patch_sha256") != patch_sha256 or candidate.get(
        "patch_bytes"
    ) != artifact.get("patch_bytes"):
        _reject("candidate_patch_binding_mismatch")
    if protocol == "vanilla":
        if "number" in candidate or "number" in trajectory:
            _reject("vanilla_schema_mismatch")
        number = None
    else:
        number = trajectory.get("number")
        if (
            isinstance(number, bool)
            or not isinstance(number, int)
            or not 0 <= number <= maximum
            or candidate.get("number") != number
        ):
            _reject("candidate_schema_incomplete")
    return number, patch_sha256


def _verify_patch_bundle(
    cell_root: Path,
    *,
    bundle: Mapping[str, Any],
    candidates: Sequence[Mapping[str, Any]],
    candidate_ids: Sequence[str],
    base_commit: str,
) -> None:
    patches_root = cell_root / "patches"
    patch_inventory = _directory_inventory(patches_root, code="patch_directory_unsafe")
    records = bundle.get("patches")
    if not isinstance(records, list) or len(records) != len(candidate_ids):
        _reject("patch_bundle_incomplete")
    expected_inventory: set[str] = set()
    for candidate_id, candidate, record in zip(candidate_ids, candidates, records, strict=True):
        if (
            not isinstance(record, Mapping)
            or set(record)
            != {
                "candidate_id",
                "patch_file",
                "patch_sha256",
                "metadata_file",
                "metadata_sha256",
            }
            or record.get("candidate_id") != candidate_id
        ):
            _reject("patch_bundle_order")
        patch_name = f"{candidate_id}.patch"
        metadata_name = f"{candidate_id}.json"
        _safe_relative(
            record.get("patch_file"), expected=f"patches/{patch_name}", code="patch_path"
        )
        _safe_relative(
            record.get("metadata_file"),
            expected=f"patches/{metadata_name}",
            code="patch_metadata_path",
        )
        patch_path = patches_root / patch_name
        metadata_path = patches_root / metadata_name
        patch_snapshot = _verified_snapshot(
            patch_path,
            record.get("patch_sha256"),
            code="patch_hash_mismatch",
        )
        metadata_snapshot = _verified_snapshot(
            metadata_path,
            record.get("metadata_sha256"),
            code="patch_metadata_hash_mismatch",
        )
        patch_sha = patch_snapshot.sha256
        metadata = _json_from_snapshot(metadata_snapshot, code="patch_metadata_json")
        metadata_patch = metadata.get("patch")
        artifact = candidate.get("artifact")
        expected_metadata = (
            {
                "schema_version": 1,
                "candidate_id": candidate_id,
                "base_commit": base_commit,
                "head_commit": artifact.get("head_commit"),
                "patch": {
                    "file": patch_name,
                    "sha256": patch_sha,
                    "bytes": patch_snapshot.size,
                },
            }
            if isinstance(artifact, Mapping)
            else None
        )
        if (
            metadata != expected_metadata
            or not isinstance(metadata_patch, Mapping)
            or not isinstance(artifact, Mapping)
            or not isinstance(artifact.get("head_commit"), str)
            or not _GIT_COMMIT.fullmatch(artifact["head_commit"])
            or artifact.get("patch_file") != f"patches/{patch_name}"
            or artifact.get("metadata_file") != f"patches/{metadata_name}"
            or artifact.get("patch_sha256") != patch_sha
            or artifact.get("patch_bytes") != patch_snapshot.size
            or artifact.get("base_commit") != base_commit
            or candidate.get("patch_file") != f"patches/{patch_name}"
        ):
            _reject("patch_metadata_binding_mismatch")
        expected_inventory.update({patch_name, metadata_name})
    if patch_inventory != expected_inventory:
        _reject("patch_inventory_mismatch")


def _verify_grade(
    grade: Mapping[str, Any],
    *,
    candidate_ids: Sequence[str],
    descriptor: Mapping[str, Any],
    base_commit: str,
    grader_runtime: object,
    attestation: Mapping[str, Any],
    scientific_plan_id: str,
    formal_execution_run_id: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
    expected_timeout_seconds: float,
) -> int:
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
        "protocol_attestation",
        *_CELL_BINDING_FIELDS,
    }
    timeout_seconds = grade.get("timeout_seconds")
    if (
        set(grade) != expected_keys
        or grade.get("schema_version") != 2
        or grade.get("benchmark") != "QuixBugs"
        or grade.get("task_id") != descriptor.get("task_id")
        or grade.get("base_commit") != base_commit
        or grade.get("task_prompt_sha256") != descriptor.get("task_prompt_sha256")
        or isinstance(grade.get("candidate_count"), bool)
        or grade.get("candidate_count") != len(candidate_ids)
        or grade.get("candidate_ids") != list(candidate_ids)
        or grade.get("all_candidates_graded") is not True
        or grade.get("grader") != grader_runtime
        or grade.get("protocol_attestation") != dict(attestation)
        or isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(float(timeout_seconds))
        or timeout_seconds != expected_timeout_seconds
    ):
        _reject("grader_checkpoint_mismatch")
    _cell_bindings(
        grade,
        scientific_plan_id=scientific_plan_id,
        formal_execution_run_id=formal_execution_run_id,
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    grader_keys = {
        "name",
        "version",
        "protocol_sha256",
        "python_executable_basename",
        "python_executable_sha256",
        "python_version",
        "pytest_version",
    }
    if not isinstance(grader_runtime, Mapping) or set(grader_runtime) != grader_keys:
        _reject("grader_protocol_identity")
    if (
        not isinstance(grader_runtime.get("name"), str)
        or not _SAFE_ID.fullmatch(grader_runtime["name"])
        or isinstance(grader_runtime.get("version"), bool)
        or not isinstance(grader_runtime.get("version"), int)
        or not isinstance(grader_runtime.get("protocol_sha256"), str)
        or not _HEX_64.fullmatch(grader_runtime["protocol_sha256"])
        or not isinstance(grader_runtime.get("python_executable_basename"), str)
        or not _SAFE_ID.fullmatch(grader_runtime["python_executable_basename"])
        or not isinstance(grader_runtime.get("python_executable_sha256"), str)
        or not _HEX_64.fullmatch(grader_runtime["python_executable_sha256"])
        or not isinstance(grader_runtime.get("python_version"), str)
        or not _SAFE_VERSION.fullmatch(grader_runtime["python_version"])
        or not isinstance(grader_runtime.get("pytest_version"), str)
        or not _SAFE_VERSION.fullmatch(grader_runtime["pytest_version"])
    ):
        _reject("grader_protocol_identity")
    results = grade.get("results")
    if not isinstance(results, list) or len(results) != len(candidate_ids):
        _reject("grader_incomplete")
    statuses = ("pass", "fail", "timeout", "infra")
    status_counts = grade.get("status_counts")
    if not isinstance(status_counts, Mapping) or set(status_counts) != set(statuses):
        _reject("grader_status_counts_mismatch")
    for status in statuses:
        _count(status_counts.get(status), code="grader_status_counts_mismatch")
    observed_counts = {status: 0 for status in statuses}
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
    resolved = 0
    for candidate_id, result in zip(candidate_ids, results, strict=True):
        if (
            not isinstance(result, Mapping)
            or set(result) != result_keys
            or result.get("candidate_id") != candidate_id
        ):
            _reject("grader_order_mismatch")
        status = result.get("status")
        if status not in {"pass", "fail", "timeout"}:
            _reject("grader_not_evaluable")
        duration = result.get("duration_seconds")
        if (
            isinstance(duration, bool)
            or not isinstance(duration, (int, float))
            or not math.isfinite(float(duration))
            or duration < 0
        ):
            _reject("grader_duration_invalid")
        returncode = result.get("returncode")
        if (
            result.get("task_id") != descriptor.get("task_id")
            or result.get("grader") != grader_runtime
            or result.get("timeout") is not (status == "timeout")
            or isinstance(result.get("timeout_seconds"), bool)
            or not isinstance(result.get("timeout_seconds"), (int, float))
            or result.get("timeout_seconds") != timeout_seconds
            or isinstance(returncode, bool)
            or not isinstance(returncode, int)
            or (status == "pass" and returncode != 0)
            or (status == "fail" and returncode not in {1, 2})
        ):
            _reject("grader_result_mismatch")
        observed_counts[status] += 1
        resolved += status == "pass"
    if dict(status_counts) != observed_counts:
        _reject("grader_status_counts_mismatch")
    return resolved


def _selector_disagreements(selection: Mapping[str, Any]) -> int:
    prefixes = selection.get("prefixes")
    if not isinstance(prefixes, list):
        _reject("selection_prefixes_invalid")
    result = 0
    seen: set[int] = set()
    for prefix in prefixes:
        if not isinstance(prefix, Mapping):
            _reject("selection_prefix_invalid")
        n = prefix.get("n")
        if isinstance(n, bool) or not isinstance(n, int) or n in seen:
            _reject("selection_prefix_invalid")
        seen.add(n)
        if n not in {4, 8}:
            continue
        selectors = prefix.get("selectors")
        if not isinstance(selectors, Mapping):
            _reject("selection_selector_invalid")
        winner_ids: list[str] = []
        for selector_name in ("minimum", "beauty"):
            selector = selectors.get(selector_name)
            winner = selector.get("winner") if isinstance(selector, Mapping) else None
            if not isinstance(winner, Mapping):
                _reject("selection_selector_invalid")
            winner_ids.append(
                _safe_id(winner.get("candidate_id"), code="selection_selector_invalid")
            )
        if winner_ids[0] != winner_ids[1]:
            result += 1
    return result


def _recompute_selection(
    selection: Mapping[str, Any],
    *,
    protocol: str,
    maximum: int,
    trial_id: str,
    effective_seed: int,
    candidate_ids: Sequence[str],
    candidates: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    numbers = [
        candidate.get("number") if protocol != "vanilla" and candidate.get("ok") is True else None
        for candidate in candidates
    ]
    expected: dict[str, Any] = nested_prefix_telemetry(
        numbers,
        maximum=maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=effective_seed,
    )
    expected.update(
        {
            "protocol": protocol,
            "selection_applicable": protocol != "vanilla",
            "unavailable_reason": "vanilla_has_no_number" if protocol == "vanilla" else None,
        }
    )
    candidate_by_id = {candidate["candidate_id"]: candidate for candidate in candidates}
    winner_artifacts: list[dict[str, Any]] = []
    protected: set[str] = set()
    for prefix in expected["prefixes"]:
        for selector_name in ("minimum", "beauty"):
            winner = prefix["selectors"][selector_name]["winner"]
            if winner is None:
                continue
            candidate_id = winner["candidate_id"]
            candidate = candidate_by_id[candidate_id]
            artifact = candidate.get("artifact")
            if not isinstance(artifact, Mapping) or artifact.get("ok") is not True:
                _reject("selection_winner_patch_missing")
            protected.add(candidate_id)
            winner_artifacts.append(
                {
                    "n": prefix["n"],
                    "selector": selector_name,
                    "candidate_id": candidate_id,
                    "number": winner["number"],
                    "patch_file": artifact["patch_file"],
                    "patch_sha256": artifact["patch_sha256"],
                }
            )
    if protocol == "vanilla":
        protected = set(candidate_ids)
    expected["winner_artifacts"] = winner_artifacts
    expected["protected_candidate_ids"] = [
        candidate_id for candidate_id in candidate_ids if candidate_id in protected
    ]
    if dict(selection) != expected:
        _reject("selection_recomputation_mismatch")
    return expected


def _verify_analysis_completeness(
    analysis: Mapping[str, Any],
    *,
    descriptor: Mapping[str, Any],
    candidate_ids: Sequence[str],
    numbers: Sequence[int | None],
    patch_hashes: Sequence[str],
    grade: Mapping[str, Any],
    attestation: Mapping[str, Any],
    scientific_plan_id: str,
    formal_execution_run_id: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
) -> None:
    candidates = analysis.get("candidates")
    if (
        analysis.get("schema_version") != 1
        or analysis.get("trial_id") != descriptor.get("trial_id")
        or analysis.get("protocol") != descriptor.get("protocol")
        or analysis.get("maximum") != descriptor.get("M")
        or analysis.get("candidate_count") != len(candidate_ids)
        or analysis.get("protocol_attestation") != dict(attestation)
        or not isinstance(candidates, list)
        or len(candidates) != len(candidate_ids)
    ):
        _reject("analysis_identity_mismatch")
    _cell_bindings(
        analysis,
        scientific_plan_id=scientific_plan_id,
        formal_execution_run_id=formal_execution_run_id,
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    grade_results = grade["results"]
    for ordinal, (candidate_id, number, patch_sha, grade_result, candidate) in enumerate(
        zip(candidate_ids, numbers, patch_hashes, grade_results, candidates, strict=True)
    ):
        if not isinstance(candidate, Mapping):
            _reject("analysis_candidate_invalid")
        tokens = candidate.get("tokens")
        candidate_grade = candidate.get("grade")
        expected_passed = grade_result["status"] == "pass"
        if (
            candidate.get("candidate_id") != candidate_id
            or candidate.get("trial_ordinal") != ordinal
            or candidate.get("candidate_complete") is not True
            or candidate.get("trajectory_ok") is not True
            or candidate.get("number") != number
            or candidate.get("selection_number") != number
            or candidate.get("patch_sha256") != patch_sha
            or not isinstance(tokens, Mapping)
            or any(
                isinstance(tokens.get(field), bool)
                or not isinstance(tokens.get(field), int)
                or tokens[field] < 0
                for field in (
                    "total_tokens",
                    "input_tokens",
                    "output_tokens",
                    "reasoning_tokens",
                )
            )
            or not isinstance(candidate_grade, Mapping)
            or candidate_grade.get("status") != grade_result["status"]
            or candidate_grade.get("passed") is not expected_passed
            or candidate_grade.get("evaluable") is not True
        ):
            _reject("analysis_candidate_incomplete")
        schema_complete = candidate.get("schema_complete")
        if descriptor["protocol"] == "vanilla":
            if schema_complete is not None:
                _reject("analysis_schema_mismatch")
        elif schema_complete is not True:
            _reject("analysis_schema_mismatch")
    completeness = analysis.get("completeness")
    if not isinstance(completeness, Mapping):
        _reject("analysis_completeness_missing")
    count = len(candidate_ids)
    expected = {
        "trajectory": {"complete_count": count, "rate": 1.0},
        "token_total": {"complete_count": count, "rate": 1.0},
        "patch": {"complete_count": count, "rate": 1.0},
        "grade": {
            "recorded_count": count,
            "recorded_rate": 1.0,
            "evaluable_count": count,
            "evaluable_rate": 1.0,
        },
    }
    for key, expected_section in expected.items():
        if completeness.get(key) != expected_section:
            _reject("analysis_completeness_mismatch")
    expected_schema = (
        {"applicable": False, "complete_count": None, "rate": None}
        if descriptor["protocol"] == "vanilla"
        else {"applicable": True, "complete_count": count, "rate": 1.0}
    )
    if completeness.get("schema") != expected_schema:
        _reject("analysis_completeness_mismatch")


def _evaluate_gate_result(role: str, metrics: Sequence[Mapping[str, int]]) -> dict[str, Any]:
    if role not in RUN_ROLES or not metrics:
        _reject("gate_metrics_invalid")
    required_fields = {
        "candidate_count",
        "resolved_count",
        "distinct_number_count",
        "selector_disagreement_count",
    }
    for cell in metrics:
        if set(cell) != required_fields:
            _reject("gate_metrics_invalid")
        for value in cell.values():
            _count(value, code="gate_metrics_invalid")
        if cell["resolved_count"] > cell["candidate_count"]:
            _reject("gate_metrics_invalid")
    assigned = sum(item["candidate_count"] for item in metrics)
    resolved = sum(item["resolved_count"] for item in metrics)
    disagreements = sum(item["selector_disagreement_count"] for item in metrics)
    minimum_distinct = min(item["distinct_number_count"] for item in metrics)
    if role == "stage_a":
        if minimum_distinct < 2:
            _reject("stage_a_number_variation_gate")
        if disagreements < 1:
            _reject("stage_a_selector_disagreement_gate")
        if not 1 <= resolved <= 14:
            _reject("stage_a_resolved_count_gate")
    return {
        "status": "passed",
        "passed": True,
        "cell_count": len(metrics),
        "assigned_candidate_count": assigned,
        "complete_candidate_count": assigned,
        "resolved_candidate_count": resolved,
        "minimum_distinct_number_count_per_pool": (minimum_distinct if role == "stage_a" else None),
        "selector_disagreement_n_4_8_count": disagreements if role == "stage_a" else None,
    }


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
    prefixes = selection.get("prefixes")
    if not isinstance(prefixes, list):
        _reject("retention_selection_invalid")
    for prefix in prefixes:
        if not isinstance(prefix, Mapping):
            _reject("retention_selection_invalid")
        selectors = prefix.get("selectors")
        if not isinstance(selectors, Mapping):
            _reject("retention_selection_invalid")
        for selector_name in ("minimum", "beauty"):
            selector = selectors.get(selector_name)
            winner = selector.get("winner") if isinstance(selector, Mapping) else None
            if winner is None:
                continue
            if not isinstance(winner, Mapping) or winner.get("candidate_id") not in roles:
                _reject("retention_selection_invalid")
            roles[winner["candidate_id"]].append(
                {
                    "kind": "nested_selector_winner",
                    "n": prefix.get("n"),
                    "selector": selector_name,
                }
            )
    return roles, {
        "kind": "structured_selector_union",
        "rule": "union_of_all_nested_minimum_and_beauty_winners",
        "selector_applicable": True,
    }


def _verify_retention_artifacts(
    cell_root: Path,
    *,
    artifacts: Mapping[str, Any],
    descriptor: Mapping[str, Any],
    trial: Mapping[str, Any],
    selection: Mapping[str, Any],
    bundle: Mapping[str, Any],
    trial_sha256: str,
) -> None:
    binding = artifacts.get("worktree_retention")
    if (
        not isinstance(binding, Mapping)
        or set(binding) != {"schema_version", "plan", "evidence", "public_private_hashes_equal"}
        or binding.get("schema_version") != 1
        or binding.get("public_private_hashes_equal") is not True
    ):
        _reject("retention_binding_invalid")
    expected_storage = "public_cell_and_private_execution_root"
    plan_binding = binding.get("plan")
    evidence_binding = binding.get("evidence")
    if (
        not isinstance(plan_binding, Mapping)
        or set(plan_binding) != {"file", "sha256", "storage"}
        or plan_binding.get("file") != "retention-plan.json"
        or plan_binding.get("storage") != expected_storage
        or not isinstance(evidence_binding, Mapping)
        or set(evidence_binding) != {"file", "sha256", "storage"}
        or evidence_binding.get("file") != "retention.json"
        or evidence_binding.get("storage") != expected_storage
    ):
        _reject("retention_binding_invalid")
    plan_snapshot = _verified_snapshot(
        cell_root / "retention-plan.json",
        plan_binding.get("sha256"),
        code="retention_plan_hash",
    )
    evidence_snapshot = _verified_snapshot(
        cell_root / "retention.json",
        evidence_binding.get("sha256"),
        code="retention_evidence_hash",
    )
    plan_sha256 = plan_snapshot.sha256
    plan = _json_from_snapshot(plan_snapshot, code="retention_plan_json")
    evidence = _json_from_snapshot(evidence_snapshot, code="retention_evidence_json")

    candidate_ids = trial["candidate_order"]
    roles, applied_rule = _expected_retention_roles(
        protocol=descriptor["protocol"],
        candidate_ids=candidate_ids,
        selection=selection,
    )
    trial_by_id = {candidate["candidate_id"]: candidate for candidate in trial["candidates"]}
    bundle_by_id = {candidate["candidate_id"]: candidate for candidate in bundle["patches"]}
    if len(trial_by_id) != len(candidate_ids) or len(bundle_by_id) != len(candidate_ids):
        _reject("retention_candidate_inventory")
    retained_ids = [candidate_id for candidate_id in candidate_ids if roles[candidate_id]]
    removed_ids = [candidate_id for candidate_id in candidate_ids if not roles[candidate_id]]
    plan_candidates: list[dict[str, Any]] = []
    for candidate_id in candidate_ids:
        artifact = trial_by_id[candidate_id].get("artifact")
        patch_binding = bundle_by_id[candidate_id]
        if not isinstance(artifact, Mapping):
            _reject("retention_candidate_inventory")
        plan_candidates.append(
            {
                "candidate_id": candidate_id,
                "disposition": "retain" if roles[candidate_id] else "remove",
                "roles": roles[candidate_id],
                "base_commit": artifact.get("base_commit"),
                "head_commit": artifact.get("head_commit"),
                "patch_sha256": artifact.get("patch_sha256"),
                "metadata_sha256": patch_binding.get("metadata_sha256"),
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
            "bundle_sha256": _sha256_bytes(_canonical_json(bundle)),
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
        _reject("retention_plan_recomputation_mismatch")
    expected_evidence = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_evidence",
        "status": "completed",
        "trial_id": descriptor["trial_id"],
        "protocol": descriptor["protocol"],
        "plan": {
            "file": "retention-plan.json",
            "sha256": plan_sha256,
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
            for candidate in plan_candidates
        ],
        "resume_verification": {
            "retained_worktrees_reverified": True,
            "removed_worktrees_absent_and_unregistered": True,
        },
        "absolute_paths_recorded": False,
    }
    if evidence != expected_evidence:
        _reject("retention_evidence_recomputation_mismatch")


def _verify_cell_derivations(
    *,
    design_cell: Mapping[str, Any],
    index_cell: Mapping[str, Any],
    manifest_cell: Mapping[str, Any],
    root_ids: Mapping[str, str],
    runtime: Mapping[str, Any],
    base_commit: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
) -> tuple[int, int, dict[str, Any]]:
    """Recompute the execution seed, concurrency, and anonymous trial identity."""

    pool_size = _count(design_cell.get("pool_size"), code="pool_size_invalid", minimum=1)
    physical_concurrency = manifest_cell.get("physical_concurrency")
    expected_physical_concurrency = min(pool_size, runtime["physical_concurrency_cap"])
    if (
        isinstance(physical_concurrency, bool)
        or not isinstance(physical_concurrency, int)
        or physical_concurrency != expected_physical_concurrency
        or index_cell.get("physical_concurrency") != physical_concurrency
    ):
        _reject("cell_physical_concurrency_mismatch")
    transport_proxy = runtime.get("transport_proxy")
    if not isinstance(transport_proxy, Mapping):
        _reject("cell_effective_seed_mismatch")
    seed_runtime_identity = {
        "model": runtime.get("model"),
        "effort": runtime.get("effort"),
        "turn_timeout_seconds": runtime.get("turn_timeout_seconds"),
        "usage_timeout_seconds": runtime.get("usage_timeout_seconds"),
        "expected_codex_sha256": runtime.get("expected_codex_sha256"),
        "expected_codex_version": runtime.get("expected_codex_version"),
        "transport_proxy_policy": transport_proxy.get("policy"),
        "scientific_plan_id": root_ids["scientific_plan_id"],
        "pipeline_identity_sha256": pipeline_identity_sha256,
    }
    try:
        expected_effective_seed = derive_effective_seed(
            seed=design_cell.get("seed"),
            replicate=design_cell.get("replicate"),
            runtime_identity=seed_runtime_identity,
        )
    except (TypeError, ValueError, RecursionError):
        raise PrerequisiteGateError("cell_effective_seed_mismatch") from None
    effective_seed = manifest_cell.get("effective_seed")
    if (
        isinstance(effective_seed, bool)
        or not isinstance(effective_seed, int)
        or effective_seed != expected_effective_seed
        or index_cell.get("effective_seed") != effective_seed
    ):
        _reject("cell_effective_seed_mismatch")
    candidate_ids = manifest_cell.get("candidate_ids")
    if (
        not isinstance(candidate_ids, list)
        or len(candidate_ids) != pool_size
        or len(set(candidate_ids)) != pool_size
        or any(not isinstance(item, str) or not _SAFE_ID.fullmatch(item) for item in candidate_ids)
    ):
        _reject("candidate_inventory_invalid")
    trial_identity_inputs = {
        "base_commit": base_commit,
        "task_id": design_cell.get("task_id"),
        "protocol_attestation": manifest_cell.get("protocol_attestation"),
        "pool_size": pool_size,
        "physical_concurrency": physical_concurrency,
        "seed": effective_seed,
        "model": runtime.get("model"),
        "effort": runtime.get("effort"),
        "execution_policy_sha256": execution_policy_sha256,
        "scientific_plan_id": root_ids["scientific_plan_id"],
        "formal_execution_run_id": root_ids["formal_execution_run_id"],
        "credential_epoch_binding_sha256": credential_epoch_binding_sha256,
        "pipeline_identity_sha256": pipeline_identity_sha256,
    }
    persisted_trial_identity = {
        "schema_version": 1,
        "trial_id": manifest_cell.get("trial_id"),
        "candidate_ids": candidate_ids,
        "candidate_order": [
            {"position": position, "candidate_id": candidate_id}
            for position, candidate_id in enumerate(candidate_ids)
        ],
    }
    try:
        verify_trial_identity(persisted_trial_identity, **trial_identity_inputs)
    except (OrchestrationError, ProtocolAttestationError, TypeError, ValueError, KeyError):
        raise PrerequisiteGateError("cell_trial_identity_mismatch") from None
    if index_cell.get("trial_id") != manifest_cell.get("trial_id"):
        _reject("cell_trial_identity_mismatch")
    return pool_size, effective_seed, trial_identity_inputs


def _verify_cell(
    root: Path,
    *,
    ordinal: int,
    design_cell: Mapping[str, Any],
    index_cell: Mapping[str, Any],
    manifest_cell: Mapping[str, Any],
    root_ids: Mapping[str, str],
    runtime: Mapping[str, Any],
    base_commit: str,
    execution_policy_sha256: str,
    credential_epoch_binding_sha256: str,
    pipeline_identity_sha256: str,
) -> dict[str, Any]:
    if index_cell.get("ordinal") != ordinal or manifest_cell.get("ordinal") != ordinal:
        _reject("cell_ordinal_mismatch")
    for field in _SCIENTIFIC_CELL_FIELDS:
        if index_cell.get(field) != design_cell.get(field) or manifest_cell.get(
            field
        ) != design_cell.get(field):
            _reject("cell_design_mismatch")
    cell_id = _safe_id(index_cell.get("cell_id"), code="cell_id_invalid")
    if manifest_cell.get("cell_id") != cell_id:
        _reject("cell_id_mismatch")
    pool_size, _effective_seed, trial_identity_inputs = _verify_cell_derivations(
        design_cell=design_cell,
        index_cell=index_cell,
        manifest_cell=manifest_cell,
        root_ids=root_ids,
        runtime=runtime,
        base_commit=base_commit,
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    candidate_ids = manifest_cell["candidate_ids"]
    _cell_bindings(
        index_cell,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    _cell_bindings(
        manifest_cell,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    attestation = manifest_cell.get("protocol_attestation")
    if index_cell.get("protocol_attestation") != attestation or not isinstance(
        attestation, Mapping
    ):
        _reject("cell_protocol_attestation_mismatch")
    try:
        validate_protocol_attestation(attestation)
    except ProtocolAttestationError:
        raise PrerequisiteGateError("cell_protocol_attestation_invalid") from None
    if (
        attestation.get("protocol") != design_cell.get("protocol")
        or attestation.get("maximum") != design_cell.get("M")
        or attestation.get("task_sha256") != manifest_cell.get("task_prompt_sha256")
    ):
        _reject("cell_protocol_attestation_mismatch")

    cell_root = root / "cells" / cell_id
    cell_inventory = _directory_inventory(cell_root, code="cell_root_unsafe")
    if cell_inventory != _CELL_INVENTORY:
        _reject("cell_inventory_mismatch")
    checkpoint = index_cell.get("checkpoint")
    expected_checkpoint = f"cells/{cell_id}/cell.json"
    if not isinstance(checkpoint, Mapping):
        _reject("cell_checkpoint_binding")
    _safe_relative(
        checkpoint.get("file"), expected=expected_checkpoint, code="cell_checkpoint_binding"
    )
    cell_snapshot = _verified_snapshot(
        cell_root / "cell.json",
        checkpoint.get("sha256"),
        code="cell_checkpoint_hash",
    )
    cell_record = _json_from_snapshot(cell_snapshot, code="cell_checkpoint_json")
    descriptor = cell_record.get("cell")
    if (
        cell_record.get("schema_version") != 1
        or cell_record.get("status") != "completed"
        or cell_record.get("candidate_count") != pool_size
        or cell_record.get("all_candidates_graded") is not True
        or not isinstance(descriptor, Mapping)
    ):
        _reject("cell_checkpoint_incomplete")
    for field in (
        "ordinal",
        "cell_id",
        *_SCIENTIFIC_CELL_FIELDS,
        "trial_id",
        "task_prompt_sha256",
        "effective_seed",
        "physical_concurrency",
        "protocol_attestation",
        *_CELL_BINDING_FIELDS,
    ):
        if descriptor.get(field) != manifest_cell.get(field):
            _reject("cell_descriptor_mismatch")
    _cell_bindings(
        descriptor,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )

    artifacts = cell_record.get("artifacts")
    if not isinstance(artifacts, Mapping) or set(artifacts) != {
        "trial",
        "grade",
        "analysis",
        "execution_bundle",
        "worktree_retention",
    }:
        _reject("cell_artifacts_missing")
    loaded: dict[str, dict[str, Any]] = {}
    for name in ("grade", "analysis"):
        binding = artifacts.get(name)
        if not isinstance(binding, Mapping) or set(binding) != {"file", "sha256"}:
            _reject("cell_artifact_binding")
        _safe_relative(binding.get("file"), expected=f"{name}.json", code="cell_artifact_binding")
        snapshot = _verified_snapshot(
            cell_root / f"{name}.json",
            binding.get("sha256"),
            code="cell_artifact_hash",
        )
        loaded[name] = _json_from_snapshot(snapshot, code="cell_artifact_json")
    bundle = artifacts.get("execution_bundle")
    if (
        not isinstance(bundle, Mapping)
        or set(bundle) != {"schema_version", "storage", "files", "patches"}
        or bundle.get("schema_version") != 1
        or bundle.get("storage") != "public_cell"
    ):
        _reject("execution_bundle_invalid")
    file_records = bundle.get("files")
    if (
        not isinstance(file_records, list)
        or [item.get("file") for item in file_records if isinstance(item, Mapping)]
        != list(_EXECUTION_FILES)
        or any(
            not isinstance(item, Mapping) or set(item) != {"file", "sha256"}
            for item in file_records
        )
    ):
        _reject("execution_file_inventory")
    file_snapshots: dict[str, _FileSnapshot] = {}
    for item in file_records:
        name = item["file"]
        file_snapshots[name] = _verified_snapshot(
            cell_root / name, item.get("sha256"), code="execution_file_hash"
        )
    file_hashes = {name: snapshot.sha256 for name, snapshot in file_snapshots.items()}
    trial_binding = artifacts.get("trial")
    if (
        not isinstance(trial_binding, Mapping)
        or trial_binding.get("published") is not True
        or trial_binding.get("file") != "trial.json"
        or trial_binding.get("sha256") != file_hashes["trial.json"]
    ):
        _reject("trial_binding_invalid")
    trial = _json_from_snapshot(file_snapshots["trial.json"], code="trial_json")
    execution_manifest = _json_from_snapshot(
        file_snapshots["manifest.json"],
        code="execution_manifest_json",
    )
    try:
        verify_trial_identity(
            execution_manifest.get("trial_identity"),
            **trial_identity_inputs,
        )
    except (OrchestrationError, ProtocolAttestationError, TypeError, ValueError, KeyError):
        raise PrerequisiteGateError("execution_trial_identity_mismatch") from None
    selection = _json_from_snapshot(
        file_snapshots["selection.json"],
        code="selection_json",
    )
    preflight = _json_from_snapshot(file_snapshots["preflight.json"], code="preflight_json")
    checkpoint_records = _jsonl_from_snapshot(
        file_snapshots["candidate-checkpoints.jsonl"],
        code="candidate_checkpoint_jsonl",
    )
    try:
        verify_sanitized_formal_preflight(preflight)
    except FormalEvidenceError:
        raise PrerequisiteGateError("formal_preflight_invalid") from None
    if (
        trial.get("schema_version") != 1
        or trial.get("status") != "completed"
        or trial.get("trial_id") != manifest_cell.get("trial_id")
        or trial.get("candidate_order") != candidate_ids
        or trial.get("candidates") != checkpoint_records
        or trial.get("selection") != selection
        or trial.get("protocol_attestation") != attestation
    ):
        _reject("trial_identity_mismatch")
    _cell_bindings(
        trial,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    for key, name in (
        ("manifest", "manifest.json"),
        ("checkpoint", "candidate-checkpoints.jsonl"),
        ("selection_artifact", "selection.json"),
    ):
        binding = trial.get(key)
        if (
            not isinstance(binding, Mapping)
            or binding.get("file") != name
            or binding.get("sha256") != file_hashes[name]
        ):
            _reject("trial_hash_chain_mismatch")
    selection_binding = trial["selection_artifact"]
    if selection_binding.get("applicable") is not (
        design_cell["protocol"] != "vanilla"
    ) or selection_binding.get("protected_candidate_ids") != selection.get(
        "protected_candidate_ids"
    ):
        _reject("selection_artifact_binding_mismatch")
    checkpoint_binding = trial["checkpoint"]
    if (
        checkpoint_binding.get("record_count") != pool_size
        or checkpoint_binding.get("append_only") is not True
    ):
        _reject("candidate_checkpoint_incomplete")
    trial_runtime = trial.get("runtime")
    preflight_binding = (
        trial_runtime.get("preflight") if isinstance(trial_runtime, Mapping) else None
    )
    if (
        not isinstance(trial_runtime, Mapping)
        or trial_runtime.get("mode") != "managed_shared_controlled_clean"
        or trial_runtime.get("formal_trial_eligible") is not True
        or not isinstance(preflight_binding, Mapping)
        or preflight_binding.get("required") is not True
        or preflight_binding.get("performed") is not True
        or preflight_binding.get("ok") is not True
        or preflight_binding.get("file") != "preflight.json"
        or preflight_binding.get("sha256") != file_hashes["preflight.json"]
    ):
        _reject("trial_formal_runtime_invalid")
    try:
        verify_candidate_evidence_coverage(
            checkpoint_records,
            expected_candidate_order=candidate_ids,
        )
    except FormalEvidenceError:
        raise PrerequisiteGateError("candidate_formal_evidence_invalid") from None
    if (
        execution_manifest.get("schema_version") != 1
        or execution_manifest.get("dry_run") is not False
        or execution_manifest.get("trial_id") != manifest_cell.get("trial_id")
        or execution_manifest.get("base") != {"commit": base_commit}
        or not isinstance(execution_manifest.get("task"), Mapping)
        or execution_manifest["task"].get("id") != descriptor["task_id"]
        or execution_manifest["task"].get("prompt_sha256") != descriptor["task_prompt_sha256"]
        or execution_manifest["task"].get("text_recorded") is not False
        or execution_manifest.get("protocol") != descriptor["protocol"]
        or execution_manifest.get("maximum") != descriptor["M"]
        or execution_manifest.get("pool_size") != pool_size
        or execution_manifest.get("candidate_count") != pool_size
        or execution_manifest.get("physical_concurrency") != descriptor["physical_concurrency"]
        or execution_manifest.get("seed") != descriptor["effective_seed"]
        or execution_manifest.get("model") != runtime["model"]
        or execution_manifest.get("effort") != runtime["effort"]
        or execution_manifest.get("candidate_ids") != candidate_ids
        or execution_manifest.get("candidate_order")
        != [
            {"position": position, "candidate_id": candidate_id}
            for position, candidate_id in enumerate(candidate_ids)
        ]
        or execution_manifest.get("nested_prefix_sizes")
        != [size for size in (1, 2, 4, 8) if size <= pool_size]
        or execution_manifest.get("protocol_attestation") != attestation
    ):
        _reject("execution_manifest_identity")
    _cell_bindings(
        execution_manifest,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    protocol = design_cell["protocol"]
    maximum = design_cell["M"]
    numbers: list[int | None] = []
    patch_hashes: list[str] = []
    for ordinal_in_trial, (candidate_id, candidate) in enumerate(
        zip(candidate_ids, checkpoint_records, strict=True)
    ):
        number, patch_hash = _verify_candidate(
            candidate,
            candidate_id=candidate_id,
            ordinal=ordinal_in_trial,
            protocol=protocol,
            maximum=maximum,
            model=runtime["model"],
            effort=runtime["effort"],
            attestation=attestation,
            scientific_plan_id=root_ids["scientific_plan_id"],
            formal_execution_run_id=root_ids["formal_execution_run_id"],
            execution_policy_sha256=execution_policy_sha256,
            credential_epoch_binding_sha256=credential_epoch_binding_sha256,
            pipeline_identity_sha256=pipeline_identity_sha256,
        )
        numbers.append(number)
        patch_hashes.append(patch_hash)
    recomputed_selection = _recompute_selection(
        selection,
        protocol=protocol,
        maximum=maximum,
        trial_id=descriptor["trial_id"],
        effective_seed=descriptor["effective_seed"],
        candidate_ids=candidate_ids,
        candidates=checkpoint_records,
    )
    _verify_patch_bundle(
        cell_root,
        bundle=bundle,
        candidates=checkpoint_records,
        candidate_ids=candidate_ids,
        base_commit=base_commit,
    )
    resolved = _verify_grade(
        loaded["grade"],
        candidate_ids=candidate_ids,
        descriptor=descriptor,
        base_commit=base_commit,
        grader_runtime=runtime.get("grader_runtime"),
        attestation=attestation,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
        expected_timeout_seconds=runtime["grade_timeout_seconds"],
    )
    try:
        recomputed_analysis = analyze_trial(
            checkpoint_records,
            recomputed_selection,
            loaded["grade"]["results"],
            protocol=protocol,
            maximum=maximum,
        )
        recomputed_analysis.update(
            {
                "protocol_attestation": dict(attestation),
                "scientific_plan_id": root_ids["scientific_plan_id"],
                "formal_execution_run_id": root_ids["formal_execution_run_id"],
                "execution_policy_sha256": execution_policy_sha256,
                "credential_epoch_binding_sha256": credential_epoch_binding_sha256,
                "pipeline_identity_sha256": pipeline_identity_sha256,
            }
        )
    except (KeyError, TypeError, ValueError):
        raise PrerequisiteGateError("analysis_recomputation_failed") from None
    if recomputed_analysis != loaded["analysis"]:
        _reject("analysis_recomputation_mismatch")
    _verify_analysis_completeness(
        loaded["analysis"],
        descriptor=descriptor,
        candidate_ids=candidate_ids,
        numbers=numbers,
        patch_hashes=patch_hashes,
        grade=loaded["grade"],
        attestation=attestation,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        execution_policy_sha256=execution_policy_sha256,
        credential_epoch_binding_sha256=credential_epoch_binding_sha256,
        pipeline_identity_sha256=pipeline_identity_sha256,
    )
    _verify_retention_artifacts(
        cell_root,
        artifacts=artifacts,
        descriptor=descriptor,
        trial=trial,
        selection=recomputed_selection,
        bundle=bundle,
        trial_sha256=file_hashes["trial.json"],
    )
    return {
        "candidate_count": pool_size,
        "resolved_count": resolved,
        "distinct_number_count": len({number for number in numbers if number is not None}),
        "selector_disagreement_count": (
            _selector_disagreements(selection) if protocol != "vanilla" else 0
        ),
    }


def _verify_finalized_predecessor(
    root: Path,
    *,
    policy: Mapping[str, Any],
    predecessor_design: Mapping[str, Any],
    expected_own_prerequisite_receipt: Mapping[str, Any] | None,
    expected_credential_epoch_binding: Mapping[str, Any],
    expected_execution_policy: Mapping[str, Any],
    expected_tasks_sha256: str,
    expected_base_commit: str,
    expected_grader_runtime: Mapping[str, Any],
    expected_codex_sha256: str,
    expected_codex_version: str,
    expected_pipeline_identity_sha256: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if _directory_inventory(root, code="predecessor_root_inventory") != _ROOT_INVENTORY:
        _reject("predecessor_root_inventory")
    index_path = root / "index.json"
    manifest_path = root / "run-manifest.json"
    index_snapshot = _snapshot_file(index_path, code="index_file")
    manifest_snapshot = _snapshot_file(manifest_path, code="manifest_file")
    index_sha256 = index_snapshot.sha256
    manifest_sha256 = manifest_snapshot.sha256
    index = _json_from_snapshot(index_snapshot, code="index_json")
    manifest = _json_from_snapshot(manifest_snapshot, code="manifest_json")
    manifest_binding = index.get("manifest")
    if (
        not isinstance(manifest_binding, Mapping)
        or set(manifest_binding) != {"file", "sha256"}
        or manifest_binding.get("file") != "run-manifest.json"
        or manifest_binding.get("sha256") != manifest_sha256
    ):
        _reject("index_manifest_binding")
    if (
        index.get("schema_version") != 1
        or index.get("status") != "completed"
        or index.get("benchmark") != "QuixBugs"
        or index.get("all_candidates_graded") is not True
        or manifest.get("schema_version") != 1
        or manifest.get("status") != "frozen"
        or manifest.get("manifest_role") != "immutable_run_plan_not_runtime_state"
        or manifest.get("benchmark") != "QuixBugs"
    ):
        _reject("predecessor_not_finalized")
    role = policy["predecessor_role"]
    assert isinstance(role, str)
    design_sha = policy["predecessor_design_sha256"]
    assert isinstance(design_sha, str)
    design = predecessor_design
    manifest_design = manifest.get("design")
    if (
        index.get("design_sha256") != design_sha
        or not isinstance(manifest_design, Mapping)
        or manifest_design.get("name") != policy["predecessor_design_name"]
        or manifest_design.get("sha256") != design_sha
    ):
        _reject("predecessor_design_mismatch")
    if expected_own_prerequisite_receipt is not None:
        _verify_own_prerequisite_chain(
            manifest,
            index,
            expected_receipt=expected_own_prerequisite_receipt,
        )
    frozen_tasks = manifest.get("frozen_tasks")
    base_commit = index.get("base_commit")
    if (
        base_commit != expected_base_commit
        or not isinstance(frozen_tasks, Mapping)
        or frozen_tasks.get("base_commit") != expected_base_commit
        or frozen_tasks.get("sha256") != expected_tasks_sha256
        or index.get("tasks_sha256") != expected_tasks_sha256
    ):
        _reject("target_frozen_inputs_mismatch")
    root_ids, runtime_identity, runtime = _runtime_identity(
        manifest,
        index,
        expected_credential_epoch_binding=expected_credential_epoch_binding,
        expected_execution_policy=expected_execution_policy,
        expected_codex_sha256=expected_codex_sha256,
        expected_codex_version=expected_codex_version,
        expected_pipeline_identity_sha256=expected_pipeline_identity_sha256,
        expected_grader_runtime=expected_grader_runtime,
        expected_model=design["model"],
        expected_effort=design["effort"],
        predecessor_design=design,
    )
    if manifest["prerequisite_policy_identity"].get("target_role") != role:
        _reject("predecessor_chain_role")
    aggregate_binding = index.get("aggregate")
    if (
        not isinstance(aggregate_binding, Mapping)
        or aggregate_binding.get("file") != "aggregate.json"
    ):
        _reject("aggregate_binding")
    aggregate_snapshot = _verified_snapshot(
        root / "aggregate.json",
        aggregate_binding.get("sha256"),
        code="aggregate_hash",
    )
    aggregate = _json_from_snapshot(aggregate_snapshot, code="aggregate_json")
    if (
        aggregate.get("schema_version") != 1
        or aggregate.get("status") != "completed"
        or aggregate.get("run_id") != root_ids["run_id"]
        or aggregate.get("cell_count") != index.get("cell_count")
        or aggregate.get("candidate_count") != index.get("candidate_count")
    ):
        _reject("aggregate_identity")
    design_cells = design["cells"]
    manifest_cells = manifest.get("cells")
    index_cells = index.get("cells")
    if (
        not isinstance(manifest_cells, list)
        or not isinstance(index_cells, list)
        or len(manifest_cells) != len(design_cells)
        or len(index_cells) != len(design_cells)
        or index.get("cell_count") != len(design_cells)
        or manifest.get("cell_count") != len(design_cells)
        or any(not isinstance(cell, Mapping) for cell in manifest_cells)
        or any(not isinstance(cell, Mapping) for cell in index_cells)
    ):
        _reject("cell_inventory_mismatch")
    _verify_run_identity_derivation(
        manifest,
        index,
        design_sha256=design_sha,
        tasks_sha256=expected_tasks_sha256,
        base_commit=expected_base_commit,
        manifest_cells=manifest_cells,
        runtime=runtime,
    )
    cells_root = root / "cells"
    cells_inventory = _directory_inventory(cells_root, code="cells_root_unsafe")
    execution_policy_sha = expected_execution_policy["execution_policy_sha256"]
    credential_sha = expected_credential_epoch_binding["credential_epoch_binding_sha256"]
    metrics = []
    for ordinal, (design_cell, index_cell, manifest_cell) in enumerate(
        zip(design_cells, index_cells, manifest_cells, strict=True)
    ):
        if not all(
            isinstance(value, Mapping) for value in (design_cell, index_cell, manifest_cell)
        ):
            _reject("cell_shape")
        metrics.append(
            _verify_cell(
                root,
                ordinal=ordinal,
                design_cell=design_cell,
                index_cell=index_cell,
                manifest_cell=manifest_cell,
                root_ids=root_ids,
                runtime=runtime,
                base_commit=expected_base_commit,
                execution_policy_sha256=execution_policy_sha,
                credential_epoch_binding_sha256=credential_sha,
                pipeline_identity_sha256=expected_pipeline_identity_sha256,
            )
        )
    expected_cell_ids = {cell.get("cell_id") for cell in index_cells}
    if cells_inventory != expected_cell_ids:
        _reject("cells_root_inventory")
    assigned = sum(item["candidate_count"] for item in metrics)
    if (
        index.get("candidate_count") != assigned
        or manifest.get("generation_turn_count") != assigned
    ):
        _reject("candidate_count_mismatch")
    result = _evaluate_gate_result(role, metrics)
    predecessor = {
        "role": role,
        "design_name": policy["predecessor_design_name"],
        "design_sha256": design_sha,
        **root_ids,
        "index_sha256": index_sha256,
        "manifest_sha256": manifest_sha256,
        "credential_epoch_binding": dict(expected_credential_epoch_binding),
        "execution_policy": dict(expected_execution_policy),
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "runtime_identity": runtime_identity,
    }
    return predecessor, result


def _verify_and_build_prerequisite_receipt(
    target_role: str,
    target_design: Mapping[str, Any],
    predecessor_run_root: str | Path,
    *,
    expected_credential_epoch_binding: Mapping[str, Any],
    expected_execution_policy: Mapping[str, Any],
    expected_tasks_sha256: str,
    expected_base_commit: str,
    expected_grader_runtime: Mapping[str, Any],
    expected_codex_sha256: str,
    expected_codex_version: str,
    expected_pipeline_identity_sha256: str,
    predecessor_design_path: str | Path | None,
    ancestor_run_roots: Mapping[str, str | Path],
    ancestor_design_paths: Mapping[str, str | Path],
    require_full_chain: bool,
    root_anchors: Mapping[str, _RootAnchor | _RootAnchorFailure],
) -> dict[str, Any]:
    policy = build_gate_policy_identity(target_role, target_design)
    if policy["required"] is not True:
        _reject("observed_receipt_requires_predecessor")
    predecessor_role = policy["predecessor_role"]
    assert isinstance(predecessor_role, str)
    predecessor_design_sha256 = policy["predecessor_design_sha256"]
    assert isinstance(predecessor_design_sha256, str)
    predecessor_design = _design_document(
        predecessor_role,
        expected_sha256=predecessor_design_sha256,
        predecessor_design_path=predecessor_design_path,
    )
    if predecessor_role == "serial":
        expected_own_receipt = build_root_prerequisite_receipt(
            "serial",
            predecessor_design,
        )
    elif require_full_chain:
        ancestor_role = PREDECESSOR_ROLES[predecessor_role]
        assert isinstance(ancestor_role, str)
        ancestor_root = ancestor_run_roots.get(ancestor_role)
        if ancestor_root is None:
            _reject("ancestor_run_root_missing")
        expected_own_receipt = _verify_and_build_prerequisite_receipt(
            predecessor_role,
            predecessor_design,
            ancestor_root,
            expected_credential_epoch_binding=expected_credential_epoch_binding,
            expected_execution_policy=expected_execution_policy,
            expected_tasks_sha256=expected_tasks_sha256,
            expected_base_commit=expected_base_commit,
            expected_grader_runtime=expected_grader_runtime,
            expected_codex_sha256=expected_codex_sha256,
            expected_codex_version=expected_codex_version,
            expected_pipeline_identity_sha256=expected_pipeline_identity_sha256,
            predecessor_design_path=ancestor_design_paths.get(ancestor_role),
            ancestor_run_roots=ancestor_run_roots,
            ancestor_design_paths=ancestor_design_paths,
            require_full_chain=True,
            root_anchors=root_anchors,
        )
    else:
        expected_own_receipt = None
    root_anchor = root_anchors.get(predecessor_role)
    if isinstance(root_anchor, _RootAnchorFailure):
        raise PrerequisiteGateError(root_anchor.code) from None
    if root_anchor is None:
        _reject("predecessor_root_missing")
    expected_root = Path(os.path.abspath(os.fspath(predecessor_run_root)))
    if expected_root != root_anchor.absolute:
        _reject("predecessor_root_replaced")
    root_anchor.assert_intact()
    root = root_anchor.absolute
    predecessor, result = _verify_finalized_predecessor(
        root,
        policy=policy,
        predecessor_design=predecessor_design,
        expected_own_prerequisite_receipt=expected_own_receipt,
        expected_credential_epoch_binding=expected_credential_epoch_binding,
        expected_execution_policy=expected_execution_policy,
        expected_tasks_sha256=expected_tasks_sha256,
        expected_base_commit=expected_base_commit,
        expected_grader_runtime=expected_grader_runtime,
        expected_codex_sha256=expected_codex_sha256,
        expected_codex_version=expected_codex_version,
        expected_pipeline_identity_sha256=expected_pipeline_identity_sha256,
    )
    root_anchor.assert_intact()
    if predecessor["runtime_identity"]["model"] != target_design.get("model") or predecessor[
        "runtime_identity"
    ]["effort"] != target_design.get("effort"):
        _reject("cross_stage_model_effort_mismatch")
    receipt = _seal_receipt(
        {
            "schema_version": GATE_SCHEMA_VERSION,
            "kind": PREREQUISITE_RECEIPT_KIND,
            "policy_identity": policy,
            "predecessor": predecessor,
            "gate_result": result,
        }
    )
    validate_prerequisite_receipt(receipt, expected_policy_identity=policy)
    return receipt


def verify_and_build_prerequisite_receipt(
    target_role: str,
    target_design: Mapping[str, Any],
    predecessor_run_root: str | Path,
    *,
    expected_credential_epoch_binding: Mapping[str, Any],
    expected_execution_policy: Mapping[str, Any],
    expected_tasks_sha256: str,
    expected_base_commit: str,
    expected_grader_runtime: Mapping[str, Any],
    expected_codex_sha256: str,
    expected_codex_version: str,
    expected_pipeline_identity_sha256: str,
    predecessor_design_path: str | Path | None = None,
    ancestor_run_roots: Mapping[str, str | Path] | None = None,
    ancestor_design_paths: Mapping[str, str | Path] | None = None,
    require_full_chain: bool = False,
) -> dict[str, Any]:
    """Verify a complete public predecessor chain and build its direct receipt.

    The default direct mode needs only the immediate predecessor and validates
    its persisted transitive commitment structurally.  Supplying any ancestor
    roots, or setting ``require_full_chain=True``, requires every older role and
    recursively compares receipts to those immutable sidecars.  Only that full
    mode can reject an ancestor receipt and containing run that were both
    re-sealed around invented upstream identifiers.
    """

    tasks_sha256, base_commit, grader_runtime = _expected_target_inputs(
        expected_tasks_sha256=expected_tasks_sha256,
        expected_base_commit=expected_base_commit,
        expected_grader_runtime=expected_grader_runtime,
    )
    run_roots = dict(ancestor_run_roots or {})
    design_paths = dict(ancestor_design_paths or {})
    if any(role not in RUN_ROLES for role in (*run_roots, *design_paths)):
        _reject("ancestor_role_invalid")
    if not isinstance(require_full_chain, bool):
        raise TypeError("require_full_chain must be a boolean")
    full_chain = require_full_chain or bool(run_roots)
    policy = build_gate_policy_identity(target_role, target_design)
    root_paths: dict[str, str | Path] = {}
    predecessor_role = policy["predecessor_role"]
    if isinstance(predecessor_role, str):
        root_paths[predecessor_role] = predecessor_run_root
        if full_chain:
            ancestor_role = PREDECESSOR_ROLES[predecessor_role]
            while ancestor_role is not None:
                ancestor_path = run_roots.get(ancestor_role)
                if ancestor_path is not None:
                    root_paths[ancestor_role] = ancestor_path
                ancestor_role = PREDECESSOR_ROLES[ancestor_role]

    prepared: dict[str, _RootAnchor | _RootAnchorFailure] = {}
    opened_anchors: list[_RootAnchor] = []
    for role, path in root_paths.items():
        try:
            anchor = _safe_root(path)
        except PrerequisiteGateError as exc:
            prepared[role] = _RootAnchorFailure(exc.code)
        else:
            prepared[role] = anchor
            opened_anchors.append(anchor)
    token = _ACTIVE_ROOT_ANCHORS.set(tuple(opened_anchors))
    try:
        receipt = _verify_and_build_prerequisite_receipt(
            target_role,
            target_design,
            predecessor_run_root,
            expected_credential_epoch_binding=expected_credential_epoch_binding,
            expected_execution_policy=expected_execution_policy,
            expected_tasks_sha256=tasks_sha256,
            expected_base_commit=base_commit,
            expected_grader_runtime=grader_runtime,
            expected_codex_sha256=expected_codex_sha256,
            expected_codex_version=expected_codex_version,
            expected_pipeline_identity_sha256=expected_pipeline_identity_sha256,
            predecessor_design_path=predecessor_design_path,
            ancestor_run_roots=run_roots,
            ancestor_design_paths=design_paths,
            require_full_chain=full_chain,
            root_anchors=prepared,
        )
        for anchor in opened_anchors:
            anchor.assert_intact()
        return receipt
    finally:
        _ACTIVE_ROOT_ANCHORS.reset(token)
        for anchor in reversed(opened_anchors):
            anchor.close()


def validate_prerequisite_receipt(
    value: Mapping[str, Any],
    *,
    expected_policy_identity: Mapping[str, Any],
) -> None:
    """Validate one persisted receipt, including its self-hash and policy."""

    validate_gate_policy_identity(expected_policy_identity)
    if not isinstance(value, Mapping) or set(value) != PREREQUISITE_RECEIPT_FIELDS:
        _reject("prerequisite_receipt_shape")
    if (
        value.get("schema_version") != GATE_SCHEMA_VERSION
        or isinstance(value.get("schema_version"), bool)
        or value.get("kind") != PREREQUISITE_RECEIPT_KIND
        or value.get("policy_identity") != dict(expected_policy_identity)
    ):
        _reject("prerequisite_receipt_identity")
    result = value.get("gate_result")
    if not isinstance(result, Mapping) or set(result) != _GATE_RESULT_FIELDS:
        _reject("prerequisite_gate_result_shape")
    required = expected_policy_identity["required"]
    predecessor = value.get("predecessor")
    if required is False:
        if predecessor is not None or dict(result) != _root_gate_result():
            _reject("root_prerequisite_receipt_invalid")
    else:
        if not isinstance(predecessor, Mapping) or set(predecessor) != _RECEIPT_PREDECESSOR_FIELDS:
            _reject("receipt_predecessor_shape")
        if (
            predecessor.get("role") != expected_policy_identity["predecessor_role"]
            or predecessor.get("design_name") != expected_policy_identity["predecessor_design_name"]
            or predecessor.get("design_sha256")
            != expected_policy_identity["predecessor_design_sha256"]
            or predecessor.get("run_id") != predecessor.get("formal_execution_run_id")
            or not isinstance(predecessor.get("run_id"), str)
            or not _FORMAL_ID.fullmatch(predecessor["run_id"])
            or not isinstance(predecessor.get("formal_execution_run_id"), str)
            or not _FORMAL_ID.fullmatch(predecessor["formal_execution_run_id"])
            or not isinstance(predecessor.get("scientific_plan_id"), str)
            or not _SCIENCE_ID.fullmatch(predecessor["scientific_plan_id"])
            or predecessor.get("protocol_suite_revision") != PROTOCOL_SUITE_REVISION
        ):
            _reject("receipt_predecessor_identity")
        for field in (
            "run_id",
            "scientific_plan_id",
            "formal_execution_run_id",
        ):
            _safe_id(predecessor.get(field), code="receipt_predecessor_id")
        for field in ("design_sha256", "index_sha256", "manifest_sha256"):
            _digest(predecessor.get(field), code="receipt_predecessor_hash")
        try:
            verify_credential_epoch_binding(
                predecessor.get("credential_epoch_binding"),
                expected=predecessor.get("credential_epoch_binding"),
            )
            verify_execution_policy_identity(
                predecessor.get("execution_policy"),
                expected=predecessor.get("execution_policy"),
            )
        except (CredentialIdentityError, ExecutionPolicyError):
            raise PrerequisiteGateError("receipt_execution_identity") from None
        runtime = predecessor.get("runtime_identity")
        if not isinstance(runtime, Mapping) or set(runtime) != _RUNTIME_IDENTITY_FIELDS:
            _reject("receipt_runtime_identity_shape")
        for field in ("model", "effort"):
            _safe_id(runtime.get(field), code="receipt_runtime_identity")
        _digest(runtime.get("codex_sha256"), code="receipt_runtime_identity")
        _digest(runtime.get("pipeline_identity_sha256"), code="receipt_runtime_identity")
        if (
            not isinstance(runtime.get("codex_version"), str)
            or not _SAFE_VERSION.fullmatch(runtime["codex_version"])
            or runtime.get("execution_mode") != "managed_shared_controlled_clean"
        ):
            _reject("receipt_runtime_identity")
        for field in (
            "cell_count",
            "assigned_candidate_count",
            "complete_candidate_count",
            "resolved_candidate_count",
        ):
            _count(result.get(field), code="receipt_gate_result")
        if (
            result.get("status") != "passed"
            or result.get("passed") is not True
            or result.get("assigned_candidate_count") != result.get("complete_candidate_count")
        ):
            _reject("receipt_gate_result")
        is_stage_a = predecessor["role"] == "stage_a"
        if is_stage_a:
            if (
                _count(
                    result.get("minimum_distinct_number_count_per_pool"),
                    code="receipt_stage_a_result",
                )
                < 2
                or _count(
                    result.get("selector_disagreement_n_4_8_count"),
                    code="receipt_stage_a_result",
                )
                < 1
                or not 1 <= result["resolved_candidate_count"] <= 14
            ):
                _reject("receipt_stage_a_result")
        elif (
            result.get("minimum_distinct_number_count_per_pool") is not None
            or result.get("selector_disagreement_n_4_8_count") is not None
        ):
            _reject("receipt_non_stage_a_result")
    unsigned = {key: value[key] for key in PREREQUISITE_RECEIPT_FIELDS if key != "receipt_sha256"}
    expected_hash = _document_sha256(unsigned, namespace=_RECEIPT_NAMESPACE)
    if value.get("receipt_sha256") != expected_hash:
        _reject("prerequisite_receipt_hash")
    _assert_content_free(value)
