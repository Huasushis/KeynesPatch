"""External worktree orchestrator for frozen KeynesPatch v3 trials.

One trial runs an ordered pool of independent Codex trajectories against the
same frozen Git commit.  A single, clean app-server process serves every
candidate, while a semaphore bounds the number of active coding turns.  The
orchestrator persists only allow-listed telemetry and durable patch artifacts;
model reasoning, command text/output, final summaries, credentials, and
absolute private paths are intentionally absent from its JSON records.

Run ``python -m runner.v3_orchestrator --help`` for the command-line interface.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import contextvars
import hashlib
import inspect
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import uuid
from collections import Counter
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote, urlsplit

from runner import execution_policy as execution_policy_module
from runner.appserver import AppServerClient
from runner.codex_isolation import (
    CONTROLLED_PERMISSION_PROFILE,
    FEATURE_POLICY_SHA256,
    ISOLATION_POLICY_VERSION,
    MANAGED_PROJECT_TRUST_POLICY_SHA256,
    TRANSPORT_PROXY_ENV_NAMES,
    ManagedProjectTrust,
    ManagedProjectTrustController,
    ManagedProjectTrustError,
    isolated_codex_runtime,
)
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_SYSTEM_SKILLS_SHA256,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    CodexPreflightError,
    audit_clean_app_server,
    audit_loaded_thread_surface,
)
from runner.codex_preflight import SCHEMA_VERSION as CODEX_PREFLIGHT_SCHEMA_VERSION
from runner.credential_identity import (
    CredentialIdentityError,
    build_credential_epoch_binding,
)
from runner.formal_evidence import (
    FormalEvidenceError,
    verify_candidate_evidence_coverage,
    verify_sanitized_formal_preflight,
    verify_sanitized_loaded_thread_trajectory,
)
from runner.number_protocol import DEFAULT_MAXIMUM, SUPPORTED_MAXIMA
from runner.oauth_profile import LockedOAuthProfile, validate_oauth_profile
from runner.protocol_attestation import (
    ATTESTATION_SCHEMA_VERSION,
    PROTOCOL_SUITE_REVISION,
    RAW_HASH_FIELDS,
    ProtocolAttestationError,
    build_protocol_attestation,
    validate_protocol_attestation,
    verify_raw_trajectory_attestation,
)
from runner.selectors import PREFIX_SIZES, nested_prefix_telemetry
from runner.trajectory import (
    CODEX_COLLABORATION_MODE,
    TRAJECTORY_PROTOCOLS,
    ThreadSurfaceAuditError,
    run_trajectory,
)
from runner.worktrees import (
    CandidateWorktree,
    FrozenBase,
    PatchArtifact,
    create_detached_worktrees,
    export_candidate_patch,
    freeze_base,
    validate_worktree,
)

_SCHEMA_VERSION = 1
_FROZEN_CODEX_VERSION = "codex-cli 0.149.0"
_FROZEN_CODEX_SHA256 = "bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827"
_CANDIDATE_NAMESPACE = "keynespatch-v3-candidate-order-v1"
_TRIAL_NAMESPACE = "keynespatch-v3-trial-v1"
_REPLICATE_SEED_NAMESPACE = "keynespatch-v3-replicate-seed-v1"
_TRIAL_IDENTITY_SCHEMA_VERSION = 1
_MANAGED_READ_ONLY_ROOT_POLICY_SHA256 = hashlib.sha256(
    json.dumps(
        {
            "binding": "canonical-device-inode",
            "count": 1,
            "match": "exact-common-git-directory",
            "root_forbidden": True,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
).hexdigest()
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}\Z")
_SAFE_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,255}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_SCIENTIFIC_PLAN_ID = re.compile(r"science-[0-9a-f]{64}\Z")
_FORMAL_EXECUTION_RUN_ID = re.compile(r"formal-[0-9a-f]{64}\Z")
_WINDOWS_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")
_RPC_METHOD = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}\Z")
_SAFE_RPC_METHODS = frozenset(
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
_SAFE_ITEM_TYPES = frozenset(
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
_SAFE_TOOL_STATUSES = frozenset(
    {"cancelled", "completed", "declined", "failed", "inProgress", "interrupted"}
)
_SAFE_TURN_STATUSES = frozenset({"cancelled", "completed", "failed", "interrupted"})
_SAFE_ERROR_CODES = frozenset(
    {
        "app_server_auth_unauthorized",
        "app_server_child_exit",
        "app_server_lifecycle",
        "app_server_rate_limit",
        "app_server_rpc_rejected",
        "app_server_timeout",
        "app_server_transport",
        "batch_aborted_peer",
        "batch_not_started",
        "candidate_exception",
        "candidate_failed",
        "completed_items_inconsistent",
        "final_answer_missing",
        "final_answer_not_terminal",
        "final_answer_not_unique",
        "instruction_source_not_allowed",
        "instruction_source_unreadable",
        "instruction_sources_not_empty",
        "invalid_candidate_count",
        "invalid_candidate_record",
        "invalid_final_answer",
        "invalid_instruction_allowlist",
        "invalid_instruction_policy",
        "invalid_instruction_sources",
        "invalid_output_schema",
        "invalid_permissions_profile",
        "invalid_protocol",
        "invalid_structured_output",
        "invalid_task",
        "invalid_thread_response",
        "invalid_thread_surface_policy",
        "invalid_timeout",
        "invalid_turn_completion",
        "invalid_turn_response",
        "invalid_workspace",
        "number_out_of_range",
        "observable_stream_integrity_unavailable",
        "observable_stream_lost",
        "patch_export_failed",
        "patch_export_suppressed",
        "preflight_policy_rejected",
        "preflight_transport_failed",
        "project_trust_cleanup_failed",
        "project_trust_install_failed",
        "protocol_attestation_failed",
        "formal_evidence_integrity_failed",
        "execution_identity_mismatch",
        "thread_not_ephemeral",
        "thread_history_reused",
        "thread_surface_audit_failed",
        "token_usage_missing",
        "turn_not_completed",
    }
)
_POISON_TRAJECTORY_ERROR_CODES = frozenset(
    {
        "candidate_exception",
        "app_server_child_exit",
        "app_server_lifecycle",
        "app_server_timeout",
        "app_server_transport",
        "observable_stream_integrity_unavailable",
        "observable_stream_lost",
        "thread_surface_audit_failed",
        "thread_history_reused",
        "protocol_attestation_failed",
        "formal_evidence_integrity_failed",
        "execution_identity_mismatch",
    }
)
_SAFE_ERROR_STAGES = frozenset(
    {
        "configuration",
        "candidate_batch",
        "final_answer",
        "orchestrator_projection",
        "patch_export",
        "preflight",
        "runtime_config",
        "thread_start",
        "loaded_thread_surface",
        "protocol_attestation",
        "formal_evidence",
        "execution_identity",
        "trajectory",
        "turn_completion",
        "turn_start",
        "usage",
    }
)
_SAFE_CONNECTION_STATES = frozenset(
    {"connection_uncertain", "rpc_response_observed", "terminal_observed"}
)
_SAFE_USAGE_COUNTERS = frozenset(
    {
        "cachedInputTokens",
        "inputTokens",
        "outputTokens",
        "reasoningOutputTokens",
        "totalTokens",
    }
)
_SAFE_PREFLIGHT_SCOPES = frozenset(
    {
        "catalog",
        "enterpriseManaged",
        "global",
        "legacyManagedConfigTomlFromFile",
        "legacyManagedConfigTomlFromMdm",
        "mdm",
        "packagedDefaults",
        "project",
        "sessionFlags",
        "system",
        "thread",
        "user",
        "workspace",
    }
)
_SENSITIVE_AUDIT_NAMES = frozenset(
    {
        "auth_json",
        "auth_path",
        "authjson",
        "authpath",
        "codex_home",
        "codexhome",
        "oauth_profile_path",
        "oauthprofilepath",
        "profile_root",
        "profileroot",
    }
)
_SERIALIZATION_DENY_TOKENS: contextvars.ContextVar[tuple[bytes, ...]] = contextvars.ContextVar(
    "keynespatch_serialization_deny_tokens", default=()
)


class OrchestrationError(RuntimeError):
    """Raised when a trial-wide invariant cannot be satisfied safely.

    ``artifact`` is always a repository-relative public artifact name.  It lets
    a caller locate a durable failure record without putting an absolute
    workspace path or upstream error content into an exception or log.
    """

    def __init__(self, message: str, *, artifact: str | None = None) -> None:
        if artifact is not None and artifact != "trial.json":
            raise ValueError("unsupported orchestration error artifact")
        self.artifact = artifact
        super().__init__(message)


class _ExecutionBindingError(RuntimeError):
    """A fixed, content-free execution binding failure."""


_MANAGED_RUNTIME_PROVENANCE = object()


@dataclass(frozen=True, slots=True)
class ControlledAppServerSession:
    """One orchestrator-managed app-server that may be reused across cells.

    Callers pass ``client`` and ``controlled_runtime_audit`` back to
    :func:`orchestrate`.  The audit value carries private provenance, so an
    arbitrary injected client cannot promote itself to a formal controlled run
    merely by supplying a look-alike dictionary.

    This is an ordinary API misuse and lifecycle-race guard, not a security
    boundary against adversarial code already executing in this interpreter;
    such code can mutate Python objects and module globals.
    """

    client: Any = field(repr=False, compare=False)
    controlled_runtime_audit: object = field(repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class _ManagedRuntimeAudit:
    provenance: object = field(
        default=_MANAGED_RUNTIME_PROVENANCE,
        init=False,
        repr=False,
        compare=False,
    )


@dataclass(slots=True)
class _ManagedAuditRegistration:
    audit: _ManagedRuntimeAudit
    client: Any = field(repr=False)
    payload: Mapping[str, Any]
    production_components: bool
    profile_root: Path = field(repr=False)
    read_only_paths: tuple[Path, ...] = field(repr=False)
    read_only_root_identity: tuple[int, int] | None = field(repr=False)
    project_trust_controller: ManagedProjectTrustController | None = field(repr=False)
    project_trust_target: Path | None = field(repr=False)
    project_trust_target_identity: tuple[int, int] | None = field(repr=False)
    codex_command: str = field(repr=False)
    expected_codex_sha256: str | None = field(repr=False)
    expected_codex_version: str | None = field(repr=False)
    credential_epoch_binding_sha256: str = field(repr=False)
    transport_proxy_tokens: tuple[bytes, ...] = field(repr=False)
    cell_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    accepting: bool = True
    borrowers: int = 0
    zero_borrowers: asyncio.Event = field(default_factory=asyncio.Event, repr=False)


@dataclass(slots=True)
class _CandidateExecutionState:
    """Private in-memory state used to settle every preassigned candidate."""

    position: int
    candidate: CandidateWorktree
    started: bool = False
    finished: bool = False
    has_raw: bool = False
    raw: object = field(default=None, repr=False)
    raised: bool = False
    completed_before_abort: bool = False
    completion_ordinal: int | None = None


@dataclass(frozen=True, slots=True)
class _CandidateBatchResult:
    records: tuple[dict[str, Any], ...]
    instruction_sources_verified: bool
    thread_surface_verified: bool
    aborted: bool
    app_server_closed: bool
    origin_position: int | None
    patch_export_performed: bool
    deferred_cancellation: asyncio.CancelledError | None = field(
        default=None,
        repr=False,
        compare=False,
    )


_ACTIVE_MANAGED_RUNTIME_AUDITS: dict[int, _ManagedAuditRegistration] = {}


@dataclass(frozen=True, slots=True)
class OrchestratorConfig:
    """Inputs for one immutable candidate-pool trial.

    Path and prompt fields are hidden from ``repr`` because callers commonly
    log configuration objects.  Audit files use hashes and relative artifact
    names instead.
    """

    base_repo: Path = field(repr=False)
    task_id: str
    task_prompt: str = field(repr=False)
    protocol: str
    output_dir: Path = field(repr=False)
    oauth_profile: Path | None = field(default=None, repr=False)
    base_commit: str = "HEAD"
    maximum: int = DEFAULT_MAXIMUM
    pool_size: int = 4
    physical_concurrency: int = 1
    seed: int = 42
    model: str = "gpt-5.6-luna"
    effort: str = "max"
    codex: str = field(default="codex", repr=False)
    timeout: float = 1800.0
    usage_timeout: float = 30.0
    cleanup_losers: bool = False
    dry_run: bool = False
    expected_codex_sha256: str | None = None
    expected_codex_version: str | None = None
    scientific_plan_id: str | None = None
    formal_execution_run_id: str | None = None
    credential_epoch_binding_sha256: str | None = None
    pipeline_identity_sha256: str | None = None

    @property
    def M(self) -> int:
        """Return the configured integer-range maximum using protocol notation."""

        return self.maximum


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _sha256_text(value: str) -> str:
    return _sha256_bytes(value.encode("utf-8"))


def _safe_absolute_target(path: str | Path, label: str) -> Path:
    absolute = Path(os.path.abspath(os.fspath(path)))
    resolved = absolute.resolve(strict=False)
    if absolute != resolved:
        raise OrchestrationError(f"{label} may not traverse a symbolic link")
    if os.path.lexists(absolute) and not absolute.is_dir():
        raise OrchestrationError(f"{label} must be a directory")
    return absolute


def _validated_oauth_profile(path: str | Path) -> Path:
    """Validate an explicit dedicated profile without reading credentials."""

    return validate_oauth_profile(path, require_auth=True).root


def _explicit_profile_root(path: str | Path) -> Path:
    """Resolve a bound profile path without reopening rotating credentials."""

    supplied = Path(path).expanduser()
    if not supplied.is_absolute():
        raise ValueError("oauth_profile must be an explicit absolute path")
    absolute = Path(os.path.abspath(supplied))
    resolved = absolute.resolve(strict=True)
    if absolute != resolved or not resolved.is_dir():
        raise ValueError("oauth_profile path may not contain symbolic links")
    return resolved


def _require_transport_proxy_env(
    source: Mapping[str, str] | None = None,
) -> tuple[bytes, ...]:
    """Validate and privately capture the App Server transport credentials."""

    invalid = False
    captured: list[bytes] = []
    environment = os.environ if source is None else source
    for name in TRANSPORT_PROXY_ENV_NAMES:
        value = environment.get(name)
        if not value or value != value.strip() or any(character.isspace() for character in value):
            invalid = True
            continue
        try:
            parsed = urlsplit(value)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError:
            invalid = True
            continue
        authority = parsed.netloc.rsplit("@", 1)[-1]
        dangling_port = authority.endswith(":")
        if (
            parsed.scheme not in {"http", "https"}
            or hostname is None
            or dangling_port
            or (port is not None and not 1 <= port <= 65535)
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            invalid = True
            continue
        captured.extend(_proxy_value_deny_tokens(value))
    if invalid:
        raise OrchestrationError(
            "production App Server requires valid lowercase HTTP transport proxy variables"
        )
    return tuple(dict.fromkeys(captured))


def _proxy_value_deny_tokens(value: str) -> tuple[bytes, ...]:
    """Capture a proxy value and any credential-bearing substrings privately."""

    tokens = {value}
    try:
        parsed = urlsplit(value)
    except ValueError:
        return (value.encode("utf-8"),)
    if "@" in parsed.netloc:
        raw_userinfo = parsed.netloc.rsplit("@", 1)[0]
        tokens.add(raw_userinfo)
        raw_username, separator, raw_password = raw_userinfo.partition(":")
        for credential in (
            raw_username,
            raw_password if separator else "",
            parsed.username or "",
            parsed.password or "",
            unquote(parsed.username or ""),
            unquote(parsed.password or ""),
        ):
            if credential:
                tokens.add(credential)
    return tuple(sorted(token.encode("utf-8") for token in tokens if token))


def _ambient_transport_proxy_deny_tokens(source: Mapping[str, str]) -> tuple[bytes, ...]:
    tokens: list[bytes] = []
    for name in TRANSPORT_PROXY_ENV_NAMES:
        value = source.get(name)
        if isinstance(value, str) and value:
            tokens.extend(_proxy_value_deny_tokens(value))
    return tuple(dict.fromkeys(tokens))


def _validate_config(
    config: OrchestratorConfig,
    *,
    require_auth: bool,
    require_formal_pins: bool = False,
) -> None:
    if config.protocol not in TRAJECTORY_PROTOCOLS:
        raise ValueError("protocol must be primary, self-risk, or vanilla")
    if config.maximum not in SUPPORTED_MAXIMA or isinstance(config.maximum, bool):
        raise ValueError("maximum must be one of 100, 1000, or 10000")
    if config.pool_size not in PREFIX_SIZES or isinstance(config.pool_size, bool):
        raise ValueError("pool_size must be one of 1, 2, 4, or 8")
    if (
        isinstance(config.physical_concurrency, bool)
        or not isinstance(config.physical_concurrency, int)
        or not 1 <= config.physical_concurrency <= config.pool_size
    ):
        raise ValueError("physical_concurrency must be between 1 and pool_size")
    if isinstance(config.seed, bool) or not isinstance(config.seed, int):
        raise ValueError("seed must be an integer")
    if not isinstance(config.task_prompt, str) or not config.task_prompt.strip():
        raise ValueError("task_prompt must be non-empty text")
    if (
        not isinstance(config.task_id, str)
        or not _SAFE_TOKEN.fullmatch(config.task_id)
        or Path(config.task_id).is_absolute()
    ):
        raise ValueError("task_id must be a safe non-path identifier")
    if not isinstance(config.base_commit, str) or not config.base_commit.strip():
        raise ValueError("base_commit must be non-empty text")
    if not isinstance(config.model, str) or not _SAFE_TOKEN.fullmatch(config.model):
        raise ValueError("model must be a safe identifier")
    if not isinstance(config.effort, str) or not _SAFE_TOKEN.fullmatch(config.effort):
        raise ValueError("effort must be a safe identifier")
    for timeout in (config.timeout, config.usage_timeout):
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeouts must be positive finite numbers")
    for flag, label in (
        (config.cleanup_losers, "cleanup_losers"),
        (config.dry_run, "dry_run"),
    ):
        if not isinstance(flag, bool):
            raise TypeError(f"{label} must be a boolean")
    if config.expected_codex_sha256 is not None and not _HEX_64.fullmatch(
        config.expected_codex_sha256
    ):
        raise ValueError("expected_codex_sha256 must be a lowercase SHA-256 digest")
    science_present = config.scientific_plan_id is not None
    pipeline_present = config.pipeline_identity_sha256 is not None
    formal_present = config.formal_execution_run_id is not None
    credential_present = config.credential_epoch_binding_sha256 is not None
    if science_present != pipeline_present:
        raise ValueError(
            "scientific_plan_id and pipeline_identity_sha256 must be supplied together"
        )
    if formal_present != credential_present:
        raise ValueError(
            "formal_execution_run_id and credential_epoch_binding_sha256 must be supplied together"
        )
    if formal_present and not science_present:
        raise ValueError("formal execution binding requires the scientific plan binding")
    if science_present and (
        not isinstance(config.scientific_plan_id, str)
        or _SCIENTIFIC_PLAN_ID.fullmatch(config.scientific_plan_id) is None
        or not isinstance(config.pipeline_identity_sha256, str)
        or _HEX_64.fullmatch(config.pipeline_identity_sha256) is None
    ):
        raise ValueError("scientific execution binding is malformed")
    if formal_present and (
        not isinstance(config.formal_execution_run_id, str)
        or _FORMAL_EXECUTION_RUN_ID.fullmatch(config.formal_execution_run_id) is None
        or not isinstance(config.credential_epoch_binding_sha256, str)
        or _HEX_64.fullmatch(config.credential_epoch_binding_sha256) is None
    ):
        raise ValueError("formal execution binding is malformed")
    if config.dry_run and formal_present:
        raise ValueError("a dry run cannot claim a formal execution identity")
    if require_auth:
        if config.oauth_profile is None:
            raise ValueError(
                "oauth_profile is required unless a client is injected or --dry-run is used"
            )
        _validated_oauth_profile(config.oauth_profile)
    if require_formal_pins and (
        config.expected_codex_sha256 != _FROZEN_CODEX_SHA256
        or config.expected_codex_version != _FROZEN_CODEX_VERSION
    ):
        raise ValueError(
            "formal production orchestration requires the frozen Codex SHA-256 and version pins"
        )


def _execution_binding(
    config: OrchestratorConfig,
    *,
    execution_policy_sha256: str,
) -> dict[str, Any]:
    return {
        "scientific_plan_id": config.scientific_plan_id,
        "formal_execution_run_id": config.formal_execution_run_id,
        "run_id": config.formal_execution_run_id,
        "credential_epoch_binding_sha256": config.credential_epoch_binding_sha256,
        "pipeline_identity_sha256": config.pipeline_identity_sha256,
        "execution_policy_sha256": execution_policy_sha256,
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
    }


def derive_trial_identity(
    *,
    base_commit: str,
    task_id: str,
    protocol_attestation: Mapping[str, Any],
    pool_size: int,
    physical_concurrency: int,
    seed: int,
    model: str,
    effort: str,
    execution_policy_sha256: str,
    scientific_plan_id: str | None,
    formal_execution_run_id: str | None,
    credential_epoch_binding_sha256: str | None,
    pipeline_identity_sha256: str | None,
) -> dict[str, Any]:
    """Derive public candidate order and trial identity from content-free inputs."""

    validate_protocol_attestation(protocol_attestation)
    if not isinstance(base_commit, str) or not base_commit:
        raise ValueError("base_commit must be non-empty text")
    if not isinstance(task_id, str) or _SAFE_TOKEN.fullmatch(task_id) is None:
        raise ValueError("task_id must be a safe identifier")
    if pool_size not in PREFIX_SIZES or isinstance(pool_size, bool):
        raise ValueError("pool_size must be one of 1, 2, 4, or 8")
    if (
        isinstance(physical_concurrency, bool)
        or not isinstance(physical_concurrency, int)
        or not 1 <= physical_concurrency <= pool_size
    ):
        raise ValueError("physical_concurrency must be between 1 and pool_size")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer")
    if not isinstance(model, str) or _SAFE_TOKEN.fullmatch(model) is None:
        raise ValueError("model must be a safe identifier")
    if not isinstance(effort, str) or _SAFE_TOKEN.fullmatch(effort) is None:
        raise ValueError("effort must be a safe identifier")
    if (
        not isinstance(execution_policy_sha256, str)
        or _HEX_64.fullmatch(execution_policy_sha256) is None
    ):
        raise ValueError("execution_policy_sha256 must be a lowercase SHA-256 digest")
    science_present = scientific_plan_id is not None
    pipeline_present = pipeline_identity_sha256 is not None
    formal_present = formal_execution_run_id is not None
    credential_present = credential_epoch_binding_sha256 is not None
    if science_present != pipeline_present or formal_present != credential_present:
        raise ValueError("execution identity fields are incomplete")
    if formal_present and not science_present:
        raise ValueError("formal execution identity requires a scientific identity")
    if science_present and (
        not isinstance(scientific_plan_id, str)
        or _SCIENTIFIC_PLAN_ID.fullmatch(scientific_plan_id) is None
        or not isinstance(pipeline_identity_sha256, str)
        or _HEX_64.fullmatch(pipeline_identity_sha256) is None
    ):
        raise ValueError("scientific execution identity is malformed")
    if formal_present and (
        not isinstance(formal_execution_run_id, str)
        or _FORMAL_EXECUTION_RUN_ID.fullmatch(formal_execution_run_id) is None
        or not isinstance(credential_epoch_binding_sha256, str)
        or _HEX_64.fullmatch(credential_epoch_binding_sha256) is None
    ):
        raise ValueError("formal execution identity is malformed")

    attestation = dict(protocol_attestation)
    execution_binding = {
        "scientific_plan_id": scientific_plan_id,
        "formal_execution_run_id": formal_execution_run_id,
        "run_id": formal_execution_run_id,
        "credential_epoch_binding_sha256": credential_epoch_binding_sha256,
        "pipeline_identity_sha256": pipeline_identity_sha256,
        "execution_policy_sha256": execution_policy_sha256,
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
    }
    common_identity = {
        "base_commit": base_commit,
        "task_id": task_id,
        "task_sha256": attestation["task_sha256"],
        "protocol": attestation["protocol"],
        "maximum": attestation["maximum"],
        "pool_size": pool_size,
        "seed": seed,
        "protocol_attestation": attestation,
        "arm_fingerprint_sha256": attestation["arm_fingerprint_sha256"],
        "execution_binding": execution_binding,
    }
    identity = _canonical_json({"namespace": _CANDIDATE_NAMESPACE, **common_identity})
    anonymous = [
        "candidate-"
        + hashlib.sha256(identity + b"\0identity\0" + str(slot).encode()).hexdigest()[:16]
        for slot in range(pool_size)
    ]
    candidate_ids = tuple(
        sorted(
            anonymous,
            key=lambda candidate_id: hashlib.sha256(
                identity + b"\0order\0" + candidate_id.encode()
            ).digest(),
        )
    )
    trial_payload = {
        **common_identity,
        "candidate_ids": list(candidate_ids),
        "model": model,
        "effort": effort,
        "physical_concurrency": physical_concurrency,
    }
    trial_id = (
        "trial-"
        + _sha256_bytes(_canonical_json({"namespace": _TRIAL_NAMESPACE, **trial_payload}))[:20]
    )
    return {
        "schema_version": _TRIAL_IDENTITY_SCHEMA_VERSION,
        "trial_id": trial_id,
        "candidate_ids": list(candidate_ids),
        "candidate_order": [
            {"position": position, "candidate_id": candidate_id}
            for position, candidate_id in enumerate(candidate_ids)
        ],
    }


def derive_effective_seed(
    *,
    seed: int,
    replicate: int,
    runtime_identity: Mapping[str, Any] | None = None,
) -> int:
    """Derive the exact execution seed bound to a design replicate and runtime."""

    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer")
    if isinstance(replicate, bool) or not isinstance(replicate, int) or replicate < 0:
        raise ValueError("replicate must be a non-negative integer")
    if runtime_identity is not None and not isinstance(runtime_identity, Mapping):
        raise ValueError("runtime_identity must be an object or null")
    runtime = dict(runtime_identity or {})
    try:
        payload = _canonical_json(
            {
                "namespace": _REPLICATE_SEED_NAMESPACE,
                "seed": seed,
                "replicate": replicate,
                "runtime_identity": runtime,
            }
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("runtime_identity must be canonical JSON data") from exc
    digest = hashlib.sha256(payload).digest()
    return int.from_bytes(digest[:8], "big") & ((1 << 63) - 1)


def verify_trial_identity(
    actual: object,
    **inputs: Any,
) -> None:
    """Exact-check a persisted public trial identity by recomputing it."""

    expected = derive_trial_identity(**inputs)
    if not isinstance(actual, Mapping) or dict(actual) != expected:
        raise OrchestrationError("trial identity does not match its frozen inputs")


def _build_manifest(
    config: OrchestratorConfig,
    *,
    base: FrozenBase,
    dry_run: bool,
) -> dict[str, Any]:
    protocol_attestation = build_protocol_attestation(
        task=config.task_prompt,
        protocol=config.protocol,
        maximum=config.maximum,
        candidate_count=config.pool_size,
    )
    execution_policy = execution_policy_module.build_execution_policy_identity()
    execution_binding = _execution_binding(
        config,
        execution_policy_sha256=execution_policy["execution_policy_sha256"],
    )
    trial_identity = derive_trial_identity(
        base_commit=base.commit,
        task_id=config.task_id,
        protocol_attestation=protocol_attestation,
        pool_size=config.pool_size,
        physical_concurrency=config.physical_concurrency,
        seed=config.seed,
        model=config.model,
        effort=config.effort,
        execution_policy_sha256=execution_policy["execution_policy_sha256"],
        scientific_plan_id=config.scientific_plan_id,
        formal_execution_run_id=config.formal_execution_run_id,
        credential_epoch_binding_sha256=config.credential_epoch_binding_sha256,
        pipeline_identity_sha256=config.pipeline_identity_sha256,
    )
    candidate_ids = tuple(trial_identity["candidate_ids"])
    trial_id = trial_identity["trial_id"]
    manifest: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "trial_id": trial_id,
        "dry_run": dry_run,
        "base": {"commit": base.commit},
        "task": {
            "id": config.task_id,
            "prompt_bytes": len(config.task_prompt.encode("utf-8")),
            "prompt_sha256": _sha256_text(config.task_prompt),
            "text_recorded": False,
        },
        "trial_identity": trial_identity,
        "protocol_attestation": protocol_attestation,
        "protocol_suite_revision": PROTOCOL_SUITE_REVISION,
        "execution_policy": execution_policy,
        "execution_binding": execution_binding,
        "execution_policy_sha256": execution_policy["execution_policy_sha256"],
        "scientific_plan_id": config.scientific_plan_id,
        "formal_execution_run_id": config.formal_execution_run_id,
        "run_id": config.formal_execution_run_id,
        "credential_epoch_binding_sha256": config.credential_epoch_binding_sha256,
        "pipeline_identity_sha256": config.pipeline_identity_sha256,
        "protocol": config.protocol,
        "maximum": config.maximum,
        "pool_size": config.pool_size,
        "candidate_count": config.pool_size,
        "physical_concurrency": config.physical_concurrency,
        "seed": config.seed,
        "model": config.model,
        "effort": config.effort,
        "candidate_order": trial_identity["candidate_order"],
        "candidate_ids": list(candidate_ids),
        "candidate_order_policy": {
            "algorithm": "sha256_stable_order",
            "namespace": _CANDIDATE_NAMESPACE,
            "fixed_before_execution": True,
        },
        "terminal_outcomes": {
            "statuses": ["completed", "aborted"],
            "abort_roles": [
                "poison_origin",
                "peer_completed_before_abort",
                "peer_aborted",
                "not_started",
            ],
            "all_assigned_candidates_checkpointed": True,
            "aborted_selection_eligible": False,
            "aborted_patch_export_barrier": "app_server_close_completed",
            "aborted_resume_allowed": False,
        },
        "nested_prefix_sizes": [size for size in PREFIX_SIZES if size <= config.pool_size],
        "selectors": ["minimum", "beauty"],
        "isolation": {
            "policy_version": ISOLATION_POLICY_VERSION,
            "feature_policy_sha256": FEATURE_POLICY_SHA256,
            "single_clean_app_server": True,
            "local_customization_disabled": True,
            "production_preflight_required": True,
            "system_skill_pin": {
                "codex_version": "0.149",
                "count": len(CODEX_0_149_SYSTEM_SKILLS),
                "names_sha256": CODEX_0_149_SYSTEM_SKILLS_SHA256,
            },
        },
        "storage": {
            "checkpoint": "candidate-checkpoints.jsonl",
            "patch_directory": "patches",
            "preflight": "preflight.json",
            "selection": "selection.json",
            "trial": "trial.json",
            "worktree_directory": "worktrees",
        },
        "retention": {
            "cleanup_losers_requested": config.cleanup_losers,
            "selector_winners_always_retained": True,
        },
        "audit_content_policy": {
            "absolute_private_paths_recorded": False,
            "auth_recorded": False,
            "final_summary_recorded": False,
            "raw_commands_recorded": False,
            "raw_tool_output_recorded": False,
            "reasoning_recorded": False,
            "task_prompt_recorded": False,
        },
    }
    _assert_safe_audit(manifest)
    return manifest


def build_plan(config: OrchestratorConfig) -> dict[str, Any]:
    """Validate a trial and return its deterministic, write-free manifest preview."""

    _validate_config(config, require_auth=False)
    if config.formal_execution_run_id is not None:
        raise ValueError("a plan preview cannot claim a formal execution identity")
    base = freeze_base(config.base_repo, config.base_commit)
    return _build_manifest(config, base=base, dry_run=True)


def _artifact_identity_fields(manifest: Mapping[str, Any]) -> dict[str, Any]:
    """Copy the exact public protocol and execution bindings onto an artifact."""

    attestation = manifest.get("protocol_attestation")
    execution_binding = manifest.get("execution_binding")
    if not isinstance(attestation, Mapping) or not isinstance(execution_binding, Mapping):
        raise OrchestrationError("manifest identity binding is missing")
    validate_protocol_attestation(attestation)
    return {
        "protocol_attestation": dict(attestation),
        "protocol_suite_revision": manifest["protocol_suite_revision"],
        "execution_policy_sha256": execution_binding["execution_policy_sha256"],
        "scientific_plan_id": execution_binding["scientific_plan_id"],
        "formal_execution_run_id": execution_binding["formal_execution_run_id"],
        "run_id": execution_binding["run_id"],
        "credential_epoch_binding_sha256": execution_binding["credential_epoch_binding_sha256"],
        "pipeline_identity_sha256": execution_binding["pipeline_identity_sha256"],
    }


def _expected_raw_attestation_fields(attestation: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "protocol": attestation["protocol"],
        "maximum": (
            attestation["maximum"] if attestation["protocol"] in {"primary", "self-risk"} else None
        ),
        **{field: attestation[field] for field in RAW_HASH_FIELDS},
    }


def _integrity_failure_raw(
    attestation: Mapping[str, Any],
    *,
    code: str,
    stage: str,
) -> dict[str, Any]:
    return {
        **_expected_raw_attestation_fields(attestation),
        "ok": False,
        "instruction_sources": [],
        "thread_surface_verified": False,
        "thread_surface_policy_sha256": None,
        "error": {"code": code, "stage": stage},
    }


def _snapshot_raw_trajectory(raw: object) -> Mapping[str, Any] | None:
    """Detach an untrusted runner mapping before verification and persistence."""

    if not isinstance(raw, Mapping):
        return None
    try:
        snapshot = json.loads(_canonical_json(raw))
    except (TypeError, ValueError, RecursionError):
        return None
    return snapshot if isinstance(snapshot, Mapping) else None


def _verify_current_execution_binding(
    config: OrchestratorConfig,
    *,
    execution_policy: Mapping[str, Any],
    profile_root: Path | None,
    managed_registration: _ManagedAuditRegistration | None,
    base_env: Mapping[str, str] | None,
) -> None:
    """Recheck current code and the public OAuth generation before persistence."""

    try:
        execution_policy_module.verify_execution_policy_identity(execution_policy)
    except execution_policy_module.ExecutionPolicyError as exc:
        raise _ExecutionBindingError("execution policy changed") from exc
    if config.formal_execution_run_id is None:
        return
    if profile_root is None:
        raise _ExecutionBindingError("formal credential profile is unavailable")
    try:
        current_status = validate_oauth_profile(
            profile_root,
            require_auth=True,
            require_formal=True,
            base_env=base_env,
        )
        current_binding = build_credential_epoch_binding(current_status)
    except (CredentialIdentityError, OSError, RuntimeError) as exc:
        raise _ExecutionBindingError("formal credential generation is unavailable") from exc
    current_digest = current_binding["credential_epoch_binding_sha256"]
    if current_digest != config.credential_epoch_binding_sha256 or (
        managed_registration is not None
        and current_digest != managed_registration.credential_epoch_binding_sha256
    ):
        raise _ExecutionBindingError("formal credential generation changed")


def _assert_safe_audit(value: object) -> None:
    """Reject absolute paths before JSON audit data reaches persistent storage."""

    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise OrchestrationError("audit records require string keys")
            _assert_safe_audit(key)
            _assert_safe_audit(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_safe_audit(item)
        return
    if isinstance(value, str):
        normalized = re.sub(r"[^a-z0-9]+", "_", value.casefold()).strip("_")
        compact = normalized.replace("_", "")
        if normalized in _SENSITIVE_AUDIT_NAMES or compact in _SENSITIVE_AUDIT_NAMES:
            raise OrchestrationError("refusing to serialize a sensitive audit name")
        if value.startswith("/") or _WINDOWS_ABSOLUTE.match(value):
            raise OrchestrationError("refusing to serialize an absolute private path")
        if "\x00" in value:
            raise OrchestrationError("refusing to serialize a NUL byte")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_write_bytes(path: Path, content: bytes, *, mode: int = 0o644) -> str:
    if any(token and token in content for token in _SERIALIZATION_DENY_TOKENS.get()):
        raise OrchestrationError("refusing to serialize a private runtime or transport value")
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise OrchestrationError(f"refusing to overwrite managed artifact {path.name}")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)
    return _sha256_bytes(content)


def _atomic_write_json(path: Path, value: object) -> str:
    _assert_safe_audit(value)
    return _atomic_write_bytes(path, _canonical_json(value) + b"\n")


def _read_private_regular_bytes(path: Path) -> bytes:
    """Read one exporter-owned file without following a replacement symlink."""

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise OrchestrationError("candidate patch could not be opened safely") from exc
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or (hasattr(os, "geteuid") and info.st_uid != os.geteuid())
        ):
            raise OrchestrationError("candidate patch was not a private regular file")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _append_checkpoint(path: Path, record: Mapping[str, Any]) -> None:
    _assert_safe_audit(record)
    line = _canonical_json(record) + b"\n"
    if any(token and token in line for token in _SERIALIZATION_DENY_TOKENS.get()):
        raise OrchestrationError("refusing to serialize a private runtime or transport value")
    created = not path.exists()
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        view = memoryview(line)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("checkpoint append made no progress")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if created:
        _fsync_directory(path.parent)


def _safe_token(value: object) -> str | None:
    return value if isinstance(value, str) and _SAFE_TOKEN.fullmatch(value) else None


def _safe_hash(value: object) -> str | None:
    return value if isinstance(value, str) and _HEX_64.fullmatch(value) else None


def _nonnegative_number(value: object) -> int | float | None:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or value < 0
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        return None
    return value


def _numeric_tree(value: object) -> dict[str, Any] | list[Any] | int | float | None:
    number = _nonnegative_number(value)
    if number is not None:
        return number
    if isinstance(value, list):
        copied_items = [item for raw in value if (item := _numeric_tree(raw)) is not None]
        return copied_items
    if not isinstance(value, Mapping):
        return None
    copied: dict[str, Any] = {}
    for raw_key, item in value.items():
        key = _safe_token(raw_key)
        if key is None:
            continue
        nested = _numeric_tree(item)
        if nested is not None:
            copied[key] = nested
    return copied or None


def _safe_usage_counter(value: object) -> dict[str, int]:
    if not isinstance(value, Mapping):
        return {}
    if set(_SAFE_USAGE_COUNTERS) - set(value):
        return {}
    counter: dict[str, int] = {}
    for key in sorted(_SAFE_USAGE_COUNTERS):
        item = value.get(key)
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            return {}
        counter[key] = item
    return counter


def _safe_token_usage(value: object) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    usage: dict[str, Any] = {}
    for key in ("total", "last"):
        counter = _safe_usage_counter(value.get(key))
        if not counter:
            return None
        usage[key] = counter
    selected_sequence = value.get("selected_event_sequence")
    if (
        not isinstance(selected_sequence, bool)
        and isinstance(selected_sequence, int)
        and selected_sequence >= 0
    ):
        usage["selected_event_sequence"] = selected_sequence
    settle_window = _nonnegative_number(value.get("settle_window_ms"))
    if settle_window is not None:
        usage["settle_window_ms"] = settle_window
    if value.get("collection_policy") == "required-event-plus-bounded-grace-max-total":
        usage["collection_policy"] = "required-event-plus-bounded-grace-max-total"
    raw_events = value.get("events")
    if isinstance(raw_events, list):
        events: list[dict[str, Any]] = []
        for raw_event in raw_events:
            if not isinstance(raw_event, Mapping):
                continue
            sequence = raw_event.get("sequence")
            total = _safe_usage_counter(raw_event.get("total"))
            last = _safe_usage_counter(raw_event.get("last"))
            if (
                isinstance(sequence, bool)
                or not isinstance(sequence, int)
                or sequence < 0
                or not total
                or not last
            ):
                continue
            events.append(
                {
                    "sequence": sequence,
                    "total": dict(sorted(total.items())),
                    "last": dict(sorted(last.items())),
                }
            )
        if events:
            usage["events"] = events
    return usage


def _safe_instruction_sources(value: object) -> list[dict[str, str]]:
    if not isinstance(value, list):
        return []
    sources: list[dict[str, str]] = []
    for raw in value:
        if not isinstance(raw, Mapping):
            continue
        scope = raw.get("scope")
        relative = raw.get("relative_path")
        digest = _safe_hash(raw.get("sha256"))
        if scope != "workspace" or not isinstance(relative, str) or digest is None:
            continue
        relative_path = PurePosixPath(relative)
        if (
            relative_path.is_absolute()
            or relative_path.as_posix() != relative
            or ".." in relative_path.parts
            or ":" in relative
            or "\\" in relative
            or "\x00" in relative
        ):
            continue
        sources.append(
            {"scope": scope, "relative_path": relative_path.as_posix(), "sha256": digest}
        )
    return sources


def _safe_preflight_section(value: object) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    section: dict[str, Any] = {}
    for key in (
        "count",
        "enabled_count",
        "callable_count",
        "layer_count",
        "origin_count",
        "managed_project_trust_count",
    ):
        number = value.get(key)
        if isinstance(number, int) and not isinstance(number, bool) and number >= 0:
            section[key] = number
    for key in (
        "available",
        "type_verified",
        "refresh_requested",
        "refresh_verified",
        "target_model_verified",
        "target_effort_verified",
        "thread_scoped",
        "workspace_rechecked",
        "managed_project_paths_recorded",
        "managed_project_trust_verified",
    ):
        flag = value.get(key)
        if isinstance(flag, bool):
            section[key] = flag
    for key in (
        "allowlist_sha256",
        "name_sha256",
        "managed_project_trust_policy_sha256",
    ):
        digest = _safe_hash(value.get(key))
        if digest is not None:
            section[key] = digest
    if value.get("account_type") == "chatgpt":
        section["account_type"] = "chatgpt"
    for key in ("scope_counts", "layer_scope_counts", "origin_scope_counts"):
        raw_counts = value.get(key)
        if isinstance(raw_counts, Mapping):
            section[key] = {
                scope: count
                for scope, count in raw_counts.items()
                if scope in _SAFE_PREFLIGHT_SCOPES
                and not isinstance(count, bool)
                and isinstance(count, int)
                and count >= 0
            }
    return section


def _safe_preflight_result(value: object) -> dict[str, Any]:
    if (
        not isinstance(value, Mapping)
        or value.get("schema_version") != CODEX_PREFLIGHT_SCHEMA_VERSION
        or isinstance(value.get("schema_version"), bool)
        or value.get("ok") is not True
    ):
        raise OrchestrationError("clean app-server preflight did not return ok")
    result: dict[str, Any] = {"schema_version": CODEX_PREFLIGHT_SCHEMA_VERSION, "ok": True}
    for key in (
        "config",
        "skills",
        "hooks",
        "apps",
        "plugins",
        "mcp_servers",
        "account",
        "models",
    ):
        section = _safe_preflight_section(value.get(key))
        if not section:
            raise OrchestrationError(f"clean app-server preflight omitted mandatory {key}")
        result[key] = section

    config = result["config"]
    skills = result["skills"]
    hooks = result["hooks"]
    apps = result["apps"]
    plugins = result["plugins"]
    mcp_servers = result["mcp_servers"]
    account = result["account"]
    models = result["models"]
    if (
        config.get("allowlist_sha256") != CONFIG_ALLOWLIST_SHA256
        or config.get("layer_scope_counts", {}).get("sessionFlags") != 1
        or config.get("origin_scope_counts", {}).get("sessionFlags", 0) < 1
        or skills.get("count") != len(CODEX_0_149_SYSTEM_SKILLS)
        or skills.get("name_sha256") != CODEX_0_149_SYSTEM_SKILLS_SHA256
        or skills.get("scope_counts") != {"system": len(CODEX_0_149_SYSTEM_SKILLS)}
        or hooks.get("count") != 0
        or plugins.get("count") != 0
        or mcp_servers.get("count") != 0
        or apps.get("enabled_count") != 0
        or apps.get("callable_count") != 0
        or account.get("available") is not True
        or account.get("count") != 1
        or account.get("type_verified") is not True
        or account.get("account_type") != "chatgpt"
        or not isinstance(account.get("refresh_requested"), bool)
        or not isinstance(account.get("refresh_verified"), bool)
        or not isinstance(models.get("available"), bool)
        or not isinstance(models.get("count"), int)
        or isinstance(models.get("count"), bool)
        or _safe_hash(models.get("name_sha256")) is None
        or not isinstance(models.get("target_model_verified"), bool)
        or not isinstance(models.get("target_effort_verified"), bool)
    ):
        raise OrchestrationError("clean app-server preflight failed its closed policy")

    instruction_value = value.get("instruction_sources")
    if not isinstance(instruction_value, Mapping):
        raise OrchestrationError("clean app-server preflight omitted instruction sources")
    instruction_section = _safe_preflight_section(instruction_value)
    if "count" not in instruction_section:
        raise OrchestrationError("clean app-server preflight omitted instruction source count")
    files = _safe_instruction_sources(instruction_value.get("files"))
    raw_files = instruction_value.get("files")
    if not isinstance(raw_files, list) or len(files) != len(raw_files):
        raise OrchestrationError("clean app-server preflight returned unsafe instruction sources")
    instruction_section["files"] = files
    result["instruction_sources"] = instruction_section
    _assert_safe_audit(result)
    return result


def _safe_loaded_thread_surface(value: object) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    if (
        value.get("schema_version") != CODEX_PREFLIGHT_SCHEMA_VERSION
        or isinstance(value.get("schema_version"), bool)
        or value.get("thread_scoped") is not True
        or value.get("workspace_rechecked") is not True
    ):
        return None
    result: dict[str, Any] = {
        "schema_version": CODEX_PREFLIGHT_SCHEMA_VERSION,
        "thread_scoped": True,
        "workspace_rechecked": True,
    }
    for key in ("config", "skills", "hooks", "apps", "plugins", "mcp_servers"):
        section = _safe_preflight_section(value.get(key))
        if not section:
            return None
        result[key] = section
    apps = result["apps"]
    mcp_servers = result["mcp_servers"]
    if (
        apps.get("enabled_count") != 0
        or apps.get("callable_count") != 0
        or apps.get("scope_counts") != {"thread": apps.get("count")}
        or mcp_servers.get("count") != 0
    ):
        return None
    return result


def _safe_observable_stream_integrity(value: object) -> dict[str, int | bool] | None:
    if not isinstance(value, Mapping):
        return None
    ok = value.get("ok")
    truncated = value.get("notification_buffer_truncated")
    if not isinstance(ok, bool) or not isinstance(truncated, bool):
        return None
    result: dict[str, int | bool] = {
        "ok": ok,
        "notification_buffer_truncated": truncated,
    }
    for key in (
        "invalid_json_lines",
        "invalid_rpc_messages",
        "notification_dropped_count",
    ):
        count = value.get(key)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            return None
        result[key] = count
    calculated_ok = (
        result["invalid_json_lines"] == 0
        and result["invalid_rpc_messages"] == 0
        and result["notification_dropped_count"] == 0
        and result["notification_buffer_truncated"] is False
    )
    return result if result["ok"] is calculated_ok else None


def _root_instruction_sources(candidate: CandidateWorktree) -> tuple[Path, ...]:
    source = candidate.path / "AGENTS.md"
    return (source,) if source.is_file() and not source.is_symlink() else ()


def _safe_item_telemetry(raw: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    sequence = raw.get("item_type_sequence")
    if isinstance(sequence, list):
        safe_sequence = [
            item for item in sequence if isinstance(item, str) and item in _SAFE_ITEM_TYPES
        ]
        result["item_type_sequence"] = safe_sequence

    raw_counts = raw.get("item_type_counts")
    if isinstance(raw_counts, Mapping):
        counts = {
            item_type: count
            for item_type, count in raw_counts.items()
            if item_type in _SAFE_ITEM_TYPES
            and not isinstance(count, bool)
            and isinstance(count, int)
            and count >= 0
        }
        result["item_type_counts"] = dict(sorted(counts.items()))
    raw_statuses = raw.get("tool_status_counts")
    if isinstance(raw_statuses, Mapping):
        statuses: dict[str, dict[str, int]] = {}
        for item_type, raw_status_counts in raw_statuses.items():
            if item_type not in _SAFE_ITEM_TYPES or not isinstance(raw_status_counts, Mapping):
                continue
            status_counts = {
                status: count
                for status, count in raw_status_counts.items()
                if status in _SAFE_TOOL_STATUSES
                and not isinstance(count, bool)
                and isinstance(count, int)
                and count >= 0
            }
            if status_counts:
                statuses[item_type] = dict(sorted(status_counts.items()))
        result["tool_status_counts"] = statuses
    raw_transport = raw.get("transport_telemetry")
    if isinstance(raw_transport, Mapping):
        transport: dict[str, dict[str, int]] = {}
        for raw_group, raw_counts in raw_transport.items():
            if raw_group not in {"client_requests", "notifications"} or not isinstance(
                raw_counts, Mapping
            ):
                continue
            counts = {
                method: count
                for method, count in raw_counts.items()
                if isinstance(method, str)
                and _RPC_METHOD.fullmatch(method)
                and method in _SAFE_RPC_METHODS
                and ".." not in method
                and not isinstance(count, bool)
                and isinstance(count, int)
                and count >= 0
            }
            if counts:
                transport[raw_group] = dict(sorted(counts.items()))
        if transport:
            result["transport_telemetry"] = transport
    return result


def _safe_error(raw: object, *, fallback_code: str, fallback_stage: str) -> dict[str, str]:
    source = raw if isinstance(raw, Mapping) else {}
    code = source.get("code")
    stage = source.get("stage")
    result = {
        "code": code if code in _SAFE_ERROR_CODES else fallback_code,
        "stage": stage if stage in _SAFE_ERROR_STAGES else fallback_stage,
    }
    connection_state = source.get("connection_state")
    if connection_state in _SAFE_CONNECTION_STATES:
        result["connection_state"] = connection_state
    return result


def _sanitize_trajectory_result(
    raw: object,
    *,
    config: OrchestratorConfig,
) -> dict[str, Any]:
    source = raw if isinstance(raw, Mapping) else {}
    record: dict[str, Any] = {
        "ok": False,
        "protocol": config.protocol,
        "maximum": config.maximum if config.protocol != "vanilla" else None,
        "model": config.model,
        "effort": config.effort,
        "collaboration_mode": CODEX_COLLABORATION_MODE,
        "thread_surface_verified": False,
        "thread_surface_policy_sha256": None,
    }
    if config.protocol != "vanilla":
        record["number"] = None
    for key in (
        "task_sha256",
        "effective_prompt_sha256",
        "protocol_prompt_sha256",
        "output_schema_sha256",
    ):
        raw_digest = source.get(key)
        digest = _safe_hash(raw_digest)
        if digest is not None:
            record[key] = digest
        elif key in source and raw_digest is None:
            record[key] = None

    record["instruction_sources"] = _safe_instruction_sources(source.get("instruction_sources"))
    policy_hash = _safe_hash(source.get("thread_surface_policy_sha256"))
    thread_surface = _safe_loaded_thread_surface(source.get("thread_surface"))
    if (
        source.get("thread_surface_verified") is True
        and policy_hash == LOADED_THREAD_SURFACE_POLICY_SHA256
        and thread_surface is not None
    ):
        record["thread_surface_verified"] = True
        record["thread_surface_policy_sha256"] = policy_hash
        record["thread_surface"] = thread_surface
    stream_integrity = _safe_observable_stream_integrity(source.get("observable_stream_integrity"))
    if stream_integrity is not None:
        record["observable_stream_integrity"] = stream_integrity
    record.update(_safe_item_telemetry(source))
    usage = _safe_token_usage(source.get("token_usage"))
    if isinstance(usage, dict):
        record["token_usage"] = usage
    for key in ("duration_ms", "wall_s"):
        value = _nonnegative_number(source.get(key))
        if value is not None:
            record[key] = value
    turn_status = source.get("turn_status")
    if turn_status in _SAFE_TURN_STATUSES:
        record["turn_status"] = turn_status

    if source.get("ok") is True and usage is None:
        record["error"] = {
            "code": "invalid_candidate_record",
            "stage": "orchestrator_projection",
        }
    elif source.get("ok") is True:
        if config.protocol == "vanilla":
            record["ok"] = True
        else:
            number = source.get("number")
            if (
                not isinstance(number, bool)
                and isinstance(number, int)
                and 0 <= number <= config.maximum
            ):
                record["ok"] = True
                record["number"] = number
            else:
                record["error"] = {
                    "code": "invalid_candidate_record",
                    "stage": "orchestrator_projection",
                }
    else:
        record["error"] = _safe_error(
            source.get("error"),
            fallback_code="candidate_failed",
            fallback_stage="trajectory",
        )
    return record


def _sensitive_patch_tokens(
    config: OrchestratorConfig,
    base: FrozenBase,
    candidate: CandidateWorktree,
    transport_proxy_tokens: Sequence[bytes],
) -> tuple[bytes, ...]:
    output_root = config.output_dir.expanduser().absolute()
    paths = {
        str(base.checkout),
        str(base.checkout.parent),
        str(base.common_git_dir),
        str(base.checkout_git_dir),
        str(candidate.path),
        str(candidate.path.parent),
        str(candidate.git_dir),
        str(output_root),
        str(output_root.parent),
    }
    if config.oauth_profile is not None:
        profile = Path(config.oauth_profile).expanduser().absolute()
        paths.add(str(profile))
    tokens = {path.encode("utf-8") for path in paths if path.startswith("/") and path != "/"}
    tokens.add(config.task_prompt.encode("utf-8"))
    tokens.update(token for token in transport_proxy_tokens if token)
    return tuple(sorted(tokens))


def _export_patch(
    config: OrchestratorConfig,
    *,
    base: FrozenBase,
    candidate: CandidateWorktree,
    patch_dir: Path,
    transport_proxy_tokens: Sequence[bytes],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="keynespatch-export-") as temporary:
        staged: PatchArtifact = export_candidate_patch(base, candidate, temporary)
        patch_bytes = _read_private_regular_bytes(staged.patch_path)
        for private_path in _sensitive_patch_tokens(
            config,
            base,
            candidate,
            transport_proxy_tokens,
        ):
            if private_path in patch_bytes:
                raise OrchestrationError("candidate patch contained a private runtime value")

        patch_path = patch_dir / f"{candidate.candidate_id}.patch"
        digest = _sha256_bytes(patch_bytes)
        byte_count = len(patch_bytes)
        if digest != staged.patch_sha256 or byte_count != staged.patch_bytes:
            raise OrchestrationError("candidate patch changed before durable export")
        persisted_digest = _atomic_write_bytes(patch_path, patch_bytes)
        if persisted_digest != digest:
            raise OrchestrationError("candidate patch digest changed during durable export")
        metadata_path = patch_dir / f"{candidate.candidate_id}.json"
        metadata = {
            "schema_version": _SCHEMA_VERSION,
            "candidate_id": candidate.candidate_id,
            "base_commit": staged.base_commit,
            "head_commit": staged.head_commit,
            "patch": {
                "file": patch_path.name,
                "sha256": digest,
                "bytes": byte_count,
            },
        }
        _atomic_write_json(metadata_path, metadata)
    return {
        "ok": True,
        "patch_file": f"patches/{patch_path.name}",
        "metadata_file": f"patches/{metadata_path.name}",
        "patch_sha256": digest,
        "patch_bytes": byte_count,
        "base_commit": staged.base_commit,
        "head_commit": staged.head_commit,
    }


def _promote_staged_patch_artifact(
    *,
    candidate: CandidateWorktree,
    artifact: Mapping[str, Any],
    staged_patch_dir: Path,
    patch_dir: Path,
) -> dict[str, Any]:
    """Atomically publish one already-validated private patch export.

    Candidate exports are first written below an orchestrator-owned temporary
    directory.  This leaves a final execution-identity check between arbitrary
    exporter work and the first durable candidate/checkpoint boundary.
    """

    expected_patch_file = f"patches/{candidate.candidate_id}.patch"
    expected_metadata_file = f"patches/{candidate.candidate_id}.json"
    if (
        artifact.get("ok") is not True
        or artifact.get("patch_file") != expected_patch_file
        or artifact.get("metadata_file") != expected_metadata_file
    ):
        raise OrchestrationError("staged candidate patch identity is invalid")
    staged_patch = staged_patch_dir / f"{candidate.candidate_id}.patch"
    staged_metadata = staged_patch_dir / f"{candidate.candidate_id}.json"
    patch_bytes = _read_private_regular_bytes(staged_patch)
    metadata_bytes = _read_private_regular_bytes(staged_metadata)
    if _sha256_bytes(patch_bytes) != artifact.get("patch_sha256") or len(
        patch_bytes
    ) != artifact.get("patch_bytes"):
        raise OrchestrationError("staged candidate patch payload changed")
    try:
        metadata = json.loads(metadata_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OrchestrationError("staged candidate patch metadata is invalid") from exc
    if metadata != {
        "schema_version": _SCHEMA_VERSION,
        "candidate_id": candidate.candidate_id,
        "base_commit": artifact.get("base_commit"),
        "head_commit": artifact.get("head_commit"),
        "patch": {
            "file": f"{candidate.candidate_id}.patch",
            "sha256": artifact.get("patch_sha256"),
            "bytes": artifact.get("patch_bytes"),
        },
    }:
        raise OrchestrationError("staged candidate patch metadata changed")

    patch_path = patch_dir / f"{candidate.candidate_id}.patch"
    metadata_path = patch_dir / f"{candidate.candidate_id}.json"
    patch_written = False
    try:
        _atomic_write_bytes(patch_path, patch_bytes)
        patch_written = True
        _atomic_write_bytes(metadata_path, metadata_bytes)
    except Exception:
        # Both names are exact orchestrator-owned outputs in a fresh directory.
        # Roll back a half-promotion so an artifact failure cannot leave an
        # unreferenced public patch beside the durable trial.
        metadata_path.unlink(missing_ok=True)
        if patch_written:
            patch_path.unlink(missing_ok=True)
        if patch_dir.is_dir():
            _fsync_directory(patch_dir)
        raise
    return dict(artifact)


async def _maybe_await(value: object) -> object:
    if inspect.isawaitable(value):
        return await value  # type: ignore[misc]
    return value


async def _close_client_shielded(client: Any) -> bool:
    """Finish one client close even if the owning orchestration is cancelled."""

    close = getattr(client, "close", None)
    if not callable(close):
        return False
    cleanup = asyncio.create_task(_maybe_await(close()))
    deferred_cancellation: asyncio.CancelledError | None = None
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError as exc:
            deferred_cancellation = exc
            continue
        except BaseException:
            break
    closed = True
    try:
        cleanup.result()
    except BaseException:
        closed = False
    if deferred_cancellation is not None:
        raise deferred_cancellation
    return closed


async def _poison_managed_preflight(
    registration: _ManagedAuditRegistration,
    client: Any,
) -> None:
    # Publish the terminal state synchronously before cleanup can yield. A queued
    # cell therefore cannot borrow the connection during teardown.
    registration.accepting = False
    await _close_client_shielded(client)


def _preflight_failure_code(exc: BaseException) -> str:
    return (
        "preflight_policy_rejected"
        if isinstance(exc, (CodexPreflightError, OrchestrationError))
        else "preflight_transport_failed"
    )


async def _run_preflight(
    config: OrchestratorConfig,
    *,
    client: Any,
    candidate: CandidateWorktree,
    preflight_runner: Callable[..., object],
    output_root: Path,
    require_empty_instruction_sources: bool,
    expected_system_skills_root: Path | None,
) -> dict[str, Any]:
    instruction_sources = _root_instruction_sources(candidate)
    if require_empty_instruction_sources and instruction_sources:
        raise OrchestrationError(
            "formal controlled trials require zero repository instruction sources"
        )
    if require_empty_instruction_sources and expected_system_skills_root is None:
        raise OrchestrationError("formal controlled trials require a bound system-skills root")
    raw = await _maybe_await(
        preflight_runner(
            client,
            workspace=candidate.path,
            instruction_sources=instruction_sources,
            expected_system_skills_root=expected_system_skills_root,
            allowed_system_skills=CODEX_0_149_SYSTEM_SKILLS,
            refresh_account=require_empty_instruction_sources,
            target_model=config.model,
            target_effort=config.effort,
            timeout=min(config.timeout, 30.0),
        )
    )
    audit = _safe_preflight_result(raw)
    if require_empty_instruction_sources:
        raw_instruction_sources = (
            raw.get("instruction_sources") if isinstance(raw, Mapping) else None
        )
        if (
            not isinstance(raw_instruction_sources, Mapping)
            or raw_instruction_sources.get("count") != 0
            or raw_instruction_sources.get("files") != []
        ):
            raise OrchestrationError(
                "formal preflight did not verify an empty instruction source set"
            )
        raw_account = raw.get("account") if isinstance(raw, Mapping) else None
        raw_models = raw.get("models") if isinstance(raw, Mapping) else None
        if (
            not isinstance(raw_account, Mapping)
            or raw_account.get("account_type") != "chatgpt"
            or raw_account.get("refresh_requested") is not True
            or raw_account.get("refresh_verified") is not True
        ):
            raise OrchestrationError(
                "formal preflight did not verify refreshed ChatGPT credential liveness"
            )
        if (
            not isinstance(raw_models, Mapping)
            or raw_models.get("target_model_verified") is not True
            or raw_models.get("target_effort_verified") is not True
        ):
            raise OrchestrationError(
                "formal preflight did not verify the configured model and effort"
            )
        try:
            verify_sanitized_formal_preflight(audit)
        except FormalEvidenceError as exc:
            raise OrchestrationError("formal preflight evidence failed closed validation") from exc
    digest = _atomic_write_json(output_root / "preflight.json", audit)
    return {
        "required": True,
        "performed": True,
        "ok": True,
        "file": "preflight.json",
        "sha256": digest,
    }


async def _run_candidates(
    config: OrchestratorConfig,
    *,
    base: FrozenBase,
    candidates: Sequence[CandidateWorktree],
    client: Any,
    trajectory_runner: Callable[..., object],
    output_root: Path,
    transport_proxy_tokens: Sequence[bytes],
    require_empty_instruction_sources: bool,
    require_thread_surface_audit: bool,
    thread_surface_runner: Callable[..., object] | None,
    expected_system_skills_root: Path | None,
    protocol_attestation: Mapping[str, Any],
    artifact_identity: Mapping[str, Any],
    pre_persistence_verifier: Callable[[], None],
    project_trust_controller: ManagedProjectTrustController | None = None,
    managed_registration: _ManagedAuditRegistration | None = None,
) -> _CandidateBatchResult:
    semaphore = asyncio.Semaphore(config.physical_concurrency)
    checkpoint_path = output_root / "candidate-checkpoints.jsonl"
    patch_dir = output_root / "patches"
    states = [
        _CandidateExecutionState(position=position, candidate=candidate)
        for position, candidate in enumerate(candidates)
    ]
    completion_ordinal = 0
    origin_position: int | None = None
    app_server_closed = False
    poison_event = asyncio.Event()
    state_lock = asyncio.Lock()
    active_project_trust: ManagedProjectTrust | None = None

    def requires_poison(raw: object) -> bool:
        if not isinstance(raw, Mapping):
            return True
        error = raw.get("error")
        if not isinstance(error, Mapping):
            return False
        code = error.get("code")
        if code == "app_server_rpc_rejected":
            return error.get("connection_state") not in {
                "rpc_response_observed",
                "terminal_observed",
            }
        return code in _POISON_TRAJECTORY_ERROR_CODES

    def next_completion_ordinal() -> int:
        nonlocal completion_ordinal
        ordinal = completion_ordinal
        completion_ordinal += 1
        return ordinal

    async def begin(state: _CandidateExecutionState) -> bool:
        async with state_lock:
            if poison_event.is_set():
                state.finished = True
                state.completion_ordinal = next_completion_ordinal()
                return False
            state.started = True
            return True

    async def finish(
        state: _CandidateExecutionState,
        *,
        raw: object = None,
        has_raw: bool,
        raised: bool,
        causes_poison: bool,
    ) -> bool:
        """Settle one trajectory and atomically elect at most one poison origin."""

        nonlocal origin_position
        async with state_lock:
            poison_was_set = poison_event.is_set()
            state.finished = True
            state.has_raw = has_raw
            state.raw = raw
            state.raised = raised
            state.completed_before_abort = not poison_was_set and not causes_poison
            state.completion_ordinal = next_completion_ordinal()
            if causes_poison and not poison_was_set:
                origin_position = state.position
                # Publish poison before any await. Queued candidates and later
                # managed cells can never start on this connection.
                poison_event.set()
                if managed_registration is not None:
                    managed_registration.accepting = False
                return True
            return False

    async def close_poisoned_client() -> None:
        nonlocal app_server_closed
        app_server_closed = await _close_client_shielded(client)

    async def worker(state: _CandidateExecutionState) -> None:
        async with semaphore:
            if not await begin(state):
                return
            try:
                trajectory_kwargs: dict[str, Any] = {
                    "workspace": state.candidate.path,
                    "task": config.task_prompt,
                    "model": config.model,
                    "effort": config.effort,
                    "protocol": config.protocol,
                    "maximum": config.maximum,
                    "candidate_count": config.pool_size,
                    "timeout": config.timeout,
                    "usage_timeout": config.usage_timeout,
                    "instruction_source_allowlist": (),
                    "require_empty_instruction_sources": require_empty_instruction_sources,
                    "require_thread_surface_audit": require_thread_surface_audit,
                    "thread_surface_runner": thread_surface_runner,
                    "expected_system_skills_root": expected_system_skills_root,
                    "permissions_profile": CONTROLLED_PERMISSION_PROFILE,
                    "legacy_network_access": False,
                }
                if active_project_trust is not None:
                    trajectory_kwargs["managed_project_trust"] = active_project_trust
                raw = await _maybe_await(
                    trajectory_runner(
                        client,
                        **trajectory_kwargs,
                    )
                )
            except asyncio.CancelledError:
                became_origin = await finish(
                    state,
                    has_raw=False,
                    raised=True,
                    causes_poison=True,
                )
                if became_origin:
                    await close_poisoned_client()
                raise
            except ThreadSurfaceAuditError:
                raw = _integrity_failure_raw(
                    protocol_attestation,
                    code=ThreadSurfaceAuditError.code,
                    stage=ThreadSurfaceAuditError.stage,
                )
                became_origin = await finish(
                    state,
                    raw=raw,
                    has_raw=True,
                    raised=True,
                    causes_poison=True,
                )
                if became_origin:
                    await close_poisoned_client()
                return
            except BaseException:
                became_origin = await finish(
                    state,
                    has_raw=False,
                    raised=True,
                    causes_poison=True,
                )
                if became_origin:
                    await close_poisoned_client()
                return
            raw_snapshot = _snapshot_raw_trajectory(raw)
            integrity_failure = raw_snapshot is None
            if raw_snapshot is not None:
                raw = raw_snapshot
            else:
                raw = _integrity_failure_raw(
                    protocol_attestation,
                    code="protocol_attestation_failed",
                    stage="protocol_attestation",
                )
            try:
                if not integrity_failure:
                    verify_raw_trajectory_attestation(raw, expected=protocol_attestation)
            except ProtocolAttestationError:
                raw = _integrity_failure_raw(
                    protocol_attestation,
                    code="protocol_attestation_failed",
                    stage="protocol_attestation",
                )
                integrity_failure = True
            raw_error = raw.get("error") if isinstance(raw, Mapping) else None
            known_safe_failure = (
                isinstance(raw, Mapping)
                and raw.get("ok") is False
                and isinstance(raw_error, Mapping)
                and raw_error.get("code") in _SAFE_ERROR_CODES
                and raw_error.get("stage") in _SAFE_ERROR_STAGES
            )
            if not integrity_failure and require_thread_surface_audit and known_safe_failure:
                # A settled RPC rejection may be classified safely even though
                # the thread never reached the loaded-surface audit.  Preserve
                # that exact cause while still poisoning the formal batch.
                integrity_failure = True
            elif not integrity_failure and require_thread_surface_audit:
                try:
                    verify_sanitized_loaded_thread_trajectory(
                        _sanitize_trajectory_result(raw, config=config)
                    )
                except FormalEvidenceError:
                    raw = _integrity_failure_raw(
                        protocol_attestation,
                        code="formal_evidence_integrity_failed",
                        stage="formal_evidence",
                    )
                    integrity_failure = True
            became_origin = await finish(
                state,
                raw=raw,
                has_raw=True,
                raised=False,
                causes_poison=integrity_failure or requires_poison(raw),
            )
            if became_origin:
                await close_poisoned_client()

    binding_failed = False
    try:
        pre_persistence_verifier()
    except _ExecutionBindingError:
        binding_failed = True
        origin_position = 0
        poison_event.set()
        if managed_registration is not None:
            managed_registration.accepting = False
        for state in states:
            state.finished = True
            state.completion_ordinal = next_completion_ordinal()
        states[0].has_raw = True
        states[0].raw = _integrity_failure_raw(
            protocol_attestation,
            code="execution_identity_mismatch",
            stage="execution_identity",
        )
        await close_poisoned_client()

    outcomes: list[object] = []
    deferred_cancellation: asyncio.CancelledError | None = None
    trust_failure_code: str | None = None

    async def gather_workers() -> list[object]:
        """Settle explicit worker tasks even if the owning cell is cancelled."""

        nonlocal deferred_cancellation
        tasks = [asyncio.create_task(worker(state)) for state in states]
        gathered = asyncio.gather(*tasks, return_exceptions=True)
        try:
            return list(await asyncio.shield(gathered))
        except asyncio.CancelledError as exc:
            deferred_cancellation = exc
            for task in tasks:
                if not task.done():
                    task.cancel()
            while not gathered.done():
                try:
                    await asyncio.shield(gathered)
                except asyncio.CancelledError as later:
                    deferred_cancellation = later
                    continue
            return list(gathered.result())

    if not binding_failed:
        try:
            if project_trust_controller is None:
                if require_thread_surface_audit:
                    raise ManagedProjectTrustError(
                        "formal candidate batch has no project-trust controller",
                        code="project_trust_install_failed",
                    )
                outcomes = await gather_workers()
            else:
                with project_trust_controller.activate() as trust:
                    active_project_trust = trust
                    outcomes = await gather_workers()
        except ManagedProjectTrustError as exc:
            trust_failure_code = (
                exc.code
                if exc.code in {"project_trust_install_failed", "project_trust_cleanup_failed"}
                else "project_trust_install_failed"
            )
            deferred_cancellation = None
        finally:
            active_project_trust = None

    if trust_failure_code is not None:
        # A trust lifecycle failure outranks any trajectory outcome.  Preserve
        # already-observed telemetry in memory, but replace the deterministic
        # origin's terminal status and never expose a probe number.
        origin_position = 0
        poison_event.set()
        if managed_registration is not None:
            managed_registration.accepting = False
        for state in states:
            if not state.finished:
                state.finished = True
                state.completion_ordinal = next_completion_ordinal()
        origin = states[0]
        prior = dict(origin.raw) if isinstance(origin.raw, Mapping) else {}
        replacement = _integrity_failure_raw(
            protocol_attestation,
            code=trust_failure_code,
            stage="runtime_config",
        )
        for key in (
            "token_usage",
            "item_type_sequence",
            "item_type_counts",
            "tool_status_counts",
            "transport_telemetry",
            "observable_stream_integrity",
            "duration_ms",
            "wall_s",
            "turn_status",
        ):
            if key in prior:
                replacement[key] = prior[key]
        origin.raw = replacement
        origin.has_raw = True
        origin.raised = False
        origin.completed_before_abort = False
        await close_poisoned_client()
        retry_cleanup = getattr(project_trust_controller, "retry_cleanup_after_reap", None)
        if callable(retry_cleanup):
            try:
                retry_cleanup()
            except ManagedProjectTrustError:
                pass

    if deferred_cancellation is not None and not poison_event.is_set():
        origin_position = 0
        poison_event.set()
        if managed_registration is not None:
            managed_registration.accepting = False
        origin = states[0]
        prior = dict(origin.raw) if isinstance(origin.raw, Mapping) else {}
        replacement = _integrity_failure_raw(
            protocol_attestation,
            code="candidate_exception",
            stage="candidate_batch",
        )
        if "token_usage" in prior:
            replacement["token_usage"] = prior["token_usage"]
        origin.raw = replacement
        origin.has_raw = True
        origin.raised = True
        origin.completed_before_abort = False
        await close_poisoned_client()

    failures = [outcome for outcome in outcomes if isinstance(outcome, BaseException)]
    if failures and not poison_event.is_set():
        raise OrchestrationError("candidate batch lifecycle teardown failed")

    if not poison_event.is_set():
        try:
            # This is the final model/runtime boundary.  Everything after this
            # check is derived solely from the detached raw snapshots, exported
            # worktree state, and frozen selector code.  Re-reading a credential
            # epoch after the runtime lease ends would bind a later login rather
            # than the credential generation that actually produced the turns.
            pre_persistence_verifier()
        except _ExecutionBindingError:
            origin_position = 0
            poison_event.set()
            if managed_registration is not None:
                managed_registration.accepting = False
            states[0].raw = _integrity_failure_raw(
                protocol_attestation,
                code="execution_identity_mismatch",
                stage="execution_identity",
            )
            states[0].has_raw = True
            states[0].raised = False
            states[0].completed_before_abort = False
            await close_poisoned_client()

    if require_thread_surface_audit and not poison_event.is_set():
        provisional_records = [
            {
                "candidate_id": state.candidate.candidate_id,
                "ok": _sanitize_trajectory_result(state.raw, config=config)["ok"] is True,
                "trajectory": _sanitize_trajectory_result(state.raw, config=config),
            }
            for state in states
        ]
        try:
            verify_candidate_evidence_coverage(
                provisional_records,
                expected_candidate_order=[state.candidate.candidate_id for state in states],
            )
        except FormalEvidenceError:
            origin_position = 0
            poison_event.set()
            if managed_registration is not None:
                managed_registration.accepting = False
            states[0].raw = _integrity_failure_raw(
                protocol_attestation,
                code="formal_evidence_integrity_failed",
                stage="formal_evidence",
            )
            states[0].has_raw = True
            states[0].raised = False
            states[0].completed_before_abort = False
            await close_poisoned_client()

    if require_thread_surface_audit and not poison_event.is_set():
        # ``thread_id_sha256`` remains private runner evidence: it is used only
        # to prove that the candidates did not accidentally share a loaded
        # conversation, and is deliberately absent from every public record.
        # Run this after per-candidate loaded-surface coverage has succeeded but
        # before any patch export or selector input is produced.
        seen_thread_ids: set[str] = set()
        invalid_thread_position: int | None = None
        for state in states:
            raw_thread_id = (
                state.raw.get("thread_id_sha256")
                if state.started and state.has_raw and isinstance(state.raw, Mapping)
                else None
            )
            if (
                not isinstance(raw_thread_id, str)
                or _HEX_64.fullmatch(raw_thread_id) is None
                or raw_thread_id in seen_thread_ids
            ):
                invalid_thread_position = state.position
                break
            seen_thread_ids.add(raw_thread_id)
        if invalid_thread_position is not None:
            origin_position = invalid_thread_position
            poison_event.set()
            if managed_registration is not None:
                managed_registration.accepting = False
            origin = states[invalid_thread_position]
            origin.raw = _integrity_failure_raw(
                protocol_attestation,
                code="thread_history_reused",
                stage="loaded_thread_surface",
            )
            origin.has_raw = True
            origin.raised = False
            origin.completed_before_abort = False
            await close_poisoned_client()

    aborted = poison_event.is_set()
    if aborted and origin_position is None:
        raise OrchestrationError("the candidate batch lost its poison origin")
    if any(not state.finished or state.completion_ordinal is None for state in states):
        raise OrchestrationError("candidate batch did not settle every assigned trajectory")

    async def export_artifact(
        state: _CandidateExecutionState,
        *,
        target_patch_dir: Path,
    ) -> dict[str, Any]:
        try:
            return await asyncio.to_thread(
                _export_patch,
                config,
                base=base,
                candidate=state.candidate,
                patch_dir=target_patch_dir,
                transport_proxy_tokens=transport_proxy_tokens,
            )
        except Exception:
            return {
                "ok": False,
                "error": {
                    "code": "patch_export_failed",
                    "stage": "patch_export",
                },
            }

    async def promote_artifact(
        state: _CandidateExecutionState,
        artifact: Mapping[str, Any],
        *,
        staged_patch_dir: Path,
    ) -> dict[str, Any]:
        if artifact.get("ok") is not True:
            return dict(artifact)
        try:
            return await asyncio.to_thread(
                _promote_staged_patch_artifact,
                candidate=state.candidate,
                artifact=artifact,
                staged_patch_dir=staged_patch_dir,
                patch_dir=patch_dir,
            )
        except Exception:
            return {
                "ok": False,
                "error": {
                    "code": "patch_export_failed",
                    "stage": "patch_export",
                },
            }

    def suppressed_artifacts() -> list[dict[str, Any]]:
        return [
            {
                "ok": False,
                "error": {
                    "code": "patch_export_suppressed",
                    "stage": "patch_export",
                },
            }
            for _state in states
        ]

    # An aborted batch exports only after close() returned successfully, which
    # is the process-group reaping boundary for the real AppServerClient.
    patch_export_performed = not aborted or app_server_closed
    with tempfile.TemporaryDirectory(
        prefix=".keynespatch-candidate-export-",
        dir=output_root,
    ) as temporary_export_root:
        staged_patch_dir = Path(temporary_export_root) / "patches"
        if patch_export_performed:
            staged_artifacts = [
                await export_artifact(state, target_patch_dir=staged_patch_dir) for state in states
            ]
        else:
            staged_artifacts = suppressed_artifacts()

        if not aborted:
            try:
                # Exporters can execute repository tooling and are therefore the
                # last nontrivial boundary before candidate checkpoints,
                # selection, and trial persistence.  Recheck the exact policy,
                # public credential generation, and managed lease only after all
                # private exports have settled, but before publishing any patch.
                pre_persistence_verifier()
            except _ExecutionBindingError:
                origin_position = 0
                poison_event.set()
                if managed_registration is not None:
                    managed_registration.accepting = False
                states[0].raw = _integrity_failure_raw(
                    protocol_attestation,
                    code="execution_identity_mismatch",
                    stage="execution_identity",
                )
                states[0].has_raw = True
                states[0].raised = False
                states[0].completed_before_abort = False
                await close_poisoned_client()
                aborted = True
                # A late-invalid batch may publish its already-staged patches
                # only after close() succeeds, and solely as rejected durable
                # evidence.  This preserves the same close barrier and exact
                # abort schema used by every other poisoned batch.
                patch_export_performed = app_server_closed
                if patch_export_performed:
                    artifacts = [
                        await promote_artifact(
                            state,
                            artifact,
                            staged_patch_dir=staged_patch_dir,
                        )
                        for state, artifact in zip(states, staged_artifacts, strict=True)
                    ]
                else:
                    artifacts = suppressed_artifacts()
            else:
                artifacts = [
                    await promote_artifact(
                        state,
                        artifact,
                        staged_patch_dir=staged_patch_dir,
                    )
                    for state, artifact in zip(states, staged_artifacts, strict=True)
                ]
        elif patch_export_performed:
            artifacts = [
                await promote_artifact(
                    state,
                    artifact,
                    staged_patch_dir=staged_patch_dir,
                )
                for state, artifact in zip(states, staged_artifacts, strict=True)
            ]
        else:
            artifacts = staged_artifacts

    records: list[dict[str, Any]] = []
    instruction_sources_verified: list[bool] = []
    thread_surface_verified: list[bool] = []
    for state, artifact in zip(states, artifacts, strict=True):
        verified = isinstance(state.raw, Mapping) and state.raw.get("instruction_sources") == []
        instruction_sources_verified.append(verified)
        if state.has_raw:
            trajectory = _sanitize_trajectory_result(state.raw, config=config)
        else:
            if aborted and state.position != origin_position:
                error_code = "batch_not_started" if not state.started else "batch_aborted_peer"
                error_stage = "candidate_batch"
            else:
                error_code = "candidate_exception"
                error_stage = "trajectory"
            trajectory = _sanitize_trajectory_result(
                {
                    "ok": False,
                    "error": {"code": error_code, "stage": error_stage},
                },
                config=config,
            )
        loaded_surface_verified = trajectory.get("thread_surface_verified") is True
        thread_surface_verified.append(loaded_surface_verified)
        if (
            aborted
            and state.position == origin_position
            and isinstance(state.raw, Mapping)
            and isinstance(state.raw.get("error"), Mapping)
        ):
            # Poison classification wins over a contradictory untrusted `ok`
            # flag so the durable origin cause cannot be erased.
            trajectory["ok"] = False
            if config.protocol != "vanilla":
                trajectory["number"] = None
            trajectory["error"] = _safe_error(
                state.raw.get("error"),
                fallback_code="candidate_failed",
                fallback_stage="trajectory",
            )
        if require_empty_instruction_sources and not verified and not aborted:
            trajectory["ok"] = False
            if config.protocol != "vanilla":
                trajectory["number"] = None
            trajectory["error"] = {
                "code": "instruction_sources_not_empty",
                "stage": "thread_start",
            }
        if require_thread_surface_audit and not loaded_surface_verified and not aborted:
            trajectory["ok"] = False
            if config.protocol != "vanilla":
                trajectory["number"] = None
            trajectory["error"] = {
                "code": "thread_surface_audit_failed",
                "stage": "loaded_thread_surface",
            }

        if artifact.get("ok") is not True and not aborted:
            # A candidate is selection-eligible only when both its terminal
            # trajectory and its detached patch artifact are complete.  Never
            # retain a structured probe number for an overall failed candidate.
            # Preserve an earlier trajectory failure classification; the
            # artifact object independently records the export failure.
            if config.protocol != "vanilla":
                trajectory["number"] = None
            if trajectory["ok"] is True:
                trajectory["ok"] = False
                trajectory["error"] = _safe_error(
                    artifact.get("error"),
                    fallback_code="patch_export_failed",
                    fallback_stage="patch_export",
                )

        if aborted:
            if state.position == origin_position:
                abort_role = "poison_origin"
                trajectory_state = (
                    "not_started"
                    if not state.started
                    else ("raised" if state.raised else "returned_failure")
                )
            elif not state.started:
                abort_role = "not_started"
                trajectory_state = "not_started"
            elif state.completed_before_abort:
                abort_role = "peer_completed_before_abort"
                trajectory_state = "returned_before_abort"
            else:
                abort_role = "peer_aborted"
                trajectory_state = "raised_after_abort" if state.raised else "returned_after_abort"
        else:
            abort_role = None
            trajectory_state = None

        record: dict[str, Any] = {
            "schema_version": _SCHEMA_VERSION,
            "event": "candidate_aborted" if aborted else "candidate_completed",
            "candidate_id": state.candidate.candidate_id,
            "candidate_position": state.position,
            "trial_ordinal": state.position,
            "completion_ordinal": state.completion_ordinal,
            "ok": False if aborted else trajectory["ok"] is True and artifact["ok"] is True,
            "trajectory": trajectory,
            "artifact": artifact,
            **dict(artifact_identity),
        }
        if aborted:
            record["status"] = "aborted"
            record["abort"] = {
                "role": abort_role,
                "trajectory_state": trajectory_state,
                "accepted_for_selection": False,
            }
        if config.protocol != "vanilla":
            record["number"] = (
                trajectory["number"]
                if not aborted and trajectory["ok"] is True and artifact["ok"] is True
                else None
            )
        for key in ("token_usage", "item_type_counts", "wall_s"):
            if key in trajectory:
                record[key] = trajectory[key]
        if artifact["ok"] is True:
            record.update(
                {
                    "patch_file": artifact["patch_file"],
                    "patch_sha256": artifact["patch_sha256"],
                    "patch_bytes": artifact["patch_bytes"],
                }
            )
        records.append(record)

    for record in sorted(records, key=lambda item: item["completion_ordinal"]):
        _append_checkpoint(checkpoint_path, record)
    return _CandidateBatchResult(
        records=tuple(records),
        instruction_sources_verified=(not aborted and all(instruction_sources_verified)),
        thread_surface_verified=(not aborted and all(thread_surface_verified)),
        aborted=aborted,
        app_server_closed=app_server_closed,
        origin_position=origin_position,
        patch_export_performed=patch_export_performed,
        deferred_cancellation=deferred_cancellation,
    )


async def _persist_preflight_abort(
    config: OrchestratorConfig,
    *,
    base: FrozenBase,
    candidates: Sequence[CandidateWorktree],
    client: Any,
    managed_registration: _ManagedAuditRegistration | None,
    output_root: Path,
    manifest: Mapping[str, Any],
    manifest_sha256: str,
    runtime_audit: dict[str, Any],
    transport_proxy_tokens: Sequence[bytes],
    error_code: str,
) -> None:
    """Close and durably settle an assigned batch whose global preflight failed."""

    if managed_registration is not None:
        managed_registration.accepting = False
    app_server_closed = await _close_client_shielded(client)
    patch_dir = output_root / "patches"
    patch_export_performed = app_server_closed
    records: list[dict[str, Any]] = []
    for position, candidate in enumerate(candidates):
        if patch_export_performed:
            try:
                artifact = await asyncio.to_thread(
                    _export_patch,
                    config,
                    base=base,
                    candidate=candidate,
                    patch_dir=patch_dir,
                    transport_proxy_tokens=transport_proxy_tokens,
                )
            except Exception:
                artifact = {
                    "ok": False,
                    "error": {"code": "patch_export_failed", "stage": "patch_export"},
                }
        else:
            artifact = {
                "ok": False,
                "error": {"code": "patch_export_suppressed", "stage": "patch_export"},
            }
        trajectory = _sanitize_trajectory_result(
            {
                "ok": False,
                "instruction_sources": [],
                "thread_surface_verified": False,
                "error": {"code": error_code, "stage": "preflight"},
            },
            config=config,
        )
        record: dict[str, Any] = {
            "schema_version": _SCHEMA_VERSION,
            "event": "candidate_aborted",
            "candidate_id": candidate.candidate_id,
            "candidate_position": position,
            "trial_ordinal": position,
            "completion_ordinal": position,
            "ok": False,
            "status": "aborted",
            "trajectory": trajectory,
            "artifact": artifact,
            "abort": {
                "role": "poison_origin" if position == 0 else "not_started",
                "trajectory_state": "not_started",
                "accepted_for_selection": False,
            },
            **_artifact_identity_fields(manifest),
        }
        if config.protocol != "vanilla":
            record["number"] = None
        if artifact["ok"] is True:
            record.update(
                {
                    "patch_file": artifact["patch_file"],
                    "patch_sha256": artifact["patch_sha256"],
                    "patch_bytes": artifact["patch_bytes"],
                }
            )
        records.append(record)

    checkpoint_path = output_root / "candidate-checkpoints.jsonl"
    for record in records:
        _append_checkpoint(checkpoint_path, record)
    checkpoint_sha256 = _sha256_bytes(checkpoint_path.read_bytes())
    runtime_audit.pop("formal_trial_eligible", None)
    runtime_audit["preflight"] = {
        "required": True,
        "performed": True,
        "ok": False,
        "error": {"code": error_code, "stage": "preflight"},
    }
    runtime_audit["candidate_batch"] = {
        "status": "aborted",
        "reason": "shared_app_server_poisoned",
        "app_server_poisoned": True,
        "app_server_closed": app_server_closed,
        "reusable": False,
        "patch_export_performed": patch_export_performed,
    }
    role_counts = {
        role: sum(record["abort"]["role"] == role for record in records)
        for role in manifest["terminal_outcomes"]["abort_roles"]
    }
    trial = {
        "schema_version": _SCHEMA_VERSION,
        "trial_id": manifest["trial_id"],
        "status": "aborted",
        "manifest": {"file": "manifest.json", "sha256": manifest_sha256},
        "checkpoint": {
            "file": "candidate-checkpoints.jsonl",
            "sha256": checkpoint_sha256,
            "record_count": len(records),
            "append_only": True,
        },
        "abort": {
            "reason": "shared_app_server_poisoned",
            "origin": {
                "candidate_id": records[0]["candidate_id"],
                "candidate_position": 0,
                "error": {"code": error_code, "stage": "preflight"},
            },
            "selection_performed": False,
            "app_server_closed_before_patch_export": app_server_closed,
            "patch_export_performed": patch_export_performed,
            "all_patches_durable": all(record["artifact"]["ok"] is True for record in records),
            "unverified_patch_candidate_ids": (
                [] if patch_export_performed else [record["candidate_id"] for record in records]
            ),
            "role_counts": role_counts,
        },
        "candidate_order": [record["candidate_id"] for record in records],
        "candidates": records,
        "candidate_counts": {
            "requested": len(records),
            "complete": 0,
            "failed": len(records),
            "aborted": len(records),
        },
        "token_usage": _aggregate_usage(records),
        "runtime": runtime_audit,
        **_artifact_identity_fields(manifest),
    }
    _atomic_write_json(output_root / "trial.json", trial)
    raise OrchestrationError(
        "trial aborted because the required preflight failed; durable audit: trial.json",
        artifact="trial.json",
    )


def _winner_artifacts(
    selection: Mapping[str, Any],
    records_by_id: Mapping[str, Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], set[str]]:
    artifacts: list[dict[str, Any]] = []
    protected: set[str] = set()
    prefixes = selection.get("prefixes")
    if not isinstance(prefixes, list):
        return artifacts, protected
    for prefix in prefixes:
        if not isinstance(prefix, Mapping):
            continue
        selectors = prefix.get("selectors")
        if not isinstance(selectors, Mapping):
            continue
        for selector_name in ("minimum", "beauty"):
            selector = selectors.get(selector_name)
            if not isinstance(selector, Mapping):
                continue
            winner = selector.get("winner")
            if not isinstance(winner, Mapping):
                continue
            candidate_id = winner.get("candidate_id")
            if not isinstance(candidate_id, str):
                continue
            record = records_by_id.get(candidate_id)
            artifact = record.get("artifact") if isinstance(record, Mapping) else None
            if not isinstance(artifact, Mapping) or artifact.get("ok") is not True:
                raise OrchestrationError("a selected candidate was missing its patch artifact")
            protected.add(candidate_id)
            artifacts.append(
                {
                    "n": prefix.get("n"),
                    "selector": selector_name,
                    "candidate_id": candidate_id,
                    "number": winner.get("number"),
                    "patch_file": artifact["patch_file"],
                    "patch_sha256": artifact["patch_sha256"],
                }
            )
    return artifacts, protected


def _build_selection(
    config: OrchestratorConfig,
    *,
    trial_id: str,
    candidate_ids: Sequence[str],
    records: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, Any], set[str]]:
    records_by_id = {record["candidate_id"]: record for record in records}
    numbers = [
        (
            records_by_id[candidate_id].get("number")
            if records_by_id[candidate_id].get("ok") is True
            else None
        )
        for candidate_id in candidate_ids
    ]
    if config.protocol == "vanilla":
        numbers = [None] * len(candidate_ids)
    selection = nested_prefix_telemetry(
        numbers,
        maximum=config.maximum,
        trial_id=trial_id,
        candidate_ids=candidate_ids,
        tie_seed=config.seed,
    )
    selection.update(
        {
            "protocol": config.protocol,
            "selection_applicable": config.protocol != "vanilla",
            "unavailable_reason": (
                "vanilla_has_no_number" if config.protocol == "vanilla" else None
            ),
        }
    )
    winner_artifacts, protected = _winner_artifacts(selection, records_by_id)
    if config.protocol == "vanilla":
        # Vanilla is an unnumbered baseline, not a pool of failed numbered
        # candidates.  Without an applicable selector, no worktree is a loser.
        protected = set(candidate_ids)
    selection["winner_artifacts"] = winner_artifacts
    selection["protected_candidate_ids"] = [
        candidate_id for candidate_id in candidate_ids if candidate_id in protected
    ]
    _assert_safe_audit(selection)
    return selection, protected


def _remove_loser_worktree(
    base: FrozenBase,
    candidate: CandidateWorktree,
) -> dict[str, Any]:
    try:
        validate_worktree(base, candidate, require_base_head=False, require_clean=False)
        process = subprocess.run(
            (
                "git",
                "-C",
                str(base.checkout),
                "worktree",
                "remove",
                "--force",
                str(candidate.path),
            ),
            capture_output=True,
            check=False,
            timeout=120,
        )
        if process.returncode != 0:
            return {
                "candidate_id": candidate.candidate_id,
                "cleanup_requested": True,
                "retained": candidate.path.exists(),
                "error": {"code": "git_worktree_remove_failed"},
            }
        return {
            "candidate_id": candidate.candidate_id,
            "cleanup_requested": True,
            "retained": candidate.path.exists(),
        }
    except Exception as exc:
        return {
            "candidate_id": candidate.candidate_id,
            "cleanup_requested": True,
            "retained": candidate.path.exists(),
            "error": {
                "code": "worktree_cleanup_failed",
                "exception_type": type(exc).__name__,
            },
        }


def _retention_records(
    config: OrchestratorConfig,
    *,
    base: FrozenBase,
    candidates: Sequence[CandidateWorktree],
    protected: set[str],
) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for candidate in candidates:
        is_winner = candidate.candidate_id in protected
        if is_winner or not config.cleanup_losers:
            results.append(
                {
                    "candidate_id": candidate.candidate_id,
                    "selector_winner": is_winner,
                    "cleanup_requested": False,
                    "retained": candidate.path.exists(),
                }
            )
            continue
        result = _remove_loser_worktree(base, candidate)
        result["selector_winner"] = False
        results.append(result)

    missing_winners = [
        candidate.candidate_id
        for candidate in candidates
        if candidate.candidate_id in protected and not candidate.path.is_dir()
    ]
    if missing_winners:
        raise OrchestrationError("a selector winner worktree was not retained")
    return results


def _flatten_numeric(value: Mapping[str, Any], prefix: str = "") -> dict[str, float]:
    flattened: dict[str, float] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            continue
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(item, bool):
            continue
        if isinstance(item, (int, float)):
            flattened[name] = float(item)
        elif isinstance(item, Mapping):
            flattened.update(_flatten_numeric(item, name))
    return flattened


def _aggregate_usage(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    sums: dict[str, float] = {}
    reports: dict[str, int] = {}
    candidate_reports = 0
    for record in records:
        trajectory = record.get("trajectory")
        usage = trajectory.get("token_usage") if isinstance(trajectory, Mapping) else None
        total = usage.get("total") if isinstance(usage, Mapping) else None
        if not isinstance(total, Mapping):
            continue
        candidate_reports += 1
        for name, value in _flatten_numeric(total).items():
            sums[name] = sums.get(name, 0.0) + value
            reports[name] = reports.get(name, 0) + 1
    normalized_sums = {
        key: int(value) if value.is_integer() else value for key, value in sorted(sums.items())
    }
    means = {key: sums[key] / reports[key] for key in sorted(sums)}
    return {
        "candidate_count": len(records),
        "reported_candidates": candidate_reports,
        "sum_by_counter": normalized_sums,
        "mean_by_counter": means,
        "reported_by_counter": dict(sorted(reports.items())),
    }


def _safe_runtime_audit(runtime: Any) -> dict[str, Any]:
    manifest = runtime.manifest if isinstance(runtime.manifest, Mapping) else {}
    codex = manifest.get("codex") if isinstance(manifest, Mapping) else None
    manifest_sha256 = _safe_hash(getattr(runtime, "manifest_sha256", None))
    if manifest_sha256 is None:
        raise OrchestrationError("controlled runtime returned an invalid manifest digest")
    result: dict[str, Any] = {
        "mode": "controlled_clean",
        "policy_version": ISOLATION_POLICY_VERSION,
        "feature_policy_sha256": FEATURE_POLICY_SHA256,
        "manifest_sha256": manifest_sha256,
    }
    if isinstance(codex, Mapping):
        digest = _safe_hash(codex.get("sha256"))
        version = codex.get("version")
        if digest is not None:
            result["codex_sha256"] = digest
        if version == _FROZEN_CODEX_VERSION:
            result["codex_version"] = version
        for key in ("sha256_pin_verified", "version_pin_verified"):
            verified = codex.get(key)
            if isinstance(verified, bool):
                result[key] = verified
        outside_denied_homes = codex.get("outside_denied_homes_verified")
        if isinstance(outside_denied_homes, bool):
            result["outside_denied_homes_verified"] = outside_denied_homes
    oauth_profile = manifest.get("oauth_profile") if isinstance(manifest, Mapping) else None
    provenance = oauth_profile.get("provenance") if isinstance(oauth_profile, Mapping) else None
    if isinstance(provenance, Mapping):
        result["oauth_profile"] = {
            "formal_eligible": provenance.get("formal_eligible") is True,
        }
    permission_profile = (
        manifest.get("permission_profile") if isinstance(manifest, Mapping) else None
    )
    read_only = (
        permission_profile.get("read_only_paths")
        if isinstance(permission_profile, Mapping)
        else None
    )
    read_only_count = read_only.get("count") if isinstance(read_only, Mapping) else None
    if type(read_only_count) is int and read_only_count >= 0:
        result["read_only_roots"] = {
            "count": read_only_count,
            "exact_shape_verified": read_only_count == 1,
            "policy_sha256": _MANAGED_READ_ONLY_ROOT_POLICY_SHA256,
        }
    trust = manifest.get("managed_project_trust") if isinstance(manifest, Mapping) else None
    if isinstance(trust, Mapping):
        entry_count = trust.get("entry_count")
        policy_sha256 = _safe_hash(trust.get("policy_sha256"))
        if (
            type(entry_count) is int
            and entry_count >= 0
            and policy_sha256 is not None
            and isinstance(trust.get("supported"), bool)
            and isinstance(trust.get("target_bound"), bool)
            and isinstance(trust.get("config_present_at_runtime_yield"), bool)
            and isinstance(trust.get("paths_recorded"), bool)
        ):
            result["managed_project_trust"] = {
                "activation_scope": (
                    "candidate-batch-only"
                    if trust.get("activation_scope") == "candidate-batch-only"
                    else "invalid"
                ),
                "config_present_at_runtime_yield": trust["config_present_at_runtime_yield"],
                "entry_count": entry_count,
                "paths_recorded": trust["paths_recorded"],
                "policy_sha256": policy_sha256,
                "supported": trust["supported"],
                "target_bound": trust["target_bound"],
            }
    _assert_safe_audit(result)
    return result


def _runtime_has_formal_pins(
    runtime_audit: Mapping[str, Any],
    *,
    expected_sha256: str | None,
    expected_version: str | None,
) -> bool:
    profile = runtime_audit.get("oauth_profile")
    read_only_roots = runtime_audit.get("read_only_roots")
    trust = runtime_audit.get("managed_project_trust")
    return (
        expected_sha256 == _FROZEN_CODEX_SHA256
        and expected_version == _FROZEN_CODEX_VERSION
        and runtime_audit.get("codex_sha256") == expected_sha256
        and runtime_audit.get("codex_version") == expected_version
        and runtime_audit.get("sha256_pin_verified") is True
        and runtime_audit.get("version_pin_verified") is True
        and runtime_audit.get("outside_denied_homes_verified") is True
        and isinstance(profile, Mapping)
        and profile.get("formal_eligible") is True
        and isinstance(read_only_roots, Mapping)
        and read_only_roots.get("count") == 1
        and read_only_roots.get("exact_shape_verified") is True
        and read_only_roots.get("policy_sha256") == _MANAGED_READ_ONLY_ROOT_POLICY_SHA256
        and isinstance(trust, Mapping)
        and trust.get("activation_scope") == "candidate-batch-only"
        and trust.get("config_present_at_runtime_yield") is False
        and trust.get("entry_count") == 1
        and trust.get("paths_recorded") is False
        and trust.get("policy_sha256") == MANAGED_PROJECT_TRUST_POLICY_SHA256
        and trust.get("supported") is True
        and trust.get("target_bound") is True
    )


def _directory_identity(path: Path) -> tuple[int, int]:
    try:
        info = path.stat()
    except OSError as exc:
        raise OrchestrationError("managed read-only repository root became unavailable") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise OrchestrationError("managed read-only repository root is not a directory")
    return info.st_dev, info.st_ino


def _formal_project_trust_target(base: FrozenBase) -> Path:
    """Return the only main-checkout trust key accepted for a formal run."""

    target = base.checkout.resolve(strict=True)
    dot_git = target / ".git"
    try:
        dot_git_info = dot_git.lstat()
        resolved_dot_git = dot_git.resolve(strict=True)
    except OSError as exc:
        raise OrchestrationError("formal base repository trust target is unavailable") from exc
    if (
        dot_git.is_symlink()
        or not stat.S_ISDIR(dot_git_info.st_mode)
        or resolved_dot_git != base.common_git_dir.resolve(strict=True)
    ):
        raise OrchestrationError(
            "formal base repository must be the main checkout owning its Git metadata"
        )
    return target


def _require_managed_repository_root(
    registration: _ManagedAuditRegistration,
    base: FrozenBase,
) -> None:
    expected = base.common_git_dir.resolve(strict=True)
    trust_target = _formal_project_trust_target(base)
    if (
        len(registration.read_only_paths) != 1
        or registration.read_only_paths[0] == Path("/")
        or registration.read_only_paths[0] != expected
        or registration.read_only_root_identity is None
        or _directory_identity(expected) != registration.read_only_root_identity
        or registration.project_trust_controller is None
        or registration.project_trust_target != trust_target
        or registration.project_trust_target_identity is None
        or _directory_identity(trust_target) != registration.project_trust_target_identity
        or registration.project_trust_controller.target != trust_target
    ):
        raise OrchestrationError(
            "managed session is not bound to the exact repository metadata directory"
        )


def _runtime_private_tokens(runtime: Any) -> tuple[bytes, ...]:
    """Capture private runtime paths for persistence guards, never for audit."""

    values: set[str] = set()
    for attribute in ("runtime_root", "home", "codex_home"):
        value = getattr(runtime, attribute, None)
        if isinstance(value, (str, Path)):
            text = str(value)
            if text.startswith("/") and text != "/":
                values.add(text)
    runtime_root = getattr(runtime, "runtime_root", None)
    if isinstance(runtime_root, (str, Path)):
        parent = str(Path(runtime_root).parent)
        if parent.startswith("/") and parent not in {"/", "/tmp"}:
            values.add(parent)
    environment = getattr(runtime, "env", None)
    if isinstance(environment, Mapping):
        for name in (
            "CODEX_HOME",
            "HOME",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
        ):
            value = environment.get(name)
            if isinstance(value, str) and value.startswith("/") and value != "/":
                values.add(value)
    return tuple(sorted(value.encode("utf-8") for value in values))


def _safe_claimed_runtime_audit(value: object) -> dict[str, Any]:
    """Project untrusted injected-client metadata onto a tiny safe allow-list."""

    if not isinstance(value, Mapping):
        return {}
    result: dict[str, Any] = {}
    for key in ("manifest_sha256", "feature_policy_sha256", "codex_sha256"):
        digest = _safe_hash(value.get(key))
        if digest is not None:
            result[key] = digest
    if value.get("policy_version") == ISOLATION_POLICY_VERSION:
        result["policy_version"] = ISOLATION_POLICY_VERSION
    if value.get("codex_version") == _FROZEN_CODEX_VERSION:
        result["codex_version"] = _FROZEN_CODEX_VERSION
    _assert_safe_audit(result)
    return result


@contextlib.asynccontextmanager
async def _client_context(
    runtime: Any,
    client_factory: Callable[[Any], object] | None,
) -> AsyncIterator[Any]:
    produced = (
        AppServerClient(
            argv=runtime.argv,
            env=runtime.env,
            cwd=runtime.home,
            pass_fds=getattr(runtime, "pass_fds", ()),
        )
        if client_factory is None
        else client_factory(runtime)
    )
    produced = await _maybe_await(produced)
    if hasattr(produced, "__aenter__") and hasattr(produced, "__aexit__"):
        async with produced as active:
            yield active
        return
    start = getattr(produced, "start", None)
    close = getattr(produced, "close", None)
    if callable(start):
        await _maybe_await(start())
    try:
        yield produced
    finally:
        if callable(close):
            await _maybe_await(close())


@contextlib.asynccontextmanager
async def controlled_app_server_session(
    oauth_profile: LockedOAuthProfile,
    *,
    read_only_paths: Sequence[str | Path],
    project_trust_target: str | Path | None = None,
    codex: str = "codex",
    expected_codex_sha256: str | None = None,
    expected_codex_version: str | None = None,
    runtime_factory: Callable[..., Any] = isolated_codex_runtime,
    client_factory: Callable[[Any], object] | None = None,
) -> AsyncIterator[ControlledAppServerSession]:
    """Own exactly one controlled app-server for one profile lease.

    The caller must hold ``oauth_profile`` using ``locked_oauth_profile`` for
    the entire batch.  Requiring the live lease prevents a shared session from
    accidentally creating one App Server per cell.  The runtime layer rejects
    a second active app-server for the same lease.

    No task is started here.  Each :func:`orchestrate` call must still request
    its own fail-closed workspace preflight.
    """

    if not isinstance(oauth_profile, LockedOAuthProfile):
        raise TypeError("controlled_app_server_session requires a LockedOAuthProfile")
    oauth_profile.assert_active_lease()
    session_credential_binding = build_credential_epoch_binding(oauth_profile.status)
    runtime_base_env = dict(os.environ)
    transport_proxy_tokens = _require_transport_proxy_env(runtime_base_env)
    normalized_read_only_paths = tuple(Path(path).resolve(strict=True) for path in read_only_paths)
    normalized_trust_target = (
        None if project_trust_target is None else Path(project_trust_target).resolve(strict=True)
    )
    trust_target_identity = (
        None if normalized_trust_target is None else _directory_identity(normalized_trust_target)
    )
    formal_requested = (
        runtime_factory is isolated_codex_runtime
        and client_factory is None
        and expected_codex_sha256 == _FROZEN_CODEX_SHA256
        and expected_codex_version == _FROZEN_CODEX_VERSION
    )
    if formal_requested and (
        len(normalized_read_only_paths) != 1 or normalized_read_only_paths[0] == Path("/")
    ):
        raise OrchestrationError(
            "formal managed sessions require exactly one non-root repository metadata directory"
        )
    if formal_requested and normalized_trust_target is None:
        raise OrchestrationError("formal managed sessions require an explicit project-trust target")
    if formal_requested:
        assert normalized_trust_target is not None
        dot_git = normalized_trust_target / ".git"
        try:
            dot_git_info = dot_git.lstat()
            resolved_dot_git = dot_git.resolve(strict=True)
        except OSError as exc:
            raise OrchestrationError(
                "formal managed session project-trust target is unavailable"
            ) from exc
        if (
            dot_git.is_symlink()
            or not stat.S_ISDIR(dot_git_info.st_mode)
            or resolved_dot_git != normalized_read_only_paths[0]
        ):
            raise OrchestrationError(
                "formal managed session project-trust target must own the exact Git metadata root"
            )
    root_identity = (
        _directory_identity(normalized_read_only_paths[0])
        if len(normalized_read_only_paths) == 1 and normalized_read_only_paths[0] != Path("/")
        else None
    )
    with runtime_factory(
        oauth_profile=oauth_profile,
        codex=codex,
        read_only_paths=normalized_read_only_paths,
        expected_codex_sha256=expected_codex_sha256,
        expected_codex_version=expected_codex_version,
        base_env=runtime_base_env,
        project_trust_target=normalized_trust_target,
    ) as runtime:
        persistence_deny_tokens = tuple(
            dict.fromkeys((*transport_proxy_tokens, *_runtime_private_tokens(runtime)))
        )
        safe_audit = _safe_runtime_audit(runtime)
        trust_controller = getattr(runtime, "managed_project_trust_controller", None)
        async with _client_context(runtime, client_factory) as active_client:
            managed_audit = _ManagedRuntimeAudit()
            production_components = (
                runtime_factory is isolated_codex_runtime
                and client_factory is None
                and _runtime_has_formal_pins(
                    safe_audit,
                    expected_sha256=expected_codex_sha256,
                    expected_version=expected_codex_version,
                )
                and len(normalized_read_only_paths) == 1
                and normalized_read_only_paths[0] != Path("/")
                and root_identity is not None
                and type(trust_controller) is ManagedProjectTrustController
                and trust_controller.target == normalized_trust_target
            )
            if formal_requested and not production_components:
                raise OrchestrationError(
                    "formal managed session runtime did not attest its exact read-only root shape"
                )
            registration = _ManagedAuditRegistration(
                audit=managed_audit,
                client=active_client,
                payload=MappingProxyType(dict(safe_audit)),
                production_components=production_components,
                profile_root=oauth_profile.root.resolve(strict=True),
                read_only_paths=normalized_read_only_paths,
                read_only_root_identity=root_identity,
                project_trust_controller=(
                    trust_controller
                    if type(trust_controller) is ManagedProjectTrustController
                    else None
                ),
                project_trust_target=normalized_trust_target,
                project_trust_target_identity=trust_target_identity,
                codex_command=codex,
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
                credential_epoch_binding_sha256=session_credential_binding[
                    "credential_epoch_binding_sha256"
                ],
                transport_proxy_tokens=persistence_deny_tokens,
            )
            audit_identity = id(managed_audit)
            if audit_identity in _ACTIVE_MANAGED_RUNTIME_AUDITS:
                raise OrchestrationError("managed runtime audit identity collision")
            _ACTIVE_MANAGED_RUNTIME_AUDITS[audit_identity] = registration
            try:
                yield ControlledAppServerSession(
                    client=active_client,
                    controlled_runtime_audit=managed_audit,
                )
            finally:
                deferred_cancellation: asyncio.CancelledError | None = None
                # Serialize session retirement with cell execution.  An exit
                # that begins while a cell owns the lock waits for that cell's
                # final persistence boundary; an exit that wins the lock makes
                # every later borrower fail before starting a trial.
                retired = False
                while not retired:
                    try:
                        async with registration.cell_lock:
                            registration.accepting = False
                        retired = True
                    except asyncio.CancelledError as exc:
                        deferred_cancellation = exc
                        continue
                while registration.borrowers:
                    try:
                        await asyncio.shield(registration.zero_borrowers.wait())
                    except asyncio.CancelledError as exc:
                        deferred_cancellation = exc
                        continue
                if _ACTIVE_MANAGED_RUNTIME_AUDITS.get(audit_identity) is registration:
                    del _ACTIVE_MANAGED_RUNTIME_AUDITS[audit_identity]
                if deferred_cancellation is not None:
                    raise deferred_cancellation


async def _orchestrate_impl(
    config: OrchestratorConfig,
    *,
    client: Any | None = None,
    controlled_runtime_audit: object | None = None,
    preflight_required: bool | None = None,
    client_factory: Callable[[Any], object] | None = None,
    trajectory_runner: Callable[..., object] = run_trajectory,
    runtime_factory: Callable[..., Any] = isolated_codex_runtime,
    preflight_runner: Callable[..., object] | None = audit_clean_app_server,
    thread_surface_runner: Callable[..., object] | None = None,
    managed_registration: _ManagedAuditRegistration | None = None,
    transport_proxy_tokens: tuple[bytes, ...] = (),
    runtime_base_env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Execute one trial and return the same safe object written to ``trial.json``.

    Production calls omit ``client`` and therefore use exactly one
    controlled-clean app-server against an explicitly dedicated OAuth profile.
    A batch may instead reuse :func:`controlled_app_server_session` by passing
    both values yielded by that helper and ``preflight_required=True``.

    Arbitrary injected clients remain diagnostic even when accompanied by a
    caller-supplied audit mapping.  Only the private provenance returned by the
    managed session helper can establish controlled-runtime provenance, and a
    fail-closed workspace preflight remains mandatory for formal eligibility.
    """

    if client is not None and client_factory is not None:
        raise ValueError("client and client_factory are mutually exclusive")
    if client is None and controlled_runtime_audit is not None:
        raise ValueError("controlled_runtime_audit requires an injected client")
    if preflight_required is not None and not isinstance(preflight_required, bool):
        raise TypeError("preflight_required must be a boolean or None")
    trusted_shared_session = managed_registration is not None
    if thread_surface_runner is None:
        thread_surface_runner = audit_loaded_thread_surface
    production_pipeline = (
        trajectory_runner is run_trajectory
        and preflight_runner is audit_clean_app_server
        and thread_surface_runner is audit_loaded_thread_surface
    )
    standalone_component_identities = (
        client is None
        and runtime_factory is isolated_codex_runtime
        and client_factory is None
        and production_pipeline
    )
    formal_execution_requested = config.formal_execution_run_id is not None
    formal_runtime_path = standalone_component_identities or (
        trusted_shared_session
        and managed_registration is not None
        and managed_registration.production_components
        and production_pipeline
    )
    must_preflight = (
        client is None or trusted_shared_session
        if preflight_required is None
        else preflight_required
    )
    if client is None and not config.dry_run and not must_preflight:
        raise ValueError("production orchestration cannot disable the fail-closed preflight")
    if trusted_shared_session and not config.dry_run and not must_preflight:
        raise ValueError("a managed shared session requires a per-trial fail-closed preflight")
    if not config.dry_run and must_preflight and preflight_runner is None:
        raise ValueError("a required fail-closed preflight_runner is missing")
    _validate_config(
        config,
        require_auth=not config.dry_run and client is None,
        require_formal_pins=not config.dry_run and standalone_component_identities,
    )
    if formal_execution_requested and not formal_runtime_path:
        raise ValueError(
            "a formal execution identity requires the production controlled runtime path"
        )
    base = freeze_base(config.base_repo, config.base_commit)
    if managed_registration is not None:
        if config.oauth_profile is None:
            raise ValueError("managed shared orchestration requires its bound oauth_profile")
        # The live lease was fully validated before the pinned App Server
        # started and remains authoritative until that process is reaped.  Cell
        # binding therefore compares only the explicit canonical profile root;
        # the profile layer revalidates credential identity at lease boundaries.
        profile_root = _explicit_profile_root(config.oauth_profile)
        if profile_root != managed_registration.profile_root:
            raise OrchestrationError("managed session OAuth profile does not match the trial")
        if managed_registration.production_components:
            _require_managed_repository_root(managed_registration, base)
        elif base.common_git_dir.resolve(strict=True) not in managed_registration.read_only_paths:
            raise OrchestrationError("managed session is not bound to this repository metadata")
        if (
            config.codex != managed_registration.codex_command
            or config.expected_codex_sha256 != managed_registration.expected_codex_sha256
            or config.expected_codex_version != managed_registration.expected_codex_version
        ):
            raise OrchestrationError("managed session Codex identity does not match the trial")
    if config.dry_run:
        return _build_manifest(config, base=base, dry_run=True)

    output_root = _safe_absolute_target(config.output_dir, "output_dir")
    if output_root == base.checkout or output_root.is_relative_to(base.checkout):
        raise OrchestrationError("output_dir may not be inside the base checkout")
    if output_root.exists() and any(output_root.iterdir()):
        raise OrchestrationError("output_dir must be absent or empty")
    output_root.mkdir(parents=True, exist_ok=True)
    manifest = _build_manifest(config, base=base, dry_run=False)
    manifest_sha256 = _atomic_write_json(output_root / "manifest.json", manifest)
    artifact_identity = _artifact_identity_fields(manifest)
    protocol_attestation = manifest["protocol_attestation"]
    execution_policy = manifest["execution_policy"]
    candidate_ids = tuple(item["candidate_id"] for item in manifest["candidate_order"])
    candidates = create_detached_worktrees(base, output_root / "worktrees", candidate_ids)

    canonical_profile_root = (
        managed_registration.profile_root
        if managed_registration is not None
        else (
            _explicit_profile_root(config.oauth_profile)
            if config.oauth_profile is not None
            else None
        )
    )
    expected_system_skills_root = (
        canonical_profile_root / "skills" / ".system"
        if canonical_profile_root is not None
        else None
    )
    binding_profile_root = (
        canonical_profile_root
        if managed_registration is not None or formal_execution_requested
        else None
    )

    def verify_execution_binding() -> None:
        if managed_registration is not None:
            if (
                managed_registration.client is not client
                or not managed_registration.accepting
                or _ACTIVE_MANAGED_RUNTIME_AUDITS.get(id(managed_registration.audit))
                is not managed_registration
            ):
                raise _ExecutionBindingError("managed session lifetime changed")
            if managed_registration.production_components:
                try:
                    _require_managed_repository_root(managed_registration, base)
                except OrchestrationError as exc:
                    raise _ExecutionBindingError("managed repository identity changed") from exc
            elif (
                base.common_git_dir.resolve(strict=True) not in managed_registration.read_only_paths
            ):
                raise _ExecutionBindingError("managed repository identity changed")
        _verify_current_execution_binding(
            config,
            execution_policy=execution_policy,
            profile_root=binding_profile_root,
            managed_registration=managed_registration,
            base_env=runtime_base_env,
        )

    if client is not None:
        managed_production_components = False
        if trusted_shared_session:
            assert managed_registration is not None
            runtime_audit = dict(managed_registration.payload)
            managed_production_components = (
                managed_registration.production_components and production_pipeline
            )
            runtime_audit.update(
                {
                    "mode": (
                        "managed_shared_controlled_clean"
                        if managed_production_components
                        else "managed_shared_injected_components"
                    ),
                    "client_injected": True,
                    "client_origin": "orchestrator_managed_session",
                    "controlled_clean_guarantee": managed_production_components,
                    "formal_trial_eligible": False,
                    "production_components": managed_production_components,
                }
            )
        else:
            runtime_audit = {
                "mode": "injected_client",
                "client_injected": True,
                "client_origin": "caller",
                "controlled_clean_guarantee": False,
                "formal_trial_eligible": False,
                "caller_runtime_audit_supplied": controlled_runtime_audit is not None,
            }
            claimed = _safe_claimed_runtime_audit(controlled_runtime_audit)
            if claimed:
                runtime_audit["claimed_runtime"] = claimed
        if must_preflight:
            assert preflight_runner is not None
            try:
                runtime_audit["preflight"] = await _run_preflight(
                    config,
                    client=client,
                    candidate=candidates[0],
                    preflight_runner=preflight_runner,
                    output_root=output_root,
                    require_empty_instruction_sources=managed_production_components,
                    expected_system_skills_root=expected_system_skills_root,
                )
            except BaseException as exc:
                await _persist_preflight_abort(
                    config,
                    base=base,
                    candidates=candidates,
                    client=client,
                    managed_registration=managed_registration,
                    output_root=output_root,
                    manifest=manifest,
                    manifest_sha256=manifest_sha256,
                    runtime_audit=runtime_audit,
                    transport_proxy_tokens=transport_proxy_tokens,
                    error_code=_preflight_failure_code(exc),
                )
        else:
            runtime_audit["preflight"] = {"required": False, "performed": False}
        batch_result = await _run_candidates(
            config,
            base=base,
            candidates=candidates,
            client=client,
            trajectory_runner=trajectory_runner,
            output_root=output_root,
            transport_proxy_tokens=transport_proxy_tokens,
            require_empty_instruction_sources=managed_production_components,
            require_thread_surface_audit=managed_production_components,
            thread_surface_runner=thread_surface_runner,
            expected_system_skills_root=expected_system_skills_root,
            protocol_attestation=protocol_attestation,
            artifact_identity=artifact_identity,
            pre_persistence_verifier=verify_execution_binding,
            project_trust_controller=(
                managed_registration.project_trust_controller
                if managed_production_components and managed_registration is not None
                else None
            ),
            managed_registration=managed_registration,
        )
    else:
        assert config.oauth_profile is not None
        production_component_identities = standalone_component_identities
        with runtime_factory(
            oauth_profile=config.oauth_profile,
            codex=config.codex,
            read_only_paths=(base.common_git_dir,),
            expected_codex_sha256=config.expected_codex_sha256,
            expected_codex_version=config.expected_codex_version,
            base_env=runtime_base_env,
            project_trust_target=base.checkout,
        ) as runtime:
            runtime_audit = _safe_runtime_audit(runtime)
            runtime_trust_controller = getattr(runtime, "managed_project_trust_controller", None)
            runtime_deny_tokens = tuple(
                dict.fromkeys((*transport_proxy_tokens, *_runtime_private_tokens(runtime)))
            )
            production_components = production_component_identities and _runtime_has_formal_pins(
                runtime_audit,
                expected_sha256=config.expected_codex_sha256,
                expected_version=config.expected_codex_version,
            )
            production_components = (
                production_components
                and type(runtime_trust_controller) is ManagedProjectTrustController
                and runtime_trust_controller.target == base.checkout.resolve(strict=True)
            )
            runtime_audit.update(
                {
                    "mode": (
                        "controlled_clean"
                        if production_components
                        else "trial_owned_injected_components"
                    ),
                    "client_injected": False,
                    "client_origin": "trial_owned",
                    "controlled_clean_guarantee": production_components,
                    "formal_trial_eligible": False,
                    "production_components": production_components,
                }
            )
            runtime_serialization_scope = _SERIALIZATION_DENY_TOKENS.set(runtime_deny_tokens)
            try:
                async with _client_context(runtime, client_factory) as active_client:
                    assert preflight_runner is not None
                    try:
                        runtime_audit["preflight"] = await _run_preflight(
                            config,
                            client=active_client,
                            candidate=candidates[0],
                            preflight_runner=preflight_runner,
                            output_root=output_root,
                            require_empty_instruction_sources=production_components,
                            expected_system_skills_root=expected_system_skills_root,
                        )
                    except BaseException as exc:
                        await _persist_preflight_abort(
                            config,
                            base=base,
                            candidates=candidates,
                            client=active_client,
                            managed_registration=None,
                            output_root=output_root,
                            manifest=manifest,
                            manifest_sha256=manifest_sha256,
                            runtime_audit=runtime_audit,
                            transport_proxy_tokens=runtime_deny_tokens,
                            error_code=_preflight_failure_code(exc),
                        )
                    batch_result = await _run_candidates(
                        config,
                        base=base,
                        candidates=candidates,
                        client=active_client,
                        trajectory_runner=trajectory_runner,
                        output_root=output_root,
                        transport_proxy_tokens=runtime_deny_tokens,
                        require_empty_instruction_sources=production_components,
                        require_thread_surface_audit=production_components,
                        thread_surface_runner=thread_surface_runner,
                        expected_system_skills_root=expected_system_skills_root,
                        protocol_attestation=protocol_attestation,
                        artifact_identity=artifact_identity,
                        pre_persistence_verifier=verify_execution_binding,
                        project_trust_controller=(
                            runtime_trust_controller if production_components else None
                        ),
                        managed_registration=None,
                    )
            finally:
                _SERIALIZATION_DENY_TOKENS.reset(runtime_serialization_scope)

    records = list(batch_result.records)
    instruction_sources_verified = batch_result.instruction_sources_verified
    thread_surface_verified = batch_result.thread_surface_verified

    if batch_result.aborted:
        runtime_audit.pop("formal_trial_eligible", None)
        runtime_audit["candidate_batch"] = {
            "status": "aborted",
            "reason": "shared_app_server_poisoned",
            "app_server_poisoned": True,
            "app_server_closed": batch_result.app_server_closed,
            "reusable": False,
            "patch_export_performed": batch_result.patch_export_performed,
        }
        records_by_id = {record["candidate_id"]: record for record in records}
        ordered_records = [records_by_id[candidate_id] for candidate_id in candidate_ids]
        checkpoint_path = output_root / "candidate-checkpoints.jsonl"
        checkpoint_sha256 = _sha256_bytes(checkpoint_path.read_bytes())
        all_patches_durable = all(
            isinstance(record.get("artifact"), Mapping) and record["artifact"].get("ok") is True
            for record in ordered_records
        )
        if batch_result.origin_position is None:
            raise OrchestrationError("aborted candidate batch was missing its origin")
        origin_record = ordered_records[batch_result.origin_position]
        origin_trajectory = origin_record.get("trajectory")
        origin_error = (
            origin_trajectory.get("error")
            if isinstance(origin_trajectory, Mapping)
            and isinstance(origin_trajectory.get("error"), Mapping)
            else {"code": "candidate_failed", "stage": "trajectory"}
        )
        role_counts = Counter(
            record["abort"]["role"]
            for record in ordered_records
            if isinstance(record.get("abort"), Mapping)
        )
        trial = {
            "schema_version": _SCHEMA_VERSION,
            "trial_id": manifest["trial_id"],
            "status": "aborted",
            "manifest": {"file": "manifest.json", "sha256": manifest_sha256},
            "checkpoint": {
                "file": "candidate-checkpoints.jsonl",
                "sha256": checkpoint_sha256,
                "record_count": len(ordered_records),
                "append_only": True,
            },
            "abort": {
                "reason": "shared_app_server_poisoned",
                "origin": {
                    "candidate_id": origin_record["candidate_id"],
                    "candidate_position": batch_result.origin_position,
                    "error": origin_error,
                },
                "selection_performed": False,
                "app_server_closed_before_patch_export": batch_result.app_server_closed,
                "patch_export_performed": batch_result.patch_export_performed,
                "all_patches_durable": all_patches_durable,
                "unverified_patch_candidate_ids": (
                    [] if batch_result.patch_export_performed else list(candidate_ids)
                ),
                "role_counts": {
                    role: role_counts.get(role, 0)
                    for role in manifest["terminal_outcomes"]["abort_roles"]
                },
            },
            "candidate_order": list(candidate_ids),
            "candidates": ordered_records,
            "candidate_counts": {
                "requested": len(candidate_ids),
                "complete": 0,
                "failed": len(candidate_ids),
                "aborted": len(candidate_ids),
            },
            "token_usage": _aggregate_usage(ordered_records),
            "runtime": runtime_audit,
            **artifact_identity,
        }
        _atomic_write_json(output_root / "trial.json", trial)
        if batch_result.deferred_cancellation is not None:
            raise batch_result.deferred_cancellation
        raise OrchestrationError(
            "trial aborted because the shared App Server is not reusable; "
            "durable audit: trial.json",
            artifact="trial.json",
        )

    if runtime_audit.get("production_components") is True:
        if not instruction_sources_verified:
            raise OrchestrationError(
                "formal controlled trials require every trajectory to verify zero "
                "instruction sources"
            )
        if not thread_surface_verified:
            raise OrchestrationError(
                "formal controlled trials require every trajectory to verify the loaded "
                "thread extension surface"
            )
        if managed_registration is not None and (
            not managed_registration.accepting
            or _ACTIVE_MANAGED_RUNTIME_AUDITS.get(id(managed_registration.audit))
            is not managed_registration
        ):
            raise OrchestrationError("managed session became inactive before formal persistence")
        if managed_registration is not None:
            _require_managed_repository_root(managed_registration, base)
        if formal_execution_requested:
            runtime_audit["formal_trial_eligible"] = True

    records_by_id = {record["candidate_id"]: record for record in records}
    ordered_records = [records_by_id[candidate_id] for candidate_id in candidate_ids]
    selection, protected = _build_selection(
        config,
        trial_id=manifest["trial_id"],
        candidate_ids=candidate_ids,
        records=ordered_records,
    )
    selection_sha256 = _atomic_write_json(output_root / "selection.json", selection)

    # This is intentionally after durable selection persistence.  No code path
    # removes a worktree without the explicit flag, and every selector winner is
    # protected across all nested prefixes and both selectors.
    retention = _retention_records(
        config,
        base=base,
        candidates=candidates,
        protected=protected,
    )
    checkpoint_path = output_root / "candidate-checkpoints.jsonl"
    checkpoint_sha256 = _sha256_bytes(checkpoint_path.read_bytes())
    trial = {
        "schema_version": _SCHEMA_VERSION,
        "trial_id": manifest["trial_id"],
        "status": "completed",
        "manifest": {"file": "manifest.json", "sha256": manifest_sha256},
        "checkpoint": {
            "file": "candidate-checkpoints.jsonl",
            "sha256": checkpoint_sha256,
            "record_count": len(ordered_records),
            "append_only": True,
        },
        "selection_artifact": {
            "file": "selection.json",
            "sha256": selection_sha256,
            "applicable": selection["selection_applicable"],
            "protected_candidate_ids": selection["protected_candidate_ids"],
        },
        "selection": selection,
        "candidate_order": list(candidate_ids),
        "candidates": ordered_records,
        "candidate_counts": {
            "requested": len(candidate_ids),
            "complete": sum(record["ok"] is True for record in ordered_records),
            "failed": sum(record["ok"] is not True for record in ordered_records),
        },
        "token_usage": _aggregate_usage(ordered_records),
        "runtime": runtime_audit,
        "worktree_retention_phase": "orchestrator_completion_before_external_grading",
        "worktree_retention": retention,
        **artifact_identity,
    }
    _atomic_write_json(output_root / "trial.json", trial)
    return trial


async def orchestrate(
    config: OrchestratorConfig,
    *,
    client: Any | None = None,
    controlled_runtime_audit: object | None = None,
    preflight_required: bool | None = None,
    client_factory: Callable[[Any], object] | None = None,
    trajectory_runner: Callable[..., object] = run_trajectory,
    runtime_factory: Callable[..., Any] = isolated_codex_runtime,
    preflight_runner: Callable[..., object] | None = audit_clean_app_server,
    thread_surface_runner: Callable[..., object] | None = None,
) -> dict[str, Any]:
    """Execute one trial while holding a shared-session provenance borrow."""

    registration: _ManagedAuditRegistration | None = None
    if isinstance(controlled_runtime_audit, _ManagedRuntimeAudit):
        candidate = _ACTIVE_MANAGED_RUNTIME_AUDITS.get(id(controlled_runtime_audit))
        if (
            candidate is None
            or candidate.audit is not controlled_runtime_audit
            or candidate.client is not client
            or not candidate.accepting
        ):
            raise ValueError("managed runtime audit is stale or does not match the injected client")
        registration = candidate
        if registration.borrowers == 0:
            registration.zero_borrowers.clear()
        registration.borrowers += 1
    if registration is not None:
        transport_proxy_tokens = registration.transport_proxy_tokens
        runtime_base_env: Mapping[str, str] | None = None
    elif client is None and not config.dry_run:
        # Freeze the exact environment used to launch the App Server.  The
        # matching private values become deny tokens for every persistence
        # boundary in this orchestration context.
        runtime_base_env = dict(os.environ)
        transport_proxy_tokens = _require_transport_proxy_env(runtime_base_env)
    else:
        runtime_base_env = None
        transport_proxy_tokens = _ambient_transport_proxy_deny_tokens(os.environ)
    serialization_scope = _SERIALIZATION_DENY_TOKENS.set(transport_proxy_tokens)
    try:
        if registration is None:
            return await _orchestrate_impl(
                config,
                client=client,
                controlled_runtime_audit=controlled_runtime_audit,
                preflight_required=preflight_required,
                client_factory=client_factory,
                trajectory_runner=trajectory_runner,
                runtime_factory=runtime_factory,
                preflight_runner=preflight_runner,
                thread_surface_runner=thread_surface_runner,
                managed_registration=None,
                transport_proxy_tokens=transport_proxy_tokens,
                runtime_base_env=runtime_base_env,
            )
        async with registration.cell_lock:
            if (
                not registration.accepting
                or _ACTIVE_MANAGED_RUNTIME_AUDITS.get(id(registration.audit)) is not registration
            ):
                raise ValueError("managed runtime audit is stale or App Server is poisoned")
            return await _orchestrate_impl(
                config,
                client=client,
                controlled_runtime_audit=controlled_runtime_audit,
                preflight_required=preflight_required,
                client_factory=client_factory,
                trajectory_runner=trajectory_runner,
                runtime_factory=runtime_factory,
                preflight_runner=preflight_runner,
                thread_surface_runner=thread_surface_runner,
                managed_registration=registration,
                transport_proxy_tokens=transport_proxy_tokens,
                runtime_base_env=runtime_base_env,
            )
    finally:
        _SERIALIZATION_DENY_TOKENS.reset(serialization_scope)
        if registration is not None:
            registration.borrowers -= 1
            if registration.borrowers == 0:
                registration.zero_borrowers.set()


def run_orchestration(
    config: OrchestratorConfig,
    **kwargs: Any,
) -> dict[str, Any]:
    """Synchronous wrapper used by the command-line entry point."""

    return asyncio.run(orchestrate(config, **kwargs))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run one frozen KeynesPatch v3 worktree candidate pool."
    )
    parser.add_argument("--base-repo", type=Path, required=True)
    parser.add_argument("--base-commit", default="HEAD")
    parser.add_argument("--task-id", required=True)
    task = parser.add_mutually_exclusive_group(required=True)
    task.add_argument("--task-prompt")
    task.add_argument("--task-prompt-file", type=Path)
    parser.add_argument("--protocol", choices=TRAJECTORY_PROTOCOLS, required=True)
    parser.add_argument("--maximum", "--m", "--M", type=int, choices=SUPPORTED_MAXIMA, default=1000)
    parser.add_argument("--pool-size", type=int, choices=PREFIX_SIZES, default=4)
    parser.add_argument("--physical-concurrency", type=int, default=1)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--oauth-profile",
        type=Path,
        help=(
            "dedicated Codex OAuth profile directory; required for a real run and "
            "must not be the interactive ~/.codex profile"
        ),
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--model", default="gpt-5.6-luna")
    parser.add_argument("--effort", default="max")
    parser.add_argument("--codex", default="codex")
    parser.add_argument("--timeout", type=float, default=1800.0)
    parser.add_argument("--usage-timeout", type=float, default=30.0)
    parser.add_argument("--expected-codex-sha256")
    parser.add_argument("--expected-codex-version")
    parser.add_argument("--cleanup-losers", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.task_prompt_file is not None:
        task_prompt = args.task_prompt_file.read_text(encoding="utf-8")
    else:
        task_prompt = args.task_prompt
    config = OrchestratorConfig(
        base_repo=args.base_repo,
        base_commit=args.base_commit,
        task_id=args.task_id,
        task_prompt=task_prompt,
        protocol=args.protocol,
        maximum=args.maximum,
        pool_size=args.pool_size,
        physical_concurrency=args.physical_concurrency,
        seed=args.seed,
        oauth_profile=args.oauth_profile,
        output_dir=args.output_dir,
        model=args.model,
        effort=args.effort,
        codex=args.codex,
        timeout=args.timeout,
        usage_timeout=args.usage_timeout,
        cleanup_losers=args.cleanup_losers,
        dry_run=args.dry_run,
        expected_codex_sha256=args.expected_codex_sha256,
        expected_codex_version=args.expected_codex_version,
    )
    result = run_orchestration(config)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised through the CLI.
    raise SystemExit(main())
