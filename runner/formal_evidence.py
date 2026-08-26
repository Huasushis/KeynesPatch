"""Fail-closed verification for sanitized formal-run evidence.

The app-server audits intentionally persist only counts, fixed booleans, and
set hashes.  This module verifies that lossy public projection without ever
requiring paths, account details, configuration values, or instruction text.
It is shared by the pilot and the offline consolidator so a formally eligible
run cannot be accepted under two different interpretations of the evidence.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_SYSTEM_SKILLS_SHA256,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
    names_sha256,
)
from runner.codex_preflight import SCHEMA_VERSION as CODEX_PREFLIGHT_SCHEMA_VERSION

FORMAL_EVIDENCE_SCHEMA_VERSION = CODEX_PREFLIGHT_SCHEMA_VERSION

_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_EMPTY_NAME_SHA256 = names_sha256(())
_CONFIG_LAYER_SCOPES = frozenset(
    {
        "enterpriseManaged",
        "legacyManagedConfigTomlFromFile",
        "legacyManagedConfigTomlFromMdm",
        "mdm",
        "packagedDefaults",
        "project",
        "sessionFlags",
        "system",
        "user",
    }
)
_CONFIG_ORIGIN_SCOPES = frozenset({"packagedDefaults", "sessionFlags"})
_LOADED_CONFIG_ORIGIN_SCOPES = _CONFIG_ORIGIN_SCOPES | {"user"}

_PREFLIGHT_KEYS = frozenset(
    {
        "schema_version",
        "ok",
        "config",
        "skills",
        "hooks",
        "apps",
        "plugins",
        "mcp_servers",
        "account",
        "models",
        "instruction_sources",
    }
)
_THREAD_SURFACE_KEYS = frozenset(
    {
        "schema_version",
        "thread_scoped",
        "workspace_rechecked",
        "config",
        "skills",
        "hooks",
        "apps",
        "plugins",
        "mcp_servers",
    }
)
_CONFIG_KEYS = frozenset(
    {
        "allowlist_sha256",
        "layer_count",
        "layer_scope_counts",
        "origin_count",
        "origin_scope_counts",
    }
)
_LOADED_CONFIG_KEYS = _CONFIG_KEYS | {
    "managed_project_paths_recorded",
    "managed_project_trust_count",
    "managed_project_trust_policy_sha256",
    "managed_project_trust_verified",
}
_NAMED_COUNT_KEYS = frozenset({"count", "scope_counts", "name_sha256"})
_APPS_KEYS = frozenset({"count", "enabled_count", "callable_count", "scope_counts", "name_sha256"})
_ACCOUNT_KEYS = frozenset(
    {
        "available",
        "count",
        "type_verified",
        "account_type",
        "refresh_requested",
        "refresh_verified",
    }
)
_MODELS_AVAILABLE_KEYS = frozenset(
    {
        "available",
        "count",
        "scope_counts",
        "name_sha256",
        "target_model_verified",
        "target_effort_verified",
    }
)
_MODELS_UNAVAILABLE_KEYS = frozenset(
    {
        "available",
        "count",
        "name_sha256",
        "target_model_verified",
        "target_effort_verified",
    }
)
_INSTRUCTION_KEYS = frozenset({"count", "scope_counts", "name_sha256", "files"})


class FormalEvidenceError(RuntimeError):
    """A fixed, content-free reason that formal evidence was rejected."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"formal evidence rejected ({code})")


def _reject(code: str) -> None:
    raise FormalEvidenceError(code)


def _mapping(value: object, code: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        _reject(code)
    return value


def _exact_keys(value: Mapping[str, object], expected: frozenset[str], code: str) -> None:
    if set(value) != expected:
        _reject(code)


def _count(value: object, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _reject(code)
    return value


def _digest(value: object, code: str) -> str:
    if not isinstance(value, str) or _HEX_64.fullmatch(value) is None:
        _reject(code)
    return value


def _scope_counts(
    value: object,
    *,
    allowed: frozenset[str],
    code: str,
) -> dict[str, int]:
    counts = _mapping(value, code)
    if any(not isinstance(scope, str) or scope not in allowed for scope in counts):
        _reject(code)
    return {scope: _count(count, code) for scope, count in counts.items()}


def _verify_config(value: object, *, managed_project_trust: bool) -> None:
    section = _mapping(value, "config_shape")
    _exact_keys(
        section,
        _LOADED_CONFIG_KEYS if managed_project_trust else _CONFIG_KEYS,
        "config_shape",
    )
    if section.get("allowlist_sha256") != CONFIG_ALLOWLIST_SHA256:
        _reject("config_policy")

    layer_count = _count(section.get("layer_count"), "config_count")
    layer_scopes = _scope_counts(
        section.get("layer_scope_counts"),
        allowed=_CONFIG_LAYER_SCOPES,
        code="config_scope",
    )
    origin_count = _count(section.get("origin_count"), "config_count")
    origin_scopes = _scope_counts(
        section.get("origin_scope_counts"),
        allowed=(_LOADED_CONFIG_ORIGIN_SCOPES if managed_project_trust else _CONFIG_ORIGIN_SCOPES),
        code="config_scope",
    )
    if (
        sum(layer_scopes.values()) != layer_count
        or layer_scopes.get("sessionFlags") != 1
        or sum(origin_scopes.values()) != origin_count
        or origin_scopes.get("sessionFlags", 0) < 1
    ):
        _reject("config_policy")
    if managed_project_trust:
        if (
            layer_scopes.get("user") != 1
            or origin_scopes.get("user") != 1
            or section.get("managed_project_paths_recorded") is not False
            or _count(section.get("managed_project_trust_count"), "config_count") != 1
            or section.get("managed_project_trust_policy_sha256")
            != MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256
            or section.get("managed_project_trust_verified") is not True
        ):
            _reject("config_policy")


def _verify_skills(value: object) -> None:
    section = _mapping(value, "skills_shape")
    _exact_keys(section, _NAMED_COUNT_KEYS, "skills_shape")
    expected_count = len(CODEX_0_149_SYSTEM_SKILLS)
    scope_counts = _scope_counts(
        section.get("scope_counts"),
        allowed=frozenset({"system"}),
        code="skills_count",
    )
    if (
        _count(section.get("count"), "skills_count") != expected_count
        or scope_counts != {"system": expected_count}
        or section.get("name_sha256") != CODEX_0_149_SYSTEM_SKILLS_SHA256
    ):
        _reject("skills_policy")


def _verify_empty_named_section(value: object, *, code: str) -> None:
    section = _mapping(value, f"{code}_shape")
    _exact_keys(section, _NAMED_COUNT_KEYS, f"{code}_shape")
    if (
        _count(section.get("count"), f"{code}_count") != 0
        or section.get("scope_counts") != {}
        or section.get("name_sha256") != _EMPTY_NAME_SHA256
    ):
        _reject(f"{code}_policy")


def _verify_apps(value: object, *, scope: str) -> None:
    section = _mapping(value, "apps_shape")
    _exact_keys(section, _APPS_KEYS, "apps_shape")
    count = _count(section.get("count"), "apps_count")
    scope_counts = _scope_counts(
        section.get("scope_counts"),
        allowed=frozenset({scope}),
        code="apps_count",
    )
    if (
        _count(section.get("enabled_count"), "apps_count") != 0
        or _count(section.get("callable_count"), "apps_count") != 0
        or scope_counts != {scope: count}
    ):
        _reject("apps_policy")
    name_sha256 = _digest(section.get("name_sha256"), "apps_hash")
    if count == 0 and name_sha256 != _EMPTY_NAME_SHA256:
        _reject("apps_policy")


def _verify_account(value: object) -> None:
    section = _mapping(value, "account_shape")
    _exact_keys(section, _ACCOUNT_KEYS, "account_shape")
    if (
        section.get("available") is not True
        or _count(section.get("count"), "account_count") != 1
        or section.get("type_verified") is not True
        or section.get("account_type") != "chatgpt"
        or section.get("refresh_requested") is not True
        or section.get("refresh_verified") is not True
    ):
        _reject("account_policy")


def _verify_models(value: object) -> None:
    section = _mapping(value, "models_shape")
    available = section.get("available")
    if not isinstance(available, bool):
        _reject("models_shape")
    expected_keys = _MODELS_AVAILABLE_KEYS if available else _MODELS_UNAVAILABLE_KEYS
    _exact_keys(section, expected_keys, "models_shape")
    count = _count(section.get("count"), "models_count")
    name_sha256 = _digest(section.get("name_sha256"), "models_hash")
    if (
        section.get("target_model_verified") is not True
        or section.get("target_effort_verified") is not True
    ):
        _reject("models_policy")
    if available:
        scope_counts = _scope_counts(
            section.get("scope_counts"),
            allowed=frozenset({"catalog"}),
            code="models_count",
        )
        if scope_counts != {"catalog": count}:
            _reject("models_policy")
    elif count != 0:
        _reject("models_policy")
    if count == 0 and name_sha256 != _EMPTY_NAME_SHA256:
        _reject("models_policy")


def _verify_instruction_sources(value: object) -> None:
    section = _mapping(value, "instruction_sources_shape")
    _exact_keys(section, _INSTRUCTION_KEYS, "instruction_sources_shape")
    scope_counts = _scope_counts(
        section.get("scope_counts"),
        allowed=frozenset({"workspace"}),
        code="instruction_sources_count",
    )
    if (
        _count(section.get("count"), "instruction_sources_count") != 0
        or scope_counts != {"workspace": 0}
        or section.get("name_sha256") != _EMPTY_NAME_SHA256
        or section.get("files") != []
    ):
        _reject("instruction_sources_policy")


def verify_sanitized_formal_preflight(value: object) -> None:
    """Verify one complete sanitized ``preflight.json`` document.

    The schema is intentionally exact.  A Codex or sanitizer upgrade must be
    reviewed before a differently shaped record can regain formal status.
    """

    document = _mapping(value, "preflight_shape")
    _exact_keys(document, _PREFLIGHT_KEYS, "preflight_shape")
    schema_version = document.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or schema_version != FORMAL_EVIDENCE_SCHEMA_VERSION
        or document.get("ok") is not True
    ):
        _reject("preflight_header")

    _verify_config(document.get("config"), managed_project_trust=False)
    _verify_skills(document.get("skills"))
    _verify_empty_named_section(document.get("hooks"), code="hooks")
    _verify_apps(document.get("apps"), scope="global")
    _verify_empty_named_section(document.get("plugins"), code="plugins")
    _verify_empty_named_section(document.get("mcp_servers"), code="mcp_servers")
    _verify_account(document.get("account"))
    _verify_models(document.get("models"))
    _verify_instruction_sources(document.get("instruction_sources"))


def verify_sanitized_loaded_thread_trajectory(value: object) -> None:
    """Verify one candidate's sanitized post-thread, pre-turn evidence.

    Candidate success is deliberately not part of this predicate.  Both
    successful and failed turns must prove that they ran on the same clean
    loaded-thread surface.
    """

    trajectory = _mapping(value, "candidate_trajectory_shape")
    if trajectory.get("collaboration_mode") != "default":
        _reject("candidate_collaboration_mode")
    if trajectory.get("instruction_sources") != []:
        _reject("candidate_instruction_sources")
    if trajectory.get("thread_surface_verified") is not True:
        _reject("candidate_thread_surface_flag")
    if trajectory.get("thread_surface_policy_sha256") != LOADED_THREAD_SURFACE_POLICY_SHA256:
        _reject("candidate_thread_surface_policy")

    surface = _mapping(trajectory.get("thread_surface"), "thread_surface_shape")
    _exact_keys(surface, _THREAD_SURFACE_KEYS, "thread_surface_shape")
    schema_version = surface.get("schema_version")
    if (
        isinstance(schema_version, bool)
        or schema_version != FORMAL_EVIDENCE_SCHEMA_VERSION
        or surface.get("thread_scoped") is not True
        or surface.get("workspace_rechecked") is not True
    ):
        _reject("thread_surface_header")

    _verify_config(surface.get("config"), managed_project_trust=True)
    _verify_skills(surface.get("skills"))
    _verify_empty_named_section(surface.get("hooks"), code="hooks")
    _verify_apps(surface.get("apps"), scope="thread")
    _verify_empty_named_section(surface.get("plugins"), code="plugins")
    _verify_empty_named_section(surface.get("mcp_servers"), code="mcp_servers")


def verify_candidate_evidence_coverage(
    candidates: object,
    *,
    expected_candidate_order: Sequence[str],
) -> None:
    """Verify loaded-thread evidence for every candidate in exact trial order."""

    if isinstance(expected_candidate_order, (str, bytes)):
        _reject("candidate_order_shape")
    order = list(expected_candidate_order)
    if any(not isinstance(candidate_id, str) or not candidate_id for candidate_id in order) or len(
        set(order)
    ) != len(order):
        _reject("candidate_order_shape")
    if not isinstance(candidates, list) or len(candidates) != len(order):
        _reject("candidate_coverage")

    for expected_id, raw_candidate in zip(order, candidates, strict=True):
        candidate = _mapping(raw_candidate, "candidate_shape")
        if candidate.get("candidate_id") != expected_id:
            _reject("candidate_order")
        if not isinstance(candidate.get("ok"), bool):
            _reject("candidate_shape")
        verify_sanitized_loaded_thread_trajectory(candidate.get("trajectory"))
