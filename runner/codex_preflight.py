"""Fail-closed audit of the Codex app-server surface used by experiments.

The returned record is deliberately lossy.  It contains counts, scopes, name
set hashes, a policy hash, and workspace-relative instruction file hashes.  It
never copies config values, skill descriptions or paths, hook commands, app or
plugin metadata, MCP schemas, account details, model descriptions, or OAuth
material into experiment artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from runner.codex_isolation import (
    MANAGED_PROJECT_TRUST_POLICY_SHA256,
    ManagedProjectTrust,
)
from runner.codex_system_skills import CODEX_0_149_SYSTEM_SKILLS
from runner.codex_system_skills import (
    CODEX_0_149_SYSTEM_SKILLS_SHA256 as CODEX_0_149_SYSTEM_SKILLS_SHA256,
)

SCHEMA_VERSION = 2
_PAGE_LIMIT = 100
_MAX_PAGES = 100

# Only app-server overrides installed by ``runner.codex_isolation`` belong in a
# clean session layer.  Values are checked below where a closed predicate is
# possible.  Permissions and shell environment values are not retained; their
# exact launch policy is independently pinned by the isolation manifest.
_SESSION_CONFIG_ROOTS = frozenset(
    {
        "agents",
        "allow_login_shell",
        "analytics",
        "apps",
        "check_for_update_on_startup",
        "cli_auth_credentials_store",
        "default_permissions",
        "features",
        "feedback",
        "forced_login_method",
        "mcp_servers",
        "permissions",
        "shell_environment_policy",
        "skills",
        "tools",
        "web_search",
    }
)
_FALSE_TREE_ROOTS = frozenset({"agents", "analytics", "apps", "feedback", "tools"})
_EMPTY_TREE_ROOTS = frozenset({"mcp_servers", "skills"})
_REQUIRED_EXACT_SESSION_VALUES = {
    "cli_auth_credentials_store": "file",
    "forced_login_method": "chatgpt",
}
_CLEAN_ACTIVE_CONFIG_SCOPES = frozenset({"packagedDefaults", "sessionFlags"})
_KNOWN_CONFIG_SCOPES = frozenset(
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
_FORBIDDEN_EMPTY_ONLY_KEYS = frozenset(
    {
        "baseinstructions",
        "developerinstructions",
        "instructions",
        "mcpservers",
        "modelproviders",
        "personality",
    }
)
_SHELL_POLICY_KEYS = frozenset(
    {
        "exclude",
        "experimental_use_profile",
        "ignore_default_excludes",
        "include_only",
        "inherit",
        "set",
    }
)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_SENSITIVE_ENV_EXACT = frozenset(
    {
        "ALL_PROXY",
        "CHATGPT_BASE_URL",
        "CODEX_HOME",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ORG_ID",
        "OPENAI_PROJECT_ID",
        "SSH_AUTH_SOCK",
    }
)
_SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "AZURE_",
    "CHATGPT_",
    "CODEX_",
    "GIT_CONFIG",
    "OPENAI_",
)
_SENSITIVE_ENV_SUFFIXES = (
    "_API_KEY",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PASSWORD",
    "_PROXY",
    "_SECRET",
    "_TOKEN",
)
_SENSITIVE_VALUE_MARKERS = (
    "api_key",
    "apikey",
    "credential",
    "oauth",
    "password",
    "private-http-proxy",
    "private-https-proxy",
    "secret",
    "token",
)


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode()).hexdigest()


CONFIG_ALLOWLIST_SHA256 = _sha256_json(
    {
        "active_config_scopes": sorted(_CLEAN_ACTIVE_CONFIG_SCOPES),
        "empty_inactive_layers_allowed": sorted(_KNOWN_CONFIG_SCOPES),
        "empty_only_keys": sorted(_FORBIDDEN_EMPTY_ONLY_KEYS),
        "empty_tree_roots": sorted(_EMPTY_TREE_ROOTS),
        "false_tree_roots": sorted(_FALSE_TREE_ROOTS),
        "model_provider": [None, "", "openai"],
        "required_session_flag_layers": 1,
        "required_exact_session_values": _REQUIRED_EXACT_SESSION_VALUES,
        "session_config_roots": sorted(_SESSION_CONFIG_ROOTS),
        "shell_environment_policy": {
            "allowed_keys": sorted(_SHELL_POLICY_KEYS),
            "experimental_use_profile": False,
            "ignore_default_excludes": False,
            "inherit": "none",
            "sensitive_values_rejected": True,
        },
    }
)

MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256 = _sha256_json(
    {
        "base_config_allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
        "entry_count": 1,
        "layer": "exact-user-trust-only",
        "merged_projects": "exact-bound-main-repository-root",
        "origin": "exact-dedicated-profile-config-toml",
        "paths_recorded": False,
        "runtime_lifecycle_policy_sha256": MANAGED_PROJECT_TRUST_POLICY_SHA256,
    }
)

LOADED_THREAD_SURFACE_POLICY_SHA256 = _sha256_json(
    {
        "apps": {
            "callable_count": 0,
            "enabled_count": 0,
            "force_refresh": True,
            "scope": "thread",
        },
        "mcp_servers": {
            "count": 0,
            "detail": "toolsAndAuthOnly",
            "max_pages": _MAX_PAGES,
            "page_limit": _PAGE_LIMIT,
            "scope": "thread",
        },
        "managed_project_trust": {
            "entry_count": 1,
            "paths_recorded": False,
            "policy_sha256": MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
            "scope": "loaded-thread-config-only",
        },
        "rechecked_surfaces": ["config", "hooks", "plugins", "skills"],
        "system_skill_paths": {
            "binding": "<private-absolute-root>/<name>/SKILL.md",
            "canonical_resolution": "strict-no-symlink-alias",
            "retained": False,
        },
    }
)


class _Requester(Protocol):
    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]: ...


class CodexPreflightError(RuntimeError):
    """A credential- and path-safe reason that the clean audit was rejected."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"Codex clean preflight rejected ({code})")


def names_sha256(names: Sequence[str]) -> str:
    """Hash a set of names in stable order without publishing the names."""
    if any(not isinstance(name, str) or not name for name in names):
        raise ValueError("names must be non-empty strings")
    if len(names) != len(set(names)):
        raise ValueError("names must be unique")
    return _sha256_json(sorted(names))


def _fail(code: str) -> None:
    raise CodexPreflightError(code)


def _mapping(value: object, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        _fail(code)
    return value


def _list(value: object, code: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(code)
    return value


def _normalise_key(key: str) -> str:
    return "".join(character for character in key.lower() if character.isalnum())


def _is_empty(value: object) -> bool:
    return value is None or value == "" or value == {} or value == []


def _all_false(value: object) -> bool:
    if isinstance(value, Mapping):
        return bool(value) and all(
            isinstance(key, str) and _all_false(item) for key, item in value.items()
        )
    if isinstance(value, list):
        return bool(value) and all(_all_false(item) for item in value)
    return value is False


def _reject_prompt_or_provider_config(value: object) -> None:
    if isinstance(value, Mapping):
        for raw_key, item in value.items():
            if not isinstance(raw_key, str):
                _fail("config_malformed")
            key = _normalise_key(raw_key)
            if key in _FORBIDDEN_EMPTY_ONLY_KEYS and not _is_empty(item):
                _fail("config_injection")
            if key == "modelprovider" and item not in (None, "", "openai"):
                _fail("custom_model_provider")
            _reject_prompt_or_provider_config(item)
    elif isinstance(value, list):
        for item in value:
            _reject_prompt_or_provider_config(item)


def _session_root(raw_key: str) -> str:
    return raw_key.split(".", 1)[0]


def _sensitive_env_name(name: str) -> bool:
    upper = name.upper()
    return (
        upper in _SENSITIVE_ENV_EXACT
        or upper.startswith(_SENSITIVE_ENV_PREFIXES)
        or upper.endswith(_SENSITIVE_ENV_SUFFIXES)
        or "PROXY" in upper
        or "CREDENTIAL" in upper
    )


def _sensitive_shell_value(value: str) -> bool:
    normalized = value.casefold()
    return "://" in normalized or any(marker in normalized for marker in _SENSITIVE_VALUE_MARKERS)


def _validate_shell_environment_policy(value: object) -> None:
    policy = _mapping(value, "session_config_not_allowlisted")
    if not set(policy).issubset(_SHELL_POLICY_KEYS):
        _fail("session_config_not_allowlisted")
    if (
        policy.get("inherit") != "none"
        or policy.get("ignore_default_excludes") is not False
        or policy.get("experimental_use_profile") is not False
    ):
        _fail("session_config_not_allowlisted")

    raw_set = _mapping(policy.get("set"), "session_config_not_allowlisted")
    for name, raw_value in raw_set.items():
        if (
            not _ENV_NAME.fullmatch(name)
            or _sensitive_env_name(name)
            or not isinstance(raw_value, str)
            or _sensitive_shell_value(raw_value)
        ):
            _fail("session_config_not_allowlisted")

    # With inherit=none, filter lists are unnecessary. Accepting a non-empty
    # regex list would silently create a second, unpinned shell policy.
    for key in ("exclude", "include_only"):
        filters = policy.get(key, [])
        if not isinstance(filters, list) or filters:
            _fail("session_config_not_allowlisted")


def _validate_session_config(config: Mapping[str, Any]) -> None:
    code_mode_seen = False
    for raw_key, value in config.items():
        root = _session_root(raw_key)
        if root not in _SESSION_CONFIG_ROOTS:
            _fail("session_config_not_allowlisted")
        if root == "shell_environment_policy":
            if raw_key != root:
                _fail("session_config_not_allowlisted")
            _validate_shell_environment_policy(value)
            continue
        if root in _REQUIRED_EXACT_SESSION_VALUES and (
            raw_key != root or value != _REQUIRED_EXACT_SESSION_VALUES[root]
        ):
            _fail("session_config_not_allowlisted")
        if root == "features":
            if raw_key == "features.code_mode":
                if value is not True:
                    _fail("session_config_not_allowlisted")
                code_mode_seen = True
            elif raw_key == "features":
                if not isinstance(value, Mapping) or value.get("code_mode") is not True:
                    _fail("session_config_not_allowlisted")
                code_mode_seen = True
                if not _all_false(
                    {name: setting for name, setting in value.items() if name != "code_mode"}
                ):
                    _fail("session_config_not_allowlisted")
            elif not _all_false(value):
                _fail("session_config_not_allowlisted")
            continue
        if root in _FALSE_TREE_ROOTS and not _all_false(value):
            _fail("session_config_not_allowlisted")
        if root in _EMPTY_TREE_ROOTS and not (
            _is_empty(value)
            or (
                root == "skills"
                and isinstance(value, Mapping)
                and set(value) == {"config"}
                and value["config"] == []
            )
        ):
            _fail("session_config_not_allowlisted")
        if root in {"allow_login_shell", "check_for_update_on_startup"} and value is not False:
            _fail("session_config_not_allowlisted")
        if root == "web_search" and value != "disabled":
            _fail("session_config_not_allowlisted")
        if root == "default_permissions" and not isinstance(value, str):
            _fail("session_config_not_allowlisted")
        if root == "permissions" and not isinstance(value, Mapping):
            _fail("session_config_not_allowlisted")
    for key, expected in _REQUIRED_EXACT_SESSION_VALUES.items():
        if config.get(key) != expected:
            _fail("session_config_not_allowlisted")
    if not code_mode_seen:
        _fail("session_config_not_allowlisted")


def _config_scope(source: object) -> str:
    source_map = _mapping(source, "config_source_malformed")
    scope = source_map.get("type")
    if not isinstance(scope, str) or scope not in _KNOWN_CONFIG_SCOPES:
        _fail("config_source_malformed")
    return scope


def _managed_user_source(source: object, trust: ManagedProjectTrust) -> None:
    source_map = _mapping(source, "managed_project_trust_source")
    if (
        set(source_map) != {"file", "profile", "type"}
        or source_map.get("type") != "user"
        or source_map.get("file") != str(trust.config_path)
        or source_map.get("profile") is not None
    ):
        _fail("managed_project_trust_source")


def _audit_config(
    result: object,
    *,
    managed_project_trust: ManagedProjectTrust | None = None,
) -> dict[str, Any]:
    response = _mapping(result, "config_response_malformed")
    config = _mapping(response.get("config"), "config_response_malformed")
    layers = _list(response.get("layers"), "config_layers_missing")
    origins = _mapping(response.get("origins"), "config_origins_malformed")
    _reject_prompt_or_provider_config(config)
    if managed_project_trust is not None:
        if type(managed_project_trust) is not ManagedProjectTrust:
            _fail("managed_project_trust_invalid")
        try:
            managed_project_trust.assert_active()
        except Exception:
            _fail("managed_project_trust_invalid")
        if managed_project_trust.entry_count != 1:
            _fail("managed_project_trust_invalid")
        expected_user_config = managed_project_trust.expected_config()
        if config.get("projects") != expected_user_config["projects"]:
            _fail("managed_project_trust_config")
        expected_user_origins = {
            f"projects.{root}.trust_level" for root in managed_project_trust.project_roots
        }
    else:
        expected_user_config = None
        expected_user_origins = set()
        if not _is_empty(config.get("projects")):
            _fail("non_clean_config_layer")

    layer_scopes: Counter[str] = Counter()
    managed_user_layers = 0
    for raw_layer in layers:
        layer = _mapping(raw_layer, "config_layer_malformed")
        scope = _config_scope(layer.get("name"))
        layer_config = _mapping(layer.get("config"), "config_layer_malformed")
        _reject_prompt_or_provider_config(layer_config)
        layer_scopes[scope] += 1
        if scope == "sessionFlags":
            if not layer_config:
                _fail("session_config_layer_count")
            _validate_session_config(layer_config)
        elif scope == "user" and managed_project_trust is not None and layer_config:
            _managed_user_source(layer.get("name"), managed_project_trust)
            if layer_config != expected_user_config:
                _fail("managed_project_trust_config")
            managed_user_layers += 1
        elif not layer_config:
            # Codex 0.149 reports empty user and system layers even when neither
            # file exists.  Empty layers have no origin and cannot affect a turn.
            continue
        elif scope != "packagedDefaults":
            _fail("non_clean_config_layer")

    if layer_scopes["sessionFlags"] != 1:
        _fail("session_config_layer_count")
    if managed_project_trust is not None and (
        layer_scopes["user"] != 1 or managed_user_layers != 1
    ):
        _fail("managed_project_trust_config")

    active_scopes: Counter[str] = Counter()
    managed_user_origins = 0
    for origin_key, metadata_value in origins.items():
        metadata = _mapping(metadata_value, "config_origins_malformed")
        scope = _config_scope(metadata.get("name"))
        if scope == "user" and managed_project_trust is not None:
            _managed_user_source(metadata.get("name"), managed_project_trust)
            if origin_key not in expected_user_origins:
                _fail("managed_project_trust_origin")
            managed_user_origins += 1
        elif scope not in _CLEAN_ACTIVE_CONFIG_SCOPES:
            _fail("non_clean_config_origin")
        active_scopes[scope] += 1
    if active_scopes["sessionFlags"] == 0:
        _fail("session_config_layer_count")
    if managed_project_trust is not None and (
        managed_user_origins != managed_project_trust.entry_count
        or active_scopes["user"] != managed_project_trust.entry_count
    ):
        _fail("managed_project_trust_origin")

    record = {
        "allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
        "layer_count": len(layers),
        "layer_scope_counts": dict(sorted(layer_scopes.items())),
        "origin_count": len(origins),
        "origin_scope_counts": dict(sorted(active_scopes.items())),
    }
    if managed_project_trust is not None:
        record.update(
            {
                "managed_project_paths_recorded": False,
                "managed_project_trust_count": managed_project_trust.entry_count,
                "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
                "managed_project_trust_verified": True,
            }
        )
    return record


def _single_cwd_entry(result: object, *, collection: str, code: str) -> Mapping[str, Any]:
    response = _mapping(result, code)
    data = _list(response.get("data"), code)
    if len(data) != 1:
        _fail(code)
    entry = _mapping(data[0], code)
    if not isinstance(entry.get("cwd"), str):
        _fail(code)
    items = entry.get(collection)
    if not isinstance(items, list):
        _fail(code)
    errors = entry.get("errors")
    if not isinstance(errors, list) or errors:
        _fail(code)
    return entry


def _canonical_system_skills_root(value: str | Path) -> Path:
    """Validate a private caller-supplied root without publishing its value."""

    try:
        raw = os.fspath(value)
        if not isinstance(raw, str) or not raw:
            raise ValueError
        supplied = Path(raw)
        if raw != os.fspath(supplied) or not supplied.is_absolute():
            raise ValueError
        absolute = Path(os.path.abspath(raw))
        resolved = absolute.resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        raise ValueError(
            "expected_system_skills_root must be an existing canonical absolute directory"
        ) from None
    if supplied != absolute or resolved != absolute or not resolved.is_dir():
        raise ValueError(
            "expected_system_skills_root must be an existing canonical absolute directory"
        )
    return resolved


def _audit_system_skill_path(
    value: object,
    *,
    expected_system_skills_root: Path,
    name: str,
) -> None:
    """Bind one private RPC path to its exact packaged skill entrypoint."""

    if not isinstance(value, str) or not value:
        _fail("skills_response_malformed")
    name_path = Path(name)
    if name in {".", ".."} or name_path.is_absolute() or name_path.name != name:
        _fail("skills_response_malformed")
    supplied = Path(value)
    expected = expected_system_skills_root / name / "SKILL.md"
    if (
        not supplied.is_absolute()
        or value != os.fspath(supplied)
        or supplied != expected
        or supplied.name != "SKILL.md"
        or supplied.parent.name != name
    ):
        _fail("system_skill_path_mismatch")
    try:
        resolved = supplied.resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        _fail("system_skill_path_mismatch")
    if (
        resolved != expected
        or not resolved.is_relative_to(expected_system_skills_root)
        or not resolved.is_file()
    ):
        _fail("system_skill_path_mismatch")


def _audit_skills(
    result: object,
    *,
    workspace: Path,
    allowed_system_skills: tuple[str, ...],
    expected_system_skills_root: Path,
) -> dict[str, Any]:
    entry = _single_cwd_entry(result, collection="skills", code="skills_response_malformed")
    try:
        returned_cwd = Path(entry["cwd"]).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        _fail("skills_response_malformed")
    if returned_cwd != workspace:
        _fail("skills_wrong_workspace")

    observed: list[str] = []
    for raw_skill in entry["skills"]:
        skill = _mapping(raw_skill, "skills_response_malformed")
        name = skill.get("name")
        scope = skill.get("scope")
        enabled = skill.get("enabled")
        if not isinstance(name, str) or not name or not isinstance(enabled, bool):
            _fail("skills_response_malformed")
        if scope != "system":
            _fail("non_system_skill")
        if enabled is not True:
            _fail("system_skill_disabled")
        _audit_system_skill_path(
            skill.get("path"),
            expected_system_skills_root=expected_system_skills_root,
            name=name,
        )
        observed.append(name)
    try:
        observed_hash = names_sha256(observed)
    except ValueError:
        _fail("skills_response_malformed")
    if tuple(sorted(observed)) != tuple(sorted(allowed_system_skills)):
        _fail("system_skill_pin_mismatch")
    return {
        "count": len(observed),
        "scope_counts": {"system": len(observed)},
        "name_sha256": observed_hash,
    }


def _audit_hooks(result: object, *, workspace: Path) -> dict[str, Any]:
    entry = _single_cwd_entry(result, collection="hooks", code="hooks_response_malformed")
    try:
        returned_cwd = Path(entry["cwd"]).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        _fail("hooks_response_malformed")
    if returned_cwd != workspace:
        _fail("hooks_wrong_workspace")
    warnings = entry.get("warnings")
    if not isinstance(warnings, list) or warnings:
        _fail("hooks_response_malformed")
    names: list[str] = []
    for raw_hook in entry["hooks"]:
        hook = _mapping(raw_hook, "hooks_response_malformed")
        name = hook.get("key")
        if not isinstance(name, str) or not name:
            _fail("hooks_response_malformed")
        names.append(name)
    if names:
        _fail("hooks_present")
    return {"count": 0, "scope_counts": {}, "name_sha256": names_sha256(())}


def _audit_apps(result: object, *, scope: str) -> dict[str, Any]:
    if scope not in {"global", "thread"}:
        raise ValueError("app audit scope must be global or thread")
    response = _mapping(result, "apps_response_malformed")
    apps = _list(response.get("apps"), "apps_response_malformed")
    names: list[str] = []
    enabled_count = 0
    callable_count = 0
    for raw_app in apps:
        app = _mapping(raw_app, "apps_response_malformed")
        name = app.get("id")
        enabled = app.get("enabled")
        callable_value = app.get("callable")
        if (
            not isinstance(name, str)
            or not name
            or not isinstance(enabled, bool)
            or not isinstance(callable_value, bool)
        ):
            _fail("apps_response_malformed")
        names.append(name)
        enabled_count += int(enabled)
        callable_count += int(callable_value)
    try:
        name_hash = names_sha256(names)
    except ValueError:
        _fail("apps_response_malformed")
    if callable_count:
        _fail("callable_apps_present")
    if enabled_count:
        _fail("enabled_apps_present")
    return {
        "count": len(apps),
        "enabled_count": 0,
        "callable_count": 0,
        "scope_counts": {scope: len(apps)},
        "name_sha256": name_hash,
    }


def _audit_plugins(result: object) -> dict[str, Any]:
    response = _mapping(result, "plugins_response_malformed")
    marketplaces = _list(response.get("marketplaces"), "plugins_response_malformed")
    load_errors = response.get("marketplaceLoadErrors", [])
    if not isinstance(load_errors, list) or load_errors:
        _fail("plugins_response_malformed")
    active_names: list[str] = []
    for raw_marketplace in marketplaces:
        marketplace = _mapping(raw_marketplace, "plugins_response_malformed")
        plugins = _list(marketplace.get("plugins"), "plugins_response_malformed")
        for raw_plugin in plugins:
            plugin = _mapping(raw_plugin, "plugins_response_malformed")
            name = plugin.get("id")
            installed = plugin.get("installed")
            enabled = plugin.get("enabled")
            if (
                not isinstance(name, str)
                or not name
                or not isinstance(installed, bool)
                or not isinstance(enabled, bool)
            ):
                _fail("plugins_response_malformed")
            if installed or enabled:
                active_names.append(name)
    try:
        name_hash = names_sha256(active_names)
    except ValueError:
        _fail("plugins_response_malformed")
    if active_names:
        _fail("plugins_present")
    return {"count": 0, "scope_counts": {}, "name_sha256": name_hash}


async def _required_request(
    client: _Requester,
    method: str,
    params: dict[str, Any],
    *,
    timeout: float,
    code: str,
) -> dict[str, Any]:
    try:
        result = await client.request(method, params, timeout=timeout)
    except Exception:
        raise CodexPreflightError(code) from None
    if not isinstance(result, dict):
        _fail(code)
    return result


async def _audit_mcp(
    client: _Requester, *, thread_id: str | None, timeout: float
) -> dict[str, Any]:
    names: list[str] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    for _page in range(_MAX_PAGES):
        params: dict[str, Any] = {"detail": "toolsAndAuthOnly", "limit": _PAGE_LIMIT}
        if thread_id is not None:
            params["threadId"] = thread_id
        if cursor is not None:
            params["cursor"] = cursor
        result = await _required_request(
            client,
            "mcpServerStatus/list",
            params,
            timeout=timeout,
            code="rpc_mcp_status",
        )
        data = _list(result.get("data"), "mcp_response_malformed")
        for raw_server in data:
            server = _mapping(raw_server, "mcp_response_malformed")
            name = server.get("name")
            if not isinstance(name, str) or not name:
                _fail("mcp_response_malformed")
            names.append(name)
        next_cursor = result.get("nextCursor")
        if next_cursor is None:
            break
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen_cursors:
            _fail("mcp_response_malformed")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        _fail("mcp_response_malformed")
    try:
        name_hash = names_sha256(names)
    except ValueError:
        _fail("mcp_response_malformed")
    if names:
        _fail("mcp_servers_present")
    return {"count": 0, "scope_counts": {}, "name_sha256": name_hash}


async def _required_chatgpt_account(
    client: _Requester,
    *,
    refresh_token: bool,
    timeout: float,
) -> dict[str, Any]:
    result = await _required_request(
        client,
        "account/read",
        {"refreshToken": refresh_token},
        timeout=timeout,
        code="rpc_account_read",
    )
    response = _mapping(result, "account_response_malformed")
    if response.get("requiresOpenaiAuth") is not True:
        _fail("account_response_malformed")
    account = _mapping(response.get("account"), "account_response_malformed")
    if account.get("type") != "chatgpt":
        _fail("account_response_malformed")
    return {
        "available": True,
        "count": 1,
        "type_verified": True,
        "account_type": "chatgpt",
        "refresh_requested": refresh_token,
        "refresh_verified": refresh_token,
    }


def _model_efforts(model: Mapping[str, Any]) -> set[str]:
    efforts: set[str] = set()
    default = model.get("defaultReasoningEffort")
    if default is not None:
        if not isinstance(default, str) or not default:
            _fail("models_response_malformed")
        efforts.add(default)
    supported = model.get("supportedReasoningEfforts")
    if not isinstance(supported, list):
        _fail("models_response_malformed")
    for raw_entry in supported:
        if isinstance(raw_entry, str):
            effort = raw_entry
        elif isinstance(raw_entry, Mapping):
            effort = raw_entry.get("reasoningEffort", raw_entry.get("effort"))
        else:
            _fail("models_response_malformed")
        if not isinstance(effort, str) or not effort:
            _fail("models_response_malformed")
        efforts.add(effort)
    return efforts


async def _optional_models(
    client: _Requester,
    *,
    timeout: float,
    target_model: str | None,
    target_effort: str | None,
) -> dict[str, Any]:
    names: list[str] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    target_model_verified = False
    target_effort_verified = False
    for _page in range(_MAX_PAGES):
        params: dict[str, Any] = {"includeHidden": True, "limit": _PAGE_LIMIT}
        if cursor is not None:
            params["cursor"] = cursor
        try:
            result = await client.request("model/list", params, timeout=timeout)
        except Exception:
            return {
                "available": False,
                "count": 0,
                "name_sha256": names_sha256(()),
                "target_model_verified": False,
                "target_effort_verified": False,
            }
        response = _mapping(result, "models_response_malformed")
        data = _list(response.get("data"), "models_response_malformed")
        for raw_model in data:
            model = _mapping(raw_model, "models_response_malformed")
            name = model.get("model")
            if not isinstance(name, str) or not name:
                _fail("models_response_malformed")
            names.append(name)
            if target_model is not None and name == target_model:
                target_model_verified = True
                if target_effort in _model_efforts(model):
                    target_effort_verified = True
        next_cursor = response.get("nextCursor")
        if next_cursor is None:
            break
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen_cursors:
            _fail("models_response_malformed")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        _fail("models_response_malformed")
    try:
        name_hash = names_sha256(names)
    except ValueError:
        _fail("models_response_malformed")
    return {
        "available": True,
        "count": len(names),
        "scope_counts": {"catalog": len(names)},
        "name_sha256": name_hash,
        "target_model_verified": target_model_verified,
        "target_effort_verified": target_effort_verified,
    }


def _git(
    workspace: Path,
    arguments: Sequence[str],
    *,
    capture_output: bool = True,
) -> subprocess.CompletedProcess[str]:
    path = os.environ.get("PATH", "")
    env = {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "LC_ALL": "C",
        "PATH": path,
    }
    try:
        return subprocess.run(
            (
                "git",
                "-C",
                str(workspace),
                "-c",
                "core.fsmonitor=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                *arguments,
            ),
            env=env,
            stdin=subprocess.DEVNULL,
            text=True,
            capture_output=capture_output,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CodexPreflightError("instruction_repo_unavailable") from None


def _audit_instruction_sources(
    workspace: Path, instruction_sources: Sequence[str | Path]
) -> dict[str, Any]:
    root_result = _git(workspace, ("rev-parse", "--show-toplevel"), capture_output=True)
    if root_result.returncode != 0:
        _fail("instruction_repo_unavailable")
    try:
        git_root = Path(root_result.stdout.strip()).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        _fail("instruction_repo_unavailable")
    if git_root != workspace:
        _fail("instruction_repo_root_mismatch")

    artifacts: list[dict[str, str]] = []
    seen_paths: set[str] = set()
    for raw_source in instruction_sources:
        try:
            source_path = Path(raw_source)
        except (TypeError, ValueError):
            _fail("instruction_sources_malformed")
        if not source_path.is_absolute() or source_path.is_symlink():
            _fail("instruction_source_not_repo_native")
        try:
            source = source_path.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            _fail("instruction_source_not_repo_native")
        if source_path != source:
            # The RPC path itself must name the tracked file canonically; an
            # untracked ancestor symlink must not be normalized into legitimacy.
            _fail("instruction_source_not_repo_native")
        if not source.is_file() or (source != workspace and workspace not in source.parents):
            _fail("instruction_source_not_repo_native")
        relative = source.relative_to(workspace).as_posix()
        if relative in seen_paths:
            _fail("instruction_sources_malformed")
        seen_paths.add(relative)
        committed = _git(workspace, ("ls-tree", "-z", "HEAD", "--", relative))
        working_tree = _git(
            workspace,
            ("hash-object", "--no-filters", "--", relative),
        )
        tree_rows = committed.stdout.split("\0") if committed.returncode == 0 else []
        tree_rows = [row for row in tree_rows if row]
        committed_oid: str | None = None
        if len(tree_rows) == 1 and "\t" in tree_rows[0]:
            metadata, tree_path = tree_rows[0].split("\t", 1)
            fields = metadata.split()
            if (
                len(fields) == 3
                and fields[0] in {"100644", "100755"}
                and fields[1] == "blob"
                and tree_path == relative
            ):
                committed_oid = fields[2]
        if (
            committed.returncode != 0
            or working_tree.returncode != 0
            or committed_oid is None
            or committed_oid != working_tree.stdout.strip()
        ):
            _fail("instruction_source_not_repo_native")
        digest = hashlib.sha256()
        try:
            with source.open("rb") as handle:
                while chunk := handle.read(1024 * 1024):
                    digest.update(chunk)
        except OSError:
            _fail("instruction_source_not_repo_native")
        artifacts.append(
            {
                "relative_path": relative,
                "scope": "workspace",
                "sha256": digest.hexdigest(),
            }
        )
    artifacts.sort(key=lambda item: item["relative_path"])
    return {
        "count": len(artifacts),
        "scope_counts": {"workspace": len(artifacts)},
        "name_sha256": names_sha256([item["relative_path"] for item in artifacts]),
        "files": artifacts,
    }


def _workspace_directory(workspace: str | Path) -> Path:
    try:
        workspace_path = Path(workspace).resolve(strict=True)
    except (OSError, RuntimeError, TypeError, ValueError):
        _fail("workspace_unavailable")
    if not workspace_path.is_dir():
        _fail("workspace_unavailable")
    return workspace_path


async def audit_loaded_thread_surface(
    client: _Requester,
    *,
    workspace: str | Path,
    thread_id: str,
    expected_system_skills_root: str | Path,
    managed_project_trust: ManagedProjectTrust | None = None,
    allowed_system_skills: Sequence[str] = CODEX_0_149_SYSTEM_SKILLS,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Audit the extension surface resolved for one already-loaded thread.

    This is the post-``thread/start`` and pre-``turn/start`` half of the formal
    gate.  ``thread_id`` is deliberately mandatory: omitting it would make the
    app and MCP RPCs resolve global configuration instead of the loaded
    thread's snapshot.  The identifier is used only on the wire and is never
    returned or included in an exception.

    Apps and MCP are the authoritative thread-scoped checks.  Config, skills,
    hooks, and plugins are re-read for the exact candidate cwd to close the
    cache/TOCTOU gap left by a batch-level preflight.  The result contains only
    fixed booleans, counts, and hashes.
    """

    workspace_path = _workspace_directory(workspace)
    system_skills_root = _canonical_system_skills_root(expected_system_skills_root)
    if not isinstance(thread_id, str) or not thread_id:
        raise ValueError("thread_id must be a non-empty string")
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if isinstance(allowed_system_skills, (str, bytes)):
        raise ValueError("allowed_system_skills must be a sequence of names")
    try:
        skill_pin = tuple(allowed_system_skills)
        names_sha256(skill_pin)
    except (TypeError, ValueError):
        raise ValueError("allowed_system_skills must be unique non-empty strings") from None

    config_result = await _required_request(
        client,
        "config/read",
        {"cwd": str(workspace_path), "includeLayers": True},
        timeout=timeout,
        code="rpc_config_read",
    )
    skills_result = await _required_request(
        client,
        "skills/list",
        {"cwds": [str(workspace_path)], "forceReload": True},
        timeout=timeout,
        code="rpc_skills_list",
    )
    hooks_result = await _required_request(
        client,
        "hooks/list",
        {"cwds": [str(workspace_path)]},
        timeout=timeout,
        code="rpc_hooks_list",
    )
    apps_result = await _required_request(
        client,
        "app/installed",
        {"forceRefresh": True, "threadId": thread_id},
        timeout=timeout,
        code="rpc_apps_installed",
    )
    plugins_result = await _required_request(
        client,
        "plugin/installed",
        {"cwds": [str(workspace_path)]},
        timeout=timeout,
        code="rpc_plugins_installed",
    )

    config_record = _audit_config(
        config_result,
        managed_project_trust=managed_project_trust,
    )
    skills_record = _audit_skills(
        skills_result,
        workspace=workspace_path,
        allowed_system_skills=skill_pin,
        expected_system_skills_root=system_skills_root,
    )
    hooks_record = _audit_hooks(hooks_result, workspace=workspace_path)
    apps_record = _audit_apps(apps_result, scope="thread")
    plugins_record = _audit_plugins(plugins_result)
    mcp_record = await _audit_mcp(client, thread_id=thread_id, timeout=timeout)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "thread_scoped": True,
        "workspace_rechecked": True,
        "policy_sha256": LOADED_THREAD_SURFACE_POLICY_SHA256,
        "config": config_record,
        "skills": skills_record,
        "hooks": hooks_record,
        "apps": apps_record,
        "plugins": plugins_record,
        "mcp_servers": mcp_record,
    }


async def audit_clean_app_server(
    client: _Requester,
    *,
    workspace: str | Path,
    instruction_sources: Sequence[str | Path],
    expected_system_skills_root: str | Path,
    allowed_system_skills: Sequence[str] = CODEX_0_149_SYSTEM_SKILLS,
    thread_id: str | None = None,
    refresh_account: bool = False,
    target_model: str | None = None,
    target_effort: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Audit a Codex 0.149 app-server before retaining an experiment turn.

    ``allowed_system_skills`` is an exact pin, not a permissive allowlist.  Its
    default is the observed Codex 0.149 packaged set; additions, removals, scope
    changes, and disablement all fail the audit.  Pass ``thread_id`` after
    ``thread/start`` to audit the app and MCP surface resolved for that thread.

    The account RPC is required and must prove a ChatGPT login without
    retaining account details. Model-catalog discovery is telemetry-only;
    every contamination-bearing surface is required and fail-closed.
    """
    workspace_path = _workspace_directory(workspace)
    system_skills_root = _canonical_system_skills_root(expected_system_skills_root)
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    if isinstance(instruction_sources, (str, bytes)):
        raise ValueError("instruction_sources must be a sequence of paths")
    if isinstance(allowed_system_skills, (str, bytes)):
        raise ValueError("allowed_system_skills must be a sequence of names")
    if thread_id is not None and (not isinstance(thread_id, str) or not thread_id):
        raise ValueError("thread_id must be a non-empty string or None")
    if not isinstance(refresh_account, bool):
        raise ValueError("refresh_account must be a boolean")
    if (target_model is None) != (target_effort is None):
        raise ValueError("target_model and target_effort must be provided together")
    if target_model is not None and (
        not isinstance(target_model, str)
        or not target_model
        or not isinstance(target_effort, str)
        or not target_effort
    ):
        raise ValueError("target_model and target_effort must be non-empty strings")
    try:
        skill_pin = tuple(allowed_system_skills)
        names_sha256(skill_pin)
    except (TypeError, ValueError):
        raise ValueError("allowed_system_skills must be unique non-empty strings") from None

    config_result = await _required_request(
        client,
        "config/read",
        {"cwd": str(workspace_path), "includeLayers": True},
        timeout=timeout,
        code="rpc_config_read",
    )
    skills_result = await _required_request(
        client,
        "skills/list",
        {"cwds": [str(workspace_path)], "forceReload": True},
        timeout=timeout,
        code="rpc_skills_list",
    )
    hooks_result = await _required_request(
        client,
        "hooks/list",
        {"cwds": [str(workspace_path)]},
        timeout=timeout,
        code="rpc_hooks_list",
    )
    app_params: dict[str, Any] = {"forceRefresh": True}
    if thread_id is not None:
        app_params["threadId"] = thread_id
    apps_result = await _required_request(
        client,
        "app/installed",
        app_params,
        timeout=timeout,
        code="rpc_apps_installed",
    )
    plugins_result = await _required_request(
        client,
        "plugin/installed",
        {"cwds": [str(workspace_path)]},
        timeout=timeout,
        code="rpc_plugins_installed",
    )

    config_record = _audit_config(config_result)
    skills_record = _audit_skills(
        skills_result,
        workspace=workspace_path,
        allowed_system_skills=skill_pin,
        expected_system_skills_root=system_skills_root,
    )
    hooks_record = _audit_hooks(hooks_result, workspace=workspace_path)
    apps_record = _audit_apps(
        apps_result,
        scope="thread" if thread_id is not None else "global",
    )
    plugins_record = _audit_plugins(plugins_result)
    mcp_record = await _audit_mcp(client, thread_id=thread_id, timeout=timeout)
    account_record = await _required_chatgpt_account(
        client,
        refresh_token=refresh_account,
        timeout=timeout,
    )
    models_record = await _optional_models(
        client,
        timeout=timeout,
        target_model=target_model,
        target_effort=target_effort,
    )
    instruction_record = _audit_instruction_sources(workspace_path, instruction_sources)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "config": config_record,
        "skills": skills_record,
        "hooks": hooks_record,
        "apps": apps_record,
        "plugins": plugins_record,
        "mcp_servers": mcp_record,
        "account": account_record,
        "models": models_record,
        "instruction_sources": instruction_record,
    }
