"""Credential-safe transport diagnostic for a dedicated Codex OAuth profile.

The diagnostic starts one isolated App Server, forces one ChatGPT token refresh,
and verifies that the requested model/effort is advertised before any model turn
is created.  OAuth contents, account fields, model descriptions, paths, proxy
values, protocol IDs, and exception text are deliberately never returned.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from runner.appserver import AppServerClient
from runner.codex_isolation import IsolatedCodexRuntime, isolated_codex_runtime
from runner.oauth_profile import (
    LockedOAuthProfile,
    OAuthProfileError,
    OAuthProfileStatus,
    locked_oauth_profile,
    validate_oauth_profile,
    verify_oauth_profile_codex_binding,
)

SCHEMA_VERSION = 1
REQUIRED_MODEL = "gpt-5.6-luna"
REQUIRED_EFFORT = "max"
REQUIRED_PROVENANCE_MODE = "device-login-wrapper"
_PAGE_LIMIT = 100
_MAX_PAGES = 100
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_FAILURE_CODES = frozenset(
    {
        "account_refresh_rpc_failed",
        "app_server_close_failed",
        "app_server_not_reaped",
        "app_server_start_failed",
        "chatgpt_account_rejected",
        "dedicated_profile_identity_changed",
        "dedicated_profile_identity_rejected",
        "dedicated_profile_provenance_rejected",
        "diagnostic_incomplete",
        "invalid_codex_sha256_pin",
        "invalid_codex_version_pin",
        "invalid_timeout",
        "lowercase_transport_proxy_required",
        "model_catalog_malformed",
        "model_catalog_rpc_failed",
        "post_close_profile_rejected",
        "profile_codex_binding_rejected",
        "profile_or_runtime_rejected",
        "protocol_request_count_rejected",
        "protocol_telemetry_malformed",
        "required_effort_unavailable",
        "required_model_unavailable",
        "runtime_codex_binding_rejected",
        "runtime_transport_proxy_rejected",
    }
)


class OAuthDiagnosticError(RuntimeError):
    """A stable, content-free reason that the diagnostic failed closed."""

    def __init__(self, code: str) -> None:
        self.code = code if code in _FAILURE_CODES else "profile_or_runtime_rejected"
        super().__init__(f"isolated OAuth diagnostic rejected ({self.code})")


class _DiagnosticClient(Protocol):
    async def start(self) -> Mapping[str, Any]: ...

    async def close(self) -> None: ...

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]: ...

    def protocol_telemetry(self) -> dict[str, dict[str, int]]: ...


@dataclass(frozen=True)
class OAuthDiagnosticConfig:
    """Inputs whose values are never copied into the diagnostic record."""

    oauth_profile: Path = field(repr=False)
    expected_codex_sha256: str
    expected_codex_version: str = field(repr=False)
    codex: str = field(default="codex", repr=False)
    timeout: float = 120.0


@dataclass(frozen=True)
class OAuthDiagnosticDependencies:
    """Injectable process/profile boundary used by the offline test suite."""

    lock_profile: Callable[..., AbstractContextManager[LockedOAuthProfile]]
    make_runtime: Callable[..., AbstractContextManager[IsolatedCodexRuntime]]
    validate_profile: Callable[..., OAuthProfileStatus]
    verify_binding: Callable[..., None]
    make_client: Callable[[IsolatedCodexRuntime, float], _DiagnosticClient]
    client_reaped: Callable[[_DiagnosticClient], bool]


@dataclass(frozen=True)
class _ProfileIdentity:
    root: Path = field(repr=False)
    profile_uuid: str = field(repr=False)
    credential_epoch: str = field(repr=False)
    auth_device: int = field(repr=False)
    auth_inode: int = field(repr=False)
    codex_binary_basename: str = field(repr=False)
    codex_sha256: str = field(repr=False)
    codex_version: str = field(repr=False)


@dataclass(frozen=True)
class _CodexBinding:
    binary_basename: str = field(repr=False)
    sha256: str = field(repr=False)
    version: str = field(repr=False)


@dataclass(frozen=True)
class _ModelAudit:
    catalog_count: int
    catalog_name_sha256: str
    page_count: int
    requested_model_available: bool
    requested_effort_available: bool


def _default_client(runtime: IsolatedCodexRuntime, timeout: float) -> AppServerClient:
    return AppServerClient(
        argv=runtime.argv,
        env=runtime.env,
        cwd=runtime.home,
        pass_fds=runtime.pass_fds,
        request_timeout=timeout,
    )


def _default_dependencies() -> OAuthDiagnosticDependencies:
    return OAuthDiagnosticDependencies(
        lock_profile=locked_oauth_profile,
        make_runtime=isolated_codex_runtime,
        validate_profile=validate_oauth_profile,
        verify_binding=verify_oauth_profile_codex_binding,
        make_client=_default_client,
        client_reaped=lambda client: getattr(client, "process", object()) is None,
    )


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode()).hexdigest()


DIAGNOSTIC_POLICY_SHA256 = _sha256_json(
    {
        "account_rpc": {"method": "account/read", "refreshToken": True, "count": 1},
        "model": {"effort": REQUIRED_EFFORT, "name": REQUIRED_MODEL},
        "model_rpc": {"includeHidden": True, "page_limit": _PAGE_LIMIT},
        "profile_credential_epoch": {
            "format": "canonical-uuid4",
            "raw_recorded": False,
            "stable_across_refresh": True,
        },
        "profile_provenance": REQUIRED_PROVENANCE_MODE,
        "schema_version": SCHEMA_VERSION,
    }
)


def _reject(code: str) -> None:
    raise OAuthDiagnosticError(code)


def _validate_inputs(
    config: OAuthDiagnosticConfig,
    base_env: Mapping[str, str],
) -> None:
    if not isinstance(config.expected_codex_sha256, str) or not _SHA256.fullmatch(
        config.expected_codex_sha256
    ):
        _reject("invalid_codex_sha256_pin")
    if (
        not isinstance(config.expected_codex_version, str)
        or not config.expected_codex_version
        or len(config.expected_codex_version) > 256
    ):
        _reject("invalid_codex_version_pin")
    if (
        isinstance(config.timeout, bool)
        or not isinstance(config.timeout, (int, float))
        or not 0 < float(config.timeout) <= 600
    ):
        _reject("invalid_timeout")
    if any(
        not isinstance(base_env.get(name), str) or not base_env[name]
        for name in (
            "http_proxy",
            "https_proxy",
        )
    ):
        _reject("lowercase_transport_proxy_required")


def _profile_identity(status: OAuthProfileStatus) -> _ProfileIdentity:
    integer_fields = (status.auth_device, status.auth_inode)
    credential_epoch = getattr(status, "credential_epoch", None)
    try:
        parsed_epoch = uuid.UUID(credential_epoch)
    except (AttributeError, TypeError, ValueError):
        parsed_epoch = None
    if (
        status.seal_phase != "finalized"
        or status.provenance_mode != REQUIRED_PROVENANCE_MODE
        or any(isinstance(value, bool) or not isinstance(value, int) for value in integer_fields)
        or not isinstance(status.profile_uuid, str)
        or not status.profile_uuid
        or not isinstance(credential_epoch, str)
        or parsed_epoch is None
        or str(parsed_epoch) != credential_epoch
        or parsed_epoch.version != 4
        or not isinstance(status.codex_binary_basename, str)
        or not status.codex_binary_basename
        or not isinstance(status.codex_sha256, str)
        or not _SHA256.fullmatch(status.codex_sha256)
        or not isinstance(status.codex_version, str)
        or not status.codex_version
    ):
        _reject("dedicated_profile_provenance_rejected")
    return _ProfileIdentity(
        root=status.root,
        profile_uuid=status.profile_uuid,
        credential_epoch=credential_epoch,
        auth_device=status.auth_device,
        auth_inode=status.auth_inode,
        codex_binary_basename=status.codex_binary_basename,
        codex_sha256=status.codex_sha256,
        codex_version=status.codex_version,
    )


def _runtime_binding(
    runtime: IsolatedCodexRuntime,
    config: OAuthDiagnosticConfig,
) -> _CodexBinding:
    manifest = runtime.manifest
    codex_record = manifest.get("codex") if isinstance(manifest, Mapping) else None
    if not isinstance(codex_record, Mapping):
        _reject("runtime_codex_binding_rejected")
    basename = codex_record.get("binary_basename")
    sha256 = codex_record.get("sha256")
    version = codex_record.get("version")
    if (
        not isinstance(basename, str)
        or not basename
        or sha256 != config.expected_codex_sha256
        or version != config.expected_codex_version
        or codex_record.get("sha256_pin_verified") is not True
        or codex_record.get("version_pin_verified") is not True
    ):
        _reject("runtime_codex_binding_rejected")
    return _CodexBinding(binary_basename=basename, sha256=sha256, version=version)


def _runtime_transport_verified(
    runtime: IsolatedCodexRuntime,
    base_env: Mapping[str, str],
) -> bool:
    runtime_env = runtime.env
    manifest = runtime.manifest
    environment_record = manifest.get("environment") if isinstance(manifest, Mapping) else None
    if not isinstance(runtime_env, Mapping) or not isinstance(environment_record, Mapping):
        return False
    proxy_names = ("http_proxy", "https_proxy")
    return (
        all(runtime_env.get(name) == base_env.get(name) for name in proxy_names)
        and environment_record.get("transport_proxy_keys_present") == list(proxy_names)
        and environment_record.get("transport_proxy_values_recorded") is False
        and environment_record.get("transport_proxy_exposed_to_model_shell") is False
    )


def _verify_binding(
    dependencies: OAuthDiagnosticDependencies,
    status: OAuthProfileStatus,
    binding: _CodexBinding,
) -> None:
    try:
        dependencies.verify_binding(
            status,
            binary_basename=binding.binary_basename,
            sha256=binding.sha256,
            version=binding.version,
        )
    except OAuthDiagnosticError:
        raise
    except Exception:
        _reject("profile_codex_binding_rejected")


async def _read_account(client: _DiagnosticClient, *, timeout: float) -> bool:
    try:
        response = await client.request(
            "account/read",
            {"refreshToken": True},
            timeout=timeout,
        )
    except Exception:
        _reject("account_refresh_rpc_failed")
    if not isinstance(response, Mapping) or response.get("requiresOpenaiAuth") is not True:
        _reject("chatgpt_account_rejected")
    account = response.get("account")
    if not isinstance(account, Mapping) or account.get("type") != "chatgpt":
        _reject("chatgpt_account_rejected")
    # No account field is returned to the caller; the response becomes
    # unreachable as soon as this predicate returns.
    return True


def _effort_names(model: Mapping[str, Any]) -> set[str]:
    names: set[str] = set()
    default = model.get("defaultReasoningEffort")
    if default is not None:
        if not isinstance(default, str) or not default:
            _reject("model_catalog_malformed")
        names.add(default)
    supported = model.get("supportedReasoningEfforts")
    if not isinstance(supported, list):
        _reject("model_catalog_malformed")
    for entry in supported:
        if isinstance(entry, str):
            effort = entry
        elif isinstance(entry, Mapping):
            effort = entry.get("reasoningEffort", entry.get("effort"))
        else:
            _reject("model_catalog_malformed")
        if not isinstance(effort, str) or not effort:
            _reject("model_catalog_malformed")
        names.add(effort)
    return names


async def _read_models(client: _DiagnosticClient, *, timeout: float) -> _ModelAudit:
    names: list[str] = []
    cursor: str | None = None
    seen_cursors: set[str] = set()
    requested_model_available = False
    requested_effort_available = False
    page_count = 0
    for _page in range(_MAX_PAGES):
        params: dict[str, Any] = {"includeHidden": True, "limit": _PAGE_LIMIT}
        if cursor is not None:
            params["cursor"] = cursor
        try:
            response = await client.request("model/list", params, timeout=timeout)
        except Exception:
            _reject("model_catalog_rpc_failed")
        page_count += 1
        if not isinstance(response, Mapping) or not isinstance(response.get("data"), list):
            _reject("model_catalog_malformed")
        for raw_model in response["data"]:
            if not isinstance(raw_model, Mapping):
                _reject("model_catalog_malformed")
            name = raw_model.get("model")
            if not isinstance(name, str) or not name:
                _reject("model_catalog_malformed")
            names.append(name)
            if name == REQUIRED_MODEL:
                requested_model_available = True
                if REQUIRED_EFFORT in _effort_names(raw_model):
                    requested_effort_available = True
        next_cursor = response.get("nextCursor")
        if next_cursor is None:
            break
        if not isinstance(next_cursor, str) or not next_cursor or next_cursor in seen_cursors:
            _reject("model_catalog_malformed")
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        _reject("model_catalog_malformed")
    if len(names) != len(set(names)):
        _reject("model_catalog_malformed")
    if not requested_model_available:
        _reject("required_model_unavailable")
    if not requested_effort_available:
        _reject("required_effort_unavailable")
    return _ModelAudit(
        catalog_count=len(names),
        catalog_name_sha256=_sha256_json(sorted(names)),
        page_count=page_count,
        requested_model_available=True,
        requested_effort_available=True,
    )


def _count(
    telemetry: Mapping[str, Any],
    group: str,
    method: str,
) -> int:
    methods = telemetry.get(group, {})
    if not isinstance(methods, Mapping):
        _reject("protocol_telemetry_malformed")
    value = methods.get(method, 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _reject("protocol_telemetry_malformed")
    return value


def _group_total(telemetry: Mapping[str, Any], group: str) -> int:
    methods = telemetry.get(group, {})
    if not isinstance(methods, Mapping):
        _reject("protocol_telemetry_malformed")
    values = tuple(methods.values())
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in values):
        _reject("protocol_telemetry_malformed")
    return sum(values)


def _safe_protocol_counts(
    client: _DiagnosticClient,
    *,
    model_pages: int | None,
) -> dict[str, int]:
    try:
        telemetry = client.protocol_telemetry()
    except Exception:
        _reject("protocol_telemetry_malformed")
    if not isinstance(telemetry, Mapping):
        _reject("protocol_telemetry_malformed")
    initialize = _count(telemetry, "client_requests", "initialize")
    account = _count(telemetry, "client_requests", "account/read")
    models = _count(telemetry, "client_requests", "model/list")
    invalid_json = _count(telemetry, "transport", "invalid_json_lines")
    responses = _count(telemetry, "transport", "responses")
    client_requests = _group_total(telemetry, "client_requests")
    expected_responses = 2 + models
    if (
        initialize != 1
        or account != 1
        or (model_pages is not None and models != model_pages)
        or client_requests != expected_responses
        or responses != expected_responses
        or invalid_json != 0
    ):
        _reject("protocol_request_count_rejected")
    return {
        "account_read_requests": account,
        "client_requests": client_requests,
        "initialize_requests": initialize,
        "invalid_json_lines": invalid_json,
        "model_list_requests": models,
        "notifications": _group_total(telemetry, "notifications"),
        "responses": responses,
        "server_requests": _group_total(telemetry, "server_requests"),
    }


async def _run_locked(
    config: OAuthDiagnosticConfig,
    *,
    base_env: Mapping[str, str],
    dependencies: OAuthDiagnosticDependencies,
) -> dict[str, Any]:
    report: dict[str, Any] | None = None
    try:
        lease_context = dependencies.lock_profile(
            config.oauth_profile,
            require_auth=True,
            require_formal=True,
            base_env=base_env,
            blocking=False,
        )
        with lease_context as lease:
            lease.assert_active_lease()
            pre_status = dependencies.validate_profile(
                lease.root,
                require_auth=True,
                require_formal=True,
                base_env=base_env,
            )
            pre_identity = _profile_identity(pre_status)
            if pre_identity.root != lease.root:
                _reject("dedicated_profile_identity_rejected")
            runtime_context = dependencies.make_runtime(
                oauth_profile=lease,
                codex=config.codex,
                base_env=base_env,
                expected_codex_sha256=config.expected_codex_sha256,
                expected_codex_version=config.expected_codex_version,
            )
            with runtime_context as runtime:
                binding = _runtime_binding(runtime, config)
                _verify_binding(dependencies, pre_status, binding)
                if not _runtime_transport_verified(runtime, base_env):
                    _reject("runtime_transport_proxy_rejected")
                client = dependencies.make_client(runtime, float(config.timeout))
                primary_code: str | None = None
                safety_code: str | None = None
                deferred_cancellation = False
                started = False
                account_verified = False
                model_audit: _ModelAudit | None = None
                try:
                    await client.start()
                    started = True
                    account_verified = await _read_account(client, timeout=float(config.timeout))
                    model_audit = await _read_models(client, timeout=float(config.timeout))
                except asyncio.CancelledError:
                    deferred_cancellation = True
                except OAuthDiagnosticError as exc:
                    primary_code = exc.code
                except Exception:
                    primary_code = (
                        "app_server_start_failed" if not started else "profile_or_runtime_rejected"
                    )

                try:
                    await client.close()
                except asyncio.CancelledError:
                    deferred_cancellation = True
                except Exception:
                    safety_code = "app_server_close_failed"

                try:
                    reaped = dependencies.client_reaped(client)
                except Exception:
                    reaped = False
                if not reaped and safety_code is None:
                    safety_code = "app_server_not_reaped"

                protocol: dict[str, int] | None = None
                if started:
                    try:
                        protocol = _safe_protocol_counts(
                            client,
                            model_pages=(None if model_audit is None else model_audit.page_count),
                        )
                    except OAuthDiagnosticError as exc:
                        if safety_code is None:
                            safety_code = exc.code
                    except Exception:
                        if safety_code is None:
                            safety_code = "protocol_telemetry_malformed"

                # These postconditions run even when refresh or catalog
                # validation failed.  A failure that may have touched auth
                # is never allowed to bypass reap and identity checks.
                try:
                    lease.assert_active_lease()
                    post_status = dependencies.validate_profile(
                        lease.root,
                        require_auth=True,
                        require_formal=True,
                        base_env=base_env,
                    )
                    post_identity = _profile_identity(post_status)
                    _verify_binding(dependencies, post_status, binding)
                    if post_identity != pre_identity:
                        if safety_code is None:
                            safety_code = "dedicated_profile_identity_changed"
                except OAuthDiagnosticError as exc:
                    if safety_code is None:
                        safety_code = exc.code
                except OAuthProfileError:
                    # The App Server has already been closed and reaped.  Keep
                    # this local profile-integrity failure distinguishable from
                    # transport/server failures without retaining its detail.
                    if safety_code is None:
                        safety_code = "post_close_profile_rejected"
                except Exception:
                    if safety_code is None:
                        safety_code = "profile_or_runtime_rejected"

                if safety_code is not None:
                    _reject(safety_code)
                if deferred_cancellation:
                    raise asyncio.CancelledError() from None
                if primary_code is not None:
                    _reject(primary_code)
                if model_audit is None or protocol is None:
                    _reject("diagnostic_incomplete")

                # The process is reaped and post-refresh identity is verified
                # before this success record is assembled or either lease exits.
                report = {
                    "schema_version": SCHEMA_VERSION,
                    "ok": True,
                    "policy_sha256": DIAGNOSTIC_POLICY_SHA256,
                    "account": {
                        "chatgpt_type_verified": account_verified,
                        "refresh_requests": 1,
                        "requires_openai_auth_verified": True,
                    },
                    "models": {
                        "catalog_count": model_audit.catalog_count,
                        "catalog_name_sha256": model_audit.catalog_name_sha256,
                        "page_count": model_audit.page_count,
                        "requested_effort_available": model_audit.requested_effort_available,
                        "requested_effort_sha256": hashlib.sha256(
                            REQUIRED_EFFORT.encode()
                        ).hexdigest(),
                        "requested_model_available": model_audit.requested_model_available,
                        "requested_model_sha256": hashlib.sha256(
                            REQUIRED_MODEL.encode()
                        ).hexdigest(),
                    },
                    "profile": {
                        "auth_identity_stable": True,
                        "codex_binding_verified_post": True,
                        "codex_binding_verified_pre": True,
                        "credential_epoch_attested": True,
                        "credential_epoch_sha256": hashlib.sha256(
                            pre_identity.credential_epoch.encode()
                        ).hexdigest(),
                        "credential_epoch_stable": True,
                        "device_login_wrapper_verified": True,
                        "finalized_post": True,
                        "finalized_pre": True,
                    },
                    "runtime": {
                        "app_server_processes": 1,
                        "closed_and_reaped_before_lease_release": True,
                        "codex_sha256_pin_verified": True,
                        "codex_version_pin_verified": True,
                        "lowercase_transport_proxy_count": 2,
                        "proxy_values_recorded": False,
                    },
                    "protocol": protocol,
                    "sensitive_values_recorded": False,
                }
    except OAuthDiagnosticError:
        raise
    except Exception:
        _reject("profile_or_runtime_rejected")
    if report is None:
        _reject("diagnostic_incomplete")
    return report


async def run_oauth_diagnostic(
    config: OAuthDiagnosticConfig,
    *,
    base_env: Mapping[str, str] | None = None,
    dependencies: OAuthDiagnosticDependencies | None = None,
) -> dict[str, Any]:
    """Run a zero-model-turn OAuth/subscription transport diagnostic."""

    source = os.environ if base_env is None else base_env
    input_code: str | None = None
    try:
        _validate_inputs(config, source)
    except OAuthDiagnosticError as exc:
        input_code = exc.code
    except Exception:
        input_code = "profile_or_runtime_rejected"
    if input_code is not None:
        raise OAuthDiagnosticError(input_code) from None

    report, execution_code, cancelled = await _capture_execution(
        config,
        base_env=source,
        dependencies=_default_dependencies() if dependencies is None else dependencies,
    )
    if execution_code is not None:
        # The internal exception and its frames have already been discarded;
        # callers can inspect only this stable public failure.
        raise OAuthDiagnosticError(execution_code) from None
    if cancelled:
        raise asyncio.CancelledError() from None
    if report is None:
        raise OAuthDiagnosticError("diagnostic_incomplete") from None
    return report


async def _capture_execution(
    config: OAuthDiagnosticConfig,
    *,
    base_env: Mapping[str, str],
    dependencies: OAuthDiagnosticDependencies,
) -> tuple[dict[str, Any] | None, str | None, bool]:
    """Collapse private execution failures to one stable code before returning."""

    try:
        report = await _run_locked(
            config,
            base_env=base_env,
            dependencies=dependencies,
        )
    except OAuthDiagnosticError as exc:
        code = exc.code
    except asyncio.CancelledError:
        return None, None, True
    except Exception:
        code = "profile_or_runtime_rejected"
    else:
        return report, None, False
    return None, code, False


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify a dedicated KeynesPatch OAuth profile without running a model turn"
    )
    parser.add_argument("--oauth-profile", required=True, type=Path)
    parser.add_argument("--codex", default="codex")
    parser.add_argument("--codex-sha256", required=True)
    parser.add_argument("--codex-version", required=True)
    parser.add_argument("--timeout", type=float, default=120.0)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    config = OAuthDiagnosticConfig(
        oauth_profile=args.oauth_profile,
        codex=args.codex,
        expected_codex_sha256=args.codex_sha256,
        expected_codex_version=args.codex_version,
        timeout=args.timeout,
    )
    try:
        report = asyncio.run(run_oauth_diagnostic(config))
    except OAuthDiagnosticError as exc:
        failure = {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "failure_code": exc.code,
            "sensitive_values_recorded": False,
        }
        print(_canonical_json(failure))
        return 2
    print(_canonical_json(report))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
