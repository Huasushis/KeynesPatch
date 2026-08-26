import asyncio
import hashlib
import json
from collections.abc import Mapping
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from runner.oauth_diagnostic import (
    DIAGNOSTIC_POLICY_SHA256,
    OAuthDiagnosticConfig,
    OAuthDiagnosticDependencies,
    OAuthDiagnosticError,
    main,
    run_oauth_diagnostic,
)
from runner.oauth_profile import OAuthProfileError

PIN_SHA256 = "a" * 64
PIN_VERSION = "codex-cli test-0.149"
PROFILE_SECRET = "private-profile-path"
PROXY_SECRET = "private-proxy-password"
ACCOUNT_SECRET = "private-account@example.invalid"
MODEL_SECRET = "private model catalog description"
CURSOR_SECRET = "private-pagination-cursor"
ERROR_SECRET = "private raw exception detail"
EPOCH_SECRET = "419d82fe-3ca6-4e65-a9fd-0e4546cb34ad"


def _status(
    root: Path,
    *,
    inode: int = 23,
    provenance: str = "device-login-wrapper",
    credential_epoch: str | None = EPOCH_SECRET,
) -> SimpleNamespace:
    return SimpleNamespace(
        root=root,
        profile_uuid="private-profile-uuid",
        credential_epoch=credential_epoch,
        auth_device=17,
        auth_inode=inode,
        codex_binary_basename="codex",
        codex_sha256=PIN_SHA256,
        codex_version=PIN_VERSION,
        seal_phase="finalized",
        provenance_mode=provenance,
    )


def _model(name: str, *, effort: str = "max") -> dict[str, Any]:
    return {
        "defaultReasoningEffort": effort,
        "description": MODEL_SECRET,
        "displayName": "private display name",
        "id": "private-model-id",
        "model": name,
        "supportedReasoningEfforts": [],
    }


class FakeLease:
    def __init__(self, root: Path, events: list[str]) -> None:
        self.root = root
        self.events = events
        self.active = True

    def assert_active_lease(self) -> None:
        assert self.active
        self.events.append("lease-assert")


class FakeClient:
    def __init__(
        self,
        events: list[str],
        model_pages: list[dict[str, Any]],
        *,
        account_response: Mapping[str, Any] | BaseException | None = None,
        close_error: Exception | None = None,
        telemetry_account_count: int = 1,
    ) -> None:
        self.events = events
        self.model_pages = model_pages
        self.account_response = account_response or {
            "requiresOpenaiAuth": True,
            "account": {
                "type": "chatgpt",
                "email": ACCOUNT_SECRET,
                "planType": "private-plan",
                "id": "private-account-id",
            },
        }
        self.close_error = close_error
        self.telemetry_account_count = telemetry_account_count
        self.reap_on_close = True
        self.requests: list[tuple[str, dict[str, Any], float | None]] = []
        self.model_page_index = 0
        self.process: object | None = object()

    async def start(self) -> dict[str, Any]:
        self.events.append("client-start")
        return {"privateInitializationId": "must-not-be-retained"}

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        copied = dict(params or {})
        self.requests.append((method, copied, timeout))
        self.events.append(f"request:{method}")
        if method == "account/read":
            if isinstance(self.account_response, BaseException):
                raise self.account_response
            return dict(self.account_response)
        if method == "model/list":
            response = self.model_pages[self.model_page_index]
            self.model_page_index += 1
            return response
        raise AssertionError("unexpected fake RPC")

    async def close(self) -> None:
        self.events.append("client-close")
        if self.reap_on_close:
            self.process = None
        if self.close_error is not None:
            raise self.close_error

    def protocol_telemetry(self) -> dict[str, dict[str, int]]:
        return {
            "client_requests": {
                "initialize": 1,
                "account/read": self.telemetry_account_count,
                "model/list": self.model_page_index,
            },
            "notifications": {"private/notification-name": 2},
            "server_requests": {},
            "transport": {
                "invalid_json_lines": 0,
                "responses": 2 + self.model_page_index,
            },
        }


def _dependencies(
    tmp_path: Path,
    *,
    statuses: list[SimpleNamespace] | None = None,
    model_pages: list[dict[str, Any]] | None = None,
    account_response: Mapping[str, Any] | BaseException | None = None,
    close_error: Exception | None = None,
    telemetry_account_count: int = 1,
    reap_on_close: bool = True,
    runtime_proxy_override: Mapping[str, str] | None = None,
    post_validate_error: BaseException | None = None,
) -> tuple[OAuthDiagnosticDependencies, list[str], FakeClient, Path]:
    events: list[str] = []
    profile = tmp_path / PROFILE_SECRET
    status_values = list(statuses or [_status(profile), _status(profile)])
    pages = model_pages or [
        {
            "data": [_model("other-model", effort="low")],
            "nextCursor": CURSOR_SECRET,
        },
        {"data": [_model("gpt-5.6-luna")], "nextCursor": None},
    ]
    client = FakeClient(
        events,
        pages,
        account_response=account_response,
        close_error=close_error,
        telemetry_account_count=telemetry_account_count,
    )
    client.reap_on_close = reap_on_close
    lease = FakeLease(profile, events)

    @contextmanager
    def lock_profile(*_args: object, **kwargs: object):
        assert kwargs["require_formal"] is True
        events.append("lock-enter")
        try:
            yield lease
        finally:
            lease.active = False
            events.append("lock-exit")

    @contextmanager
    def make_runtime(*_args: object, **kwargs: object):
        assert kwargs["oauth_profile"] is lease
        assert kwargs["expected_codex_sha256"] == PIN_SHA256
        assert kwargs["expected_codex_version"] == PIN_VERSION
        events.append("runtime-enter")
        runtime_proxies = {
            "http_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080",
            "https_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080",
        }
        if runtime_proxy_override is not None:
            runtime_proxies = dict(runtime_proxy_override)
        runtime = SimpleNamespace(
            argv=("/private/codex", "app-server"),
            env=runtime_proxies,
            home=tmp_path / "private-runtime-home",
            pass_fds=(99,),
            manifest={
                "codex": {
                    "binary_basename": "codex",
                    "sha256": PIN_SHA256,
                    "version": PIN_VERSION,
                    "sha256_pin_verified": True,
                    "version_pin_verified": True,
                },
                "environment": {
                    "transport_proxy_keys_present": ["http_proxy", "https_proxy"],
                    "transport_proxy_values_recorded": False,
                    "transport_proxy_exposed_to_model_shell": False,
                },
            },
        )
        try:
            yield runtime
        finally:
            events.append("runtime-exit")

    def validate_profile(*_args: object, **kwargs: object) -> SimpleNamespace:
        assert kwargs["require_formal"] is True
        phase = "pre" if len(status_values) == 2 else "post"
        events.append(f"validate-{phase}")
        if phase == "post" and post_validate_error is not None:
            raise post_validate_error
        return status_values.pop(0)

    def verify_binding(_status_value: object, **kwargs: object) -> None:
        assert kwargs == {
            "binary_basename": "codex",
            "sha256": PIN_SHA256,
            "version": PIN_VERSION,
        }
        events.append("verify-binding")

    def make_client(_runtime: object, timeout: float) -> FakeClient:
        assert timeout == 7
        events.append("client-created")
        return client

    dependencies = OAuthDiagnosticDependencies(
        lock_profile=lock_profile,
        make_runtime=make_runtime,
        validate_profile=validate_profile,
        verify_binding=verify_binding,
        make_client=make_client,
        client_reaped=lambda candidate: candidate.process is None,
    )
    return dependencies, events, client, profile


def _config(profile: Path) -> OAuthDiagnosticConfig:
    return OAuthDiagnosticConfig(
        oauth_profile=profile,
        codex="/private/codex",
        expected_codex_sha256=PIN_SHA256,
        expected_codex_version=PIN_VERSION,
        timeout=7,
    )


def _env() -> dict[str, str]:
    return {
        "PATH": "/private/bin",
        "http_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080",
        "https_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080",
        "HTTP_PROXY": "uppercase-is-ignored",
        "HTTPS_PROXY": "uppercase-is-ignored",
    }


def test_success_refreshes_once_paginates_and_emits_only_safe_aggregates(tmp_path: Path):
    dependencies, events, client, profile = _dependencies(tmp_path)

    result = asyncio.run(
        run_oauth_diagnostic(
            _config(profile),
            base_env=_env(),
            dependencies=dependencies,
        )
    )

    assert result["ok"] is True
    assert result["policy_sha256"] == DIAGNOSTIC_POLICY_SHA256
    assert result["account"] == {
        "chatgpt_type_verified": True,
        "refresh_requests": 1,
        "requires_openai_auth_verified": True,
    }
    assert result["models"]["catalog_count"] == 2
    assert result["models"]["page_count"] == 2
    assert result["models"]["requested_model_available"] is True
    assert result["models"]["requested_effort_available"] is True
    assert result["runtime"]["closed_and_reaped_before_lease_release"] is True
    assert result["profile"]["credential_epoch_attested"] is True
    assert result["profile"]["credential_epoch_stable"] is True
    assert (
        result["profile"]["credential_epoch_sha256"]
        == hashlib.sha256(EPOCH_SECRET.encode()).hexdigest()
    )
    assert result["protocol"] == {
        "account_read_requests": 1,
        "client_requests": 4,
        "initialize_requests": 1,
        "invalid_json_lines": 0,
        "model_list_requests": 2,
        "notifications": 2,
        "responses": 4,
        "server_requests": 0,
    }

    assert [request for request in client.requests if request[0] == "account/read"] == [
        ("account/read", {"refreshToken": True}, 7.0)
    ]
    assert [request for request in client.requests if request[0] == "model/list"] == [
        ("model/list", {"includeHidden": True, "limit": 100}, 7.0),
        (
            "model/list",
            {"includeHidden": True, "limit": 100, "cursor": CURSOR_SECRET},
            7.0,
        ),
    ]
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("runtime-exit")
    assert events.index("runtime-exit") < events.index("lock-exit")
    assert events.count("verify-binding") == 2

    public = json.dumps(result, sort_keys=True)
    for forbidden in (
        str(profile),
        PROFILE_SECRET,
        PROXY_SECRET,
        ACCOUNT_SECRET,
        MODEL_SECRET,
        CURSOR_SECRET,
        ERROR_SECRET,
        EPOCH_SECRET,
        "private-account-id",
        "private-model-id",
        "private/notification-name",
        "gpt-5.6-luna",
    ):
        assert forbidden not in public
    assert result["models"]["requested_model_sha256"] == hashlib.sha256(b"gpt-5.6-luna").hexdigest()


@pytest.mark.parametrize(
    "base_env",
    [
        {},
        {"http_proxy": "http://proxy.invalid"},
        {"https_proxy": "http://proxy.invalid"},
        {"HTTP_PROXY": "http://proxy.invalid", "HTTPS_PROXY": "http://proxy.invalid"},
        {"http_proxy": "", "https_proxy": "http://proxy.invalid"},
    ],
)
def test_lowercase_proxies_are_required_before_any_profile_operation(
    tmp_path: Path,
    base_env: dict[str, str],
):
    dependencies, events, _client, profile = _dependencies(tmp_path)

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=base_env,
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "lowercase_transport_proxy_required"
    assert events == []


def test_only_device_login_wrapper_provenance_can_start_an_app_server(tmp_path: Path):
    profile = tmp_path / PROFILE_SECRET
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        statuses=[_status(profile, provenance="acknowledged-existing")],
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "dedicated_profile_provenance_rejected"
    assert "runtime-enter" not in events
    assert "client-start" not in events
    assert events[-1] == "lock-exit"


@pytest.mark.parametrize(
    "credential_epoch",
    [
        None,
        "",
        "not-a-uuid",
        EPOCH_SECRET.upper(),
        "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
    ],
)
def test_missing_or_noncanonical_credential_epoch_rejects_formal_diagnostic(
    tmp_path: Path,
    credential_epoch: str | None,
):
    profile = tmp_path / PROFILE_SECRET
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        statuses=[_status(profile, credential_epoch=credential_epoch)],
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "dedicated_profile_provenance_rejected"
    assert "runtime-enter" not in events
    assert "client-start" not in events
    assert events[-1] == "lock-exit"


def test_account_details_are_discarded_and_raw_rpc_errors_are_suppressed(tmp_path: Path):
    private_exception = RuntimeError(f"{ERROR_SECRET} at /{PROFILE_SECRET}")
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        account_response=private_exception,
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "account_refresh_rpc_failed"
    assert ERROR_SECRET not in repr(caught.value)
    assert PROFILE_SECRET not in repr(caught.value)
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    frame_names: list[str] = []
    traceback = caught.value.__traceback__
    while traceback is not None:
        frame_names.append(traceback.tb_frame.f_code.co_name)
        traceback = traceback.tb_next
    assert "_read_account" not in frame_names
    assert "_run_locked" not in frame_names
    assert "_capture_execution" not in frame_names
    assert events.index("client-close") < events.index("runtime-exit")
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("runtime-exit")
    assert events.index("runtime-exit") < events.index("lock-exit")


def test_cancellation_is_deferred_until_reap_and_post_profile_checks(tmp_path: Path):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        account_response=asyncio.CancelledError(ERROR_SECRET),
    )

    with pytest.raises(asyncio.CancelledError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert ERROR_SECRET not in str(caught.value)
    assert ERROR_SECRET not in repr(caught.value)
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    frame_names: list[str] = []
    traceback = caught.value.__traceback__
    while traceback is not None:
        frame_names.append(traceback.tb_frame.f_code.co_name)
        traceback = traceback.tb_next
    assert "_read_account" not in frame_names
    assert "_run_locked" not in frame_names
    assert "_capture_execution" not in frame_names
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("runtime-exit")
    assert events.index("runtime-exit") < events.index("lock-exit")


@pytest.mark.parametrize(
    ("model_pages", "expected_code"),
    [
        (
            [{"data": [_model("not-the-requested-model")], "nextCursor": None}],
            "required_model_unavailable",
        ),
        (
            [{"data": [_model("gpt-5.6-luna", effort="xhigh")], "nextCursor": None}],
            "required_effort_unavailable",
        ),
    ],
)
def test_requested_model_and_max_effort_are_both_mandatory(
    tmp_path: Path,
    model_pages: list[dict[str, Any]],
    expected_code: str,
):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        model_pages=model_pages,
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == expected_code
    assert events.index("client-close") < events.index("lock-exit")


def test_max_effort_may_be_advertised_as_a_reasoning_effort_option(tmp_path: Path):
    target = _model("gpt-5.6-luna", effort="medium")
    target["supportedReasoningEfforts"] = [{"description": MODEL_SECRET, "reasoningEffort": "max"}]
    dependencies, _events, _client, profile = _dependencies(
        tmp_path,
        model_pages=[{"data": [target], "nextCursor": None}],
    )

    result = asyncio.run(
        run_oauth_diagnostic(
            _config(profile),
            base_env=_env(),
            dependencies=dependencies,
        )
    )

    assert result["models"]["requested_effort_available"] is True
    assert MODEL_SECRET not in json.dumps(result)


def test_cursor_cycles_fail_closed_without_retaining_cursor(tmp_path: Path):
    pages = [
        {"data": [_model("first-model")], "nextCursor": CURSOR_SECRET},
        {"data": [_model("gpt-5.6-luna")], "nextCursor": CURSOR_SECRET},
    ]
    dependencies, _events, _client, profile = _dependencies(tmp_path, model_pages=pages)

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "model_catalog_malformed"
    assert CURSOR_SECRET not in repr(caught.value)


def test_failed_catalog_still_requires_reap_and_post_profile_verification(tmp_path: Path):
    pages = [{"data": [_model("not-requested")], "nextCursor": None}]
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        model_pages=pages,
        reap_on_close=False,
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "app_server_not_reaped"
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("runtime-exit")
    assert events.index("runtime-exit") < events.index("lock-exit")


def test_post_identity_failure_takes_priority_after_account_rpc_failure(tmp_path: Path):
    profile = tmp_path / PROFILE_SECRET
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        statuses=[_status(profile, inode=23), _status(profile, inode=24)],
        account_response=RuntimeError(ERROR_SECRET),
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "dedicated_profile_identity_changed"
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("lock-exit")


def test_post_refresh_inode_change_is_detected_after_process_reap(tmp_path: Path):
    profile = tmp_path / PROFILE_SECRET
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        statuses=[_status(profile, inode=23), _status(profile, inode=24)],
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "dedicated_profile_identity_changed"
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("lock-exit")


def test_post_refresh_epoch_change_is_detected_after_process_reap(tmp_path: Path):
    profile = tmp_path / PROFILE_SECRET
    next_epoch = "0d7d536c-d472-4b91-a79e-d25b90c394fa"
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        statuses=[
            _status(profile, credential_epoch=EPOCH_SECRET),
            _status(profile, credential_epoch=next_epoch),
        ],
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "dedicated_profile_identity_changed"
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("lock-exit")


def test_protocol_counts_prove_account_refresh_was_sent_exactly_once(tmp_path: Path):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        telemetry_account_count=2,
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "protocol_request_count_rejected"
    assert events.index("client-close") < events.index("lock-exit")


@pytest.mark.parametrize(
    "runtime_proxies",
    [
        {"http_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080"},
        {
            "http_proxy": f"http://user:{PROXY_SECRET}@proxy.invalid:8080",
            "https_proxy": "http://different-proxy.invalid:8080",
        },
    ],
)
def test_transport_proxies_must_reach_the_isolated_app_server_unchanged(
    tmp_path: Path,
    runtime_proxies: dict[str, str],
):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        runtime_proxy_override=runtime_proxies,
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "runtime_transport_proxy_rejected"
    assert "client-created" not in events
    assert "client-start" not in events
    assert events[-2:] == ["runtime-exit", "lock-exit"]


def test_close_failure_is_redacted_and_profile_lease_still_unwinds(tmp_path: Path):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        close_error=RuntimeError(f"{ERROR_SECRET} at /{PROFILE_SECRET}"),
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "app_server_close_failed"
    assert ERROR_SECRET not in repr(caught.value)
    assert events[-2:] == ["runtime-exit", "lock-exit"]


def test_post_close_local_profile_rejection_has_a_distinct_content_safe_code(
    tmp_path: Path,
):
    dependencies, events, _client, profile = _dependencies(
        tmp_path,
        post_validate_error=OAuthProfileError(f"{ERROR_SECRET} at /{PROFILE_SECRET}"),
    )

    with pytest.raises(OAuthDiagnosticError) as caught:
        asyncio.run(
            run_oauth_diagnostic(
                _config(profile),
                base_env=_env(),
                dependencies=dependencies,
            )
        )

    assert caught.value.code == "post_close_profile_rejected"
    assert ERROR_SECRET not in repr(caught.value)
    assert PROFILE_SECRET not in repr(caught.value)
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None
    assert events.index("client-close") < events.index("validate-post")
    assert events.index("validate-post") < events.index("runtime-exit")
    assert events.index("runtime-exit") < events.index("lock-exit")


def test_cli_failure_is_content_safe(monkeypatch, capsys, tmp_path: Path):
    async def fail(_config: OAuthDiagnosticConfig):
        raise OAuthDiagnosticError(ERROR_SECRET)

    monkeypatch.setattr("runner.oauth_diagnostic.run_oauth_diagnostic", fail)

    exit_code = main(
        [
            "--oauth-profile",
            str(tmp_path / PROFILE_SECRET),
            "--codex-sha256",
            PIN_SHA256,
            "--codex-version",
            PIN_VERSION,
        ]
    )

    output = capsys.readouterr().out
    assert exit_code == 2
    assert json.loads(output) == {
        "schema_version": 1,
        "ok": False,
        "failure_code": "profile_or_runtime_rejected",
        "sensitive_values_recorded": False,
    }
    assert ERROR_SECRET not in output
    assert PROFILE_SECRET not in output


def test_cli_reports_only_the_stable_post_close_profile_code(
    monkeypatch,
    capsys,
    tmp_path: Path,
):
    async def fail(_config: OAuthDiagnosticConfig):
        raise OAuthDiagnosticError("post_close_profile_rejected")

    monkeypatch.setattr("runner.oauth_diagnostic.run_oauth_diagnostic", fail)

    exit_code = main(
        [
            "--oauth-profile",
            str(tmp_path / PROFILE_SECRET),
            "--codex-sha256",
            PIN_SHA256,
            "--codex-version",
            PIN_VERSION,
        ]
    )

    output = capsys.readouterr().out
    assert exit_code == 2
    assert json.loads(output) == {
        "schema_version": 1,
        "ok": False,
        "failure_code": "post_close_profile_rejected",
        "sensitive_values_recorded": False,
    }
    assert PROFILE_SECRET not in output
