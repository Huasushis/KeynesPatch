import asyncio
import copy
import hashlib
import json
import shlex
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from runner.codex_isolation import (
    ManagedProjectTrust,
    _install_managed_project_trust,
    _remove_managed_project_trust,
)
from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_SYSTEM_SKILLS_SHA256,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
    SCHEMA_VERSION,
    CodexPreflightError,
    audit_clean_app_server,
    audit_loaded_thread_surface,
    names_sha256,
)

EXPECTED_CONFIG_ALLOWLIST_SHA256 = (
    "40620057ace92e0ad4614011966f387ed92ab520e2c041bc702d45982533d55d"
)
EXPECTED_CODEX_0_149_SYSTEM_SKILLS_SHA256 = (
    "3e5088630da0648ec2b9a421e7d3e141f6f290c83655e084b8bd9c042d6702e6"
)
EXPECTED_LOADED_THREAD_SURFACE_POLICY_SHA256 = (
    "26e8f36cceb3a46f58d40a98ff7de542021c43fd3c2a4417a0a20b8fd11add3b"
)


class FakeClient:
    def __init__(self, responses: dict[str, object]) -> None:
        self.responses = responses
        self.requests: list[tuple[str, dict[str, Any], float | None]] = []
        self._positions: dict[str, int] = {}

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        self.requests.append((method, params or {}, timeout))
        response = self.responses[method]
        if isinstance(response, list):
            position = self._positions.get(method, 0)
            self._positions[method] = position + 1
            response = response[position]
        if isinstance(response, BaseException):
            raise response
        assert isinstance(response, dict)
        return copy.deepcopy(response)


def _git(repo: Path, *arguments: str) -> None:
    subprocess.run(
        ("git", "-C", str(repo), *arguments),
        check=True,
        capture_output=True,
        text=True,
    )


def _git_output(repo: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ("git", "-C", str(repo), *arguments),
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _repo(tmp_path: Path) -> tuple[Path, Path]:
    repo = tmp_path / "worktree"
    repo.mkdir()
    _git(repo, "init", "-q")
    instructions = repo / "AGENTS.md"
    instructions.write_text("repository-owned instructions\n", encoding="utf-8")
    _git(repo, "add", "AGENTS.md")
    _git(
        repo,
        "-c",
        "user.name=Preflight Test",
        "-c",
        "user.email=preflight@example.invalid",
        "commit",
        "-qm",
        "fixture",
    )
    return repo.resolve(), instructions.resolve()


def _model_row(name: str) -> dict[str, Any]:
    return {
        "defaultReasoningEffort": "max",
        "description": "private catalog prose",
        "displayName": "GPT Private Display Name",
        "hidden": False,
        "id": f"{name}-id",
        "isDefault": False,
        "model": name,
        "supportedReasoningEfforts": [],
    }


def _system_skills_root(
    workspace: Path,
    names: tuple[str, ...] = ("imagegen", "openai-docs"),
) -> Path:
    root = workspace.parent / "dedicated-oauth-profile" / "skills" / ".system"
    root.mkdir(parents=True, exist_ok=True)
    for name in names:
        directory = root / name
        directory.mkdir(exist_ok=True)
        skill = directory / "SKILL.md"
        if not skill.exists():
            skill.write_text(f"# {name}\n", encoding="utf-8")
    return root.resolve(strict=True)


def _responses(workspace: Path) -> dict[str, object]:
    private_root = "/private/user/codex-home"
    system_skills_root = _system_skills_root(workspace)
    return {
        "config/read": {
            "config": {
                "developer_instructions": None,
                "instructions": None,
                "model_provider": "openai",
            },
            "layers": [
                {
                    "config": {},
                    "name": {
                        "file": "/opt/codex/defaults.toml",
                        "type": "packagedDefaults",
                    },
                    "version": "1",
                },
                {
                    "config": {},
                    "name": {"file": f"{private_root}/config.toml", "type": "user"},
                    "version": "1",
                },
                {
                    "config": {},
                    "name": {"file": "/private/system/config.toml", "type": "system"},
                    "version": "1",
                },
                {
                    "config": {
                        "agents": {"enabled": False},
                        "allow_login_shell": False,
                        "analytics": {"enabled": False},
                        "apps": {"_default": {"enabled": False}},
                        "check_for_update_on_startup": False,
                        "cli_auth_credentials_store": "file",
                        "default_permissions": "keynespatch",
                        "features": {
                            "apps": False,
                            "code_mode": True,
                            "plugins": False,
                            "skills": False,
                        },
                        "feedback": {"enabled": False},
                        "forced_login_method": "chatgpt",
                        "mcp_servers": {},
                        "permissions": {"keynespatch": {"network": {"enabled": False}}},
                        "shell_environment_policy": {
                            "experimental_use_profile": False,
                            "ignore_default_excludes": False,
                            "inherit": "none",
                            "set": {"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"},
                        },
                        "skills": {"config": []},
                        "tools": {"view_image": False, "web_search": False},
                        "web_search": "disabled",
                    },
                    "name": {"type": "sessionFlags"},
                    "version": "1",
                },
            ],
            "origins": {
                "features.apps": {
                    "name": {"type": "sessionFlags"},
                    "version": "1",
                },
                "model_provider": {
                    "name": {
                        "file": "/opt/codex/defaults.toml",
                        "type": "packagedDefaults",
                    },
                    "version": "1",
                },
            },
        },
        "skills/list": {
            "data": [
                {
                    "cwd": str(workspace),
                    "errors": [],
                    "skills": [
                        {
                            "description": "private skill description",
                            "enabled": True,
                            "name": "imagegen",
                            "path": str(system_skills_root / "imagegen" / "SKILL.md"),
                            "scope": "system",
                        },
                        {
                            "description": "private docs skill description",
                            "enabled": True,
                            "name": "openai-docs",
                            "path": str(system_skills_root / "openai-docs" / "SKILL.md"),
                            "scope": "system",
                        },
                    ],
                }
            ]
        },
        "hooks/list": {
            "data": [{"cwd": str(workspace), "errors": [], "hooks": [], "warnings": []}]
        },
        "app/installed": {
            "apps": [
                {
                    "callable": False,
                    "enabled": False,
                    "id": "private-disabled-app",
                    "runtimeName": "private app metadata",
                }
            ]
        },
        "plugin/installed": {
            "marketplaceLoadErrors": [],
            "marketplaces": [
                {
                    "name": "private-marketplace",
                    "plugins": [
                        {
                            "authPolicy": "ON_USE",
                            "enabled": False,
                            "id": "private-uninstalled-plugin",
                            "installPolicy": "AVAILABLE",
                            "installed": False,
                            "name": "private plugin metadata",
                            "source": {"type": "remote"},
                        }
                    ],
                }
            ],
        },
        "mcpServerStatus/list": {"data": [], "nextCursor": None},
        "account/read": {
            "account": {
                "email": "private@example.invalid",
                "planType": "pro",
                "type": "chatgpt",
            },
            "requiresOpenaiAuth": True,
        },
        "model/list": {
            "data": [_model_row("gpt-5.6-luna")],
            "nextCursor": None,
        },
    }


@contextmanager
def _active_project_trust(
    tmp_path: Path,
    workspace: Path,
) -> Iterator[ManagedProjectTrust]:
    profile = tmp_path / "managed-trust-profile"
    profile.mkdir(mode=0o700)
    trust = _install_managed_project_trust(
        profile.resolve(strict=True),
        (workspace.resolve(strict=True),),
    )
    try:
        yield trust
    finally:
        _remove_managed_project_trust(trust)


def _install_trust_response(
    responses: dict[str, object],
    trust: ManagedProjectTrust,
) -> None:
    config_response = responses["config/read"]
    assert isinstance(config_response, dict)
    config = config_response["config"]
    layers = config_response["layers"]
    origins = config_response["origins"]
    assert isinstance(config, dict)
    assert isinstance(layers, list)
    assert isinstance(origins, dict)

    expected = trust.expected_config()
    source = {
        "file": str(trust.config_path),
        "profile": None,
        "type": "user",
    }
    config.update(copy.deepcopy(expected))
    layers[1] = {
        "config": copy.deepcopy(expected),
        "name": copy.deepcopy(source),
        "version": "1",
    }
    root = trust.project_roots[0]
    origins[f"projects.{root}.trust_level"] = {
        "name": copy.deepcopy(source),
        "version": "1",
    }


def _replace_trust_origin(response: dict[str, object], trust: ManagedProjectTrust) -> None:
    origins = response["origins"]
    assert isinstance(origins, dict)
    exact_key = f"projects.{trust.project_roots[0]}.trust_level"
    metadata = origins.pop(exact_key)
    origins["projects./private/other-root.trust_level"] = metadata


def _add_user_setting(response: dict[str, object], _trust: ManagedProjectTrust) -> None:
    layers = response["layers"]
    assert isinstance(layers, list)
    layer = layers[1]
    assert isinstance(layer, dict)
    config = layer["config"]
    assert isinstance(config, dict)
    config["model"] = "private-model"


def _audit(
    client: FakeClient,
    workspace: Path,
    *,
    instruction_sources: tuple[Path, ...] = (),
    allowed_system_skills: tuple[str, ...] = ("imagegen", "openai-docs"),
    expected_system_skills_root: Path | None = None,
    thread_id: str | None = "thread-clean",
    refresh_account: bool = False,
    target_model: str | None = "gpt-5.6-luna",
    target_effort: str | None = "max",
) -> dict[str, Any]:
    system_skills_root = (
        _system_skills_root(workspace, allowed_system_skills)
        if expected_system_skills_root is None
        else expected_system_skills_root
    )
    return asyncio.run(
        audit_clean_app_server(
            client,
            workspace=workspace,
            instruction_sources=instruction_sources,
            expected_system_skills_root=system_skills_root,
            allowed_system_skills=allowed_system_skills,
            thread_id=thread_id,
            refresh_account=refresh_account,
            target_model=target_model,
            target_effort=target_effort,
            timeout=7,
        )
    )


def _loaded_thread_audit(
    client: FakeClient,
    workspace: Path,
    *,
    thread_id: Any = "thread-clean",
    allowed_system_skills: tuple[str, ...] = ("imagegen", "openai-docs"),
    expected_system_skills_root: Path | None = None,
    managed_project_trust: ManagedProjectTrust | None = None,
) -> dict[str, Any]:
    system_skills_root = (
        _system_skills_root(workspace, allowed_system_skills)
        if expected_system_skills_root is None
        else expected_system_skills_root
    )
    return asyncio.run(
        audit_loaded_thread_surface(
            client,
            workspace=workspace,
            thread_id=thread_id,
            expected_system_skills_root=system_skills_root,
            managed_project_trust=managed_project_trust,
            allowed_system_skills=allowed_system_skills,
            timeout=7,
        )
    )


def test_clean_audit_uses_0149_rpc_shapes_and_returns_only_safe_aggregates(tmp_path: Path):
    workspace, instructions = _repo(tmp_path)
    client = FakeClient(_responses(workspace))

    result = _audit(client, workspace, instruction_sources=(instructions,))

    assert result["ok"] is True
    assert result["schema_version"] == SCHEMA_VERSION == 2
    assert CONFIG_ALLOWLIST_SHA256 == EXPECTED_CONFIG_ALLOWLIST_SHA256
    assert result["config"]["allowlist_sha256"] == EXPECTED_CONFIG_ALLOWLIST_SHA256
    assert result["skills"] == {
        "count": 2,
        "scope_counts": {"system": 2},
        "name_sha256": names_sha256(("imagegen", "openai-docs")),
    }
    assert result["hooks"]["count"] == 0
    assert result["apps"]["count"] == 1
    assert result["apps"]["enabled_count"] == 0
    assert result["apps"]["callable_count"] == 0
    assert result["plugins"]["count"] == 0
    assert result["mcp_servers"]["count"] == 0
    assert result["account"] == {
        "account_type": "chatgpt",
        "available": True,
        "count": 1,
        "refresh_requested": False,
        "refresh_verified": False,
        "type_verified": True,
    }
    assert result["models"]["count"] == 1
    assert result["models"]["target_model_verified"] is True
    assert result["models"]["target_effort_verified"] is True
    assert result["instruction_sources"]["files"] == [
        {
            "relative_path": "AGENTS.md",
            "scope": "workspace",
            "sha256": hashlib.sha256(instructions.read_bytes()).hexdigest(),
        }
    ]

    assert [(method, params) for method, params, _timeout in client.requests] == [
        ("config/read", {"cwd": str(workspace), "includeLayers": True}),
        ("skills/list", {"cwds": [str(workspace)], "forceReload": True}),
        ("hooks/list", {"cwds": [str(workspace)]}),
        ("app/installed", {"forceRefresh": True, "threadId": "thread-clean"}),
        ("plugin/installed", {"cwds": [str(workspace)]}),
        (
            "mcpServerStatus/list",
            {"detail": "toolsAndAuthOnly", "limit": 100, "threadId": "thread-clean"},
        ),
        ("account/read", {"refreshToken": False}),
        ("model/list", {"includeHidden": True, "limit": 100}),
    ]
    assert all(timeout == 7 for _method, _params, timeout in client.requests)

    public_json = json.dumps(result, sort_keys=True)
    for private_value in (
        str(workspace),
        "/private/user/codex-home",
        "oauth-credential-must-not-leak",
        "private-http-proxy",
        "private-https-proxy",
        "private@example.invalid",
        "private skill description",
        "private catalog prose",
        "private-disabled-app",
        "gpt-5.6-luna",
        str(_system_skills_root(workspace)),
    ):
        assert private_value not in public_json


def test_formal_account_refresh_is_explicit_and_content_safe(tmp_path: Path) -> None:
    workspace, _instructions = _repo(tmp_path)
    client = FakeClient(_responses(workspace))

    result = _audit(client, workspace, refresh_account=True)

    assert result["account"] == {
        "account_type": "chatgpt",
        "available": True,
        "count": 1,
        "refresh_requested": True,
        "refresh_verified": True,
        "type_verified": True,
    }
    assert ("account/read", {"refreshToken": True}) in [
        (method, params) for method, params, _timeout in client.requests
    ]


@pytest.mark.parametrize(
    ("catalog", "model_verified", "effort_verified"),
    [
        ([_model_row("different-model")], False, False),
        ([_model_row("gpt-5.6-luna") | {"defaultReasoningEffort": "high"}], True, False),
        (
            [
                _model_row("gpt-5.6-luna")
                | {
                    "defaultReasoningEffort": "high",
                    "supportedReasoningEfforts": [
                        {"description": "private effort prose", "reasoningEffort": "max"}
                    ],
                }
            ],
            True,
            True,
        ),
    ],
)
def test_target_model_and_effort_are_verified_without_persisting_identity(
    tmp_path: Path,
    catalog: list[dict[str, Any]],
    model_verified: bool,
    effort_verified: bool,
) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["model/list"] = {"data": catalog, "nextCursor": None}

    result = _audit(FakeClient(responses), workspace)

    assert result["models"]["target_model_verified"] is model_verified
    assert result["models"]["target_effort_verified"] is effort_verified
    serialized = json.dumps(result, sort_keys=True)
    assert "gpt-5.6-luna" not in serialized
    assert "private effort prose" not in serialized


def test_target_model_effort_pair_and_catalog_shape_fail_closed(tmp_path: Path) -> None:
    workspace, _instructions = _repo(tmp_path)
    with pytest.raises(ValueError, match="provided together"):
        _audit(FakeClient(_responses(workspace)), workspace, target_effort=None)

    responses = _responses(workspace)
    responses["model/list"] = {
        "data": [
            _model_row("gpt-5.6-luna")
            | {"supportedReasoningEfforts": [{"description": "private malformed"}]}
        ],
        "nextCursor": None,
    }
    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(responses), workspace)
    assert caught.value.code == "models_response_malformed"
    assert "private malformed" not in repr(caught.value)


def test_loaded_thread_audit_is_thread_scoped_paginated_and_content_safe(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["mcpServerStatus/list"] = [
        {"data": [], "nextCursor": "private-thread-mcp-cursor"},
        {"data": [], "nextCursor": None},
    ]
    client = FakeClient(responses)

    result = _loaded_thread_audit(client, workspace)

    assert result["ok"] is True
    assert result["thread_scoped"] is True
    assert result["workspace_rechecked"] is True
    assert (
        result["policy_sha256"]
        == LOADED_THREAD_SURFACE_POLICY_SHA256
        == EXPECTED_LOADED_THREAD_SURFACE_POLICY_SHA256
    )
    assert result["apps"] == {
        "count": 1,
        "enabled_count": 0,
        "callable_count": 0,
        "scope_counts": {"thread": 1},
        "name_sha256": names_sha256(("private-disabled-app",)),
    }
    assert result["mcp_servers"] == {
        "count": 0,
        "scope_counts": {},
        "name_sha256": names_sha256(()),
    }
    assert [(method, params) for method, params, _timeout in client.requests] == [
        ("config/read", {"cwd": str(workspace), "includeLayers": True}),
        ("skills/list", {"cwds": [str(workspace)], "forceReload": True}),
        ("hooks/list", {"cwds": [str(workspace)]}),
        ("app/installed", {"forceRefresh": True, "threadId": "thread-clean"}),
        ("plugin/installed", {"cwds": [str(workspace)]}),
        (
            "mcpServerStatus/list",
            {"detail": "toolsAndAuthOnly", "limit": 100, "threadId": "thread-clean"},
        ),
        (
            "mcpServerStatus/list",
            {
                "cursor": "private-thread-mcp-cursor",
                "detail": "toolsAndAuthOnly",
                "limit": 100,
                "threadId": "thread-clean",
            },
        ),
    ]
    assert all(timeout == 7 for _method, _params, timeout in client.requests)

    public_json = json.dumps(result, sort_keys=True)
    for private_value in (
        "thread-clean",
        "private-thread-mcp-cursor",
        "private-disabled-app",
        str(workspace),
        "/private/user/codex-home",
        "oauth-credential-must-not-leak",
        "private-http-proxy",
        "private-https-proxy",
        str(_system_skills_root(workspace)),
    ):
        assert private_value not in public_json


def test_loaded_thread_accepts_only_exact_live_trust_user_config(tmp_path: Path) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)

    with _active_project_trust(tmp_path, workspace) as trust:
        _install_trust_response(responses, trust)
        result = _loaded_thread_audit(
            FakeClient(responses),
            workspace,
            managed_project_trust=trust,
        )

        assert result["config"] == {
            "allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
            "layer_count": 4,
            "layer_scope_counts": {
                "packagedDefaults": 1,
                "sessionFlags": 1,
                "system": 1,
                "user": 1,
            },
            "managed_project_paths_recorded": False,
            "managed_project_trust_count": 1,
            "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
            "managed_project_trust_verified": True,
            "origin_count": 3,
            "origin_scope_counts": {
                "packagedDefaults": 1,
                "sessionFlags": 1,
                "user": 1,
            },
        }
        public_json = json.dumps(result, sort_keys=True)
        assert str(workspace) not in public_json
        assert str(trust.config_path.parent) not in public_json


def test_global_and_unbound_loaded_audits_reject_trust_user_config(tmp_path: Path) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)

    with _active_project_trust(tmp_path, workspace) as trust:
        _install_trust_response(responses, trust)
        with pytest.raises(CodexPreflightError) as global_error:
            _audit(FakeClient(responses), workspace)
        with pytest.raises(CodexPreflightError) as loaded_error:
            _loaded_thread_audit(FakeClient(responses), workspace)

    assert global_error.value.code == "non_clean_config_layer"
    assert loaded_error.value.code == "non_clean_config_layer"


@pytest.mark.parametrize(
    ("mutation", "expected_code"),
    [
        (_replace_trust_origin, "managed_project_trust_origin"),
        (_add_user_setting, "managed_project_trust_config"),
    ],
    ids=("wrong-origin-root", "extra-user-setting"),
)
def test_loaded_thread_trust_config_is_exact(
    tmp_path: Path,
    mutation: Any,
    expected_code: str,
) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)

    with _active_project_trust(tmp_path, workspace) as trust:
        _install_trust_response(responses, trust)
        config_response = responses["config/read"]
        assert isinstance(config_response, dict)
        mutation(config_response, trust)
        with pytest.raises(CodexPreflightError) as caught:
            _loaded_thread_audit(
                FakeClient(responses),
                workspace,
                managed_project_trust=trust,
            )

    assert caught.value.code == expected_code
    assert "private" not in repr(caught.value)


def test_loaded_thread_rejects_a_stale_trust_capability(tmp_path: Path) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)

    with _active_project_trust(tmp_path, workspace) as trust:
        _install_trust_response(responses, trust)

    with pytest.raises(CodexPreflightError) as caught:
        _loaded_thread_audit(
            FakeClient(responses),
            workspace,
            managed_project_trust=trust,
        )

    assert caught.value.code == "managed_project_trust_invalid"


@pytest.mark.parametrize("thread_id", (None, "", 17))
def test_loaded_thread_audit_requires_an_explicit_nonempty_thread_id(
    tmp_path: Path,
    thread_id: object,
):
    workspace, _instructions = _repo(tmp_path)
    client = FakeClient(_responses(workspace))

    with pytest.raises(ValueError, match="thread_id"):
        _loaded_thread_audit(client, workspace, thread_id=thread_id)

    assert client.requests == []


def test_global_clean_app_state_cannot_mask_enabled_loaded_thread_app(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    global_app = copy.deepcopy(responses["app/installed"])
    thread_app = copy.deepcopy(global_app)
    thread_app["apps"][0]["enabled"] = True  # type: ignore[index]
    responses["app/installed"] = [global_app, thread_app]
    responses["mcpServerStatus/list"] = [
        {"data": [], "nextCursor": None},
        {"data": [], "nextCursor": None},
    ]
    client = FakeClient(responses)

    assert _audit(client, workspace, thread_id=None)["ok"] is True
    with pytest.raises(CodexPreflightError) as caught:
        _loaded_thread_audit(client, workspace, thread_id="private-thread-id")

    assert caught.value.code == "enabled_apps_present"
    assert "private-thread-id" not in repr(caught.value)
    app_requests = [request for request in client.requests if request[0] == "app/installed"]
    assert app_requests[0][1] == {"forceRefresh": True}
    assert app_requests[1][1] == {
        "forceRefresh": True,
        "threadId": "private-thread-id",
    }


def test_global_clean_mcp_state_cannot_mask_paginated_loaded_thread_mcp(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["mcpServerStatus/list"] = [
        {"data": [], "nextCursor": None},
        {"data": [], "nextCursor": "private-thread-cursor"},
        {
            "data": [{"name": "private-thread-mcp-server"}],
            "nextCursor": None,
        },
    ]
    client = FakeClient(responses)

    assert _audit(client, workspace, thread_id=None)["ok"] is True
    with pytest.raises(CodexPreflightError) as caught:
        _loaded_thread_audit(client, workspace, thread_id="private-thread-id")

    assert caught.value.code == "mcp_servers_present"
    assert "private-thread" not in repr(caught.value)
    loaded_requests = [
        params
        for method, params, _timeout in client.requests
        if method == "mcpServerStatus/list" and "threadId" in params
    ]
    assert loaded_requests == [
        {
            "detail": "toolsAndAuthOnly",
            "limit": 100,
            "threadId": "private-thread-id",
        },
        {
            "cursor": "private-thread-cursor",
            "detail": "toolsAndAuthOnly",
            "limit": 100,
            "threadId": "private-thread-id",
        },
    ]


def test_loaded_thread_audit_rechecks_workspace_skills(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["skills/list"]["data"][0]["skills"][0]["scope"] = "user"  # type: ignore[index]

    with pytest.raises(CodexPreflightError) as caught:
        _loaded_thread_audit(FakeClient(responses), workspace)

    assert caught.value.code == "non_system_skill"
    assert str(workspace) not in repr(caught.value)


@pytest.mark.parametrize("audit_kind", ("batch", "loaded_thread"))
@pytest.mark.parametrize(
    "path_case",
    ("outside", "wrong_basename", "wrong_name", "noncanonical", "symlink"),
)
def test_system_skill_rpc_paths_are_bound_to_the_exact_private_root(
    tmp_path: Path,
    audit_kind: str,
    path_case: str,
) -> None:
    workspace, _instructions = _repo(tmp_path)
    system_skills_root = _system_skills_root(workspace)
    responses = _responses(workspace)
    skill = responses["skills/list"]["data"][0]["skills"][0]  # type: ignore[index]
    expected = system_skills_root / "imagegen" / "SKILL.md"

    if path_case == "outside":
        outside = tmp_path / "outside" / "imagegen" / "SKILL.md"
        outside.parent.mkdir(parents=True)
        outside.write_text("# outside\n", encoding="utf-8")
        skill["path"] = str(outside)
    elif path_case == "wrong_basename":
        wrong = expected.with_name("OTHER.md")
        wrong.write_text("# wrong\n", encoding="utf-8")
        skill["path"] = str(wrong)
    elif path_case == "wrong_name":
        skill["path"] = str(system_skills_root / "openai-docs" / "SKILL.md")
    elif path_case == "noncanonical":
        skill["path"] = str(expected.parent / ".." / "imagegen" / "SKILL.md")
    else:
        outside = tmp_path / "symlink-target.md"
        outside.write_text("# outside\n", encoding="utf-8")
        expected.unlink()
        expected.symlink_to(outside)

    with pytest.raises(CodexPreflightError) as caught:
        if audit_kind == "batch":
            _audit(
                FakeClient(responses),
                workspace,
                expected_system_skills_root=system_skills_root,
            )
        else:
            _loaded_thread_audit(
                FakeClient(responses),
                workspace,
                expected_system_skills_root=system_skills_root,
            )

    assert caught.value.code == "system_skill_path_mismatch"
    assert str(system_skills_root) not in repr(caught.value)


def test_loaded_thread_app_rpc_error_is_content_safe(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["app/installed"] = RuntimeError(
        "private-thread-id oauth-secret /private/user/codex-home"
    )

    with pytest.raises(CodexPreflightError) as caught:
        _loaded_thread_audit(FakeClient(responses), workspace)

    assert caught.value.code == "rpc_apps_installed"
    assert "private" not in repr(caught.value)
    assert "secret" not in repr(caught.value)


@pytest.mark.parametrize(
    ("case", "expected_code"),
    [
        ("developer_instructions", "config_injection"),
        ("personality", "config_injection"),
        ("custom_provider", "custom_model_provider"),
        ("user_layer", "non_clean_config_layer"),
        ("user_origin", "non_clean_config_origin"),
        ("session_key", "session_config_not_allowlisted"),
        ("code_mode_missing", "session_config_not_allowlisted"),
        ("code_mode_disabled", "session_config_not_allowlisted"),
        ("unexpected_feature_enabled", "session_config_not_allowlisted"),
        ("auth_store_missing", "session_config_not_allowlisted"),
        ("auth_store_wrong", "session_config_not_allowlisted"),
        ("auth_store_subkey", "session_config_not_allowlisted"),
        ("login_method_missing", "session_config_not_allowlisted"),
        ("login_method_wrong", "session_config_not_allowlisted"),
        ("login_method_subkey", "session_config_not_allowlisted"),
        ("missing_session_layer", "session_config_layer_count"),
        ("duplicate_session_layer", "session_config_layer_count"),
        ("user_skill", "non_system_skill"),
        ("disabled_system_skill", "system_skill_disabled"),
        ("hook", "hooks_present"),
        ("enabled_app", "enabled_apps_present"),
        ("callable_app", "callable_apps_present"),
        ("plugin", "plugins_present"),
        ("mcp", "mcp_servers_present"),
    ],
)
def test_contaminated_surfaces_fail_closed(tmp_path: Path, case: str, expected_code: str):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    if case == "developer_instructions":
        responses["config/read"]["config"]["developer_instructions"] = "secret prompt"  # type: ignore[index]
    elif case == "personality":
        responses["config/read"]["config"]["personality"] = "friendly"  # type: ignore[index]
    elif case == "custom_provider":
        responses["config/read"]["config"]["model_provider"] = "relay"  # type: ignore[index]
    elif case == "user_layer":
        responses["config/read"]["layers"][1]["config"] = {"model": "gpt-secret"}  # type: ignore[index]
    elif case == "user_origin":
        responses["config/read"]["origins"]["model"] = {  # type: ignore[index]
            "name": {"file": "/private/config.toml", "type": "user"},
            "version": "1",
        }
    elif case == "session_key":
        responses["config/read"]["layers"][3]["config"]["model"] = "gpt-secret"  # type: ignore[index]
    elif case == "code_mode_missing":
        del responses["config/read"]["layers"][3]["config"]["features"]["code_mode"]  # type: ignore[index]
    elif case == "code_mode_disabled":
        responses["config/read"]["layers"][3]["config"]["features"]["code_mode"] = False  # type: ignore[index]
    elif case == "unexpected_feature_enabled":
        responses["config/read"]["layers"][3]["config"]["features"]["plugins"] = True  # type: ignore[index]
    elif case == "auth_store_missing":
        del responses["config/read"]["layers"][3]["config"]["cli_auth_credentials_store"]  # type: ignore[index]
    elif case == "auth_store_wrong":
        responses["config/read"]["layers"][3]["config"]["cli_auth_credentials_store"] = "keyring"  # type: ignore[index]
    elif case == "auth_store_subkey":
        responses["config/read"]["layers"][3]["config"]["cli_auth_credentials_store.extra"] = "file"  # type: ignore[index]
    elif case == "login_method_missing":
        del responses["config/read"]["layers"][3]["config"]["forced_login_method"]  # type: ignore[index]
    elif case == "login_method_wrong":
        responses["config/read"]["layers"][3]["config"]["forced_login_method"] = "api"  # type: ignore[index]
    elif case == "login_method_subkey":
        responses["config/read"]["layers"][3]["config"]["forced_login_method.extra"] = "chatgpt"  # type: ignore[index]
    elif case == "missing_session_layer":
        del responses["config/read"]["layers"][3]  # type: ignore[index]
    elif case == "duplicate_session_layer":
        session = copy.deepcopy(responses["config/read"]["layers"][3])  # type: ignore[index]
        responses["config/read"]["layers"].append(session)  # type: ignore[index]
    elif case == "user_skill":
        responses["skills/list"]["data"][0]["skills"][0]["scope"] = "user"  # type: ignore[index]
    elif case == "disabled_system_skill":
        responses["skills/list"]["data"][0]["skills"][0]["enabled"] = False  # type: ignore[index]
    elif case == "hook":
        responses["hooks/list"]["data"][0]["hooks"] = [{"key": "secret-hook"}]  # type: ignore[index]
    elif case == "enabled_app":
        responses["app/installed"]["apps"][0]["enabled"] = True  # type: ignore[index]
    elif case == "callable_app":
        responses["app/installed"]["apps"][0]["callable"] = True  # type: ignore[index]
    elif case == "plugin":
        plugin = responses["plugin/installed"]["marketplaces"][0]["plugins"][0]  # type: ignore[index]
        plugin["installed"] = True
    elif case == "mcp":
        responses["mcpServerStatus/list"] = {
            "data": [{"name": "secret-mcp-server"}],
            "nextCursor": None,
        }

    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(responses), workspace)

    assert caught.value.code == expected_code
    assert "secret" not in repr(caught.value)
    assert str(workspace) not in repr(caught.value)


@pytest.mark.parametrize(
    ("mutation", "private_marker"),
    [
        (lambda policy, _session: policy.update(inherit="all"), ""),
        (lambda policy, _session: policy.pop("inherit"), ""),
        (lambda policy, _session: policy.update(ignore_default_excludes=True), ""),
        (lambda policy, _session: policy.update(experimental_use_profile=True), ""),
        (
            lambda policy, _session: policy["set"].update(  # type: ignore[union-attr]
                {"hTtP_pRoXy": "private-proxy-value"}
            ),
            "private-proxy-value",
        ),
        (
            lambda policy, _session: policy["set"].update(  # type: ignore[union-attr]
                {"SERVICE_CREDENTIAL": "private-credential-value"}
            ),
            "private-credential-value",
        ),
        (
            lambda policy, _session: policy["set"].update(  # type: ignore[union-attr]
                {"BENIGN": "http://user:private-value@proxy.invalid"}
            ),
            "private-value",
        ),
        (
            lambda policy, _session: policy["set"].update(  # type: ignore[union-attr]
                {"BENIGN": "private-oauth-token-value"}
            ),
            "private-oauth-token-value",
        ),
        (lambda policy, _session: policy.update(exclude=["PATH"]), ""),
        (lambda policy, _session: policy.update(include_only=["PATH"]), ""),
        (lambda policy, _session: policy.update(unknown=True), ""),
        (
            lambda _policy, session: session.update(
                {"shell_environment_policy.set.HTTP_PROXY": "private-dot-path"}
            ),
            "private-dot-path",
        ),
    ],
    ids=[
        "inherit-all",
        "inherit-missing",
        "default-excludes-disabled-wrong",
        "profile-enabled",
        "mixed-case-proxy-name",
        "credential-name",
        "proxy-url-value",
        "credential-value",
        "exclude-drift",
        "include-only-drift",
        "unknown-policy-key",
        "dotted-proxy-path",
    ],
)
def test_shell_environment_policy_is_exact_and_never_exposes_transport_or_credentials(
    tmp_path: Path,
    mutation: Any,
    private_marker: str,
) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    session = responses["config/read"]["layers"][3]["config"]  # type: ignore[index]
    policy = session["shell_environment_policy"]
    mutation(policy, session)

    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(responses), workspace)

    assert caught.value.code == "session_config_not_allowlisted"
    if private_marker:
        assert private_marker not in repr(caught.value)


def test_system_skill_names_are_an_exact_upgrade_pin(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            allowed_system_skills=("imagegen",),
        )

    assert caught.value.code == "system_skill_pin_mismatch"


def test_codex_0149_system_skill_pin_is_versioned_and_hash_frozen():
    assert CODEX_0_149_SYSTEM_SKILLS == (
        "imagegen",
        "openai-docs",
        "plugin-creator",
        "review-agent",
        "skill-creator",
        "skill-installer",
    )
    assert CODEX_0_149_SYSTEM_SKILLS_SHA256 == EXPECTED_CODEX_0_149_SYSTEM_SKILLS_SHA256


def test_versioned_skill_default_and_global_rpc_scope(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    system_skills_root = _system_skills_root(workspace, CODEX_0_149_SYSTEM_SKILLS)
    responses = _responses(workspace)
    responses["skills/list"]["data"][0]["skills"] = [  # type: ignore[index]
        {
            "description": "not retained",
            "enabled": True,
            "name": name,
            "path": str(system_skills_root / name / "SKILL.md"),
            "scope": "system",
        }
        for name in CODEX_0_149_SYSTEM_SKILLS
    ]
    client = FakeClient(responses)

    result = asyncio.run(
        audit_clean_app_server(
            client,
            workspace=workspace,
            instruction_sources=(),
            expected_system_skills_root=system_skills_root,
            timeout=7,
        )
    )

    assert result["skills"]["name_sha256"] == CODEX_0_149_SYSTEM_SKILLS_SHA256
    app_request = next(request for request in client.requests if request[0] == "app/installed")
    mcp_request = next(
        request for request in client.requests if request[0] == "mcpServerStatus/list"
    )
    assert app_request[1] == {"forceRefresh": True}
    assert mcp_request[1] == {"detail": "toolsAndAuthOnly", "limit": 100}


def test_required_rpc_errors_are_redacted_and_model_rpc_error_is_optional(
    tmp_path: Path,
):
    workspace, _instructions = _repo(tmp_path)
    failed = _responses(workspace)
    failed["hooks/list"] = RuntimeError("oauth-secret at /private/path")

    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(failed), workspace)

    assert caught.value.code == "rpc_hooks_list"
    assert "oauth-secret" not in repr(caught.value)
    assert "/private/path" not in repr(caught.value)

    failed_account = _responses(workspace)
    failed_account["account/read"] = RuntimeError("private OAuth token")
    with pytest.raises(CodexPreflightError) as account_error:
        _audit(FakeClient(failed_account), workspace)
    assert account_error.value.code == "rpc_account_read"
    assert "private" not in repr(account_error.value)

    optional = _responses(workspace)
    optional["model/list"] = RuntimeError("private model error")
    result = _audit(FakeClient(optional), workspace)

    assert result["account"] == {
        "account_type": "chatgpt",
        "available": True,
        "count": 1,
        "refresh_requested": False,
        "refresh_verified": False,
        "type_verified": True,
    }
    assert result["models"] == {
        "available": False,
        "count": 0,
        "name_sha256": names_sha256(()),
        "target_model_verified": False,
        "target_effort_verified": False,
    }
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize(
    "account_response",
    [
        {},
        {"requiresOpenaiAuth": False, "account": {"type": "chatgpt"}},
        {"requiresOpenaiAuth": True, "account": None},
        {"requiresOpenaiAuth": True, "account": {}},
        {"requiresOpenaiAuth": True, "account": {"type": "apiKey"}},
        {"requiresOpenaiAuth": True, "account": {"type": "unknown"}},
    ],
)
def test_account_preflight_requires_verified_chatgpt_login(
    tmp_path: Path,
    account_response: dict[str, Any],
) -> None:
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["account/read"] = account_response

    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(responses), workspace)

    assert caught.value.code == "account_response_malformed"


def test_mcp_and_model_pagination_use_opaque_cursors_without_recording_them(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    responses = _responses(workspace)
    responses["mcpServerStatus/list"] = [
        {"data": [], "nextCursor": "private-mcp-cursor"},
        {"data": [], "nextCursor": None},
    ]
    responses["model/list"] = [
        {"data": [_model_row("model-a")], "nextCursor": "private-model-cursor"},
        {"data": [_model_row("model-b")], "nextCursor": None},
    ]
    client = FakeClient(responses)

    result = _audit(client, workspace)

    assert result["models"]["count"] == 2
    assert result["models"]["name_sha256"] == names_sha256(("model-a", "model-b"))
    assert result["models"]["target_model_verified"] is False
    assert result["models"]["target_effort_verified"] is False
    assert (
        "mcpServerStatus/list",
        {
            "cursor": "private-mcp-cursor",
            "detail": "toolsAndAuthOnly",
            "limit": 100,
            "threadId": "thread-clean",
        },
        7,
    ) in client.requests
    assert (
        "model/list",
        {"cursor": "private-model-cursor", "includeHidden": True, "limit": 100},
        7,
    ) in client.requests
    public_json = json.dumps(result)
    assert "private-mcp-cursor" not in public_json
    assert "private-model-cursor" not in public_json


def test_instruction_sources_must_be_tracked_unchanged_workspace_files(tmp_path: Path):
    workspace, instructions = _repo(tmp_path)
    untracked = workspace / "untracked.md"
    untracked.write_text("not repository native\n", encoding="utf-8")

    for source in (untracked, tmp_path / "outside.md"):
        if not source.exists():
            source.write_text("outside\n", encoding="utf-8")
        with pytest.raises(CodexPreflightError) as caught:
            _audit(
                FakeClient(_responses(workspace)),
                workspace,
                instruction_sources=(source.resolve(),),
            )
        assert caught.value.code == "instruction_source_not_repo_native"
        assert str(source) not in repr(caught.value)

    instructions.write_text("locally modified instructions\n", encoding="utf-8")
    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(instructions,),
        )
    assert caught.value.code == "instruction_source_not_repo_native"


@pytest.mark.parametrize("index_flag", ("--assume-unchanged", "--skip-worktree"))
def test_instruction_source_hash_ignores_index_flags_that_hide_changes(
    tmp_path: Path,
    index_flag: str,
    capsys: pytest.CaptureFixture[str],
):
    workspace, instructions = _repo(tmp_path)
    _git(workspace, "update-index", index_flag, "AGENTS.md")
    instructions.write_text("injected after index flag\n", encoding="utf-8")

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(instructions,),
        )

    assert caught.value.code == "instruction_source_not_repo_native"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_instruction_source_hash_does_not_execute_repository_clean_filter(tmp_path: Path):
    workspace, instructions = _repo(tmp_path)
    attributes = workspace / ".gitattributes"
    attributes.write_text("AGENTS.md filter=stripinject\n", encoding="utf-8")
    _git(workspace, "add", ".gitattributes")
    _git(
        workspace,
        "-c",
        "user.name=Preflight Test",
        "-c",
        "user.email=preflight@example.invalid",
        "commit",
        "-qm",
        "attributes fixture",
    )
    marker = tmp_path / "filter-executed"
    filter_script = tmp_path / "clean-filter.sh"
    filter_script.write_text(
        f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\nsed '/INJECT/d'\n",
        encoding="utf-8",
    )
    filter_script.chmod(0o755)
    _git(workspace, "config", "filter.stripinject.clean", shlex.quote(str(filter_script)))
    instructions.write_text(
        "repository-owned instructions\nINJECT malicious prompt\n",
        encoding="utf-8",
    )

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(instructions,),
        )

    assert caught.value.code == "instruction_source_not_repo_native"
    assert not marker.exists()


def test_instruction_source_hash_ignores_repository_replace_refs(tmp_path: Path):
    workspace, instructions = _repo(tmp_path)
    instructions.write_text("INJECT replacement prompt\n", encoding="utf-8")
    _git(workspace, "add", "AGENTS.md")
    _git(
        workspace,
        "-c",
        "user.name=Preflight Test",
        "-c",
        "user.email=preflight@example.invalid",
        "commit",
        "-qm",
        "injected object fixture",
    )
    injected_commit = _git_output(workspace, "rev-parse", "HEAD")
    _git(
        workspace,
        "-c",
        "user.name=Preflight Test",
        "-c",
        "user.email=preflight@example.invalid",
        "revert",
        "--no-edit",
        injected_commit,
    )
    clean_head = _git_output(workspace, "rev-parse", "HEAD")
    _git(workspace, "replace", clean_head, injected_commit)
    instructions.write_text("INJECT replacement prompt\n", encoding="utf-8")

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(instructions,),
        )

    assert caught.value.code == "instruction_source_not_repo_native"


def test_instruction_source_rejects_committed_symlink_replaced_by_same_bytes(tmp_path: Path):
    workspace, instructions = _repo(tmp_path)
    target = "INJECT malicious prompt"
    instructions.unlink()
    instructions.symlink_to(target)
    _git(workspace, "add", "AGENTS.md")
    _git(
        workspace,
        "-c",
        "user.name=Preflight Test",
        "-c",
        "user.email=preflight@example.invalid",
        "commit",
        "-qm",
        "symlink fixture",
    )
    instructions.unlink()
    instructions.write_text(target, encoding="utf-8")

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(instructions,),
        )

    assert caught.value.code == "instruction_source_not_repo_native"


def test_instruction_source_rejects_untracked_ancestor_symlink_alias(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    alias = workspace / "untracked-alias"
    alias.symlink_to(".", target_is_directory=True)
    aliased_source = alias / "AGENTS.md"

    with pytest.raises(CodexPreflightError) as caught:
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            instruction_sources=(aliased_source,),
        )

    assert caught.value.code == "instruction_source_not_repo_native"


def test_malformed_required_surface_and_bad_pin_never_degrade_to_success(tmp_path: Path):
    workspace, _instructions = _repo(tmp_path)
    malformed = _responses(workspace)
    malformed["plugin/installed"] = {}

    with pytest.raises(CodexPreflightError) as caught:
        _audit(FakeClient(malformed), workspace)
    assert caught.value.code == "plugins_response_malformed"

    with pytest.raises(ValueError, match="unique"):
        _audit(
            FakeClient(_responses(workspace)),
            workspace,
            allowed_system_skills=("imagegen", "imagegen"),
        )
