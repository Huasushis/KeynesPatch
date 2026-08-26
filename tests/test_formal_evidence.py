from __future__ import annotations

import copy
from typing import Any

import pytest

from runner.codex_preflight import (
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_SYSTEM_SKILLS_SHA256,
    CONFIG_ALLOWLIST_SHA256,
    LOADED_THREAD_SURFACE_POLICY_SHA256,
    MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256,
    SCHEMA_VERSION,
    names_sha256,
)
from runner.formal_evidence import (
    FormalEvidenceError,
    verify_candidate_evidence_coverage,
    verify_sanitized_formal_preflight,
    verify_sanitized_loaded_thread_trajectory,
)

EMPTY_HASH = names_sha256(())


def _config() -> dict[str, Any]:
    return {
        "allowlist_sha256": CONFIG_ALLOWLIST_SHA256,
        "layer_count": 4,
        "layer_scope_counts": {
            "packagedDefaults": 1,
            "sessionFlags": 1,
            "system": 1,
            "user": 1,
        },
        "origin_count": 3,
        "origin_scope_counts": {"packagedDefaults": 1, "sessionFlags": 2},
    }


def _skills() -> dict[str, Any]:
    count = len(CODEX_0_149_SYSTEM_SKILLS)
    return {
        "count": count,
        "scope_counts": {"system": count},
        "name_sha256": CODEX_0_149_SYSTEM_SKILLS_SHA256,
    }


def _loaded_config() -> dict[str, Any]:
    config = _config()
    config["origin_count"] = 4
    config["origin_scope_counts"] = {
        "packagedDefaults": 1,
        "sessionFlags": 2,
        "user": 1,
    }
    config.update(
        {
            "managed_project_paths_recorded": False,
            "managed_project_trust_count": 1,
            "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
            "managed_project_trust_verified": True,
        }
    )
    return config


def _empty_named() -> dict[str, Any]:
    return {"count": 0, "scope_counts": {}, "name_sha256": EMPTY_HASH}


def _apps(scope: str, *, count: int = 0) -> dict[str, Any]:
    return {
        "count": count,
        "enabled_count": 0,
        "callable_count": 0,
        "scope_counts": {scope: count},
        "name_sha256": EMPTY_HASH if count == 0 else "a" * 64,
    }


def _preflight() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "config": _config(),
        "skills": _skills(),
        "hooks": _empty_named(),
        "apps": _apps("global", count=2),
        "plugins": _empty_named(),
        "mcp_servers": _empty_named(),
        "account": {
            "available": True,
            "count": 1,
            "type_verified": True,
            "account_type": "chatgpt",
            "refresh_requested": True,
            "refresh_verified": True,
        },
        "models": {
            "available": True,
            "count": 2,
            "scope_counts": {"catalog": 2},
            "name_sha256": "b" * 64,
            "target_model_verified": True,
            "target_effort_verified": True,
        },
        "instruction_sources": {
            "count": 0,
            "scope_counts": {"workspace": 0},
            "name_sha256": EMPTY_HASH,
            "files": [],
        },
    }


def _thread_surface() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "thread_scoped": True,
        "workspace_rechecked": True,
        "config": _loaded_config(),
        "skills": _skills(),
        "hooks": _empty_named(),
        "apps": _apps("thread"),
        "plugins": _empty_named(),
        "mcp_servers": _empty_named(),
    }


def _trajectory(*, ok: bool = True) -> dict[str, Any]:
    return {
        "ok": ok,
        "collaboration_mode": "default",
        "instruction_sources": [],
        "thread_surface_verified": True,
        "thread_surface_policy_sha256": LOADED_THREAD_SURFACE_POLICY_SHA256,
        "thread_surface": _thread_surface(),
    }


def test_complete_sanitized_formal_preflight_is_accepted() -> None:
    verify_sanitized_formal_preflight(_preflight())


def test_unavailable_model_catalog_cannot_be_formal() -> None:
    value = _preflight()
    value["models"] = {
        "available": False,
        "count": 0,
        "name_sha256": EMPTY_HASH,
        "target_model_verified": False,
        "target_effort_verified": False,
    }
    with pytest.raises(FormalEvidenceError) as caught:
        verify_sanitized_formal_preflight(value)
    assert caught.value.code == "models_policy"


@pytest.mark.parametrize(
    "section",
    [
        "config",
        "skills",
        "hooks",
        "apps",
        "plugins",
        "mcp_servers",
        "account",
        "models",
        "instruction_sources",
    ],
)
def test_every_preflight_section_is_mandatory(section: str) -> None:
    value = _preflight()
    del value[section]
    with pytest.raises(FormalEvidenceError):
        verify_sanitized_formal_preflight(value)


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda value: value.update(schema_version=True), "preflight_header"),
        (lambda value: value.update(ok=False), "preflight_header"),
        (lambda value: value.update(extra="private value"), "preflight_shape"),
        (
            lambda value: value["config"].update(allowlist_sha256="0" * 64),
            "config_policy",
        ),
        (lambda value: value["config"].update(layer_count=True), "config_count"),
        (
            lambda value: value["config"]["layer_scope_counts"].update(sessionFlags=2),
            "config_policy",
        ),
        (lambda value: value["skills"].update(count=False), "skills_count"),
        (
            lambda value: value["skills"].update(scope_counts={"system": False}),
            "skills_count",
        ),
        (lambda value: value["skills"].update(name_sha256="0" * 64), "skills_policy"),
        (lambda value: value["hooks"].update(count=1), "hooks_policy"),
        (lambda value: value["plugins"].update(count=1), "plugins_policy"),
        (lambda value: value["mcp_servers"].update(count=1), "mcp_servers_policy"),
        (lambda value: value["apps"].update(enabled_count=1), "apps_policy"),
        (lambda value: value["apps"].update(callable_count=True), "apps_count"),
        (
            lambda value: value["apps"].update(scope_counts={"global": True}),
            "apps_count",
        ),
        (
            lambda value: value["apps"].update(scope_counts={"thread": 2}),
            "apps_count",
        ),
        (lambda value: value["account"].update(count=1.0), "account_count"),
        (lambda value: value["account"].update(account_type="api"), "account_policy"),
        (
            lambda value: value["account"].update(refresh_requested=False),
            "account_policy",
        ),
        (
            lambda value: value["account"].update(refresh_verified=False),
            "account_policy",
        ),
        (lambda value: value["models"].update(count=True), "models_count"),
        (
            lambda value: value["models"].update(scope_counts={"catalog": True}),
            "models_count",
        ),
        (
            lambda value: value["models"].update(scope_counts={"catalog": 1}),
            "models_policy",
        ),
        (
            lambda value: value["models"].update(target_model_verified=False),
            "models_policy",
        ),
        (
            lambda value: value["models"].update(target_effort_verified=False),
            "models_policy",
        ),
        (
            lambda value: value["instruction_sources"].update(count=False),
            "instruction_sources_count",
        ),
        (
            lambda value: value["instruction_sources"].update(scope_counts={"workspace": False}),
            "instruction_sources_count",
        ),
        (
            lambda value: value["instruction_sources"].update(files=[{"secret": "x"}]),
            "instruction_sources_policy",
        ),
    ],
)
def test_preflight_is_fail_closed(mutate: Any, code: str) -> None:
    value = _preflight()
    mutate(value)
    with pytest.raises(FormalEvidenceError) as caught:
        verify_sanitized_formal_preflight(value)
    assert caught.value.code == code


def test_error_message_does_not_echo_untrusted_content() -> None:
    secret = "/private/path oauth@example.invalid token-value"
    value = _preflight()
    value[secret] = secret
    with pytest.raises(FormalEvidenceError) as caught:
        verify_sanitized_formal_preflight(value)
    assert secret not in str(caught.value)
    assert secret not in repr(caught.value)


def test_complete_loaded_thread_trajectory_is_accepted_for_success_or_failure() -> None:
    verify_sanitized_loaded_thread_trajectory(_trajectory(ok=True))
    verify_sanitized_loaded_thread_trajectory(_trajectory(ok=False))


def test_global_and_loaded_config_evidence_are_not_interchangeable() -> None:
    global_with_loaded_config = _preflight()
    global_with_loaded_config["config"] = _loaded_config()
    with pytest.raises(FormalEvidenceError) as global_error:
        verify_sanitized_formal_preflight(global_with_loaded_config)
    assert global_error.value.code == "config_shape"

    loaded_with_global_config = _trajectory()
    loaded_with_global_config["thread_surface"]["config"] = _config()
    with pytest.raises(FormalEvidenceError) as loaded_error:
        verify_sanitized_loaded_thread_trajectory(loaded_with_global_config)
    assert loaded_error.value.code == "config_shape"


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (
            lambda value: value.update(collaboration_mode="plan"),
            "candidate_collaboration_mode",
        ),
        (
            lambda value: value.update(instruction_sources=[{"relative_path": "AGENTS.md"}]),
            "candidate_instruction_sources",
        ),
        (
            lambda value: value.update(thread_surface_verified=False),
            "candidate_thread_surface_flag",
        ),
        (
            lambda value: value.update(thread_surface_policy_sha256="0" * 64),
            "candidate_thread_surface_policy",
        ),
        (
            lambda value: value["thread_surface"].update(thread_scoped=False),
            "thread_surface_header",
        ),
        (
            lambda value: value["thread_surface"].update(workspace_rechecked=False),
            "thread_surface_header",
        ),
        (
            lambda value: value["thread_surface"].update(ok=True),
            "thread_surface_shape",
        ),
        (
            lambda value: value["thread_surface"]["apps"].update(scope_counts={"global": 0}),
            "apps_count",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(allowlist_sha256="0" * 64),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(
                managed_project_paths_recorded=True
            ),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(managed_project_trust_count=0),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(
                managed_project_trust_policy_sha256="0" * 64
            ),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(
                managed_project_trust_verified=False
            ),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"]["origin_scope_counts"].update(user=0),
            "config_policy",
        ),
        (
            lambda value: value["thread_surface"]["config"].update(
                managed_project_path="/private/repository"
            ),
            "config_shape",
        ),
        (
            lambda value: value["thread_surface"]["skills"].update(count=5),
            "skills_policy",
        ),
        (
            lambda value: value["thread_surface"]["mcp_servers"].update(count=1),
            "mcp_servers_policy",
        ),
    ],
)
def test_loaded_thread_evidence_is_fail_closed(mutate: Any, code: str) -> None:
    value = _trajectory()
    mutate(value)
    with pytest.raises(FormalEvidenceError) as caught:
        verify_sanitized_loaded_thread_trajectory(value)
    assert caught.value.code == code


def test_candidate_coverage_uses_exact_order_and_includes_failed_turns() -> None:
    candidates = [
        {"candidate_id": "candidate-a", "ok": True, "trajectory": _trajectory(ok=True)},
        {"candidate_id": "candidate-b", "ok": False, "trajectory": _trajectory(ok=False)},
    ]
    verify_candidate_evidence_coverage(
        candidates,
        expected_candidate_order=["candidate-a", "candidate-b"],
    )


@pytest.mark.parametrize("case", ["missing", "reordered", "duplicate", "unclean_failure"])
def test_candidate_coverage_rejects_any_gap(case: str) -> None:
    candidates = [
        {"candidate_id": "candidate-a", "ok": True, "trajectory": _trajectory()},
        {"candidate_id": "candidate-b", "ok": False, "trajectory": _trajectory(ok=False)},
    ]
    order = ["candidate-a", "candidate-b"]
    if case == "missing":
        candidates.pop()
    elif case == "reordered":
        candidates.reverse()
    elif case == "duplicate":
        order[1] = order[0]
    else:
        candidates[1]["trajectory"]["thread_surface_verified"] = False

    with pytest.raises(FormalEvidenceError):
        verify_candidate_evidence_coverage(
            copy.deepcopy(candidates),
            expected_candidate_order=order,
        )
