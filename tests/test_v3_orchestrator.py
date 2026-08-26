from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import runner.codex_isolation as isolation_module
import runner.v3_orchestrator as v3_module
from runner.codex_preflight import MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256, names_sha256
from runner.credential_identity import build_credential_epoch_binding
from runner.oauth_profile import (
    LockedOAuthProfile,
    OAuthProfileError,
    locked_oauth_profile,
    run_device_login,
    validate_oauth_profile,
)
from runner.protocol_attestation import build_protocol_attestation
from runner.v3_orchestrator import (
    ControlledAppServerSession,
    OrchestrationError,
    OrchestratorConfig,
    _assert_safe_audit,
    build_plan,
    controlled_app_server_session,
    derive_effective_seed,
    derive_trial_identity,
    main,
    orchestrate,
    run_orchestration,
    verify_trial_identity,
)

FROZEN_CODEX_SHA256 = "bbc3341e44c9ead340ed9570c17be936e37870f570751a941699ffd04d672827"


def _complete_usage(total: int) -> dict[str, int]:
    return {
        "cachedInputTokens": 1,
        "inputTokens": max(total - 4, 0),
        "outputTokens": 2,
        "reasoningOutputTokens": 1,
        "totalTokens": total,
    }


def _safe_thread_surface() -> dict[str, Any]:
    empty_hash = names_sha256(())
    return {
        "schema_version": v3_module.CODEX_PREFLIGHT_SCHEMA_VERSION,
        "thread_scoped": True,
        "workspace_rechecked": True,
        "config": {
            "allowlist_sha256": v3_module.CONFIG_ALLOWLIST_SHA256,
            "layer_count": 3,
            "layer_scope_counts": {
                "packagedDefaults": 1,
                "sessionFlags": 1,
                "user": 1,
            },
            "managed_project_paths_recorded": False,
            "managed_project_trust_count": 1,
            "managed_project_trust_policy_sha256": (MANAGED_PROJECT_TRUST_CONFIG_POLICY_SHA256),
            "managed_project_trust_verified": True,
            "origin_count": 2,
            "origin_scope_counts": {"sessionFlags": 1, "user": 1},
        },
        "skills": {
            "count": len(v3_module.CODEX_0_149_SYSTEM_SKILLS),
            "scope_counts": {"system": len(v3_module.CODEX_0_149_SYSTEM_SKILLS)},
            "name_sha256": v3_module.CODEX_0_149_SYSTEM_SKILLS_SHA256,
        },
        "hooks": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
        "apps": {
            "count": 0,
            "enabled_count": 0,
            "callable_count": 0,
            "scope_counts": {"thread": 0},
            "name_sha256": empty_hash,
        },
        "plugins": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
        "mcp_servers": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
    }


def _safe_preflight(
    *,
    instruction_files: list[dict[str, str]] | None = None,
    refresh_verified: bool = False,
) -> dict[str, Any]:
    files = [] if instruction_files is None else instruction_files
    empty_hash = names_sha256(())
    return {
        "schema_version": v3_module.CODEX_PREFLIGHT_SCHEMA_VERSION,
        "ok": True,
        "config": {
            "allowlist_sha256": v3_module.CONFIG_ALLOWLIST_SHA256,
            "layer_count": 2,
            "layer_scope_counts": {"packagedDefaults": 1, "sessionFlags": 1},
            "origin_count": 1,
            "origin_scope_counts": {"sessionFlags": 1},
        },
        "skills": {
            "count": len(v3_module.CODEX_0_149_SYSTEM_SKILLS),
            "scope_counts": {"system": len(v3_module.CODEX_0_149_SYSTEM_SKILLS)},
            "name_sha256": v3_module.CODEX_0_149_SYSTEM_SKILLS_SHA256,
        },
        "hooks": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
        "apps": {
            "count": 0,
            "enabled_count": 0,
            "callable_count": 0,
            "scope_counts": {"global": 0},
            "name_sha256": empty_hash,
        },
        "plugins": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
        "mcp_servers": {"count": 0, "scope_counts": {}, "name_sha256": empty_hash},
        "account": {
            "available": True,
            "count": 1,
            "type_verified": True,
            "account_type": "chatgpt",
            "refresh_requested": refresh_verified,
            "refresh_verified": refresh_verified,
        },
        "models": {
            "available": True,
            "count": 1,
            "scope_counts": {"catalog": 1},
            "name_sha256": "1" * 64,
            "target_model_verified": True,
            "target_effort_verified": True,
        },
        "instruction_sources": {
            "count": len(files),
            "scope_counts": {"workspace": len(files)},
            "name_sha256": empty_hash
            if not files
            else names_sha256(tuple(file["relative_path"] for file in files)),
            "files": files,
        },
    }


@pytest.fixture(autouse=True)
def _valid_transport_proxy_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("http_proxy", "http://proxy.invalid")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid")


def _git(repository: Path, *args: str) -> str:
    process = subprocess.run(
        ("git", "-C", str(repository), *args),
        check=True,
        capture_output=True,
        text=True,
    )
    return process.stdout.strip()


def _repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repository"
    repository.mkdir()
    _git(repository, "init", "-q")
    _git(repository, "config", "user.name", "Orchestrator Test")
    _git(repository, "config", "user.email", "orchestrator@example.invalid")
    (repository / "tracked.txt").write_text("frozen base\n", encoding="utf-8")
    _git(repository, "add", "tracked.txt")
    _git(repository, "commit", "-qm", "frozen base")
    return repository


def _oauth_profile(tmp_path: Path, name: str = "dedicated-oauth-profile") -> Path:
    profile = tmp_path / name
    codex = tmp_path / f"{name}-codex"
    codex.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'codex-cli test\\n'\n"
        "  exit 0\n"
        "fi\n"
        "umask 077\n"
        "printf '{}' > \"$CODEX_HOME/auth.json\"\n",
        encoding="utf-8",
    )
    codex.chmod(0o700)
    digest = hashlib.sha256(codex.read_bytes()).hexdigest()
    if profile.exists():
        validate_oauth_profile(profile)
        return profile
    run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=digest,
        expected_codex_version="codex-cli test",
    )
    return profile


def _config(
    tmp_path: Path,
    repository: Path,
    **overrides: Any,
) -> OrchestratorConfig:
    values: dict[str, Any] = {
        "base_repo": repository,
        "task_id": "task-001",
        "task_prompt": "Fix the deliberately small fixture.",
        "protocol": "primary",
        "output_dir": tmp_path / "trial-output",
        "maximum": 100,
        "pool_size": 4,
        "physical_concurrency": 2,
        "seed": 19,
        "model": "gpt-5.6-luna",
        "effort": "max",
        "cleanup_losers": False,
    }
    values.update(overrides)
    return OrchestratorConfig(**values)


def _formal_binding_overrides(profile: Path) -> dict[str, str]:
    binding = build_credential_epoch_binding(validate_oauth_profile(profile))
    return {
        "scientific_plan_id": "science-" + "1" * 64,
        "formal_execution_run_id": "formal-" + "2" * 64,
        "credential_epoch_binding_sha256": binding["credential_epoch_binding_sha256"],
        "pipeline_identity_sha256": "3" * 64,
    }


def _exercise_fake_formal_managed_trial(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    raw_factory: Callable[[dict[str, Any]], dict[str, Any]],
    before_orchestrate: Callable[[], None] | None = None,
    preflight_mutator: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[OrchestratorConfig, Any, OrchestrationError | None, int]:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()

    class FakeRuntime:
        manifest = {
            "codex": {
                "sha256": FROZEN_CODEX_SHA256,
                "version": "codex-cli 0.149.0",
                "sha256_pin_verified": True,
                "version_pin_verified": True,
                "outside_denied_homes_verified": True,
            },
            "oauth_profile": {"provenance": {"formal_eligible": True}},
            "permission_profile": {"read_only_paths": {"count": 1}},
            "managed_project_trust": {
                "activation_scope": "candidate-batch-only",
                "config_present_at_runtime_yield": False,
                "entry_count": 1,
                "paths_recorded": False,
                "policy_sha256": v3_module.MANAGED_PROJECT_TRUST_POLICY_SHA256,
                "supported": True,
                "target_bound": True,
            },
        }
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    class FakeClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def close(self) -> None:
            self.close_calls += 1

    active_client = FakeClient()

    def fake_runtime_factory(**kwargs: Any) -> FakeRuntime:
        runtime = FakeRuntime()
        runtime.managed_project_trust_controller = v3_module.ManagedProjectTrustController(
            kwargs["oauth_profile"],
            project_trust_target=kwargs["project_trust_target"],
        )
        return runtime

    def fake_client_factory(**_kwargs: Any) -> FakeClient:
        return active_client

    async def fake_preflight(_client: object, **kwargs: Any) -> dict[str, Any]:
        assert kwargs["expected_system_skills_root"] == (
            oauth_profile.resolve(strict=True) / "skills" / ".system"
        )
        raw = _safe_preflight(refresh_verified=kwargs["refresh_account"])
        if preflight_mutator is not None:
            preflight_mutator(raw)
        return raw

    trajectory_calls = 0

    async def fake_trajectory(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal trajectory_calls
        trajectory_calls += 1
        assert kwargs["expected_system_skills_root"] == (
            oauth_profile.resolve(strict=True) / "skills" / ".system"
        )
        return raw_factory(kwargs)

    monkeypatch.setattr(v3_module, "isolated_codex_runtime", fake_runtime_factory)
    monkeypatch.setattr(v3_module, "AppServerClient", fake_client_factory)
    monkeypatch.setattr(v3_module, "audit_clean_app_server", fake_preflight)
    monkeypatch.setattr(v3_module, "run_trajectory", fake_trajectory)

    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        expected_codex_sha256=FROZEN_CODEX_SHA256,
        expected_codex_version="codex-cli 0.149.0",
        pool_size=2,
        physical_concurrency=1,
        **_formal_binding_overrides(oauth_profile),
    )

    async def exercise(lease: LockedOAuthProfile) -> None:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            project_trust_target=repository,
            expected_codex_sha256=FROZEN_CODEX_SHA256,
            expected_codex_version="codex-cli 0.149.0",
            runtime_factory=fake_runtime_factory,
        ) as session:
            if before_orchestrate is not None:
                before_orchestrate()
            await orchestrate(
                config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=fake_trajectory,
                preflight_runner=fake_preflight,
            )

    caught: OrchestrationError | None = None
    with locked_oauth_profile(oauth_profile) as lease:
        try:
            asyncio.run(exercise(lease))
        except OrchestrationError as exc:
            caught = exc
    return config, active_client, caught, trajectory_calls


def _safe_success(number: int, *, secret: str) -> dict[str, Any]:
    """Return more data than the orchestrator is allowed to persist."""
    return {
        "ok": True,
        "instruction_sources": [],
        "thread_surface_verified": True,
        "thread_surface_policy_sha256": v3_module.LOADED_THREAD_SURFACE_POLICY_SHA256,
        "thread_surface": _safe_thread_surface(),
        "number": number,
        "summary": f"summary-{secret}",
        "final": {"summary": f"final-{secret}", "number": number},
        "thread_id": f"thread-{secret}",
        "turn_id": f"turn-{secret}",
        "raw": {"reasoning": f"raw-{secret}", "tool_output": f"tool-{secret}"},
        "token_usage": {
            "total": {
                **_complete_usage(100 + number),
            },
            "last": _complete_usage(30 + number),
            "events": [
                {
                    "sequence": 0,
                    "total": _complete_usage(100 + number),
                    "last": _complete_usage(30 + number),
                }
            ],
        },
        "observable_stream_integrity": {
            "ok": True,
            "invalid_json_lines": 0,
            "invalid_rpc_messages": 0,
            "notification_buffer_truncated": False,
            "notification_dropped_count": 0,
        },
        "item_type_sequence": ["reasoning", "commandExecution", "agentMessage"],
        "item_type_counts": {"agentMessage": 1, "commandExecution": 1, "reasoning": 1},
        "tool_status_counts": {"commandExecution": {"completed": 1}},
        "transport_telemetry": {
            "client_requests": {"thread/start": 1, "turn/start": 1},
            "notifications": {"turn/completed": 1},
        },
        "duration_ms": 10 + number,
        "wall_s": 0.01,
    }


def _attested(raw: dict[str, Any], kwargs: Mapping[str, Any]) -> dict[str, Any]:
    attestation = build_protocol_attestation(
        task=kwargs["task"],
        protocol=kwargs["protocol"],
        maximum=kwargs["maximum"],
        candidate_count=kwargs["candidate_count"],
    )
    attested = {
        **raw,
        "schema_version": 1,
        "protocol": kwargs["protocol"],
        "maximum": kwargs["maximum"] if kwargs["protocol"] != "vanilla" else None,
        "task_sha256": attestation["task_sha256"],
        "effective_prompt_sha256": attestation["effective_prompt_sha256"],
        "protocol_prompt_sha256": attestation["protocol_prompt_sha256"],
        "output_schema_sha256": attestation["output_schema_sha256"],
    }
    attested.setdefault(
        "thread_id_sha256",
        hashlib.sha256(str(kwargs["workspace"]).encode()).hexdigest(),
    )
    return attested


def _numbered_runner(
    numbers: list[int],
    *,
    secret: str = "candidate-secret",
) -> tuple[Callable[..., Awaitable[dict[str, Any]]], list[Path]]:
    calls: list[Path] = []
    next_number = iter(numbers)

    async def run(client: object, **kwargs: Any) -> dict[str, Any]:
        del client
        workspace = Path(kwargs["workspace"])
        calls.append(workspace)
        number = next(next_number)
        (workspace / "candidate-change.txt").write_text(
            f"candidate number {number}\n", encoding="utf-8"
        )
        return _attested(_safe_success(number, secret=secret), kwargs)

    return run, calls


def _json_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _final_prefix(selection: dict[str, Any]) -> dict[str, Any]:
    return selection["prefixes"][-1]


def _winner_ids(selection: dict[str, Any]) -> set[str]:
    winners: set[str] = set()
    for prefix in selection["prefixes"]:
        for selector_name in ("minimum", "beauty"):
            winner = prefix["selectors"][selector_name]["winner"]
            if winner is not None:
                winners.add(winner["candidate_id"])
    return winners


def _assert_json_artifacts_are_sanitized(
    output_dir: Path,
    *,
    forbidden_values: list[str],
) -> None:
    json_artifacts = sorted(
        path
        for path in output_dir.rglob("*")
        if path.is_file() and path.suffix in {".json", ".jsonl"}
    )
    assert json_artifacts
    combined = "\n".join(path.read_text(encoding="utf-8") for path in json_artifacts)
    for forbidden in forbidden_values:
        assert forbidden not in combined


@pytest.mark.parametrize(
    "sensitive_name",
    [
        "oauth_profile_path",
        "oauthProfilePath",
        "profile_root",
        "profileRoot",
        "CODEX_HOME",
        "codex-home",
        "auth_path",
        "authPath",
    ],
)
def test_public_audit_rejects_sensitive_names_as_keys_or_values(
    sensitive_name: str,
) -> None:
    with pytest.raises(OrchestrationError, match="sensitive audit name"):
        _assert_safe_audit({sensitive_name: False})
    with pytest.raises(OrchestrationError, match="sensitive audit name"):
        _assert_safe_audit({"value": sensitive_name})


def test_managed_repository_root_requires_exact_shape_and_device_inode_binding(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    base = v3_module.freeze_base(repository, "HEAD")
    common_git = base.common_git_dir.resolve(strict=True)
    extra = tmp_path / "extra"
    extra.mkdir()
    identity = v3_module._directory_identity(common_git)
    target_identity = v3_module._directory_identity(repository)

    registration = SimpleNamespace(
        read_only_paths=(common_git,),
        read_only_root_identity=identity,
        project_trust_controller=SimpleNamespace(target=repository),
        project_trust_target=repository,
        project_trust_target_identity=target_identity,
    )
    v3_module._require_managed_repository_root(registration, base)

    for unsafe in (
        SimpleNamespace(
            read_only_paths=(common_git, extra),
            read_only_root_identity=identity,
            project_trust_controller=SimpleNamespace(target=repository),
            project_trust_target=repository,
            project_trust_target_identity=target_identity,
        ),
        SimpleNamespace(
            read_only_paths=(Path("/"),),
            read_only_root_identity=v3_module._directory_identity(Path("/")),
            project_trust_controller=SimpleNamespace(target=repository),
            project_trust_target=repository,
            project_trust_target_identity=target_identity,
        ),
        SimpleNamespace(
            read_only_paths=(tmp_path,),
            read_only_root_identity=v3_module._directory_identity(tmp_path),
            project_trust_controller=SimpleNamespace(target=repository),
            project_trust_target=repository,
            project_trust_target_identity=target_identity,
        ),
    ):
        with pytest.raises(OrchestrationError, match="exact repository metadata"):
            v3_module._require_managed_repository_root(unsafe, base)

    retired = tmp_path / "repository-old.git"
    common_git.rename(retired)
    common_git.mkdir()
    with pytest.raises(OrchestrationError, match="exact repository metadata"):
        v3_module._require_managed_repository_root(registration, base)


def test_primary_orchestration_exports_real_patches_selects_and_checkpoints(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    auth_secret = "oauth-credential-must-never-be-recorded"
    summary_secret = "private-summary-and-raw-data"
    runner, calls = _numbered_runner([0, 2, 4, 10], secret=summary_secret)
    config = _config(tmp_path, repository)

    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))

    output_dir = config.output_dir
    expected_files = {
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "selection.json",
        "trial.json",
    }
    assert expected_files <= {path.name for path in output_dir.iterdir() if path.is_file()}
    assert len(calls) == 4
    assert len({path.resolve() for path in calls}) == 4
    assert {path.parent.resolve() for path in calls} == {(output_dir / "worktrees").resolve()}

    persisted_trial = json.loads((output_dir / "trial.json").read_text(encoding="utf-8"))
    manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
    selection = json.loads((output_dir / "selection.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(output_dir / "candidate-checkpoints.jsonl")
    assert trial == persisted_trial
    assert trial["selection"] == selection
    assert trial["selection_artifact"]["file"] == "selection.json"
    assert trial["worktree_retention_phase"] == "orchestrator_completion_before_external_grading"
    assert (
        trial["selection_artifact"]["sha256"]
        == hashlib.sha256((output_dir / "selection.json").read_bytes()).hexdigest()
    )
    assert len(checkpoints) == 4
    assert len({checkpoint["candidate_id"] for checkpoint in checkpoints}) == 4
    assert checkpoints[0]["trajectory"]["transport_telemetry"]["notifications"] == {
        "turn/completed": 1
    }
    manifest_identity = manifest["protocol_attestation"]
    assert trial["protocol_attestation"] == manifest_identity
    assert (
        manifest["execution_policy_sha256"]
        == manifest["execution_policy"]["execution_policy_sha256"]
        == manifest["execution_binding"]["execution_policy_sha256"]
    )
    assert all(
        checkpoint["protocol_attestation"] == manifest_identity for checkpoint in checkpoints
    )
    assert all(
        checkpoint["execution_policy_sha256"]
        == manifest["execution_policy"]["execution_policy_sha256"]
        for checkpoint in checkpoints
    )
    assert all(
        checkpoint["trajectory"][field] == manifest_identity[field]
        for checkpoint in checkpoints
        for field in v3_module.RAW_HASH_FIELDS
    )

    final = _final_prefix(selection)
    assert final["n"] == 4
    assert final["numbers"] == [0, 2, 4, 10]
    assert final["mean"] == 4
    assert final["exact_target_numerator"] == 32
    assert final["exact_target_denominator"] == 12
    assert final["selectors"]["minimum"]["winner"]["number"] == 0
    assert final["selectors"]["beauty"]["winner"]["number"] == 2

    patch_files = sorted((output_dir / "patches").glob("*.patch"))
    assert len(patch_files) == 4
    checkpoint_by_id = {checkpoint["candidate_id"]: checkpoint for checkpoint in checkpoints}
    for patch_path in patch_files:
        candidate_id = patch_path.stem
        digest = hashlib.sha256(patch_path.read_bytes()).hexdigest()
        assert digest in json.dumps(checkpoint_by_id[candidate_id], sort_keys=True)
    for winner_id in _winner_ids(selection):
        winner_digest = hashlib.sha256(
            (output_dir / "patches" / f"{winner_id}.patch").read_bytes()
        ).hexdigest()
        assert winner_digest in json.dumps(trial, sort_keys=True)

    serialized_trial = json.dumps(trial, sort_keys=True)
    _assert_json_artifacts_are_sanitized(
        output_dir,
        forbidden_values=[
            str(tmp_path),
            auth_secret,
            summary_secret,
            f"summary-{summary_secret}",
            f"raw-{summary_secret}",
            "Fix the deliberately small fixture.",
        ],
    )
    for forbidden_key in ('"summary"', '"final"', '"raw"', '"thread_id"', '"turn_id"'):
        assert forbidden_key not in serialized_trial


@pytest.mark.parametrize("failure_phase", ["export", "promote"])
def test_patch_artifact_failure_clears_the_structured_candidate_number(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_phase: str,
) -> None:
    repository = _repository(tmp_path)
    runner, _calls = _numbered_runner([7, 20], secret="private-artifact-failure")
    original_export = v3_module._export_patch
    original_promote = v3_module._promote_staged_patch_artifact
    phase_calls = 0

    def export_with_first_failure(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal phase_calls
        phase_calls += 1
        if failure_phase == "export" and phase_calls == 1:
            raise RuntimeError("private export failure")
        return original_export(*args, **kwargs)

    def promote_with_first_failure(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal phase_calls
        phase_calls += 1
        if failure_phase == "promote" and phase_calls == 1:
            raise RuntimeError("private promotion failure")
        return original_promote(*args, **kwargs)

    if failure_phase == "export":
        monkeypatch.setattr(v3_module, "_export_patch", export_with_first_failure)
    else:
        monkeypatch.setattr(
            v3_module,
            "_promote_staged_patch_artifact",
            promote_with_first_failure,
        )

    config = _config(
        tmp_path,
        repository,
        pool_size=2,
        physical_concurrency=1,
    )
    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))
    failed, succeeded = trial["candidates"]

    assert trial["status"] == "completed"
    assert trial["candidate_counts"] == {
        "requested": 2,
        "complete": 1,
        "failed": 1,
    }
    assert failed["ok"] is False
    assert failed["artifact"] == {
        "ok": False,
        "error": {"code": "patch_export_failed", "stage": "patch_export"},
    }
    assert failed["number"] is None
    assert failed["trajectory"]["ok"] is False
    assert failed["trajectory"]["number"] is None
    assert failed["trajectory"]["error"] == {
        "code": "patch_export_failed",
        "stage": "patch_export",
    }
    assert succeeded["ok"] is True
    assert succeeded["number"] == 20
    assert succeeded["trajectory"]["number"] == 20
    assert _final_prefix(trial["selection"])["numbers"] == [20]
    assert len(list((config.output_dir / "patches").glob("*.patch"))) == 1
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=["private export failure", "private promotion failure"],
    )


def test_patch_failure_does_not_erase_an_earlier_trajectory_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)

    async def failed_runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        Path(kwargs["workspace"], "failed.txt").write_text("failed\n", encoding="utf-8")
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {
                    "code": "candidate_failed",
                    "stage": "trajectory",
                    "message": "private trajectory failure",
                },
            },
            kwargs,
        )

    def failed_export(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("private patch failure")

    monkeypatch.setattr(v3_module, "_export_patch", failed_export)
    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=failed_runner))
    candidate = trial["candidates"][0]

    assert candidate["ok"] is False
    assert candidate["number"] is None
    assert candidate["trajectory"]["ok"] is False
    assert candidate["trajectory"]["number"] is None
    assert candidate["trajectory"]["error"] == {
        "code": "candidate_failed",
        "stage": "trajectory",
    }
    assert candidate["artifact"] == {
        "ok": False,
        "error": {"code": "patch_export_failed", "stage": "patch_export"},
    }
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=["private trajectory failure", "private patch failure"],
    )


def test_token_shaped_secret_is_rejected_from_all_categorical_telemetry(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    secret = "oauthCredentialMustNeverBeRecorded"
    calls = 0

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        del client
        calls += 1
        if calls == 2:
            return _attested(
                {
                    "ok": False,
                    "instruction_sources": [],
                    "error": {
                        "code": secret,
                        "stage": secret,
                        "exception_type": secret,
                    },
                },
                kwargs,
            )
        raw = _safe_success(3, secret="safe-summary")
        raw.update(
            {
                "item_type_sequence": [secret, "agentMessage"],
                "item_type_counts": {secret: 1, "agentMessage": 1},
                "tool_status_counts": {"commandExecution": {secret: 1}},
                "transport_telemetry": {
                    secret: {"thread/start": 1},
                    "notifications": {secret: 1, "turn/completed": 1},
                },
                "token_usage": {
                    "total": {secret: 1, "totalTokens": 10},
                    "last": {"totalTokens": 4},
                },
                "turn_status": secret,
            }
        )
        return _attested(raw, kwargs)

    config = _config(tmp_path, repository, pool_size=2, physical_concurrency=1)
    trial = asyncio.run(
        orchestrate(
            config,
            client=object(),
            controlled_runtime_audit={
                "policy_version": secret,
                "codex_version": secret,
            },
            trajectory_runner=runner,
        )
    )
    hostile_preflight = _safe_preflight()
    hostile_preflight["skills"]["scope_counts"][secret] = 1
    hostile_preflight["raw"] = {secret: "http://proxy-user:proxy-secret@proxy.invalid"}
    safe_preflight = v3_module._safe_preflight_result(hostile_preflight)

    assert secret not in json.dumps(trial, sort_keys=True)
    assert secret not in json.dumps(safe_preflight, sort_keys=True)
    _assert_json_artifacts_are_sanitized(config.output_dir, forbidden_values=[secret])


def test_trajectory_exception_poison_closes_client_and_blocks_queued_candidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    active = 0
    peak = 0
    started: list[int] = []
    finished: list[int] = []
    lock = asyncio.Lock()

    class PoisonableClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = PoisonableClient()
    original_export = v3_module._export_patch
    exports_after_close: list[str] = []

    def checked_export(*args: Any, **kwargs: Any) -> dict[str, Any]:
        assert client.close_calls == 1
        candidate = kwargs["candidate"]
        exports_after_close.append(candidate.candidate_id)
        return original_export(*args, **kwargs)

    monkeypatch.setattr(v3_module, "_export_patch", checked_export)

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal active, peak
        del client
        workspace = Path(kwargs["workspace"])
        async with lock:
            index = len(started)
            started.append(index)
            active += 1
            peak = max(peak, active)
        try:
            await asyncio.sleep(0.01 if index == 1 else 0.05)
            if index == 1:
                raise RuntimeError("exception text must not be persisted")
            (workspace / "completed.txt").write_text(f"{index}\n", encoding="utf-8")
            return _attested(_safe_success(index * 10, secret=f"candidate-{index}"), kwargs)
        finally:
            async with lock:
                active -= 1
                finished.append(index)

    config = _config(tmp_path, repository, physical_concurrency=2)

    with pytest.raises(OrchestrationError, match="App Server is not reusable") as caught:
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    assert peak == 2
    assert sorted(started) == [0, 1]
    assert sorted(finished) == [0, 1]
    assert client.close_calls == 1
    assert caught.value.artifact == "trial.json"

    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    manifest = json.loads((config.output_dir / "manifest.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["all_patches_durable"] is True
    assert trial["abort"]["app_server_closed_before_patch_export"] is True
    assert trial["abort"]["patch_export_performed"] is True
    assert trial["abort"]["unverified_patch_candidate_ids"] == []
    assert trial["abort"]["reason"] == "shared_app_server_poisoned"
    assert trial["abort"]["selection_performed"] is False
    assert trial["abort"]["origin"] == {
        "candidate_id": trial["candidate_order"][1],
        "candidate_position": 1,
        "error": {"code": "candidate_exception", "stage": "trajectory"},
    }
    assert trial["candidate_counts"] == {
        "requested": 4,
        "complete": 0,
        "failed": 4,
        "aborted": 4,
    }
    assert "selection" not in trial
    assert "selection_artifact" not in trial
    assert "formal_trial_eligible" not in trial["runtime"]
    assert trial["runtime"]["candidate_batch"] == {
        "status": "aborted",
        "reason": "shared_app_server_poisoned",
        "app_server_poisoned": True,
        "app_server_closed": True,
        "reusable": False,
        "patch_export_performed": True,
    }
    assert manifest["terminal_outcomes"] == {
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
    }
    assert len(checkpoints) == config.pool_size
    assert {record["candidate_id"] for record in checkpoints} == set(manifest["candidate_ids"])
    assert all(record["event"] == "candidate_aborted" for record in checkpoints)
    assert all(record["status"] == "aborted" for record in checkpoints)
    assert all(record["ok"] is False for record in checkpoints)
    roles = [record["abort"]["role"] for record in trial["candidates"]]
    assert roles == ["peer_aborted", "poison_origin", "not_started", "not_started"]
    assert trial["abort"]["role_counts"] == {
        "poison_origin": 1,
        "peer_completed_before_abort": 0,
        "peer_aborted": 1,
        "not_started": 2,
    }
    assert sum(trial["abort"]["role_counts"].values()) == config.pool_size
    assert trial["candidates"][1]["trajectory"]["error"] == {
        "code": "candidate_exception",
        "stage": "trajectory",
    }
    assert all(record["artifact"]["ok"] is True for record in checkpoints)
    assert len(exports_after_close) == config.pool_size
    assert len(list((config.output_dir / "patches").glob("*.patch"))) == config.pool_size
    assert not (config.output_dir / "selection.json").exists()
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=["exception text must not be persisted"],
    )


def test_app_server_timeout_poison_blocks_next_serial_candidate(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    trajectory_calls = 0

    class PoisonableClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = PoisonableClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal trajectory_calls
        trajectory_calls += 1
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {
                    "code": "app_server_timeout",
                    "stage": "turn_completion",
                    "message": "private upstream detail",
                },
            },
            kwargs,
        )

    config = _config(
        tmp_path,
        repository,
        pool_size=2,
        physical_concurrency=1,
    )
    with pytest.raises(OrchestrationError, match="App Server is not reusable") as caught:
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    assert trajectory_calls == 1
    assert client.close_calls == 1
    assert caught.value.artifact == "trial.json"
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert len(checkpoints) == 2
    assert checkpoints[0]["abort"]["role"] == "poison_origin"
    assert checkpoints[0]["trajectory"]["error"] == {
        "code": "app_server_timeout",
        "stage": "turn_completion",
    }
    assert checkpoints[1]["abort"]["role"] == "not_started"
    assert checkpoints[1]["trajectory"]["error"] == {
        "code": "batch_not_started",
        "stage": "candidate_batch",
    }
    assert all(checkpoint["number"] is None for checkpoint in checkpoints)
    assert len(list((config.output_dir / "patches").glob("*.patch"))) == 2
    assert not (config.output_dir / "selection.json").exists()
    immutable_hashes = {
        relative: hashlib.sha256((config.output_dir / relative).read_bytes()).hexdigest()
        for relative in (
            "manifest.json",
            "candidate-checkpoints.jsonl",
            "trial.json",
        )
    }
    with pytest.raises(OrchestrationError, match="absent or empty"):
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))
    assert trajectory_calls == 1
    assert immutable_hashes == {
        relative: hashlib.sha256((config.output_dir / relative).read_bytes()).hexdigest()
        for relative in immutable_hashes
    }
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=["private upstream detail"],
    )


@pytest.mark.parametrize("connection_state", ["rpc_response_observed", "terminal_observed"])
def test_settled_rpc_rejection_does_not_poison_connection_or_block_next_candidate(
    tmp_path: Path,
    connection_state: str,
) -> None:
    repository = _repository(tmp_path)
    calls = 0

    class ReusableClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = ReusableClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return _attested(
                {
                    "ok": False,
                    "instruction_sources": [],
                    "error": {
                        "code": "app_server_rpc_rejected",
                        "stage": "turn_completion",
                        "connection_state": connection_state,
                    },
                },
                kwargs,
            )
        workspace = Path(kwargs["workspace"])
        (workspace / "settled.txt").write_text("continued\n", encoding="utf-8")
        return _attested(_safe_success(7, secret="settled-private"), kwargs)

    config = _config(tmp_path, repository, pool_size=2, physical_concurrency=1)
    trial = asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    assert trial["status"] == "completed"
    assert calls == 2
    assert client.close_calls == 0
    assert trial["candidates"][0]["trajectory"]["error"]["connection_state"] == connection_state
    assert trial["candidates"][1]["trajectory"]["ok"] is True


def test_loaded_thread_surface_exception_durably_aborts_before_later_candidate(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    calls = 0

    class PoisonableClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = PoisonableClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        raise v3_module.ThreadSurfaceAuditError()

    config = _config(tmp_path, repository, pool_size=2, physical_concurrency=1)
    with pytest.raises(OrchestrationError, match="durable audit"):
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert calls == 1
    assert client.close_calls == 1
    assert trial["abort"]["origin"]["error"] == {
        "code": "thread_surface_audit_failed",
        "stage": "loaded_thread_surface",
    }
    assert not (config.output_dir / "selection.json").exists()


def test_poison_abort_distinguishes_a_peer_completed_before_origin(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    first_finished = asyncio.Event()
    invocation = 0

    class PoisonableClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = PoisonableClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal invocation
        position = invocation
        invocation += 1
        if position == 0:
            first_finished.set()
            return _attested(_safe_success(7, secret="completed-peer"), kwargs)
        await first_finished.wait()
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {
                    "code": "app_server_transport",
                    "stage": "turn_completion",
                    "message": "private peer poison detail",
                },
            },
            kwargs,
        )

    config = _config(
        tmp_path,
        repository,
        pool_size=2,
        physical_concurrency=2,
    )
    with pytest.raises(OrchestrationError, match="App Server is not reusable"):
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert [candidate["abort"]["role"] for candidate in trial["candidates"]] == [
        "peer_completed_before_abort",
        "poison_origin",
    ]
    completed_peer = trial["candidates"][0]
    assert completed_peer["ok"] is False
    assert completed_peer["number"] is None
    assert completed_peer["trajectory"]["ok"] is True
    assert completed_peer["trajectory"]["number"] == 7
    assert trial["candidates"][1]["trajectory"]["error"] == {
        "code": "app_server_transport",
        "stage": "turn_completion",
    }
    assert client.close_calls == 1
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=["private peer poison detail", "completed-peer"],
    )


@pytest.mark.parametrize("close_mode", ["missing", "raises"])
def test_poison_close_failure_persists_abort_without_reading_live_worktrees(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    close_mode: str,
) -> None:
    repository = _repository(tmp_path)
    export_calls = 0

    class MissingCloseClient:
        pass

    class RaisingCloseClient:
        async def close(self) -> None:
            raise RuntimeError(
                "private close failure /absolute/private/path account@example.invalid"
            )

    client: object = MissingCloseClient() if close_mode == "missing" else RaisingCloseClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {
                    "code": "app_server_lifecycle",
                    "stage": "turn_completion",
                    "message": "private lifecycle detail",
                },
            },
            kwargs,
        )

    def forbidden_export(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        nonlocal export_calls
        export_calls += 1
        raise AssertionError("a live worktree must not be exported")

    monkeypatch.setattr(v3_module, "_export_patch", forbidden_export)
    config = _config(
        tmp_path,
        repository,
        pool_size=2,
        physical_concurrency=1,
    )

    with pytest.raises(OrchestrationError, match="App Server is not reusable") as caught:
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    assert caught.value.artifact == "trial.json"
    assert export_calls == 0
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["app_server_closed_before_patch_export"] is False
    assert trial["abort"]["patch_export_performed"] is False
    assert trial["abort"]["all_patches_durable"] is False
    assert trial["abort"]["unverified_patch_candidate_ids"] == trial["candidate_order"]
    assert trial["runtime"]["candidate_batch"]["app_server_closed"] is False
    assert trial["runtime"]["candidate_batch"]["patch_export_performed"] is False
    assert len(checkpoints) == 2
    assert checkpoints[0]["trajectory"]["error"] == {
        "code": "app_server_lifecycle",
        "stage": "turn_completion",
    }
    assert all(checkpoint["artifact"]["ok"] is False for checkpoint in checkpoints)
    assert all(
        checkpoint["artifact"]["error"]
        == {"code": "patch_export_suppressed", "stage": "patch_export"}
        for checkpoint in checkpoints
    )
    assert not list((config.output_dir / "patches").glob("*.patch"))
    _assert_json_artifacts_are_sanitized(
        config.output_dir,
        forbidden_values=[
            "private close failure",
            "/absolute/private/path",
            "account@example.invalid",
            "private lifecycle detail",
        ],
    )


def test_patch_checkpoint_and_trial_wait_for_close_completion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    close_entered = asyncio.Event()
    close_released = asyncio.Event()
    export_calls = 0
    original_export = v3_module._export_patch

    class BlockingCloseClient:
        async def close(self) -> None:
            close_entered.set()
            await close_released.wait()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {"code": "app_server_timeout", "stage": "turn_completion"},
            },
            kwargs,
        )

    def checked_export(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal export_calls
        assert close_released.is_set()
        export_calls += 1
        return original_export(*args, **kwargs)

    monkeypatch.setattr(v3_module, "_export_patch", checked_export)
    config = _config(
        tmp_path,
        repository,
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise() -> None:
        task = asyncio.create_task(
            orchestrate(
                config,
                client=BlockingCloseClient(),
                trajectory_runner=runner,
            )
        )
        await asyncio.wait_for(close_entered.wait(), timeout=1)
        assert not (config.output_dir / "candidate-checkpoints.jsonl").exists()
        assert not (config.output_dir / "trial.json").exists()
        assert not list((config.output_dir / "patches").glob("*.patch"))
        close_released.set()
        with pytest.raises(OrchestrationError, match="App Server is not reusable"):
            await task

    asyncio.run(exercise())

    assert export_calls == 1
    assert (config.output_dir / "candidate-checkpoints.jsonl").is_file()
    assert (config.output_dir / "trial.json").is_file()


def test_contradictory_ok_flag_cannot_erase_the_poison_origin_cause(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)

    class PoisonableClient:
        async def close(self) -> None:
            return None

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        return _attested(
            {
                "ok": True,
                "number": 7,
                "instruction_sources": [],
                "error": {
                    "code": "app_server_timeout",
                    "stage": "turn_completion",
                    "message": "private contradictory detail",
                },
            },
            kwargs,
        )

    config = _config(
        tmp_path,
        repository,
        pool_size=1,
        physical_concurrency=1,
    )
    with pytest.raises(OrchestrationError, match="App Server is not reusable"):
        asyncio.run(
            orchestrate(
                config,
                client=PoisonableClient(),
                trajectory_runner=runner,
            )
        )

    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    candidate = trial["candidates"][0]
    assert candidate["trajectory"]["ok"] is False
    assert candidate["trajectory"]["number"] is None
    assert candidate["trajectory"]["error"] == {
        "code": "app_server_timeout",
        "stage": "turn_completion",
    }
    assert trial["abort"]["origin"]["error"] == candidate["trajectory"]["error"]
    assert "private contradictory detail" not in json.dumps(trial, sort_keys=True)


def test_proxy_credentials_cannot_be_published_in_patch_or_json_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    proxy_password = "proxy-secret"
    proxy_secret = "http://proxy-user:proxy-secret@proxy.invalid:8080"
    monkeypatch.setenv("http_proxy", proxy_secret)
    monkeypatch.setenv("https_proxy", "http://proxy.invalid")

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        del client
        workspace = Path(kwargs["workspace"])
        assert proxy_password.encode() in v3_module._SERIALIZATION_DENY_TOKENS.get()
        (workspace / "leak.txt").write_text(proxy_password, encoding="utf-8")
        return _attested(_safe_success(3, secret="safe-summary"), kwargs)

    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))

    assert trial["candidate_counts"] == {"requested": 1, "complete": 0, "failed": 1}
    public_artifacts = [
        path
        for path in config.output_dir.rglob("*")
        if path.is_file()
        and (
            path.suffix in {".json", ".jsonl", ".patch"}
            or path.parent == config.output_dir / "patches"
        )
    ]
    published = b"\n".join(path.read_bytes() for path in public_artifacts)
    assert proxy_secret.encode() not in published
    assert proxy_password.encode() not in published
    assert not list((config.output_dir / "patches").glob("*.patch"))


def test_private_output_parent_cannot_be_published_in_patch(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        del client
        workspace = Path(kwargs["workspace"])
        (workspace / "leak.txt").write_text(str(config.output_dir.parent), encoding="utf-8")
        return _attested(_safe_success(3, secret="safe-summary"), kwargs)

    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))

    assert trial["candidate_counts"] == {"requested": 1, "complete": 0, "failed": 1}
    assert not list((config.output_dir / "patches").glob("*.patch"))
    assert str(config.output_dir.parent) not in json.dumps(trial)


def test_task_prompt_cannot_be_published_in_candidate_patch(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        workspace = Path(kwargs["workspace"])
        (workspace / "prompt-leak.txt").write_text(config.task_prompt, encoding="utf-8")
        return _attested(_safe_success(3, secret="safe-summary"), kwargs)

    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))

    assert trial["candidate_counts"] == {"requested": 1, "complete": 0, "failed": 1}
    assert not list((config.output_dir / "patches").glob("*.patch"))
    persisted = b"\n".join(
        path.read_bytes()
        for path in config.output_dir.rglob("*")
        if path.is_file() and path.suffix in {".json", ".jsonl", ".patch"}
    )
    assert config.task_prompt.encode() not in persisted


def test_cleanup_removes_only_nonwinning_worktrees_after_durable_export(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    runner, _calls = _numbered_runner([0, 2, 4, 10])
    config = _config(tmp_path, repository, cleanup_losers=True)

    trial = run_orchestration(config, client=object(), trajectory_runner=runner)

    assert trial == json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    selection = json.loads((config.output_dir / "selection.json").read_text(encoding="utf-8"))
    protected = _winner_ids(selection)
    assert protected
    retained = {path.name for path in (config.output_dir / "worktrees").iterdir() if path.is_dir()}
    assert retained == protected
    assert len(retained) < config.pool_size
    registered = _git(repository, "worktree", "list", "--porcelain")
    for candidate_id in protected:
        assert str((config.output_dir / "worktrees" / candidate_id).resolve()) in registered
    for candidate_id in set(selection["candidate_ids"]) - protected:
        assert not (config.output_dir / "worktrees" / candidate_id).exists()
        assert str((config.output_dir / "worktrees" / candidate_id).resolve()) not in registered
    # Cleanup happens only after every candidate patch is durably exported.
    assert {path.stem for path in (config.output_dir / "patches").glob("*.patch")} == set(
        selection["candidate_ids"]
    )


def test_vanilla_has_no_numbers_or_winners_and_retains_every_worktree(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    calls: list[Path] = []

    async def vanilla_runner(client: object, **kwargs: Any) -> dict[str, Any]:
        del client
        assert kwargs["protocol"] == "vanilla"
        workspace = Path(kwargs["workspace"])
        calls.append(workspace)
        (workspace / "vanilla.txt").write_text("complete\n", encoding="utf-8")
        return _attested(
            {
                "ok": True,
                "summary": "this vanilla summary is intentionally not persisted",
                "number": None,
                "token_usage": {
                    "total": _complete_usage(10),
                    "last": _complete_usage(10),
                    "events": [],
                },
                "item_type_sequence": ["agentMessage"],
                "item_type_counts": {"agentMessage": 1},
                "tool_status_counts": {},
                "wall_s": 0.01,
            },
            kwargs,
        )

    config = _config(
        tmp_path,
        repository,
        protocol="vanilla",
        cleanup_losers=True,
    )

    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=vanilla_runner))

    assert len(calls) == config.pool_size
    assert len(list((config.output_dir / "worktrees").iterdir())) == config.pool_size
    for checkpoint in _json_lines(config.output_dir / "candidate-checkpoints.jsonl"):
        assert checkpoint["ok"] is True
        assert checkpoint.get("number") is None
        assert checkpoint["trajectory"].get("number") is None
    selection = json.loads((config.output_dir / "selection.json").read_text(encoding="utf-8"))
    assert selection["selection_applicable"] is False
    assert selection["unavailable_reason"] == "vanilla_has_no_number"
    for prefix in selection["prefixes"]:
        assert prefix["numbers"] == []
        assert prefix["selectors"]["minimum"]["winner"] is None
        assert prefix["selectors"]["beauty"]["winner"] is None
    assert all(candidate.get("number") is None for candidate in trial["candidates"])
    assert all(
        candidate["trajectory"][field] == trial["protocol_attestation"][field]
        for candidate in trial["candidates"]
        for field in v3_module.RAW_HASH_FIELDS
    )
    assert "this vanilla summary is intentionally not persisted" not in json.dumps(trial)


def test_production_path_mounts_git_metadata_read_only_and_persists_preflight(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    (repository / "AGENTS.md").write_text("repository instructions\n", encoding="utf-8")
    _git(repository, "add", "AGENTS.md")
    _git(repository, "commit", "-qm", "add repository instructions")
    oauth_profile = _oauth_profile(tmp_path)
    events: list[str] = []
    runtime_kwargs: dict[str, Any] = {}
    trajectory_clients: list[object] = []
    preflight_calls: list[dict[str, Any]] = []

    class FakeRuntime:
        manifest = {
            "codex": {"sha256": "a" * 64, "version": "codex-cli test"},
        }
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server", "--stdio")
        env: dict[str, str] = {}
        home = tmp_path / "isolated-home"

        def __enter__(self) -> FakeRuntime:
            events.append("runtime-enter")
            return self

        def __exit__(self, *_exc: object) -> None:
            events.append("runtime-exit")

    class FakeClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def __aenter__(self) -> FakeClient:
            events.append("client-enter")
            return self

        async def __aexit__(self, *_exc: object) -> None:
            events.append("client-exit")

        async def close(self) -> None:
            self.close_calls += 1
            events.append("client-close")

    active_client = FakeClient()

    def runtime_factory(**kwargs: Any) -> FakeRuntime:
        events.append("runtime-factory")
        runtime_kwargs.update(kwargs)
        return FakeRuntime()

    def client_factory(runtime: FakeRuntime) -> FakeClient:
        assert isinstance(runtime, FakeRuntime)
        events.append("client-factory")
        return active_client

    async def preflight_runner(client: object, **kwargs: Any) -> dict[str, Any]:
        assert client is active_client
        events.append("preflight")
        preflight_calls.append(kwargs)
        instruction = Path(kwargs["instruction_sources"][0])
        raw = _safe_preflight(
            instruction_files=[
                {
                    "scope": "workspace",
                    "relative_path": "AGENTS.md",
                    "sha256": hashlib.sha256(instruction.read_bytes()).hexdigest(),
                }
            ]
        )
        # An injected fake can return extra data. The public audit must use a
        # closed projection instead of copying arbitrary fields.
        raw["raw"] = {
            "summary": "preflight-private-summary",
            "path": str(tmp_path),
            "auth": "preflight-private-auth",
        }
        return raw

    numbers = iter((11, 22))

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        events.append("trajectory")
        trajectory_clients.append(client)
        assert kwargs["expected_system_skills_root"] == (
            oauth_profile.resolve(strict=True) / "skills" / ".system"
        )
        runtime_home = str(FakeRuntime.home)
        assert runtime_home.encode() in v3_module._SERIALIZATION_DENY_TOKENS.get()
        with pytest.raises(OrchestrationError, match="private runtime or transport value"):
            v3_module._atomic_write_json(
                config.output_dir / "runtime-path-leak.json",
                {"value": f"file://{runtime_home}"},
            )
        workspace = Path(kwargs["workspace"])
        number = next(numbers)
        (workspace / "production.txt").write_text(f"{number}\n", encoding="utf-8")
        return _attested(_safe_success(number, secret="production-runner-private"), kwargs)

    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=2,
        physical_concurrency=2,
    )

    trial = asyncio.run(
        orchestrate(
            config,
            client_factory=client_factory,
            trajectory_runner=runner,
            runtime_factory=runtime_factory,
            preflight_runner=preflight_runner,
        )
    )

    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()
    assert runtime_kwargs["oauth_profile"] == oauth_profile
    assert runtime_kwargs["read_only_paths"] == (common_git_dir,)
    assert len(preflight_calls) == 1
    preflight_kwargs = preflight_calls[0]
    preflight_workspace = Path(preflight_kwargs["workspace"])
    assert preflight_workspace.parent == (config.output_dir / "worktrees").resolve()
    assert preflight_kwargs["instruction_sources"] == (preflight_workspace / "AGENTS.md",)
    assert preflight_kwargs["allowed_system_skills"] == (
        "imagegen",
        "openai-docs",
        "plugin-creator",
        "review-agent",
        "skill-creator",
        "skill-installer",
    )
    assert preflight_kwargs["expected_system_skills_root"] == (
        oauth_profile.resolve(strict=True) / "skills" / ".system"
    )
    assert preflight_kwargs["timeout"] == 30.0
    assert preflight_kwargs["refresh_account"] is False
    assert preflight_kwargs["target_model"] == "gpt-5.6-luna"
    assert preflight_kwargs["target_effort"] == "max"
    assert trajectory_clients == [active_client, active_client]
    assert events.index("preflight") < events.index("trajectory")
    assert events == [
        "runtime-factory",
        "runtime-enter",
        "client-factory",
        "client-enter",
        "preflight",
        "trajectory",
        "trajectory",
        "client-exit",
        "runtime-exit",
    ]

    preflight_path = config.output_dir / "preflight.json"
    persisted = json.loads(preflight_path.read_text(encoding="utf-8"))
    descriptor = trial["runtime"]["preflight"]
    assert trial["runtime"]["mode"] == "trial_owned_injected_components"
    assert trial["runtime"]["controlled_clean_guarantee"] is False
    assert trial["runtime"]["formal_trial_eligible"] is False
    assert descriptor["file"] == "preflight.json"
    assert descriptor["sha256"] == hashlib.sha256(preflight_path.read_bytes()).hexdigest()
    assert descriptor["ok"] is True
    assert descriptor["required"] is True
    assert descriptor["performed"] is True
    assert persisted["ok"] is True
    assert persisted["config"]["allowlist_sha256"] == v3_module.CONFIG_ALLOWLIST_SHA256
    assert persisted["models"]["target_model_verified"] is True
    assert persisted["models"]["target_effort_verified"] is True
    public_preflight = json.dumps(persisted, sort_keys=True)
    for private in (str(tmp_path), "preflight-private-summary", "preflight-private-auth"):
        assert private not in public_preflight


def test_preflight_failure_is_fail_closed_before_any_trajectory(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    events: list[str] = []
    trajectory_calls = 0

    class FakeRuntime:
        manifest = {"codex": {"sha256": "a" * 64, "version": "test"}}
        manifest_sha256 = "b" * 64
        argv = ("fake-codex",)
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            events.append("runtime-enter")
            return self

        def __exit__(self, *_exc: object) -> None:
            events.append("runtime-exit")

    class FakeClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def __aenter__(self) -> FakeClient:
            events.append("client-enter")
            return self

        async def __aexit__(self, *_exc: object) -> None:
            events.append("client-exit")

        async def close(self) -> None:
            self.close_calls += 1
            events.append("client-close")

    async def rejected_preflight(client: object, **kwargs: Any) -> dict[str, Any]:
        del client, kwargs
        events.append("preflight")
        raise RuntimeError("preflight rejected")

    async def forbidden_trajectory(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal trajectory_calls
        del client, kwargs
        trajectory_calls += 1
        raise AssertionError("a rejected preflight must block trajectories")

    config = _config(tmp_path, repository, oauth_profile=oauth_profile, pool_size=2)

    with pytest.raises(OrchestrationError, match="durable audit") as caught:
        asyncio.run(
            orchestrate(
                config,
                client_factory=lambda _runtime: FakeClient(),
                trajectory_runner=forbidden_trajectory,
                runtime_factory=lambda **_kwargs: FakeRuntime(),
                preflight_runner=rejected_preflight,
            )
        )

    assert caught.value.artifact == "trial.json"
    assert trajectory_calls == 0
    assert events == [
        "runtime-enter",
        "client-enter",
        "preflight",
        "client-close",
        "client-exit",
        "runtime-exit",
    ]
    assert not (config.output_dir / "preflight.json").exists()
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "preflight_transport_failed",
        "stage": "preflight",
    }
    assert len(checkpoints) == config.pool_size
    assert all(item["abort"]["trajectory_state"] == "not_started" for item in checkpoints)
    assert all(item["artifact"]["ok"] is True for item in checkpoints)
    assert not (config.output_dir / "selection.json").exists()


@pytest.mark.parametrize(
    "verification_field",
    ["target_model_verified", "target_effort_verified"],
)
def test_formal_preflight_rejects_unverified_configured_model_or_effort(
    tmp_path: Path,
    verification_field: str,
) -> None:
    repository = _repository(tmp_path)
    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    output_root = tmp_path / "formal-preflight-output"
    output_root.mkdir()
    system_skills_root = tmp_path / "dedicated-profile" / "skills" / ".system"
    system_skills_root.mkdir(parents=True)
    candidate = v3_module.CandidateWorktree(
        candidate_id="candidate-0",
        path=repository,
        base_commit=_git(repository, "rev-parse", "HEAD"),
        git_dir=Path(_git(repository, "rev-parse", "--git-dir")).resolve(),
    )
    received: dict[str, Any] = {}

    async def unavailable(_client: object, **kwargs: Any) -> dict[str, Any]:
        received.update(kwargs)
        raw = _safe_preflight(refresh_verified=True)
        raw["models"][verification_field] = False
        return raw

    with pytest.raises(OrchestrationError, match="configured model and effort"):
        asyncio.run(
            v3_module._run_preflight(
                config,
                client=object(),
                candidate=candidate,
                preflight_runner=unavailable,
                output_root=output_root,
                require_empty_instruction_sources=True,
                expected_system_skills_root=system_skills_root,
            )
        )

    assert received["refresh_account"] is True
    assert received["target_model"] == config.model
    assert received["target_effort"] == config.effort
    assert received["expected_system_skills_root"] == system_skills_root
    assert not (output_root / "preflight.json").exists()


@pytest.mark.parametrize(
    "verification_field",
    ["target_model_verified", "target_effort_verified"],
)
def test_formal_model_or_effort_preflight_mismatch_is_a_durable_abort(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    verification_field: str,
) -> None:
    def reject_target(raw: dict[str, Any]) -> None:
        raw["models"][verification_field] = False

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="must-not-run"),
            kwargs,
        ),
        preflight_mutator=reject_target,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == 0
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "preflight_policy_rejected",
        "stage": "preflight",
    }
    assert len(_json_lines(config.output_dir / "candidate-checkpoints.jsonl")) == 2
    assert not (config.output_dir / "selection.json").exists()


def test_injected_client_explicitly_skips_production_preflight(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    preflight_calls = 0
    runner, _calls = _numbered_runner([7])

    async def forbidden_preflight(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal preflight_calls
        del client, kwargs
        preflight_calls += 1
        raise AssertionError("an injected client is a test path and skips production preflight")

    config = _config(
        tmp_path,
        repository,
        pool_size=1,
        physical_concurrency=1,
    )

    trial = asyncio.run(
        orchestrate(
            config,
            client=object(),
            trajectory_runner=runner,
            preflight_runner=forbidden_preflight,
        )
    )

    assert preflight_calls == 0
    assert trial["runtime"]["preflight"] == {
        "required": False,
        "performed": False,
    }
    assert not (config.output_dir / "preflight.json").exists()


def test_caller_injected_audit_cannot_claim_a_formal_controlled_run(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    runner, _calls = _numbered_runner([7])
    preflight_calls = 0

    async def accepted_preflight(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal preflight_calls
        del client, kwargs
        preflight_calls += 1
        return _safe_preflight()

    config = _config(
        tmp_path,
        repository,
        pool_size=1,
        physical_concurrency=1,
    )
    trial = asyncio.run(
        orchestrate(
            config,
            client=object(),
            controlled_runtime_audit={
                "manifest_sha256": "a" * 64,
                "feature_policy_sha256": "b" * 64,
                "mode": "controlled_clean",
                "formal_trial_eligible": True,
            },
            preflight_required=True,
            trajectory_runner=runner,
            preflight_runner=accepted_preflight,
        )
    )

    assert preflight_calls == 1
    assert trial["runtime"]["mode"] == "injected_client"
    assert trial["runtime"]["client_origin"] == "caller"
    assert trial["runtime"]["controlled_clean_guarantee"] is False
    assert trial["runtime"]["formal_trial_eligible"] is False
    assert trial["runtime"]["preflight"]["performed"] is True
    assert trial["runtime"]["claimed_runtime"] == {
        "feature_policy_sha256": "b" * 64,
        "manifest_sha256": "a" * 64,
    }


def test_managed_shared_session_with_injected_factories_stays_nonformal_after_preflight(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    other_oauth_profile = _oauth_profile(tmp_path, "other-oauth-profile")
    other_repository_root = tmp_path / "other-repository-root"
    other_repository_root.mkdir()
    other_repository = _repository(other_repository_root)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()
    events: list[str] = []

    class FakeRuntime:
        manifest = {
            "codex": {
                "sha256": FROZEN_CODEX_SHA256,
                "version": "codex-cli 0.149.0",
                "sha256_pin_verified": True,
                "version_pin_verified": True,
                "outside_denied_homes_verified": True,
            },
            "oauth_profile": {"provenance": {"formal_eligible": True}},
            "permission_profile": {"read_only_paths": {"count": 1}},
            "managed_project_trust": {
                "activation_scope": "candidate-batch-only",
                "config_present_at_runtime_yield": False,
                "entry_count": 1,
                "paths_recorded": False,
                "policy_sha256": v3_module.MANAGED_PROJECT_TRUST_POLICY_SHA256,
                "supported": True,
                "target_bound": True,
            },
        }
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            events.append("runtime-enter")
            return self

        def __exit__(self, *_exc: object) -> None:
            events.append("runtime-exit")

    class FakeClient:
        async def __aenter__(self) -> FakeClient:
            events.append("client-enter")
            return self

        async def __aexit__(self, *_exc: object) -> None:
            events.append("client-exit")

    runtime_kwargs: dict[str, Any] = {}

    def runtime_factory(**kwargs: Any) -> FakeRuntime:
        runtime_kwargs.update(kwargs)
        return FakeRuntime()

    preflight_calls = 0

    async def accepted_preflight(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal preflight_calls
        assert isinstance(client, FakeClient)
        del kwargs
        preflight_calls += 1
        events.append("preflight")
        return _safe_preflight()

    numbers = iter((9, 10, 11))
    active_trajectories = 0
    peak_trajectories = 0

    async def runner(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal active_trajectories, peak_trajectories
        assert isinstance(client, FakeClient)
        workspace = Path(kwargs["workspace"])
        active_trajectories += 1
        peak_trajectories = max(peak_trajectories, active_trajectories)
        try:
            await asyncio.sleep(0.01)
            number = next(numbers)
            (workspace / "managed.txt").write_text(f"{number}\n", encoding="utf-8")
            return _attested(_safe_success(number, secret="managed-private"), kwargs)
        finally:
            active_trajectories -= 1

    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )

    second_config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "trial-output-2",
        task_id="task-002",
        pool_size=1,
        physical_concurrency=1,
    )
    third_config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "trial-output-3",
        task_id="task-003",
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise(
        lease: LockedOAuthProfile,
    ) -> tuple[ControlledAppServerSession, dict[str, Any], dict[str, Any], dict[str, Any]]:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            runtime_factory=runtime_factory,
            client_factory=lambda _runtime: FakeClient(),
        ) as session:
            with pytest.raises(ValueError, match="does not match the injected client"):
                await orchestrate(
                    config,
                    client=object(),
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                )
            with pytest.raises(ValueError, match="managed shared session requires"):
                await orchestrate(
                    config,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=False,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                )
            trial = await orchestrate(
                config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=runner,
                preflight_runner=accepted_preflight,
            )
            wrong_profile = _config(
                tmp_path,
                repository,
                oauth_profile=other_oauth_profile,
                output_dir=tmp_path / "wrong-profile-output",
                pool_size=1,
                physical_concurrency=1,
            )
            with pytest.raises(OrchestrationError, match="OAuth profile does not match"):
                await orchestrate(
                    wrong_profile,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                )
            wrong_repo = _config(
                tmp_path,
                other_repository,
                oauth_profile=oauth_profile,
                output_dir=tmp_path / "wrong-repo-output",
                pool_size=1,
                physical_concurrency=1,
            )
            with pytest.raises(OrchestrationError, match="not bound to this repository"):
                await orchestrate(
                    wrong_repo,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                )
            wrong_codex = _config(
                tmp_path,
                repository,
                oauth_profile=oauth_profile,
                output_dir=tmp_path / "wrong-codex-output",
                codex="different-codex",
                pool_size=1,
                physical_concurrency=1,
            )
            with pytest.raises(OrchestrationError, match="Codex identity does not match"):
                await orchestrate(
                    wrong_codex,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                )
            second_trial, third_trial = await asyncio.gather(
                orchestrate(
                    second_config,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                ),
                orchestrate(
                    third_config,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=runner,
                    preflight_runner=accepted_preflight,
                ),
            )
            return session, trial, second_trial, third_trial

    with locked_oauth_profile(oauth_profile) as lease:
        session, trial, second_trial, third_trial = asyncio.run(exercise(lease))
    with pytest.raises(ValueError, match="stale"):
        asyncio.run(
            orchestrate(
                second_config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=runner,
                preflight_runner=accepted_preflight,
            )
        )
    assert isinstance(session, ControlledAppServerSession)
    assert runtime_kwargs["oauth_profile"] is lease
    assert runtime_kwargs["read_only_paths"] == (common_git_dir,)
    assert preflight_calls == 3
    assert peak_trajectories == 1
    assert trial["runtime"]["mode"] == "managed_shared_injected_components"
    assert trial["runtime"]["client_injected"] is True
    assert trial["runtime"]["client_origin"] == "orchestrator_managed_session"
    assert trial["runtime"]["controlled_clean_guarantee"] is False
    assert trial["runtime"]["formal_trial_eligible"] is False
    assert trial["runtime"]["production_components"] is False
    assert second_trial["runtime"]["formal_trial_eligible"] is False
    assert third_trial["runtime"]["formal_trial_eligible"] is False
    assert events == [
        "runtime-enter",
        "client-enter",
        "preflight",
        "preflight",
        "preflight",
        "client-exit",
        "runtime-exit",
    ]


def test_managed_session_exit_serializes_with_active_cell_and_rejects_late_borrower(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()
    events: list[str] = []
    turn_entered = asyncio.Event()
    release_turn = asyncio.Event()
    request_exit = asyncio.Event()
    exit_finished = asyncio.Event()

    class FakeRuntime:
        manifest = {"codex": {"sha256": "a" * 64, "version": "test"}}
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            events.append("runtime-exit")

    class FakeClient:
        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            events.append("client-exit")

    async def accepted_preflight(_client: object, **_kwargs: Any) -> dict[str, Any]:
        return _safe_preflight()

    async def blocked_runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        events.append("turn-entered")
        turn_entered.set()
        await release_turn.wait()
        events.append("turn-released")
        return _attested(_safe_success(7, secret="private-session-exit"), kwargs)

    original_write_json = v3_module._atomic_write_json

    def observed_write(path: Path, value: object) -> str:
        digest = original_write_json(path, value)
        if path.name == "trial.json":
            events.append("trial-written")
        return digest

    monkeypatch.setattr(v3_module, "_atomic_write_json", observed_write)
    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )
    late_config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "late-after-session-exit",
        task_id="task-after-session-exit",
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise(
        lease: LockedOAuthProfile,
    ) -> tuple[ControlledAppServerSession, dict[str, Any]]:
        session_ready: asyncio.Future[ControlledAppServerSession] = (
            asyncio.get_running_loop().create_future()
        )

        async def own_session() -> None:
            async with controlled_app_server_session(
                lease,
                read_only_paths=(common_git_dir,),
                runtime_factory=lambda **_kwargs: FakeRuntime(),
                client_factory=lambda _runtime: FakeClient(),
            ) as session:
                session_ready.set_result(session)
                await request_exit.wait()
            exit_finished.set()

        owner = asyncio.create_task(own_session())
        session = await session_ready
        cell = asyncio.create_task(
            orchestrate(
                config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=blocked_runner,
                preflight_runner=accepted_preflight,
            )
        )
        await turn_entered.wait()
        request_exit.set()
        await asyncio.sleep(0)
        assert not exit_finished.is_set()
        assert "client-exit" not in events
        release_turn.set()
        trial = await cell
        await owner
        return session, trial

    with locked_oauth_profile(oauth_profile) as lease:
        session, trial = asyncio.run(exercise(lease))

    assert trial["status"] == "completed"
    assert events.index("trial-written") < events.index("client-exit")
    assert (config.output_dir / "trial.json").is_file()
    with pytest.raises(ValueError, match="stale"):
        asyncio.run(
            orchestrate(
                late_config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=blocked_runner,
                preflight_runner=accepted_preflight,
            )
        )
    assert not late_config.output_dir.exists()


def test_managed_session_poison_rejects_every_later_cell(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()

    class FakeRuntime:
        manifest = {"codex": {"sha256": "a" * 64, "version": "test"}}
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    class FakeClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def close(self) -> None:
            self.close_calls += 1

    async def accepted_preflight(_client: object, **_kwargs: Any) -> dict[str, Any]:
        return _safe_preflight()

    trajectory_calls = 0

    async def timed_out_runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal trajectory_calls
        trajectory_calls += 1
        return _attested(
            {
                "ok": False,
                "instruction_sources": [],
                "error": {"code": "app_server_timeout", "stage": "turn_completion"},
            },
            kwargs,
        )

    first = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )
    second = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "later-cell-output",
        task_id="task-later",
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise(lease: LockedOAuthProfile) -> tuple[int, int]:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            runtime_factory=lambda **_kwargs: FakeRuntime(),
            client_factory=lambda _runtime: FakeClient(),
        ) as session:
            with pytest.raises(OrchestrationError, match="App Server is not reusable"):
                await orchestrate(
                    first,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=timed_out_runner,
                    preflight_runner=accepted_preflight,
                )
            with pytest.raises(ValueError, match="stale|poisoned"):
                await orchestrate(
                    second,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=timed_out_runner,
                    preflight_runner=accepted_preflight,
                )
            return session.client.close_calls, trajectory_calls

    with locked_oauth_profile(oauth_profile) as lease:
        close_calls, calls = asyncio.run(exercise(lease))

    assert close_calls == 1
    assert calls == 1
    assert not second.output_dir.exists()


def test_managed_preflight_failure_closes_and_rejects_every_later_cell(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()

    class FakeRuntime:
        manifest = {"codex": {"sha256": "a" * 64, "version": "test"}}
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    class FakeClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def close(self) -> None:
            self.close_calls += 1

    preflight_calls = 0
    trajectory_calls = 0

    async def rejected_preflight(_client: object, **_kwargs: Any) -> dict[str, Any]:
        nonlocal preflight_calls
        preflight_calls += 1
        raise RuntimeError("private preflight transport detail")

    async def forbidden_trajectory(_client: object, **_kwargs: Any) -> dict[str, Any]:
        nonlocal trajectory_calls
        trajectory_calls += 1
        raise AssertionError("preflight failure must prevent coding turns")

    first = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )
    second = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "managed-later-preflight-cell",
        task_id="task-later-preflight",
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise(lease: LockedOAuthProfile) -> tuple[int, int, int]:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            runtime_factory=lambda **_kwargs: FakeRuntime(),
            client_factory=lambda _runtime: FakeClient(),
        ) as session:
            with pytest.raises(OrchestrationError, match="durable audit"):
                await orchestrate(
                    first,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=forbidden_trajectory,
                    preflight_runner=rejected_preflight,
                )
            with pytest.raises(ValueError, match="stale|poisoned"):
                await orchestrate(
                    second,
                    client=session.client,
                    controlled_runtime_audit=session.controlled_runtime_audit,
                    preflight_required=True,
                    trajectory_runner=forbidden_trajectory,
                    preflight_runner=rejected_preflight,
                )
            return session.client.close_calls, preflight_calls, trajectory_calls

    with locked_oauth_profile(oauth_profile) as lease:
        close_calls, audits, turns = asyncio.run(exercise(lease))

    assert (close_calls, audits, turns) == (1, 1, 0)
    assert (first.output_dir / "trial.json").is_file()
    assert not second.output_dir.exists()


def test_managed_session_formal_branch_requires_all_production_component_identities(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    common_git_dir = (repository / _git(repository, "rev-parse", "--git-common-dir")).resolve()

    class FakeRuntime:
        manifest = {
            "codex": {
                "sha256": FROZEN_CODEX_SHA256,
                "version": "codex-cli 0.149.0",
                "sha256_pin_verified": True,
                "version_pin_verified": True,
                "outside_denied_homes_verified": True,
            },
            "oauth_profile": {"provenance": {"formal_eligible": True}},
            "permission_profile": {"read_only_paths": {"count": 1}},
            "managed_project_trust": {
                "activation_scope": "candidate-batch-only",
                "config_present_at_runtime_yield": False,
                "entry_count": 1,
                "paths_recorded": False,
                "policy_sha256": v3_module.MANAGED_PROJECT_TRUST_POLICY_SHA256,
                "supported": True,
                "target_bound": True,
            },
        }
        manifest_sha256 = "b" * 64
        argv = ("fake-codex", "app-server")
        env: dict[str, str] = {}
        home = tmp_path

        def __enter__(self) -> FakeRuntime:
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

    class FakeClient:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> FakeClient:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

    def fake_runtime_factory(**kwargs: Any) -> FakeRuntime:
        runtime = FakeRuntime()
        runtime.managed_project_trust_controller = v3_module.ManagedProjectTrustController(
            kwargs["oauth_profile"],
            project_trust_target=kwargs["project_trust_target"],
        )
        return runtime

    refresh_requests: list[bool] = []
    target_requests: list[tuple[str, str]] = []
    loaded_surface_requirements: list[bool] = []

    async def fake_preflight(client: object, **kwargs: Any) -> dict[str, Any]:
        assert isinstance(client, FakeClient)
        refresh = kwargs["refresh_account"]
        refresh_requests.append(refresh)
        target_requests.append((kwargs["target_model"], kwargs["target_effort"]))
        return _safe_preflight(refresh_verified=refresh)

    async def fake_trajectory(client: object, **kwargs: Any) -> dict[str, Any]:
        assert isinstance(client, FakeClient)
        loaded_surface_requirements.append(kwargs["require_thread_surface_audit"])
        workspace = Path(kwargs["workspace"])
        (workspace / "formal.txt").write_text("formal\n", encoding="utf-8")
        return _attested(_safe_success(5, secret="formal-private"), kwargs)

    monkeypatch.setattr(v3_module, "isolated_codex_runtime", fake_runtime_factory)
    monkeypatch.setattr(v3_module, "audit_clean_app_server", fake_preflight)
    monkeypatch.setattr(v3_module, "run_trajectory", fake_trajectory)
    monkeypatch.setattr(v3_module, "AppServerClient", FakeClient)

    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        expected_codex_sha256=FROZEN_CODEX_SHA256,
        expected_codex_version="codex-cli 0.149.0",
        pool_size=1,
        physical_concurrency=1,
        **_formal_binding_overrides(oauth_profile),
    )

    async def exercise(lease: LockedOAuthProfile) -> dict[str, Any]:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            project_trust_target=repository,
            expected_codex_sha256=FROZEN_CODEX_SHA256,
            expected_codex_version="codex-cli 0.149.0",
            runtime_factory=fake_runtime_factory,
        ) as session:
            return await orchestrate(
                config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=fake_trajectory,
                preflight_runner=fake_preflight,
            )

    with locked_oauth_profile(oauth_profile) as lease:
        trial = asyncio.run(exercise(lease))

    extra_root = tmp_path / "extra-read-only-root"
    extra_root.mkdir()

    async def reject_unsafe_roots(
        lease: LockedOAuthProfile,
        roots: tuple[Path, ...],
    ) -> None:
        with pytest.raises(OrchestrationError, match="exactly one non-root"):
            async with controlled_app_server_session(
                lease,
                read_only_paths=roots,
                expected_codex_sha256=FROZEN_CODEX_SHA256,
                expected_codex_version="codex-cli 0.149.0",
                runtime_factory=fake_runtime_factory,
            ):
                raise AssertionError("unsafe formal roots must fail before App Server start")

    with locked_oauth_profile(oauth_profile) as lease:
        asyncio.run(reject_unsafe_roots(lease, (common_git_dir, extra_root)))
    with locked_oauth_profile(oauth_profile) as lease:
        asyncio.run(reject_unsafe_roots(lease, (Path("/"),)))

    unpinned_config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        output_dir=tmp_path / "unpinned-output",
        pool_size=1,
        physical_concurrency=1,
    )

    async def exercise_unpinned(lease: LockedOAuthProfile) -> dict[str, Any]:
        async with controlled_app_server_session(
            lease,
            read_only_paths=(common_git_dir,),
            runtime_factory=fake_runtime_factory,
        ) as session:
            return await orchestrate(
                unpinned_config,
                client=session.client,
                controlled_runtime_audit=session.controlled_runtime_audit,
                preflight_required=True,
                trajectory_runner=fake_trajectory,
                preflight_runner=fake_preflight,
            )

    with locked_oauth_profile(oauth_profile) as lease:
        unpinned_trial = asyncio.run(exercise_unpinned(lease))

    assert trial["runtime"]["mode"] == "managed_shared_controlled_clean"
    assert trial["runtime"]["production_components"] is True
    assert trial["runtime"]["controlled_clean_guarantee"] is True
    assert trial["runtime"]["formal_trial_eligible"] is True
    formal_manifest = json.loads((config.output_dir / "manifest.json").read_text(encoding="utf-8"))
    formal_checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    expected_bindings = {
        "scientific_plan_id": config.scientific_plan_id,
        "formal_execution_run_id": config.formal_execution_run_id,
        "execution_policy_sha256": formal_manifest["execution_policy"]["execution_policy_sha256"],
        "credential_epoch_binding_sha256": config.credential_epoch_binding_sha256,
        "pipeline_identity_sha256": config.pipeline_identity_sha256,
    }
    for artifact in (formal_manifest, trial, *formal_checkpoints):
        assert {field: artifact[field] for field in expected_bindings} == expected_bindings
        assert artifact["protocol_attestation"] == formal_manifest["protocol_attestation"]
    assert trial["runtime"]["preflight"]["performed"] is True
    assert trial["runtime"]["read_only_roots"] == {
        "count": 1,
        "exact_shape_verified": True,
        "policy_sha256": v3_module._MANAGED_READ_ONLY_ROOT_POLICY_SHA256,
    }
    assert trial["candidates"][0]["trajectory"]["thread_surface_verified"] is True
    assert refresh_requests == [True, False]
    assert target_requests == [(config.model, config.effort)] * 2
    assert loaded_surface_requirements == [True, False]
    assert unpinned_trial["runtime"]["production_components"] is False
    assert unpinned_trial["runtime"]["formal_trial_eligible"] is False


def test_formal_candidate_threads_are_privately_verified_unique(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="private-unique-thread"),
            kwargs,
        ),
    )

    assert caught is None
    assert calls == config.pool_size == 2
    assert client.close_calls == 0
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "completed"
    assert all(candidate["ok"] is True for candidate in trial["candidates"])
    public_json = "\n".join(
        [
            (config.output_dir / "manifest.json").read_text(encoding="utf-8"),
            (config.output_dir / "candidate-checkpoints.jsonl").read_text(encoding="utf-8"),
            (config.output_dir / "trial.json").read_text(encoding="utf-8"),
        ]
    )
    assert len(checkpoints) == 2
    assert "thread_id_sha256" not in public_json


@pytest.mark.parametrize("mutation", ["missing", "uppercase", "duplicate"])
def test_formal_missing_or_reused_thread_identity_poison_aborts_before_selection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    shared_thread_id = "d" * 64
    close_completed = False
    export_calls = 0
    original_close = v3_module._close_client_shielded
    original_export = v3_module._export_patch

    async def tracked_close(client: object) -> bool:
        nonlocal close_completed
        close_completed = await original_close(client)
        return close_completed

    def export_only_after_close(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal export_calls
        assert close_completed is True
        export_calls += 1
        return original_export(*args, **kwargs)

    monkeypatch.setattr(v3_module, "_close_client_shielded", tracked_close)
    monkeypatch.setattr(v3_module, "_export_patch", export_only_after_close)

    def raw_factory(kwargs: dict[str, Any]) -> dict[str, Any]:
        raw = _attested(
            _safe_success(5, secret=f"private-{mutation}-thread"),
            kwargs,
        )
        if mutation == "missing":
            raw.pop("thread_id_sha256")
        elif mutation == "uppercase":
            raw["thread_id_sha256"] = "D" * 64
        else:
            raw["thread_id_sha256"] = shared_thread_id
        return raw

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=raw_factory,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == config.pool_size == 2
    assert client.close_calls == 1
    assert export_calls == config.pool_size
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    expected_origin = 1 if mutation == "duplicate" else 0
    assert trial["status"] == "aborted"
    assert trial["abort"]["selection_performed"] is False
    assert trial["abort"]["app_server_closed_before_patch_export"] is True
    assert trial["abort"]["origin"] == {
        "candidate_id": trial["candidate_order"][expected_origin],
        "candidate_position": expected_origin,
        "error": {
            "code": "thread_history_reused",
            "stage": "loaded_thread_surface",
        },
    }
    assert checkpoints[expected_origin]["abort"]["role"] == "poison_origin"
    assert checkpoints[expected_origin]["number"] is None
    assert checkpoints[expected_origin]["trajectory"]["number"] is None
    assert not (config.output_dir / "selection.json").exists()
    assert "thread_id_sha256" not in "\n".join(
        [
            (config.output_dir / "manifest.json").read_text(encoding="utf-8"),
            (config.output_dir / "candidate-checkpoints.jsonl").read_text(encoding="utf-8"),
            (config.output_dir / "trial.json").read_text(encoding="utf-8"),
        ]
    )


def test_real_run_requires_dedicated_profile_and_rejects_interactive_alias(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)
    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    with pytest.raises(ValueError, match="oauth_profile is required"):
        asyncio.run(orchestrate(config))

    interactive = tmp_path / "interactive-codex-home"
    interactive.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(interactive))
    alias = tmp_path / "interactive-profile-alias"
    alias.symlink_to(interactive, target_is_directory=True)
    unsafe = _config(
        tmp_path,
        repository,
        output_dir=tmp_path / "unsafe-output",
        oauth_profile=alias,
        pool_size=1,
        physical_concurrency=1,
    )
    with pytest.raises(OAuthProfileError):
        asyncio.run(orchestrate(unsafe))
    assert not unsafe.output_dir.exists()


def test_real_default_pipeline_requires_frozen_codex_pins(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )

    with pytest.raises(ValueError, match="frozen Codex SHA-256 and version pins"):
        asyncio.run(orchestrate(config))
    assert not config.output_dir.exists()


@pytest.mark.parametrize("missing", ["http_proxy", "https_proxy"])
def test_real_run_requires_both_lowercase_transport_proxies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    missing: str,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    monkeypatch.setenv("http_proxy", "http://proxy.invalid")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid")
    monkeypatch.delenv(missing)
    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )

    with pytest.raises(OrchestrationError, match="lowercase HTTP transport proxy"):
        asyncio.run(orchestrate(config))
    assert not config.output_dir.exists()


@pytest.mark.parametrize(
    "invalid_value",
    [
        "   ",
        "not-a-proxy-url",
        "http://proxy.invalid:",
        "http://[::1]:",
        "http://proxy.invalid/private-path",
    ],
)
def test_real_run_rejects_malformed_transport_proxy_without_persisting_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    invalid_value: str,
) -> None:
    repository = _repository(tmp_path)
    oauth_profile = _oauth_profile(tmp_path)
    monkeypatch.setenv("http_proxy", invalid_value)
    monkeypatch.setenv("https_proxy", "http://proxy.invalid")
    config = _config(
        tmp_path,
        repository,
        oauth_profile=oauth_profile,
        pool_size=1,
        physical_concurrency=1,
    )

    with pytest.raises(OrchestrationError, match="lowercase HTTP transport proxy"):
        asyncio.run(orchestrate(config))
    assert not config.output_dir.exists()


def test_ipv6_transport_proxy_without_explicit_port_is_validated() -> None:
    assert v3_module._require_transport_proxy_env(
        {"http_proxy": "http://[::1]", "https_proxy": "https://[2001:db8::1]/"}
    ) == (b"http://[::1]", b"https://[2001:db8::1]/")


def test_public_trial_identity_derivation_binds_every_content_free_input(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    config = _config(
        tmp_path,
        repository,
        scientific_plan_id="science-" + "1" * 64,
        pipeline_identity_sha256="3" * 64,
    )
    plan = build_plan(config)
    inputs = {
        "base_commit": plan["base"]["commit"],
        "task_id": plan["task"]["id"],
        "protocol_attestation": plan["protocol_attestation"],
        "pool_size": plan["pool_size"],
        "physical_concurrency": plan["physical_concurrency"],
        "seed": plan["seed"],
        "model": plan["model"],
        "effort": plan["effort"],
        "execution_policy_sha256": plan["execution_policy"]["execution_policy_sha256"],
        "scientific_plan_id": plan["scientific_plan_id"],
        "formal_execution_run_id": None,
        "credential_epoch_binding_sha256": None,
        "pipeline_identity_sha256": plan["pipeline_identity_sha256"],
    }

    assert derive_trial_identity(**inputs) == plan["trial_identity"]
    verify_trial_identity(plan["trial_identity"], **inputs)

    changed_task_inputs = dict(inputs)
    changed_task_inputs["protocol_attestation"] = build_protocol_attestation(
        task=config.task_prompt + "\n",
        protocol=config.protocol,
        maximum=config.maximum,
        candidate_count=config.pool_size,
    )
    assert derive_trial_identity(**changed_task_inputs) != plan["trial_identity"]

    changed_policy_inputs = {**inputs, "execution_policy_sha256": "f" * 64}
    assert derive_trial_identity(**changed_policy_inputs) != plan["trial_identity"]
    with pytest.raises(OrchestrationError, match="does not match"):
        verify_trial_identity(plan["trial_identity"], **changed_policy_inputs)


def test_effective_seed_preserves_the_frozen_replicate_formula_and_binds_inputs() -> None:
    runtime_identity = {
        "model": "gpt-5.6-luna",
        "effort": "max",
        "codex_sha256": "a" * 64,
        "codex_version": "codex-cli 0.149.0",
        "pipeline_identity_sha256": "b" * 64,
        "execution_mode": "managed_shared_controlled_clean",
    }
    inputs = {
        "seed": 20260822,
        "replicate": 3,
        "runtime_identity": runtime_identity,
    }

    # Frozen from the original v3 pilot formula: canonical JSON, SHA-256,
    # first eight bytes as big-endian, then clear the sign bit.
    assert derive_effective_seed(**inputs) == 5038076475401147105
    assert derive_effective_seed(**{**inputs, "seed": 20260823}) != derive_effective_seed(**inputs)
    assert derive_effective_seed(**{**inputs, "replicate": 4}) != derive_effective_seed(**inputs)
    assert derive_effective_seed(
        **{**inputs, "runtime_identity": {**runtime_identity, "effort": "high"}}
    ) != derive_effective_seed(**inputs)


@pytest.mark.parametrize(
    "invalid",
    [
        {"seed": True, "replicate": 0, "runtime_identity": {}},
        {"seed": 1, "replicate": True, "runtime_identity": {}},
        {"seed": 1, "replicate": -1, "runtime_identity": {}},
        {"seed": 1, "replicate": 0, "runtime_identity": []},
        {"seed": 1, "replicate": 0, "runtime_identity": {"bad": object()}},
    ],
)
def test_effective_seed_rejects_ambiguous_or_invalid_inputs(invalid: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        derive_effective_seed(**invalid)


@pytest.mark.parametrize(
    ("protocol", "mutation"),
    [
        ("primary", "stale_task"),
        ("primary", "wrong_maximum"),
        ("self-risk", "wrong_separator"),
        ("primary", "wrong_schema"),
        ("primary", "failed_raw_missing_hash"),
    ],
)
def test_raw_protocol_attestation_failure_is_a_durable_global_abort(
    tmp_path: Path,
    protocol: str,
    mutation: str,
) -> None:
    repository = _repository(tmp_path)
    calls = 0

    class ClosingClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = ClosingClient()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if mutation == "failed_raw_missing_hash":
            raw = _attested(
                {
                    "ok": False,
                    "instruction_sources": [],
                    "error": {"code": "candidate_failed", "stage": "trajectory"},
                },
                kwargs,
            )
            raw.pop("output_schema_sha256")
            return raw
        raw = _attested(_safe_success(5, secret="private-attestation"), kwargs)
        if mutation == "stale_task":
            stale = build_protocol_attestation(
                task=kwargs["task"] + " stale",
                protocol=kwargs["protocol"],
                maximum=kwargs["maximum"],
                candidate_count=kwargs["candidate_count"],
            )
            for field in v3_module.RAW_HASH_FIELDS:
                raw[field] = stale[field]
        elif mutation == "wrong_maximum":
            raw["maximum"] = 1000
        elif mutation == "wrong_separator":
            raw["effective_prompt_sha256"] = "e" * 64
        elif mutation == "wrong_schema":
            raw["output_schema_sha256"] = "d" * 64
        return raw

    config = _config(
        tmp_path,
        repository,
        protocol=protocol,
        pool_size=2,
        physical_concurrency=1,
    )
    with pytest.raises(OrchestrationError, match="durable audit") as caught:
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    assert caught.value.artifact == "trial.json"
    assert calls == 1
    assert client.close_calls == 1
    manifest = json.loads((config.output_dir / "manifest.json").read_text(encoding="utf-8"))
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["selection_performed"] is False
    assert trial["abort"]["origin"]["error"] == {
        "code": "protocol_attestation_failed",
        "stage": "protocol_attestation",
    }
    assert len(checkpoints) == 2
    assert all(
        checkpoint["protocol_attestation"] == manifest["protocol_attestation"]
        for checkpoint in checkpoints
    )
    assert not (config.output_dir / "selection.json").exists()


@pytest.mark.parametrize("protocol", ["primary", "self-risk", "vanilla"])
@pytest.mark.parametrize("raw_ok", [True, False])
def test_persisted_raw_attestation_hashes_are_exact_for_every_protocol_and_outcome(
    tmp_path: Path,
    protocol: str,
    raw_ok: bool,
) -> None:
    repository = _repository(tmp_path)

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        if raw_ok:
            raw = _safe_success(5, secret=f"private-{protocol}-success")
        else:
            raw = {
                "ok": False,
                "instruction_sources": [],
                "error": {"code": "candidate_failed", "stage": "trajectory"},
            }
        return _attested(raw, kwargs)

    config = _config(
        tmp_path,
        repository,
        protocol=protocol,
        pool_size=1,
        physical_concurrency=1,
    )
    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))
    checkpoint = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")[0]
    expected = trial["protocol_attestation"]
    expected_hashes = {field: expected[field] for field in v3_module.RAW_HASH_FIELDS}

    assert trial["status"] == "completed"
    assert trial["candidates"][0]["ok"] is raw_ok
    assert checkpoint == trial["candidates"][0]
    for persisted in (checkpoint["trajectory"], trial["candidates"][0]["trajectory"]):
        assert {field: persisted[field] for field in v3_module.RAW_HASH_FIELDS} == expected_hashes
    if protocol in {"primary", "vanilla"}:
        assert expected_hashes["protocol_prompt_sha256"] is None
    else:
        assert isinstance(expected_hashes["protocol_prompt_sha256"], str)
    if protocol == "vanilla":
        assert expected_hashes["output_schema_sha256"] is None
    else:
        assert isinstance(expected_hashes["output_schema_sha256"], str)


def test_execution_policy_change_before_checkpoint_is_a_durable_abort(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = _repository(tmp_path)

    class ClosingClient:
        def __init__(self) -> None:
            self.close_calls = 0

        async def close(self) -> None:
            self.close_calls += 1

    client = ClosingClient()
    original_builder = v3_module.execution_policy_module.build_execution_policy_identity

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        raw = _attested(_safe_success(5, secret="private-policy"), kwargs)
        changed = original_builder()
        changed["execution_policy_sha256"] = "0" * 64
        monkeypatch.setattr(
            v3_module.execution_policy_module,
            "build_execution_policy_identity",
            lambda: changed,
        )
        return raw

    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    with pytest.raises(OrchestrationError, match="durable audit"):
        asyncio.run(orchestrate(config, client=client, trajectory_runner=runner))

    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert client.close_calls == 1
    assert trial["abort"]["origin"]["error"] == {
        "code": "execution_identity_mismatch",
        "stage": "execution_identity",
    }
    assert not (config.output_dir / "selection.json").exists()


def test_returned_raw_mapping_is_snapshotted_before_later_mutation(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    mutation_finished = asyncio.Event()

    async def runner(_client: object, **kwargs: Any) -> dict[str, Any]:
        raw = _attested(_safe_success(5, secret="private-mutable-raw"), kwargs)

        async def mutate_after_return() -> None:
            await asyncio.sleep(0)
            raw.clear()
            raw["task_sha256"] = "0" * 64
            mutation_finished.set()

        asyncio.create_task(mutate_after_return())
        return raw

    config = _config(tmp_path, repository, pool_size=1, physical_concurrency=1)
    trial = asyncio.run(orchestrate(config, client=object(), trajectory_runner=runner))

    assert mutation_finished.is_set()
    assert trial["status"] == "completed"
    assert trial["candidates"][0]["ok"] is True
    assert (
        trial["candidates"][0]["trajectory"]["task_sha256"]
        == trial["protocol_attestation"]["task_sha256"]
    )


def test_diagnostic_client_cannot_masquerade_as_a_formal_execution(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    config = _config(
        tmp_path,
        repository,
        **{
            "scientific_plan_id": "science-" + "1" * 64,
            "formal_execution_run_id": "formal-" + "2" * 64,
            "credential_epoch_binding_sha256": "3" * 64,
            "pipeline_identity_sha256": "4" * 64,
        },
    )
    with pytest.raises(ValueError, match="production controlled runtime"):
        asyncio.run(orchestrate(config, client=object(), trajectory_runner=lambda *_a, **_k: {}))
    assert not config.output_dir.exists()

    incomplete = _config(
        tmp_path,
        repository,
        output_dir=tmp_path / "incomplete",
        scientific_plan_id="science-" + "1" * 64,
    )
    with pytest.raises(ValueError, match="must be supplied together"):
        build_plan(incomplete)


@pytest.mark.parametrize("failure_kind", ["settled_thread_start", "missing_thread_audit"])
def test_formal_missing_loaded_thread_evidence_durably_aborts_every_candidate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_kind: str,
) -> None:
    def raw_factory(kwargs: dict[str, Any]) -> dict[str, Any]:
        if failure_kind == "settled_thread_start":
            return _attested(
                {
                    "ok": False,
                    "instruction_sources": [],
                    "thread_surface_verified": False,
                    "thread_surface_policy_sha256": None,
                    "error": {
                        "code": "app_server_rpc_rejected",
                        "stage": "thread_start",
                        "connection_state": "rpc_response_observed",
                    },
                },
                kwargs,
            )
        raw = _attested(_safe_success(5, secret="private-formal-audit"), kwargs)
        raw.pop("thread_surface")
        return raw

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=raw_factory,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == 1
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == (
        {
            "code": "app_server_rpc_rejected",
            "stage": "thread_start",
            "connection_state": "rpc_response_observed",
        }
        if failure_kind == "settled_thread_start"
        else {
            "code": "formal_evidence_integrity_failed",
            "stage": "formal_evidence",
        }
    )
    assert len(checkpoints) == 2
    assert [checkpoint["abort"]["role"] for checkpoint in checkpoints] == [
        "poison_origin",
        "not_started",
    ]
    assert all(
        checkpoint["formal_execution_run_id"] == config.formal_execution_run_id
        for checkpoint in checkpoints
    )
    assert not (config.output_dir / "selection.json").exists()


def test_formal_credential_epoch_hash_mismatch_after_preflight_is_durable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_builder = v3_module.build_credential_epoch_binding

    def rotate_public_binding() -> None:
        def changed_binding(status: Any) -> dict[str, Any]:
            binding = original_builder(status)
            binding["credential_epoch_binding_sha256"] = "f" * 64
            return binding

        monkeypatch.setattr(v3_module, "build_credential_epoch_binding", changed_binding)

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(_safe_success(5, secret="must-not-run"), kwargs),
        before_orchestrate=rotate_public_binding,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == 0
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["abort"]["origin"]["error"] == {
        "code": "execution_identity_mismatch",
        "stage": "execution_identity",
    }
    assert all(checkpoint["status"] == "aborted" for checkpoint in checkpoints)
    serialized = json.dumps(trial, sort_keys=True)
    assert '"credential_epoch"' not in serialized
    assert '"epoch_sha256"' not in serialized
    assert "profile_uuid" not in serialized


def test_formal_credential_rotation_during_patch_staging_aborts_before_checkpoints(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_export = v3_module._export_patch
    original_binding_builder = v3_module.build_credential_epoch_binding
    rotated = False

    def export_then_rotate(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal rotated
        artifact = original_export(*args, **kwargs)
        if not rotated:
            rotated = True

            def changed_binding(status: Any) -> dict[str, Any]:
                binding = original_binding_builder(status)
                binding["credential_epoch_binding_sha256"] = "e" * 64
                return binding

            monkeypatch.setattr(
                v3_module,
                "build_credential_epoch_binding",
                changed_binding,
            )
        return artifact

    monkeypatch.setattr(v3_module, "_export_patch", export_then_rotate)
    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="private-late-epoch"),
            kwargs,
        ),
    )

    assert rotated is True
    assert caught is not None and caught.artifact == "trial.json"
    assert calls == config.pool_size
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "execution_identity_mismatch",
        "stage": "execution_identity",
    }
    assert trial["abort"]["selection_performed"] is False
    assert trial["abort"]["app_server_closed_before_patch_export"] is True
    assert trial["abort"]["all_patches_durable"] is True
    assert len(checkpoints) == config.pool_size
    assert all(checkpoint["status"] == "aborted" for checkpoint in checkpoints)
    assert not (config.output_dir / "selection.json").exists()


def test_formal_managed_session_retirement_during_patch_staging_is_durable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_export = v3_module._export_patch
    retired = False

    def export_then_retire(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal retired
        artifact = original_export(*args, **kwargs)
        if not retired:
            registrations = tuple(v3_module._ACTIVE_MANAGED_RUNTIME_AUDITS.values())
            assert len(registrations) == 1
            registrations[0].accepting = False
            retired = True
        return artifact

    monkeypatch.setattr(v3_module, "_export_patch", export_then_retire)
    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="private-late-lifetime"),
            kwargs,
        ),
    )

    assert retired is True
    assert caught is not None and caught.artifact == "trial.json"
    assert calls == config.pool_size
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    checkpoints = _json_lines(config.output_dir / "candidate-checkpoints.jsonl")
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "execution_identity_mismatch",
        "stage": "execution_identity",
    }
    assert len(checkpoints) == config.pool_size
    assert all(checkpoint["status"] == "aborted" for checkpoint in checkpoints)
    assert not (config.output_dir / "selection.json").exists()


def test_formal_coverage_verifier_failure_is_durable_not_a_partial_raise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reject_coverage(*_args: Any, **_kwargs: Any) -> None:
        raise v3_module.FormalEvidenceError("candidate_coverage")

    def install_failure() -> None:
        monkeypatch.setattr(
            v3_module,
            "verify_candidate_evidence_coverage",
            reject_coverage,
        )

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(_safe_success(5, secret="private-coverage"), kwargs),
        before_orchestrate=install_failure,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == config.pool_size
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "formal_evidence_integrity_failed",
        "stage": "formal_evidence",
    }
    assert len(_json_lines(config.output_dir / "candidate-checkpoints.jsonl")) == config.pool_size


def test_build_plan_and_dry_run_are_deterministic_and_do_not_write(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    output_dir = tmp_path / "must-not-be-created"
    calls = 0

    async def forbidden_runner(client: object, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        del client, kwargs
        calls += 1
        raise AssertionError("dry-run must not launch a trajectory")

    config = _config(
        tmp_path,
        repository,
        output_dir=output_dir,
        pool_size=8,
        physical_concurrency=3,
        dry_run=True,
    )

    first_plan = build_plan(config)
    second_plan = build_plan(config)
    assert first_plan == second_plan
    assert first_plan["pool_size"] == 8
    assert first_plan["physical_concurrency"] == 3
    assert len(first_plan["candidate_order"]) == 8
    assert not output_dir.exists()

    result = asyncio.run(orchestrate(config, client=object(), trajectory_runner=forbidden_runner))
    assert result == first_plan
    assert calls == 0
    assert not output_dir.exists()


def test_main_prints_dry_run_plan_without_creating_output(tmp_path: Path, capsys: Any) -> None:
    repository = _repository(tmp_path)
    output_dir = tmp_path / "cli-dry-run-output"

    exit_code = main(
        [
            "--base-repo",
            str(repository),
            "--task-id",
            "cli-task",
            "--task-prompt",
            "Inspect the fixture.",
            "--protocol",
            "primary",
            "--output-dir",
            str(output_dir),
            "--pool-size",
            "4",
            "--physical-concurrency",
            "2",
            "--dry-run",
        ]
    )

    assert exit_code == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["pool_size"] == 4
    assert printed["physical_concurrency"] == 2
    assert not output_dir.exists()


def test_cli_real_run_requires_oauth_profile_and_rejects_legacy_auth_json(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    ordinary_args = [
        "--base-repo",
        str(repository),
        "--task-id",
        "cli-task",
        "--task-prompt",
        "Inspect the fixture.",
        "--protocol",
        "primary",
        "--output-dir",
        str(tmp_path / "cli-output"),
        "--pool-size",
        "1",
        "--physical-concurrency",
        "1",
    ]

    with pytest.raises(ValueError, match="oauth_profile is required"):
        main(ordinary_args)
    with pytest.raises(SystemExit) as rejected:
        main([*ordinary_args, "--auth-json", str(tmp_path / "legacy-auth.json")])
    assert rejected.value.code == 2
    assert not (tmp_path / "cli-output").exists()


def test_project_trust_install_failure_is_a_durable_zero_turn_abort(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def install_failure() -> None:
        def reject_install(*_args: Any, **_kwargs: Any) -> Any:
            raise isolation_module.ManagedProjectTrustError("injected install failure")

        monkeypatch.setattr(
            isolation_module,
            "_install_managed_project_trust",
            reject_install,
        )

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="must-not-run"),
            kwargs,
        ),
        before_orchestrate=install_failure,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == 0
    assert client.close_calls == 1
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "project_trust_install_failed",
        "stage": "runtime_config",
    }
    assert all(candidate.get("number") is None for candidate in trial["candidates"])
    assert not (config.output_dir / "selection.json").exists()
    assert config.oauth_profile is not None
    assert not (config.oauth_profile / "config.toml").exists()


def test_project_trust_cleanup_failure_reaps_retries_and_preserves_usage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_remove = isolation_module._remove_managed_project_trust
    remove_calls = 0

    def install_failure() -> None:
        def fail_once(trust: Any) -> None:
            nonlocal remove_calls
            remove_calls += 1
            if remove_calls == 1:
                raise isolation_module.ManagedProjectTrustError("injected cleanup failure")
            original_remove(trust)

        monkeypatch.setattr(
            isolation_module,
            "_remove_managed_project_trust",
            fail_once,
        )

    config, client, caught, calls = _exercise_fake_formal_managed_trial(
        tmp_path,
        monkeypatch,
        raw_factory=lambda kwargs: _attested(
            _safe_success(5, secret="private-cleanup-failure"),
            kwargs,
        ),
        before_orchestrate=install_failure,
    )

    assert caught is not None and caught.artifact == "trial.json"
    assert calls == 2
    assert client.close_calls == 1
    assert remove_calls == 2
    trial = json.loads((config.output_dir / "trial.json").read_text(encoding="utf-8"))
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "project_trust_cleanup_failed",
        "stage": "runtime_config",
    }
    assert trial["candidates"][0]["token_usage"]["total"]["totalTokens"] == 105
    assert all(candidate.get("number") is None for candidate in trial["candidates"])
    assert not (config.output_dir / "selection.json").exists()
    assert config.oauth_profile is not None
    assert not (config.oauth_profile / "config.toml").exists()
