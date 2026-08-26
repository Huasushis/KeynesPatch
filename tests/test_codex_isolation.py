import fcntl
import os
import shutil
import stat
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

import runner.codex_isolation as isolation_module
from runner.codex_isolation import (
    CODE_MODE_HOST_BASENAME,
    CODEX_0_149_CODE_MODE_HOST_SHA256,
    CONTROLLED_CLEAN_POLICY,
    CONTROLLED_PERMISSION_PROFILE,
    FACTORY_CLEAN_POLICY,
    FEATURE_POLICY_SHA256,
    FROZEN_APP_SERVER_ARGS,
    FROZEN_CONFIG_OVERRIDES,
    FROZEN_DISABLED_FEATURES,
    FROZEN_ENABLED_FEATURES,
    ISOLATION_POLICY_VERSION,
    ManagedProjectTrustController,
    ManagedProjectTrustError,
    build_isolated_codex_env,
    controlled_permission_profile_overrides,
    recover_orphaned_managed_project_trust,
)
from runner.oauth_profile import OAuthProfileError, OAuthProfileStatus

EXPECTED_POLICY_SHA256 = "383b8322227753cd52323f27cf61b6b71ce60eb6640b328f87e95262753e0cf4"
_FAKE_CODEX_SHA256 = "a" * 64
_FAKE_CODEX_VERSION = "codex-cli test-0.1"


class _FakeProfileLease:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.assertions = 0

    def assert_active_lease(self) -> None:
        self.assertions += 1


def _managed_trust_paths(tmp_path: Path) -> tuple[Path, Path]:
    profile_root = tmp_path / "oauth-profile"
    profile_root.mkdir(mode=0o700)
    project_root = tmp_path / "base"
    project_root.mkdir()
    return profile_root.resolve(), project_root.resolve()


def _write_orphaned_trust(profile_root: Path, project_root: Path) -> bytes:
    lock = profile_root / ".keynespatch-oauth.lock"
    lock.touch(mode=0o600)
    lock.chmod(0o600)
    value = isolation_module._managed_trust_bytes((project_root,))
    config = profile_root / "config.toml"
    config.write_bytes(value)
    config.chmod(0o600)
    return value


def _fake_profile_status(
    root: Path,
    *,
    noncredential_entry_count: int = 0,
) -> OAuthProfileStatus:
    return OAuthProfileStatus(
        root=root.resolve(),
        auth_file=root.resolve() / "auth.json",
        auth_present=True,
        noncredential_entry_count=noncredential_entry_count,
        noncredential_inventory_sha256=f"{noncredential_entry_count:064x}",
        profile_uuid="11111111-1111-4111-8111-111111111111",
        credential_epoch="22222222-2222-4222-8222-222222222222",
        seal_schema_sha256="b" * 64,
        seal_phase="finalized",
        provenance_mode="device-login-wrapper",
        auth_device=17,
        auth_inode=23,
        codex_binary_basename="fake-codex",
        codex_sha256=_FAKE_CODEX_SHA256,
        codex_version=_FAKE_CODEX_VERSION,
    )


def test_feature_policy_is_frozen_and_auditable():
    assert CONTROLLED_CLEAN_POLICY == "controlled-clean-v1"
    assert FACTORY_CLEAN_POLICY == "factory-clean"
    assert ISOLATION_POLICY_VERSION == CONTROLLED_CLEAN_POLICY
    assert FEATURE_POLICY_SHA256 == EXPECTED_POLICY_SHA256
    assert FROZEN_DISABLED_FEATURES == tuple(sorted(FROZEN_DISABLED_FEATURES))
    assert len(FROZEN_DISABLED_FEATURES) == len(set(FROZEN_DISABLED_FEATURES))
    assert FROZEN_ENABLED_FEATURES == ("code_mode",)
    assert CODE_MODE_HOST_BASENAME == "codex-code-mode-host"
    assert (
        CODEX_0_149_CODE_MODE_HOST_SHA256
        == "ba0f620a1d242a7555750e96c30c4c03b8b89ec0d4cff987e21bcd79fa18a363"
    )
    assert set(FROZEN_ENABLED_FEATURES).isdisjoint(FROZEN_DISABLED_FEATURES)
    assert FROZEN_CONFIG_OVERRIDES == (
        "agents.enabled=false",
        "analytics.enabled=false",
        "apps._default.enabled=false",
        "check_for_update_on_startup=false",
        "feedback.enabled=false",
        "mcp_servers={}",
        "skills.config=[]",
        "tools.web_search=false",
        'web_search="disabled"',
        "allow_login_shell=false",
        "shell_environment_policy.experimental_use_profile=false",
        "shell_environment_policy.ignore_default_excludes=false",
        "shell_environment_policy.inherit=none",
        'cli_auth_credentials_store="file"',
        'forced_login_method="chatgpt"',
    )
    for feature in FROZEN_DISABLED_FEATURES:
        position = FROZEN_APP_SERVER_ARGS.index(feature)
        assert FROZEN_APP_SERVER_ARGS[position - 1] == "--disable"
    for feature in FROZEN_ENABLED_FEATURES:
        position = FROZEN_APP_SERVER_ARGS.index(feature)
        assert FROZEN_APP_SERVER_ARGS[position - 1] == "--enable"


def test_code_mode_host_verification_accepts_exact_private_executable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    codex = tmp_path / "codex"
    host = tmp_path / CODE_MODE_HOST_BASENAME
    host.write_bytes(b"pinned companion fixture\n")
    host.chmod(0o700)
    expected = isolation_module._sha256_file(host)
    monkeypatch.setattr(
        isolation_module,
        "CODEX_0_149_CODE_MODE_HOST_SHA256",
        expected,
    )

    assert isolation_module._verify_code_mode_host(codex) == expected


def test_code_mode_host_verification_rejects_missing_companion(tmp_path: Path):
    with pytest.raises(RuntimeError, match="unavailable"):
        isolation_module._verify_code_mode_host(tmp_path / "codex")


def test_code_mode_host_verification_rejects_group_writable_companion(tmp_path: Path):
    host = tmp_path / CODE_MODE_HOST_BASENAME
    host.write_bytes(b"unsafe companion fixture\n")
    host.chmod(0o770)

    with pytest.raises(RuntimeError, match="unsafe"):
        isolation_module._verify_code_mode_host(tmp_path / "codex")


def test_code_mode_host_verification_rejects_hash_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    host = tmp_path / CODE_MODE_HOST_BASENAME
    host.write_bytes(b"wrong companion fixture\n")
    host.chmod(0o700)
    monkeypatch.setattr(
        isolation_module,
        "CODEX_0_149_CODE_MODE_HOST_SHA256",
        "0" * 64,
    )

    with pytest.raises(RuntimeError, match="unexpected SHA-256"):
        isolation_module._verify_code_mode_host(tmp_path / "codex")


def test_controlled_permission_profile_has_minimal_base_and_workspace_secret_deny(
    tmp_path: Path,
):
    codex = (tmp_path / "codex").resolve()
    common_git_dir = tmp_path / "base" / ".git"
    common_git_dir.mkdir(parents=True)

    overrides = controlled_permission_profile_overrides(
        codex,
        read_only_paths=(common_git_dir,),
    )

    assert overrides[0] == f'default_permissions="{CONTROLLED_PERMISSION_PROFILE}"'
    assert "extends" not in " ".join(overrides)
    assert '":minimal"="read"' in overrides[1]
    assert f'"{codex}"="read"' in overrides[1]
    assert f'"{common_git_dir.resolve()}"="read"' in overrides[1]
    assert '":workspace_roots"={"."="write","**/.env*"="deny"}' in overrides[1]
    assert '"glob_scan_max_depth"=16' in overrides[1]
    assert overrides[2] == "permissions.keynespatch.network.enabled=false"


def test_environment_is_strict_allowlist_and_forbids_unsafe_extras(tmp_path: Path):
    kwargs = {
        "home": tmp_path / "home",
        "codex_home": tmp_path / "codex-home",
        "xdg_root": tmp_path / "xdg",
        "base_env": {
            "PATH": "/bin",
            "TERM": "dumb",
            "UNLISTED": "must-drop",
            "HTTP_PROXY": "must-drop",
            "LD_LIBRARY_PATH": "must-drop",
        },
    }

    env, inherited, extras = build_isolated_codex_env(
        **kwargs,
        extra_env={"JAVA_HOME": "/java"},
    )

    assert inherited == ("PATH", "TERM")
    assert extras == ("JAVA_HOME",)
    assert env["JAVA_HOME"] == "/java"
    assert "UNLISTED" not in env
    assert "HTTP_PROXY" not in env
    assert "LD_LIBRARY_PATH" not in env
    for forbidden in (
        "HTTP_PROXY",
        "CUSTOM_PROXY",
        "PROXY_URL",
        "CREDENTIAL_FILE",
        "SESSION_TOKEN_FILE",
        "CLIENT_SECRET_FILE",
        "SERVICE_PASSWORD_FILE",
        "PYTHONPATH",
        "NODE_OPTIONS",
        "GIT_CONFIG_GLOBAL",
        "LD_PRELOAD",
        "OPENAI_API_KEY",
        "EXPERIMENT_TOKEN",
    ):
        with pytest.raises(ValueError, match="forbidden"):
            build_isolated_codex_env(**kwargs, extra_env={forbidden: "value"})


def test_post_version_revalidation_reflects_created_system_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root = tmp_path / "oauth-profile"
    profile_root.mkdir(mode=0o700)
    before = _fake_profile_status(profile_root)
    refreshed = replace(
        before,
        noncredential_entry_count=1,
        noncredential_inventory_sha256="c" * 64,
    )
    codex_path = (tmp_path / "fake-codex").resolve()
    normal_home = tmp_path / "normal-home"
    normal_home.mkdir(mode=0o700)
    source = {
        "HOME": str(normal_home),
        "PATH": "/bin",
        "http_proxy": "http://proxy.invalid",
        "https_proxy": "http://proxy.invalid",
    }
    calls: list[str] = []

    def fake_codex_version(
        binary: Path,
        *,
        env: dict[str, str],
        cwd: Path,
    ) -> str:
        assert binary == codex_path
        assert env["CODEX_HOME"] == str(profile_root.resolve())
        assert cwd.name == "home"
        (profile_root / "skills").mkdir()
        calls.append("version")
        return _FAKE_CODEX_VERSION

    def fake_validate(
        root: Path,
        *,
        require_auth: bool,
        base_env: dict[str, str],
    ) -> OAuthProfileStatus:
        assert root == profile_root.resolve()
        assert require_auth is True
        assert base_env is source
        assert (profile_root / "skills").is_dir()
        calls.append("validate")
        return refreshed

    def fake_verify(
        status: OAuthProfileStatus,
        *,
        binary_basename: str,
        sha256: str,
        version: str,
    ) -> None:
        assert status is refreshed
        assert (binary_basename, sha256, version) == (
            codex_path.name,
            _FAKE_CODEX_SHA256,
            _FAKE_CODEX_VERSION,
        )
        calls.append("verify")

    monkeypatch.setattr(
        isolation_module,
        "_resolve_codex",
        lambda codex, *, path_env: codex_path,
    )
    monkeypatch.setattr(
        isolation_module,
        "_sha256_file",
        lambda path: _FAKE_CODEX_SHA256,
    )
    monkeypatch.setattr(
        isolation_module,
        "_verify_code_mode_host",
        lambda path: CODEX_0_149_CODE_MODE_HOST_SHA256,
    )
    monkeypatch.setattr(isolation_module, "_codex_version", fake_codex_version)
    monkeypatch.setattr(isolation_module, "validate_oauth_profile", fake_validate)
    monkeypatch.setattr(isolation_module, "verify_oauth_profile_codex_binding", fake_verify)

    runtime = isolation_module._prepare_dedicated_codex_isolation(
        tmp_path / "runtime",
        profile=before,
        lock_fd=41,
        codex="fake-codex",
        base_env=source,
    )

    assert calls == ["version", "validate", "verify"]
    assert before.manifest["noncredential_inventory"]["count"] == 0
    assert runtime.manifest["oauth_profile"] == refreshed.manifest
    assert runtime.manifest["oauth_profile"]["noncredential_inventory"]["count"] == 1


@pytest.mark.parametrize(
    ("field_name", "before_value", "refreshed_value"),
    [
        (
            "profile_uuid",
            "11111111-1111-4111-8111-111111111111",
            "33333333-3333-4333-8333-333333333333",
        ),
        (
            "credential_epoch",
            "22222222-2222-4222-8222-222222222222",
            "44444444-4444-4444-8444-444444444444",
        ),
        ("auth_device", 17, 19),
        ("auth_inode", 23, 29),
        ("codex_binary_basename", "sealed-codex", "fake-codex"),
        ("codex_sha256", "b" * 64, _FAKE_CODEX_SHA256),
        ("codex_version", "codex-cli old", _FAKE_CODEX_VERSION),
    ],
)
def test_post_version_revalidation_rejects_profile_identity_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    before_value: str | int,
    refreshed_value: str | int,
):
    profile_root = tmp_path / "oauth-profile"
    profile_root.mkdir(mode=0o700)
    baseline = _fake_profile_status(profile_root)
    before = replace(baseline, **{field_name: before_value})
    refreshed = replace(baseline, **{field_name: refreshed_value})
    codex_path = (tmp_path / "fake-codex").resolve()
    source = {
        "PATH": "/bin",
        "http_proxy": "http://proxy.invalid",
        "https_proxy": "http://proxy.invalid",
    }

    monkeypatch.setattr(
        isolation_module,
        "_resolve_codex",
        lambda codex, *, path_env: codex_path,
    )
    monkeypatch.setattr(
        isolation_module,
        "_sha256_file",
        lambda path: _FAKE_CODEX_SHA256,
    )
    monkeypatch.setattr(
        isolation_module,
        "_verify_code_mode_host",
        lambda path: CODEX_0_149_CODE_MODE_HOST_SHA256,
    )
    monkeypatch.setattr(
        isolation_module,
        "_codex_version",
        lambda binary, *, env, cwd: _FAKE_CODEX_VERSION,
    )
    monkeypatch.setattr(
        isolation_module,
        "validate_oauth_profile",
        lambda root, *, require_auth, base_env: refreshed,
    )

    with pytest.raises(OAuthProfileError, match="identity changed"):
        isolation_module._prepare_dedicated_codex_isolation(
            tmp_path / "runtime",
            profile=before,
            lock_fd=41,
            codex="fake-codex",
            base_env=source,
        )


def test_read_only_paths_must_be_existing_absolute_paths(tmp_path: Path):
    codex = tmp_path / "codex"

    with pytest.raises(ValueError, match="absolute"):
        controlled_permission_profile_overrides(codex.resolve(), read_only_paths=("relative",))
    with pytest.raises(FileNotFoundError):
        controlled_permission_profile_overrides(
            codex.resolve(),
            read_only_paths=(tmp_path / "missing",),
        )


def test_managed_project_trust_is_private_noninheritable_and_unlinks_held_inode(
    tmp_path: Path,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    trust = isolation_module._install_managed_project_trust(profile_root, (project_root,))
    duplicate = os.dup(trust.file_descriptor)
    try:
        config = profile_root / "config.toml"
        assert config.read_bytes() == isolation_module._managed_trust_bytes((project_root,))
        assert stat.S_IMODE(config.stat().st_mode) == 0o600
        assert os.get_inheritable(trust.file_descriptor) is False

        isolation_module._remove_managed_project_trust(trust)

        assert not config.exists()
        assert os.fstat(duplicate).st_nlink == 0
        assert trust.file_descriptor == -1
    finally:
        os.close(duplicate)


def test_managed_project_trust_install_failure_permanently_poisons_controller(
    tmp_path: Path,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    config = profile_root / "config.toml"
    config.write_text("pre-existing\n")
    config.chmod(0o600)
    controller = ManagedProjectTrustController(
        _FakeProfileLease(profile_root),  # type: ignore[arg-type]
        project_trust_target=project_root,
    )

    with pytest.raises(ManagedProjectTrustError) as first:
        with controller.activate():
            pytest.fail("an existing config must prevent activation")
    assert first.value.code == "project_trust_install_failed"
    assert controller.poisoned is True

    config.unlink()
    with pytest.raises(ManagedProjectTrustError) as second:
        with controller.activate():
            pytest.fail("a poisoned controller must never reactivate")
    assert second.value.code == "project_trust_install_failed"
    assert not config.exists()
    controller.close()


def test_cleanup_failure_retains_proof_fd_for_one_exact_reap_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    controller = ManagedProjectTrustController(
        _FakeProfileLease(profile_root),  # type: ignore[arg-type]
        project_trust_target=project_root,
    )
    original_remove = isolation_module._remove_managed_project_trust
    calls = 0

    def fail_once(trust: isolation_module.ManagedProjectTrust) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ManagedProjectTrustError("injected cleanup failure")
        original_remove(trust)

    monkeypatch.setattr(isolation_module, "_remove_managed_project_trust", fail_once)
    observed: isolation_module.ManagedProjectTrust | None = None
    with pytest.raises(ManagedProjectTrustError) as cleanup:
        with controller.activate() as trust:
            observed = trust
            assert (profile_root / "config.toml").is_file()
    assert cleanup.value.code == "project_trust_cleanup_failed"
    assert observed is not None
    assert controller.poisoned is True
    assert controller.cleanup_pending is True
    assert os.fstat(observed.file_descriptor).st_nlink == 1

    controller.retry_cleanup_after_reap()

    assert calls == 2
    assert controller.poisoned is True
    assert controller.cleanup_pending is False
    assert observed.file_descriptor == -1
    assert not (profile_root / "config.toml").exists()
    with pytest.raises(ManagedProjectTrustError):
        controller.retry_cleanup_after_reap()
    with pytest.raises(ManagedProjectTrustError):
        with controller.activate():
            pytest.fail("cleanup retry must not rehabilitate the controller")
    controller.close()


def test_reap_retry_finalizes_an_exact_inode_already_unlinked_before_fsync_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    controller = ManagedProjectTrustController(
        _FakeProfileLease(profile_root),  # type: ignore[arg-type]
        project_trust_target=project_root,
    )
    config = profile_root / "config.toml"
    original_fsync = isolation_module.os.fsync
    injected = False

    def fail_first_post_unlink_fsync(descriptor: int) -> None:
        nonlocal injected
        if not injected and not config.exists():
            injected = True
            raise OSError("injected directory fsync failure")
        original_fsync(descriptor)

    monkeypatch.setattr(isolation_module.os, "fsync", fail_first_post_unlink_fsync)
    observed: isolation_module.ManagedProjectTrust | None = None
    with pytest.raises(ManagedProjectTrustError) as cleanup:
        with controller.activate() as trust:
            observed = trust

    assert cleanup.value.code == "project_trust_cleanup_failed"
    assert injected is True
    assert observed is not None
    assert not config.exists()
    assert os.fstat(observed.file_descriptor).st_nlink == 0
    assert controller.cleanup_pending is True

    controller.retry_cleanup_after_reap()

    assert observed.file_descriptor == -1
    assert controller.cleanup_pending is False
    assert controller.poisoned is True
    controller.close()


def test_exact_reap_retry_refuses_mutated_config_and_leaves_it_in_place(tmp_path: Path):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    controller = ManagedProjectTrustController(
        _FakeProfileLease(profile_root),  # type: ignore[arg-type]
        project_trust_target=project_root,
    )
    observed: isolation_module.ManagedProjectTrust | None = None
    config = profile_root / "config.toml"
    with pytest.raises(ManagedProjectTrustError) as cleanup:
        with controller.activate() as trust:
            observed = trust
            config.write_text("mutated\n")
    assert cleanup.value.code == "project_trust_cleanup_failed"
    assert observed is not None
    assert controller.cleanup_pending is True
    assert os.fstat(observed.file_descriptor).st_nlink == 1

    with pytest.raises(ManagedProjectTrustError) as retry:
        controller.retry_cleanup_after_reap()

    assert retry.value.code == "project_trust_cleanup_failed"
    assert config.read_text() == "mutated\n"
    assert controller.cleanup_pending is False
    assert observed.file_descriptor == -1
    controller.close()


def test_orphan_recovery_uses_exact_target_under_flock_then_revalidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    _write_orphaned_trust(profile_root, project_root)
    expected_status = _fake_profile_status(profile_root)
    validation_calls: list[tuple[Path, bool, object]] = []

    def fake_validate(
        root: Path,
        *,
        require_auth: bool,
        base_env: object,
    ) -> OAuthProfileStatus:
        assert not (profile_root / "config.toml").exists()
        validation_calls.append((root, require_auth, base_env))
        return expected_status

    monkeypatch.setattr(isolation_module, "validate_oauth_profile", fake_validate)
    marker = {"PATH": "/bin"}

    result = recover_orphaned_managed_project_trust(
        profile_root,
        project_trust_target=project_root,
        base_env=marker,
    )

    assert result is expected_status
    assert validation_calls == [(profile_root, True, marker)]
    assert not (profile_root / "config.toml").exists()


def test_orphan_recovery_rejects_wrong_target_without_deleting_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    expected_bytes = _write_orphaned_trust(profile_root, project_root)
    other_project = tmp_path / "other-base"
    other_project.mkdir()
    monkeypatch.setattr(
        isolation_module,
        "validate_oauth_profile",
        lambda *args, **kwargs: pytest.fail("rejected recovery must not validate"),
    )

    with pytest.raises(ManagedProjectTrustError) as rejected:
        recover_orphaned_managed_project_trust(
            profile_root,
            project_trust_target=other_project.resolve(),
        )

    assert rejected.value.code == "project_trust_recovery_failed"
    assert (profile_root / "config.toml").read_bytes() == expected_bytes


def test_orphan_recovery_refuses_busy_lock_and_preserves_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    expected_bytes = _write_orphaned_trust(profile_root, project_root)
    lock_descriptor = os.open(profile_root / ".keynespatch-oauth.lock", os.O_RDWR)
    fcntl.flock(lock_descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    monkeypatch.setattr(
        isolation_module,
        "validate_oauth_profile",
        lambda *args, **kwargs: pytest.fail("busy recovery must not validate"),
    )
    try:
        with pytest.raises(ManagedProjectTrustError) as busy:
            recover_orphaned_managed_project_trust(
                profile_root,
                project_trust_target=project_root,
            )
    finally:
        os.close(lock_descriptor)

    assert busy.value.code == "project_trust_recovery_busy"
    assert (profile_root / "config.toml").read_bytes() == expected_bytes


@pytest.mark.parametrize("unsafe_kind", ["mode", "hardlink", "symlink"])
def test_orphan_recovery_rejects_unsafe_config_objects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    unsafe_kind: str,
):
    profile_root, project_root = _managed_trust_paths(tmp_path)
    expected_bytes = _write_orphaned_trust(profile_root, project_root)
    config = profile_root / "config.toml"
    if unsafe_kind == "mode":
        config.chmod(0o644)
    elif unsafe_kind == "hardlink":
        os.link(config, profile_root / "config-hardlink")
    else:
        config.unlink()
        target = profile_root / "config-target"
        target.write_bytes(expected_bytes)
        target.chmod(0o600)
        config.symlink_to(target.name)
    monkeypatch.setattr(
        isolation_module,
        "validate_oauth_profile",
        lambda *args, **kwargs: pytest.fail("unsafe recovery must not validate"),
    )

    with pytest.raises(ManagedProjectTrustError) as rejected:
        recover_orphaned_managed_project_trust(
            profile_root,
            project_trust_target=project_root,
        )

    assert rejected.value.code == "project_trust_recovery_failed"
    assert config.exists() or config.is_symlink()


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("codex") is None,
    reason="requires the local Codex Linux sandbox",
)
def test_linked_worktree_git_metadata_is_readable_but_not_writable(tmp_path: Path):
    base = tmp_path / "base"
    candidate = tmp_path / "candidate"
    subprocess.run(("git", "init", "-q", str(base)), check=True)
    (base / "tracked.txt").write_text("tracked\n")
    subprocess.run(("git", "-C", str(base), "add", "tracked.txt"), check=True)
    subprocess.run(
        (
            "git",
            "-C",
            str(base),
            "-c",
            "user.name=KeynesPatch Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ),
        check=True,
    )
    subprocess.run(
        ("git", "-C", str(base), "worktree", "add", "-q", "--detach", str(candidate)),
        check=True,
    )
    common_git_dir = Path(
        subprocess.run(
            (
                "git",
                "-C",
                str(candidate),
                "rev-parse",
                "--path-format=absolute",
                "--git-common-dir",
            ),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    ).resolve()
    dedicated_profile = tmp_path / "dedicated-profile"
    daily_profile = tmp_path / "daily-profile"
    for profile in (dedicated_profile, daily_profile):
        profile.mkdir(mode=0o700)
        credential = profile / "auth.json"
        credential.write_text("sandbox-deny-sentinel\n")
        credential.chmod(0o600)
    codex = Path(shutil.which("codex") or "").resolve()
    overrides = controlled_permission_profile_overrides(
        codex,
        read_only_paths=(common_git_dir,),
        denied_paths=(dedicated_profile, daily_profile),
    )
    sandbox_home = tmp_path / "sandbox-home"
    sandbox_codex_home = tmp_path / "sandbox-codex-home"
    sandbox_home.mkdir()
    sandbox_codex_home.mkdir()
    sandbox_env = {
        "CODEX_HOME": str(sandbox_codex_home),
        "HOME": str(sandbox_home),
        "LANG": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
    }

    def sandbox(*command: str) -> subprocess.CompletedProcess[str]:
        argv = [str(codex), "sandbox"]
        for override in overrides:
            argv.extend(("--config", override))
        argv.extend(
            (
                "--permission-profile",
                CONTROLLED_PERMISSION_PROFILE,
                "--cd",
                str(candidate),
                *command,
            )
        )
        return subprocess.run(
            argv,
            env=sandbox_env,
            capture_output=True,
            text=True,
            timeout=20,
        )

    status = sandbox("git", "status", "--porcelain")
    assert status.returncode == 0, status.stderr

    for profile in (dedicated_profile, daily_profile):
        denied_read = sandbox("cat", str(profile / "auth.json"))
        assert denied_read.returncode != 0
        assert "sandbox-deny-sentinel" not in denied_read.stdout

    workspace_write = sandbox("touch", str(candidate / "workspace-write-ok"))
    assert workspace_write.returncode == 0, workspace_write.stderr
    assert (candidate / "workspace-write-ok").exists()

    blocked_write = common_git_dir / "keynespatch-write-must-fail"
    write = sandbox("touch", str(blocked_write))
    assert write.returncode != 0
    assert not blocked_write.exists()
