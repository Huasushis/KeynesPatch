import copy
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import runner.oauth_profile as oauth_profile_module
from runner.codex_isolation import isolated_codex_runtime
from runner.codex_system_skills import (
    CODEX_0_149_BINARY_BASENAME,
    CODEX_0_149_SHA256,
    CODEX_0_149_SYSTEM_SKILLS,
    CODEX_0_149_VERSION,
)
from runner.oauth_profile import (
    OAUTH_PROFILE_POLICY,
    LockedOAuthProfile,
    OAuthProfileBusyError,
    OAuthProfileError,
    initialize_oauth_profile,
    locked_oauth_profile,
    migrate_oauth_profile_system_skills,
    run_device_login,
    seal_existing_oauth_profile,
    validate_oauth_profile,
)


def _profile(
    tmp_path: Path,
    *,
    content: str = "credential-content-must-stay-opaque",
    name: str = "experiment-profile",
) -> Path:
    root = tmp_path / name
    codex = _fake_codex(tmp_path, credential_content=content)
    run_device_login(
        root,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        base_env=_runtime_env(tmp_path, codex),
    )
    return root


def _fake_codex(
    tmp_path: Path,
    *,
    credential_content: str = "credential-content-must-stay-opaque",
) -> Path:
    executable = tmp_path / "fake-codex"
    executable.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'codex-cli test-0.1\\n'\n"
        "  exit 0\n"
        "fi\n"
        "umask 077\n"
        f"printf '%s' '{credential_content}' > \"$CODEX_HOME/auth.json\"\n"
    )
    executable.chmod(0o755)
    return executable.resolve()


def _runtime_env(tmp_path: Path, codex: Path) -> dict[str, str]:
    normal_home = tmp_path / "normal-home"
    normal_home.mkdir(mode=0o700, exist_ok=True)
    return {
        "HOME": str(normal_home),
        "PATH": str(codex.parent),
        "LANG": "C.UTF-8",
        "http_proxy": "http://transport-user:transport-secret@proxy.invalid:8080",
        "https_proxy": "http://transport-user:transport-secret@proxy.invalid:8080",
    }


def _downgrade_seal_to_v1(profile: Path, *, retain_provenance_mode: bool) -> bytes:
    """Create a historical seal fixture without touching credential bytes."""

    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload.pop("credential_epoch")
    payload.pop("credential_epoch_policy")
    payload.pop("packaged_system_skills_policy")
    payload.pop("packaged_system_skills_tree_sha256")
    payload["policy_version"] = oauth_profile_module._LEGACY_OAUTH_PROFILE_POLICY
    payload["policy_sha256"] = oauth_profile_module._LEGACY_OAUTH_PROFILE_POLICY_SHA256
    payload["schema_version"] = 1
    if not retain_provenance_mode:
        payload.pop("provenance_mode")
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    seal_file.write_bytes(encoded)
    seal_file.chmod(0o600)
    return encoded


def _downgrade_seal_to_v2(profile: Path) -> dict[str, object]:
    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload.pop("packaged_system_skills_policy")
    payload.pop("packaged_system_skills_tree_sha256")
    payload["policy_version"] = oauth_profile_module._LEGACY_OAUTH_PROFILE_POLICY
    payload["policy_sha256"] = oauth_profile_module._LEGACY_OAUTH_PROFILE_POLICY_SHA256
    payload["schema_version"] = 2
    seal_file.write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    seal_file.chmod(0o600)
    return payload


def _install_test_system_skills(
    profile: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    skills = profile / "skills"
    system = skills / ".system"
    system.mkdir(parents=True)
    skills.chmod(0o700)
    system.chmod(0o700)
    contents = {".system/.codex-system-skills.marker": b"test-marker\n"}
    for name in CODEX_0_149_SYSTEM_SKILLS:
        directory = system / name
        directory.mkdir(mode=0o700)
        contents[f".system/{name}/SKILL.md"] = f"# {name}\n".encode()
    entries: list[list[str]] = [[".system", "directory"]]
    for name in CODEX_0_149_SYSTEM_SKILLS:
        entries.append([f".system/{name}", "directory"])
    for relative, content in contents.items():
        target = skills / relative
        target.write_bytes(content)
        target.chmod(0o600)
        entries.append([relative, "file", hashlib.sha256(content).hexdigest()])
    entries.sort()
    monkeypatch.setattr(
        oauth_profile_module,
        "CODEX_0_149_SYSTEM_SKILLS_TREE_ENTRY_COUNT",
        len(entries),
    )
    monkeypatch.setattr(
        oauth_profile_module,
        "CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256",
        oauth_profile_module._sha256_json(entries),
    )
    return skills


def _canonical_v2_system_skills_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    name: str = "schema2-system-skills",
) -> tuple[Path, dict[str, object]]:
    profile = _profile(tmp_path, name=name)
    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload["codex_identity"] = {
        "binary_basename": CODEX_0_149_BINARY_BASENAME,
        "sha256": CODEX_0_149_SHA256,
        "version": CODEX_0_149_VERSION,
    }
    seal_file.write_text(json.dumps(payload), encoding="utf-8")
    seal_file.chmod(0o600)
    legacy = _downgrade_seal_to_v2(profile)
    _install_test_system_skills(profile, monkeypatch)
    return profile, legacy


def test_profile_validation_is_metadata_only_and_allows_codex_tmp_state(tmp_path: Path):
    secret = "credential-content-must-never-enter-status"
    profile = _profile(tmp_path, content=secret)
    (profile / "log").mkdir(exist_ok=True)
    (profile / "log").chmod(0o700)
    temporary = profile / "tmp" / "arg0"
    temporary.mkdir(parents=True)
    (profile / "tmp").chmod(0o700)
    (temporary / "codex-link").symlink_to("/does/not/need/to/exist")

    status = validate_oauth_profile(profile)
    encoded = json.dumps(status.manifest, sort_keys=True)

    assert status.policy_version == OAUTH_PROFILE_POLICY
    assert status.provenance_mode == "device-login-wrapper"
    assert status.credential_epoch is not None
    assert status.credential_epoch != status.profile_uuid
    assert status.auth_present is True
    assert status.noncredential_entry_count == 2
    assert secret not in encoded
    assert str(profile) not in encoded
    assert status.credential_epoch not in encoded
    assert status.credential_epoch not in repr(status)
    assert status.manifest["credential_generation"] == {
        "epoch_attested": True,
        "epoch_sha256": hashlib.sha256(status.credential_epoch.encode()).hexdigest(),
    }
    assert status.manifest["credential"] == {
        "storage": "dedicated-codex-home-file",
        "present": True,
        "content_read": False,
        "content_copied": False,
        "content_hashed": False,
        "path_recorded": False,
    }


def test_profile_allows_only_the_known_public_installation_id_mode(tmp_path: Path):
    marker = "fixed-noncredential-id"
    profile = _profile(tmp_path, name="known-public-state-mode")
    installation_id = profile / "installation_id"
    installation_id.write_text(marker, encoding="utf-8")
    installation_id.chmod(0o644)

    status = validate_oauth_profile(profile)
    public = json.dumps(status.manifest, sort_keys=True)
    assert status.formal_eligible is True
    assert "installation_id" not in public
    assert marker not in public

    for invalid_mode in (0o640, 0o664, 0o666):
        installation_id.chmod(invalid_mode)
        with pytest.raises(OAuthProfileError, match="mode 0600"):
            validate_oauth_profile(profile)

    installation_id.chmod(0o600)
    unknown = profile / "unknown-state"
    unknown.write_text("not-an-allowlisted-state-file", encoding="utf-8")
    unknown.chmod(0o644)
    with pytest.raises(OAuthProfileError, match="mode 0600"):
        validate_oauth_profile(profile)


@pytest.mark.parametrize("kind", ["directory", "symlink", "hardlink"])
def test_public_installation_id_mode_exception_does_not_allow_aliases_or_wrong_types(
    tmp_path: Path,
    kind: str,
):
    profile = _profile(tmp_path, name=f"installation-id-{kind}")
    installation_id = profile / "installation_id"
    external = tmp_path / f"external-{kind}"
    if kind == "directory":
        installation_id.mkdir(mode=0o700)
    else:
        external.write_text("opaque-noncredential-state", encoding="utf-8")
        external.chmod(0o600)
        if kind == "symlink":
            installation_id.symlink_to(external)
        else:
            installation_id.hardlink_to(external)

    with pytest.raises(OAuthProfileError):
        validate_oauth_profile(profile)


def test_device_login_subprocess_auto_finalizes_prelogin_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile = tmp_path / "device-profile"
    codex = tmp_path / "device-codex"
    codex.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'codex-cli test-device\\n'\n"
        "  exit 0\n"
        "fi\n"
        "umask 077\n"
        "printf 'opaque-test-credential' > \"$CODEX_HOME/auth.json\"\n"
    )
    codex.chmod(0o755)
    monkeypatch.setenv("http_proxy", "http://proxy.invalid")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid")

    status = run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-device",
    )

    assert status.seal_phase == "finalized"
    assert status.provenance_mode == "device-login-wrapper"
    assert status.credential_epoch is not None
    assert str(uuid.UUID(status.credential_epoch)) == status.credential_epoch
    assert status.auth_present is True
    assert str(profile) not in json.dumps(status.manifest)


def test_fresh_login_prepares_private_codex_state_with_a_permissive_parent_umask(
    tmp_path: Path,
):
    profile = tmp_path / "fresh-private-profile"
    codex = tmp_path / "version-initializes-state-codex"
    codex.write_text(
        "#!/usr/bin/python3\n"
        "import os, pathlib, sys\n"
        "home = pathlib.Path(os.environ['CODEX_HOME'])\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    (home / 'tmp').mkdir(parents=True, exist_ok=True)\n"
        "    (home / 'log').mkdir(parents=True, exist_ok=True)\n"
        "    print('codex-cli stateful-version-test')\n"
        "else:\n"
        "    (home / 'auth.json').write_text('opaque')\n",
        encoding="utf-8",
    )
    codex.chmod(0o755)
    previous_umask = os.umask(0o002)
    try:
        status = run_device_login(
            profile,
            codex=str(codex),
            expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
            expected_codex_version="codex-cli stateful-version-test",
            base_env=_runtime_env(tmp_path, codex),
        )
    finally:
        os.umask(previous_umask)

    assert status.provenance_mode == "device-login-wrapper"
    assert stat.S_IMODE((profile / "log").stat().st_mode) == 0o700
    assert stat.S_IMODE((profile / "tmp").stat().st_mode) == 0o700
    assert stat.S_IMODE((profile / "auth.json").stat().st_mode) == 0o600


def test_oauth_profile_cli_help_status_and_login_parser_smoke(tmp_path: Path):
    secret = "cli-secret-must-not-be-printed"
    profile = _profile(tmp_path, content=secret)
    repository_root = Path(__file__).resolve().parents[1]

    for arguments in (
        ("--help",),
        ("login", "--help"),
        ("migrate-system-skills", "--help"),
    ):
        completed = subprocess.run(
            (sys.executable, "-m", "runner.oauth_profile", *arguments),
            cwd=repository_root,
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0

    status = subprocess.run(
        (
            sys.executable,
            "-m",
            "runner.oauth_profile",
            "status",
            "--profile",
            str(profile),
        ),
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert status.returncode == 0, status.stderr
    assert json.loads(status.stdout)["provenance"]["mode"] == "device-login-wrapper"
    assert secret not in status.stdout
    assert str(profile) not in status.stdout


def test_acknowledged_existing_is_nonformal_until_metadata_changing_reauthentication(
    tmp_path: Path,
):
    profile = tmp_path / "adopted-profile"
    profile.mkdir(mode=0o700)
    auth = profile / "auth.json"
    auth.write_text("pre-wrapper-login")
    auth.chmod(0o600)
    codex = _fake_codex(tmp_path, credential_content="reauthenticated")
    codex_sha256 = hashlib.sha256(codex.read_bytes()).hexdigest()
    base_env = _runtime_env(tmp_path, codex)

    adopted = seal_existing_oauth_profile(
        profile,
        codex=str(codex),
        expected_codex_sha256=codex_sha256,
        expected_codex_version="codex-cli test-0.1",
        acknowledge_existing_credentials=True,
        base_env=base_env,
    )
    assert adopted.provenance_mode == "acknowledged-existing"
    assert adopted.credential_epoch is None
    assert adopted.manifest["provenance"]["formal_eligible"] is False
    with pytest.raises(OAuthProfileError, match="diagnostic-only"):
        validate_oauth_profile(profile)
    assert validate_oauth_profile(profile, require_formal=False) == adopted
    with pytest.raises(OAuthProfileError, match="diagnostic-only"):
        with isolated_codex_runtime(
            oauth_profile=profile,
            codex=str(codex),
            base_env=base_env,
            parent=tmp_path,
        ):
            pass

    reauthenticated = run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=codex_sha256,
        expected_codex_version="codex-cli test-0.1",
        reauthenticate_dedicated_profile=True,
        base_env=base_env,
    )
    assert reauthenticated.provenance_mode == "device-login-wrapper"
    assert reauthenticated.credential_epoch is not None
    assert reauthenticated.manifest["provenance"]["formal_eligible"] is True
    assert validate_oauth_profile(profile) == reauthenticated


def test_reauthentication_refuses_false_success_without_credential_metadata_change(
    tmp_path: Path,
):
    profile = _profile(tmp_path, name="unchanged-profile")
    before = validate_oauth_profile(profile)
    seal_file = profile / ".keynespatch-oauth-profile.json"
    sealed_bytes = seal_file.read_bytes()
    codex = tmp_path / "no-change-codex"
    codex.write_text("#!/bin/sh\nprintf 'codex-cli unchanged-0.1\\n'\n")
    codex.chmod(0o755)
    digest = hashlib.sha256(codex.read_bytes()).hexdigest()
    base_env = _runtime_env(tmp_path, codex)

    with pytest.raises(OAuthProfileError, match="without refreshing"):
        run_device_login(
            profile,
            codex=str(codex),
            expected_codex_sha256=digest,
            expected_codex_version="codex-cli unchanged-0.1",
            reauthenticate_dedicated_profile=True,
            base_env=base_env,
        )
    after = validate_oauth_profile(profile, require_formal=False)
    assert after.credential_epoch is None
    assert after.profile_uuid == before.profile_uuid
    assert after.provenance_mode == "acknowledged-existing"
    assert seal_file.read_bytes() != sealed_bytes
    with pytest.raises(OAuthProfileError, match="diagnostic-only"):
        validate_oauth_profile(profile)


def test_initial_login_false_success_cannot_issue_an_epoch(tmp_path: Path):
    profile = tmp_path / "initial-false-success"
    codex = tmp_path / "no-auth-codex"
    codex.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'codex-cli no-auth-0.1\\n'\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    codex.chmod(0o755)

    with pytest.raises(OAuthProfileError, match="not signed in"):
        run_device_login(
            profile,
            codex=str(codex),
            expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
            expected_codex_version="codex-cli no-auth-0.1",
            base_env=_runtime_env(tmp_path, codex),
        )

    unfulfilled = validate_oauth_profile(profile, require_auth=False)
    assert unfulfilled.seal_phase == "pre-login"
    assert unfulfilled.credential_epoch is None
    assert unfulfilled.manifest["provenance"]["formal_eligible"] is False


def test_failed_reauthentication_after_auth_mutation_cannot_leave_a_stale_epoch(
    tmp_path: Path,
):
    profile = _profile(tmp_path, name="failed-reauth-profile")
    before = validate_oauth_profile(profile)
    auth_inode = (profile / "auth.json").stat().st_ino
    codex = tmp_path / "mutate-then-fail-codex"
    codex.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then\n'
        "  printf 'codex-cli mutate-fail-0.1\\n'\n"
        "  exit 0\n"
        "fi\n"
        "umask 077\n"
        "printf 'failed-new-generation' > \"$CODEX_HOME/auth.json\"\n"
        "exit 23\n",
        encoding="utf-8",
    )
    codex.chmod(0o755)

    with pytest.raises(OAuthProfileError, match="did not complete successfully"):
        run_device_login(
            profile,
            codex=str(codex),
            expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
            expected_codex_version="codex-cli mutate-fail-0.1",
            reauthenticate_dedicated_profile=True,
            base_env=_runtime_env(tmp_path, codex),
        )

    failed = validate_oauth_profile(profile, require_formal=False)
    assert (profile / "auth.json").stat().st_ino == auth_inode
    assert failed.profile_uuid == before.profile_uuid
    assert failed.credential_epoch is None
    assert failed.provenance_mode == "acknowledged-existing"
    with pytest.raises(OAuthProfileError, match="diagnostic-only"):
        validate_oauth_profile(profile)


def test_successful_reauthentication_rotates_epoch_with_same_auth_inode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile = _profile(tmp_path, name="rotating-profile")
    before = validate_oauth_profile(profile)
    auth_inode = (profile / "auth.json").stat().st_ino
    codex = _fake_codex(tmp_path, credential_content="second-generation")
    forced_epoch = "6776ea7c-5031-4412-82c2-d40a25d485a6"
    generated = iter(
        (
            uuid.UUID("96c3a6b4-a209-45c9-bdde-f312095d9924"),
            uuid.UUID(before.credential_epoch),
            uuid.UUID(forced_epoch),
            uuid.UUID("d8bd2921-b2ca-4cc1-85de-6c613308322a"),
        )
    )
    monkeypatch.setattr(oauth_profile_module.uuid, "uuid4", lambda: next(generated))

    after = run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        reauthenticate_dedicated_profile=True,
        base_env=_runtime_env(tmp_path, codex),
    )

    assert (profile / "auth.json").stat().st_ino == auth_inode
    assert after.auth_inode == before.auth_inode
    assert after.profile_uuid == before.profile_uuid
    assert after.credential_epoch != before.credential_epoch
    assert after.credential_epoch == forced_epoch
    assert after.credential_epoch != after.profile_uuid
    assert str(uuid.UUID(after.credential_epoch)) == after.credential_epoch


@pytest.mark.parametrize("retain_provenance_mode", [True, False])
def test_legacy_prelogin_seal_upgrades_only_after_successful_device_login(
    tmp_path: Path,
    retain_provenance_mode: bool,
):
    profile = tmp_path / f"legacy-prelogin-{retain_provenance_mode}"
    initialized = initialize_oauth_profile(profile)
    assert initialized.credential_epoch is None
    assert initialized.manifest["credential_generation"] == {"epoch_attested": False}
    profile_uuid = initialized.profile_uuid
    _downgrade_seal_to_v1(profile, retain_provenance_mode=retain_provenance_mode)
    legacy_intent = validate_oauth_profile(
        profile,
        require_auth=False,
        require_formal=False,
    )
    assert legacy_intent.formal_eligible is False
    with pytest.raises(OAuthProfileError, match="legacy pre-login"):
        validate_oauth_profile(profile, require_auth=False)
    codex = _fake_codex(tmp_path, credential_content="legacy-upgraded")

    upgraded = run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        base_env=_runtime_env(tmp_path, codex),
    )

    assert upgraded.profile_uuid == profile_uuid
    assert upgraded.provenance_mode == "device-login-wrapper"
    assert str(uuid.UUID(upgraded.credential_epoch)) == upgraded.credential_epoch
    persisted = json.loads((profile / ".keynespatch-oauth-profile.json").read_text())
    assert persisted["schema_version"] == 3
    assert persisted["credential_epoch"] == upgraded.credential_epoch


@pytest.mark.parametrize("retain_provenance_mode", [True, False])
def test_legacy_finalized_seal_stays_nonformal_and_cannot_mint_an_epoch(
    tmp_path: Path,
    retain_provenance_mode: bool,
):
    profile = _profile(tmp_path, name=f"legacy-finalized-{retain_provenance_mode}")
    modern_seal_hash = validate_oauth_profile(profile).manifest["provenance"]["seal_policy_sha256"]
    legacy_bytes = _downgrade_seal_to_v1(
        profile,
        retain_provenance_mode=retain_provenance_mode,
    )

    legacy = validate_oauth_profile(profile, require_formal=False)
    assert legacy.provenance_mode == "acknowledged-existing"
    assert legacy.credential_epoch is None
    assert legacy.manifest["credential_generation"] == {"epoch_attested": False}
    assert legacy.manifest["provenance"]["formal_eligible"] is False
    assert legacy.manifest["provenance"]["seal_policy_sha256"] != modern_seal_hash
    with pytest.raises(OAuthProfileError, match="diagnostic-only"):
        validate_oauth_profile(profile)

    codex = tmp_path / "fake-codex"
    resealed = seal_existing_oauth_profile(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        acknowledge_existing_credentials=True,
        base_env=_runtime_env(tmp_path, codex),
    )
    assert resealed.credential_epoch is None
    assert (profile / ".keynespatch-oauth-profile.json").read_bytes() == legacy_bytes


def test_legacy_finalized_profile_becomes_formal_only_after_successful_reauthentication(
    tmp_path: Path,
):
    profile = _profile(tmp_path, name="legacy-finalized-reauth")
    _downgrade_seal_to_v1(profile, retain_provenance_mode=True)
    legacy = validate_oauth_profile(profile, require_formal=False)
    codex = tmp_path / "fake-codex"

    upgraded = run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        reauthenticate_dedicated_profile=True,
        base_env=_runtime_env(tmp_path, codex),
    )

    assert legacy.credential_epoch is None
    assert upgraded.profile_uuid == legacy.profile_uuid
    assert upgraded.credential_epoch is not None
    assert upgraded.provenance_mode == "device-login-wrapper"
    assert upgraded.manifest["provenance"]["formal_eligible"] is True


def test_legacy_finalized_seal_cannot_claim_an_added_epoch_field(tmp_path: Path):
    profile = _profile(tmp_path, name="legacy-forged-epoch")
    _downgrade_seal_to_v1(profile, retain_provenance_mode=True)
    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload["credential_epoch"] = str(uuid.uuid4())
    seal_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(OAuthProfileError, match="does not match policy"):
        validate_oauth_profile(profile, require_formal=False)


def test_modern_formal_seal_rejects_a_non_uuid4_epoch(tmp_path: Path):
    profile = _profile(tmp_path, name="invalid-modern-epoch")
    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload["credential_epoch"] = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
    seal_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(OAuthProfileError, match="invalid credential epoch"):
        validate_oauth_profile(profile, require_formal=False)


def test_acknowledged_existing_seal_cannot_carry_a_valid_epoch(tmp_path: Path):
    profile = tmp_path / "acknowledged-with-epoch"
    profile.mkdir(mode=0o700)
    auth = profile / "auth.json"
    auth.write_text("opaque", encoding="utf-8")
    auth.chmod(0o600)
    codex = _fake_codex(tmp_path)
    seal_existing_oauth_profile(
        profile,
        codex=str(codex),
        expected_codex_sha256=hashlib.sha256(codex.read_bytes()).hexdigest(),
        expected_codex_version="codex-cli test-0.1",
        acknowledge_existing_credentials=True,
        base_env=_runtime_env(tmp_path, codex),
    )
    seal_file = profile / ".keynespatch-oauth-profile.json"
    payload = json.loads(seal_file.read_text())
    payload["credential_epoch"] = str(uuid.uuid4())
    seal_file.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(OAuthProfileError, match="cannot attest a credential epoch"):
        validate_oauth_profile(profile, require_formal=False)


def test_schema2_device_login_without_skills_is_legacy_nonformal(tmp_path: Path):
    profile = _profile(tmp_path, name="schema2-without-skills")
    _downgrade_seal_to_v2(profile)

    legacy = validate_oauth_profile(profile, require_formal=False)

    assert legacy.formal_eligible is False
    assert legacy.manifest["provenance"]["formal_eligible"] is False
    assert legacy.policy_version == oauth_profile_module._LEGACY_OAUTH_PROFILE_POLICY
    with pytest.raises(OAuthProfileError, match="requires explicit system-skills migration"):
        validate_oauth_profile(profile)


def test_schema2_system_skills_migration_is_seal_only_atomic_and_idempotent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    profile, legacy = _canonical_v2_system_skills_profile(tmp_path, monkeypatch)
    seal_file = profile / ".keynespatch-oauth-profile.json"
    auth_before = (profile / "auth.json").stat()

    with pytest.raises(OAuthProfileError, match="configuration extension"):
        validate_oauth_profile(profile)

    original_read_bytes = Path.read_bytes

    def reject_auth_read(path: Path) -> bytes:
        if path.name == "auth.json":
            raise AssertionError("migration must not read auth.json")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", reject_auth_read)
    migrated = migrate_oauth_profile_system_skills(profile)
    auth_after = (profile / "auth.json").stat()
    persisted = json.loads(seal_file.read_text())

    assert migrated.policy_version == OAUTH_PROFILE_POLICY
    assert migrated.formal_eligible is True
    assert migrated.manifest["provenance"]["formal_eligible"] is True
    assert migrated.profile_uuid == legacy["profile_uuid"]
    assert migrated.credential_epoch == legacy["credential_epoch"]
    assert (migrated.auth_device, migrated.auth_inode) == (
        legacy["auth_identity"]["device"],  # type: ignore[index]
        legacy["auth_identity"]["inode"],  # type: ignore[index]
    )
    assert migrated.codex_sha256 == legacy["codex_identity"]["sha256"]  # type: ignore[index]
    assert persisted["schema_version"] == 3
    assert persisted["profile_uuid"] == legacy["profile_uuid"]
    assert persisted["credential_epoch"] == legacy["credential_epoch"]
    assert persisted["auth_identity"] == legacy["auth_identity"]
    assert persisted["codex_identity"] == legacy["codex_identity"]
    assert stat.S_IMODE(seal_file.stat().st_mode) == 0o600
    assert (auth_after.st_dev, auth_after.st_ino) == (auth_before.st_dev, auth_before.st_ino)

    stable_bytes = seal_file.read_bytes()
    stable_inode = seal_file.stat().st_ino
    assert migrate_oauth_profile_system_skills(profile) == migrated
    assert seal_file.read_bytes() == stable_bytes
    assert seal_file.stat().st_ino == stable_inode
    assert validate_oauth_profile(profile) == migrated


@pytest.mark.parametrize("mutation", ["custom", "symlink", "hardlink", "content", "mode"])
def test_schema3_rejects_any_noncanonical_or_unsafe_system_skill_tree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
):
    profile, _legacy = _canonical_v2_system_skills_profile(
        tmp_path,
        monkeypatch,
        name=f"tree-{mutation}",
    )
    migrate_oauth_profile_system_skills(profile)
    system = profile / "skills" / ".system"
    marker = system / ".codex-system-skills.marker"
    if mutation == "custom":
        custom = profile / "skills" / "custom"
        custom.mkdir(mode=0o700)
    elif mutation == "symlink":
        (system / "unsafe-link").symlink_to(marker)
    elif mutation == "hardlink":
        (system / "hardlink").hardlink_to(marker)
    elif mutation == "content":
        marker.write_text("tampered\n", encoding="utf-8")
        marker.chmod(0o600)
    else:
        marker.chmod(0o666)

    with pytest.raises(OAuthProfileError, match="packaged system skill"):
        validate_oauth_profile(profile)


@pytest.mark.parametrize("invalid", ["pre-login", "acknowledged", "identity"])
def test_system_skills_migration_rejects_noncanonical_schema2_provenance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    invalid: str,
):
    profile, payload = _canonical_v2_system_skills_profile(
        tmp_path,
        monkeypatch,
        name=f"invalid-{invalid}",
    )
    if invalid == "pre-login":
        payload["phase"] = "pre-login"
        payload["credential_epoch"] = None
        payload["auth_identity"] = None
        payload["codex_identity"] = None
    elif invalid == "acknowledged":
        payload["provenance_mode"] = "acknowledged-existing"
        payload["credential_epoch"] = None
    else:
        payload["codex_identity"] = {
            "binary_basename": "codex",
            "sha256": "0" * 64,
            "version": CODEX_0_149_VERSION,
        }
    seal_file = profile / ".keynespatch-oauth-profile.json"
    seal_file.write_text(json.dumps(payload), encoding="utf-8")
    seal_file.chmod(0o600)

    with pytest.raises(OAuthProfileError):
        migrate_oauth_profile_system_skills(profile)
    assert json.loads(seal_file.read_text())["schema_version"] == 2


def test_system_skills_migration_rejects_busy_alias_and_tree_race(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    busy_profile, _legacy = _canonical_v2_system_skills_profile(
        tmp_path,
        monkeypatch,
        name="busy-migration",
    )
    with (busy_profile / ".keynespatch-oauth.lock").open("a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(OAuthProfileBusyError):
            migrate_oauth_profile_system_skills(busy_profile)

    alias_profile, _legacy = _canonical_v2_system_skills_profile(
        tmp_path,
        monkeypatch,
        name="alias-migration",
    )
    normal_home = tmp_path / "alias-normal-home"
    daily = normal_home / ".codex"
    daily.mkdir(parents=True, mode=0o700)
    normal_home.chmod(0o700)
    daily.chmod(0o700)
    (daily / "auth.json").hardlink_to(alias_profile / "auth.json")
    with pytest.raises(OAuthProfileError, match="hard-linked|independent"):
        migrate_oauth_profile_system_skills(
            alias_profile,
            base_env={"HOME": str(normal_home)},
        )

    race_profile, _legacy = _canonical_v2_system_skills_profile(
        tmp_path,
        monkeypatch,
        name="race-migration",
    )
    original_validate = oauth_profile_module._validate_oauth_profile
    calls = 0

    def mutate_before_second_validation(*args: object, **kwargs: object):
        nonlocal calls
        calls += 1
        if calls == 2:
            marker = race_profile / "skills" / ".system" / ".codex-system-skills.marker"
            marker.write_text("raced\n", encoding="utf-8")
            marker.chmod(0o600)
        return original_validate(*args, **kwargs)

    monkeypatch.setattr(
        oauth_profile_module,
        "_validate_oauth_profile",
        mutate_before_second_validation,
    )
    with pytest.raises(OAuthProfileError, match="packaged system skill"):
        migrate_oauth_profile_system_skills(race_profile)
    assert (
        json.loads((race_profile / ".keynespatch-oauth-profile.json").read_text())["schema_version"]
        == 2
    )


def test_profile_rejects_daily_home_overlap_in_both_directions(tmp_path: Path):
    normal_home = tmp_path / "user"
    daily = normal_home / ".codex"
    daily.mkdir(parents=True, mode=0o700)
    normal_home.chmod(0o700)
    daily.chmod(0o700)
    base_env = {"HOME": str(normal_home)}

    with pytest.raises(OAuthProfileError, match="overlap or alias"):
        validate_oauth_profile(daily, require_auth=False, base_env=base_env)
    with pytest.raises(OAuthProfileError, match="overlap or alias"):
        validate_oauth_profile(normal_home, require_auth=False, base_env=base_env)

    descendant = daily / "experiment"
    descendant.mkdir(mode=0o700)
    with pytest.raises(OAuthProfileError, match="overlap or alias"):
        validate_oauth_profile(descendant, require_auth=False, base_env=base_env)


def test_profile_rejects_symlink_components_and_does_not_chmod_target(tmp_path: Path):
    real_parent = tmp_path / "real"
    real_parent.mkdir()
    profile = real_parent / "profile"
    profile.mkdir(mode=0o755)
    alias = tmp_path / "alias"
    alias.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(OAuthProfileError, match="symbolic links"):
        validate_oauth_profile(alias / "profile", require_auth=False)
    with pytest.raises(OAuthProfileError):
        initialize_oauth_profile(alias / "profile")
    assert stat.S_IMODE(profile.stat().st_mode) == 0o755

    with pytest.raises(OAuthProfileError, match="absolute path"):
        initialize_oauth_profile(Path("relative-profile"))


def test_profile_rejects_auth_links_permissions_and_extension_surfaces(tmp_path: Path):
    profile = _profile(tmp_path)
    auth = profile / "auth.json"
    auth.chmod(0o640)
    with pytest.raises(OAuthProfileError, match="exactly 0600"):
        validate_oauth_profile(profile)
    auth.chmod(0o600)

    hardlink = tmp_path / "other-auth"
    hardlink.hardlink_to(auth)
    with pytest.raises(OAuthProfileError, match="hard-linked"):
        validate_oauth_profile(profile)
    hardlink.unlink()

    auth.unlink()
    source = tmp_path / "source-auth"
    source.write_text("opaque")
    auth.symlink_to(source)
    with pytest.raises(OAuthProfileError, match="regular non-link"):
        validate_oauth_profile(profile)
    auth.unlink()
    auth.write_text("opaque")
    auth.chmod(0o600)

    profile = _profile(tmp_path, name="extension-profile")
    for name in ("config.toml", "AGENTS.md", "skills", "plugins", "hooks.json"):
        entry = profile / name
        entry.mkdir() if name in {"skills", "plugins"} else entry.write_text("injection")
        if entry.is_dir():
            entry.chmod(0o700)
        with pytest.raises(OAuthProfileError):
            validate_oauth_profile(profile)
        if entry.is_dir():
            entry.rmdir()
        else:
            entry.unlink()


def test_pinned_0149_truncate_refresh_preserves_seal_but_replacement_fails(
    tmp_path: Path,
):
    """Codex 0.149 file storage truncates/writes the existing auth inode."""

    profile = _profile(tmp_path)
    auth = profile / "auth.json"
    credential_epoch = validate_oauth_profile(profile).credential_epoch
    sealed_inode = auth.stat().st_ino
    auth.write_text("refreshed-in-place")
    auth.chmod(0o600)
    assert auth.stat().st_ino == sealed_inode
    refreshed = validate_oauth_profile(profile)
    assert refreshed.auth_inode == sealed_inode
    assert refreshed.credential_epoch == credential_epoch

    replacement = profile / "replacement"
    replacement.write_text("unexpected-atomic-replacement")
    replacement.chmod(0o600)
    replacement.replace(auth)
    with pytest.raises(OAuthProfileError, match="identity changed"):
        validate_oauth_profile(profile)


def test_lock_is_cross_handle_exclusive_and_active_runtime_is_single(tmp_path: Path):
    profile = _profile(tmp_path)
    with locked_oauth_profile(profile) as lease:
        assert isinstance(lease, LockedOAuthProfile)
        with pytest.raises(OAuthProfileBusyError, match="another process"):
            with locked_oauth_profile(profile, blocking=False):
                pass
        lease.begin_app_server_runtime()
        with pytest.raises(OAuthProfileBusyError, match="active App Server"):
            lease.begin_app_server_runtime()
        lease.end_app_server_runtime()
        forged_lock = (profile / ".keynespatch-oauth.lock").open("a+b")
        try:
            with pytest.raises(OAuthProfileError, match="only be issued"):
                LockedOAuthProfile(
                    status=lease.status,
                    lock_file=forged_lock,
                    _issuer=object(),
                )
            copied = copy.copy(lease)
            with pytest.raises(OAuthProfileError, match="not issued"):
                copied.assert_active_lease()
        finally:
            forged_lock.close()


def test_lock_is_exclusive_across_processes_and_released_on_exit(tmp_path: Path):
    profile = _profile(tmp_path)
    probe = """
import sys
from runner.oauth_profile import OAuthProfileBusyError, locked_oauth_profile
try:
    with locked_oauth_profile(sys.argv[1], blocking=False):
        pass
except OAuthProfileBusyError:
    raise SystemExit(23)
"""
    with locked_oauth_profile(profile):
        busy = subprocess.run(
            (sys.executable, "-c", probe, str(profile)),
            cwd=Path(__file__).parents[1],
            check=False,
        )
        assert busy.returncode == 23

    released = subprocess.run(
        (sys.executable, "-c", probe, str(profile)),
        cwd=Path(__file__).parents[1],
        check=False,
    )
    assert released.returncode == 0

    crash = """
import os, sys
from runner.oauth_profile import locked_oauth_profile
with locked_oauth_profile(sys.argv[1], blocking=False):
    os._exit(0)
"""
    crashed = subprocess.run(
        (sys.executable, "-c", crash, str(profile)),
        cwd=Path(__file__).parents[1],
        check=False,
    )
    assert crashed.returncode == 0
    with locked_oauth_profile(profile, blocking=False):
        pass


def test_dedicated_runtime_uses_persistent_profile_and_redacts_transport(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    profile = _profile(tmp_path)
    secret = (profile / "auth.json").read_text()
    codex = _fake_codex(tmp_path)
    base_env = _runtime_env(tmp_path, codex)
    monkeypatch.setattr(
        "runner.codex_isolation._verify_code_mode_host",
        lambda path: "b" * 64,
    )

    with isolated_codex_runtime(
        oauth_profile=profile,
        codex=str(codex),
        base_env=base_env,
        parent=tmp_path,
    ) as runtime:
        runtime_root = runtime.runtime_root
        assert runtime.codex_home == profile.resolve()
        assert len(runtime.pass_fds) == 1
        assert runtime.pass_fds[0] > 2
        assert runtime.env["CODEX_HOME"] == str(profile.resolve())
        assert runtime.env["http_proxy"] == base_env["http_proxy"]
        assert runtime.env["https_proxy"] == base_env["https_proxy"]

        shell_overrides = [
            value for value in runtime.argv if value.startswith("shell_environment_policy.set=")
        ]
        assert len(shell_overrides) == 1
        shell_override = shell_overrides[0]
        assert "CODEX_HOME" not in shell_override
        assert "http_proxy" not in shell_override
        assert "https_proxy" not in shell_override
        assert str(profile) not in shell_override
        assert "transport-secret" not in shell_override

        permission_overrides = [
            value
            for value in runtime.argv
            if value.startswith("permissions.keynespatch.filesystem=")
        ]
        assert len(permission_overrides) == 1
        assert f'"{profile.resolve()}"="deny"' in permission_overrides[0]
        assert f'"{Path.home() / ".codex"}"="deny"' in permission_overrides[0]

        manifest = runtime.manifest
        encoded = runtime.manifest_json
        assert str(profile) not in encoded
        assert secret not in encoded
        assert "transport-secret" not in encoded
        assert manifest["oauth_profile"]["path_recorded"] is False
        assert manifest["permission_profile"]["filesystem"]["<daily_codex_homes>"] == {
            "access": "deny",
            "count": 1,
        }
        assert manifest["filesystem"]["oauth_auth"]["exposure"] == ("direct-dedicated-codex-home")
        assert manifest["environment"]["transport_proxy_keys_present"] == [
            "http_proxy",
            "https_proxy",
        ]
        assert manifest["environment"]["transport_proxy_values_recorded"] is False
        assert runtime.manifest_sha256 == hashlib.sha256(encoded.encode()).hexdigest()
        assert "pass_fds" not in encoded

    assert not runtime_root.exists()
    assert profile.exists()
    assert (profile / "auth.json").read_text() == secret


def test_inherited_lock_fd_survives_parent_runtime_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    profile = _profile(tmp_path)
    codex = _fake_codex(tmp_path)
    base_env = _runtime_env(tmp_path, codex)
    monkeypatch.setattr(
        "runner.codex_isolation._verify_code_mode_host",
        lambda path: "b" * 64,
    )

    with isolated_codex_runtime(
        oauth_profile=profile,
        codex=str(codex),
        base_env=base_env,
        parent=tmp_path,
    ) as runtime:
        child = subprocess.Popen(
            (sys.executable, "-c", "import sys; sys.stdin.buffer.read()"),
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            pass_fds=runtime.pass_fds,
        )

    with pytest.raises(OAuthProfileBusyError):
        with locked_oauth_profile(profile, blocking=False):
            pass
    assert child.stdin is not None
    child.stdin.close()
    assert child.wait(timeout=5) == 0
    with locked_oauth_profile(profile, blocking=False):
        pass


@pytest.mark.parametrize(
    "proxy_env",
    [
        {},
        {"http_proxy": "http://proxy.invalid"},
        {"https_proxy": "http://proxy.invalid"},
        {"http_proxy": "", "https_proxy": "http://proxy.invalid"},
    ],
)
def test_dedicated_runtime_requires_both_transport_proxies(
    tmp_path: Path,
    proxy_env: dict[str, str],
):
    profile = _profile(tmp_path)
    codex = _fake_codex(tmp_path)
    normal_home = tmp_path / "normal-home"
    normal_home.mkdir(exist_ok=True)
    base_env = {"HOME": str(normal_home), "PATH": str(codex.parent), **proxy_env}

    with pytest.raises(ValueError, match="http_proxy and https_proxy"):
        with isolated_codex_runtime(
            oauth_profile=profile,
            codex=str(codex),
            base_env=base_env,
            parent=tmp_path,
        ):
            pass
