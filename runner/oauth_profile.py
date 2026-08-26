"""Dedicated ChatGPT OAuth profiles for KeynesPatch experiments.

This module deliberately treats ``auth.json`` as an opaque file.  It never
opens, copies, parses, or hashes credential contents.  Codex itself owns login
and token refresh under a caller-selected ``CODEX_HOME``.

The private seal records workflow provenance for a trusted local operator and
prevents accidental profile mixing.  It is not a defense against a hostile
process running as the same operating-system user.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from runner.codex_system_skills import (
    CODEX_0_149_BINARY_BASENAME,
    CODEX_0_149_SHA256,
    CODEX_0_149_SYSTEM_SKILLS_TREE_ENTRY_COUNT,
    CODEX_0_149_SYSTEM_SKILLS_TREE_POLICY,
    CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256,
    CODEX_0_149_VERSION,
)

_LEGACY_OAUTH_PROFILE_POLICY = "dedicated-oauth-file-v1"
OAUTH_PROFILE_POLICY = "dedicated-oauth-file-v2"
_LOCK_NAME = ".keynespatch-oauth.lock"
_AUTH_NAME = "auth.json"
_SEAL_NAME = ".keynespatch-oauth-profile.json"
_PRIVATE_CODEX_STATE_DIRS = ("log", "tmp")
# Codex 0.149 explicitly restores this non-credential state file to 0644
# when App Server starts, even under a 0077 child umask.  The profile root is
# still exactly 0700, so the file is not reachable by other users.  Keep this
# exception basename- and mode-exact; every other top-level state file remains
# restricted to 0600.
_PRIVATE_CODEX_STATE_FILE_MODES: dict[str, frozenset[int]] = {
    "installation_id": frozenset({0o600, 0o644}),
}

# These are configuration/instruction extension surfaces, not ordinary Codex
# state.  Logs, databases, sessions, and temporary files are allowed.
_LEGACY_FORBIDDEN_ENTRY_NAMES = frozenset(
    {
        ".codex-plugin",
        "AGENTS.md",
        "AGENTS.override.md",
        "config.toml",
        "hooks",
        "hooks.json",
        "plugins",
        "requirements.toml",
        "rules",
        "skills",
    }
)
_FORBIDDEN_ENTRY_NAMES = _LEGACY_FORBIDDEN_ENTRY_NAMES - {"skills"}


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode()).hexdigest()


_LEGACY_OAUTH_PROFILE_POLICY_SHA256 = _sha256_json(
    {
        "auth_storage": "opaque-regular-file",
        "forbidden_entries": sorted(_LEGACY_FORBIDDEN_ENTRY_NAMES),
        "lock": "exclusive-flock",
        "policy": _LEGACY_OAUTH_PROFILE_POLICY,
        "profile_path": "caller-explicit",
    }
)
OAUTH_PROFILE_POLICY_SHA256 = _sha256_json(
    {
        "auth_storage": "opaque-regular-file",
        "forbidden_entries": sorted(_FORBIDDEN_ENTRY_NAMES),
        "lock": "exclusive-flock",
        "packaged_system_skills": {
            "codex_sha256": CODEX_0_149_SHA256,
            "codex_version": CODEX_0_149_VERSION,
            "entry_count": CODEX_0_149_SYSTEM_SKILLS_TREE_ENTRY_COUNT,
            "optional_exact_tree_sha256": CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256,
            "tree_policy": CODEX_0_149_SYSTEM_SKILLS_TREE_POLICY,
        },
        "policy": OAUTH_PROFILE_POLICY,
        "profile_path": "caller-explicit",
        "tree_safety": ("private-root-0700-current-owner-no-links-no-special-no-hardlinked-files"),
        "tree_modes": {
            "descendant_directories": ["0700", "0750", "0755", "0770", "0775"],
            "regular_files": ["0600", "0640", "0644", "0660", "0664"],
            "skills_root": "0700",
        },
    }
)
_LEGACY_SEAL_SCHEMA = {
    "credential_contents": "opaque-metadata-identity-only",
    "policy_sha256": _LEGACY_OAUTH_PROFILE_POLICY_SHA256,
    "policy_version": _LEGACY_OAUTH_PROFILE_POLICY,
    "purpose": "keynespatch-dedicated-oauth-profile",
    "schema_version": 1,
}
_SEAL_SCHEMA_V2 = {
    **_LEGACY_SEAL_SCHEMA,
    "credential_epoch_policy": "distinct-random-uuid4-after-successful-device-login",
    "schema_version": 2,
}
_SEAL_SCHEMA = {
    **_SEAL_SCHEMA_V2,
    "packaged_system_skills_policy": CODEX_0_149_SYSTEM_SKILLS_TREE_POLICY,
    "packaged_system_skills_tree_sha256": CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256,
    "policy_sha256": OAUTH_PROFILE_POLICY_SHA256,
    "policy_version": OAUTH_PROFILE_POLICY,
    "schema_version": 3,
}
_LEGACY_OAUTH_PROFILE_SEAL_SHA256 = _sha256_json(_LEGACY_SEAL_SCHEMA)
_OAUTH_PROFILE_SEAL_V2_SHA256 = _sha256_json(_SEAL_SCHEMA_V2)
OAUTH_PROFILE_SEAL_SHA256 = _sha256_json(_SEAL_SCHEMA)


class OAuthProfileError(RuntimeError):
    """A dedicated profile failed a fail-closed safety check."""


class OAuthProfileBusyError(OAuthProfileError):
    """Another process owns the profile's exclusive writer lease."""


@dataclass(frozen=True)
class CodexIdentity:
    binary: Path = field(repr=False)
    binary_basename: str
    sha256: str
    version: str


@dataclass(frozen=True)
class OAuthProfileStatus:
    """Credential-free metadata for a validated dedicated profile."""

    root: Path = field(repr=False)
    auth_file: Path = field(repr=False)
    auth_present: bool
    noncredential_entry_count: int
    noncredential_inventory_sha256: str = field(repr=False)
    profile_uuid: str = field(repr=False)
    credential_epoch: str | None = field(repr=False)
    seal_schema_sha256: str = field(repr=False)
    seal_phase: str
    provenance_mode: str
    auth_device: int | None = field(repr=False)
    auth_inode: int | None = field(repr=False)
    codex_binary_basename: str | None = field(repr=False)
    codex_sha256: str | None = field(repr=False)
    codex_version: str | None = field(repr=False)
    policy_version: str = OAUTH_PROFILE_POLICY
    policy_sha256: str = OAUTH_PROFILE_POLICY_SHA256

    @property
    def formal_eligible(self) -> bool:
        """Whether this status is formal under the current OAuth policy."""

        return (
            self.policy_version == OAUTH_PROFILE_POLICY
            and self.policy_sha256 == OAUTH_PROFILE_POLICY_SHA256
            and self.seal_phase == "finalized"
            and self.provenance_mode == "device-login-wrapper"
            and self.credential_epoch is not None
        )

    @property
    def manifest(self) -> dict[str, Any]:
        """Return the only profile metadata suitable for public artifacts."""

        credential_generation: dict[str, str | bool] = {
            "epoch_attested": self.credential_epoch is not None,
        }
        if self.credential_epoch is not None:
            credential_generation["epoch_sha256"] = hashlib.sha256(
                self.credential_epoch.encode()
            ).hexdigest()
        return {
            "policy_version": self.policy_version,
            "policy_sha256": self.policy_sha256,
            "path_recorded": False,
            "provenance": {
                "sealed": True,
                "finalized": self.seal_phase == "finalized",
                "formal_eligible": self.formal_eligible,
                "seal_policy_sha256": self.seal_schema_sha256,
                "mode": self.provenance_mode,
                "credential_identity_recorded_privately": self.auth_device is not None,
                "codex_identity_recorded_privately": self.codex_sha256 is not None,
            },
            "credential_generation": credential_generation,
            "credential": {
                "storage": "dedicated-codex-home-file",
                "present": self.auth_present,
                "content_read": False,
                "content_copied": False,
                "content_hashed": False,
                "path_recorded": False,
            },
            "noncredential_inventory": {
                "count": self.noncredential_entry_count,
                "names_recorded": False,
            },
            "contamination_count": 0,
            "locking": {
                "kind": "exclusive-flock",
                "one_app_server_process": True,
            },
        }


_LEASE_ISSUER = object()
_LEASE_REGISTRY_LOCK = threading.Lock()
_ISSUED_LEASES: dict[int, LockedOAuthProfile] = {}


@dataclass(init=False)
class LockedOAuthProfile:
    """An exclusive, cross-process lease for one dedicated OAuth profile.

    The lease also rejects two simultaneous App Server runtimes created by the
    same Python process.  Multiple concurrent turns inside one App Server are
    allowed; multiple refresh-writer processes are not.
    """

    status: OAuthProfileStatus
    _lock_file: Any = field(repr=False)
    _state_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _runtime_active: bool = field(default=False, repr=False)
    _released: bool = field(default=False, repr=False)

    def __init__(
        self,
        *,
        status: OAuthProfileStatus,
        lock_file: Any,
        _issuer: object,
    ) -> None:
        if _issuer is not _LEASE_ISSUER:
            raise OAuthProfileError("OAuth profile leases can only be issued by the lock context")
        self.status = status
        self._lock_file = lock_file
        self._state_lock = threading.Lock()
        self._runtime_active = False
        self._released = False

    @property
    def root(self) -> Path:
        return self.status.root

    @property
    def lock_fd(self) -> int:
        """Return the descriptor that an App Server child must inherit."""

        self.assert_active_lease()
        return self._lock_file.fileno()

    def assert_active_lease(self) -> None:
        """Reject forged, copied, stale, replaced, or unlocked lease objects."""

        with self._state_lock:
            if self._released:
                raise OAuthProfileError("OAuth profile lease is no longer active")
            descriptor = self._lock_file.fileno()
        with _LEASE_REGISTRY_LOCK:
            if _ISSUED_LEASES.get(id(self)) is not self:
                raise OAuthProfileError("OAuth profile lease was not issued by the active context")
        try:
            descriptor_stat = os.fstat(descriptor)
            path_stat = (self.root / _LOCK_NAME).stat()
        except OSError as exc:
            raise OAuthProfileError("OAuth profile lease descriptor is invalid") from exc
        if (descriptor_stat.st_dev, descriptor_stat.st_ino) != (
            path_stat.st_dev,
            path_stat.st_ino,
        ):
            raise OAuthProfileError("OAuth profile lock file changed while leased")
        probe_flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            probe_flags |= os.O_NOFOLLOW
        probe = os.open(self.root / _LOCK_NAME, probe_flags)
        try:
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise OAuthProfileError("OAuth profile lease could not be verified") from exc
            else:
                raise OAuthProfileError("OAuth profile lease no longer owns the exclusive flock")
        finally:
            os.close(probe)

    def begin_app_server_runtime(self) -> None:
        self.assert_active_lease()
        with self._state_lock:
            if self._released:
                raise OAuthProfileError("OAuth profile lease is no longer active")
            if self._runtime_active:
                raise OAuthProfileBusyError(
                    "the dedicated OAuth profile already has an active App Server runtime"
                )
            self._runtime_active = True

    def end_app_server_runtime(self) -> None:
        self.assert_active_lease()
        with self._state_lock:
            if not self._runtime_active:
                raise OAuthProfileError("OAuth profile App Server runtime is not active")
            self._runtime_active = False

    def _release(self) -> None:
        with self._state_lock:
            if self._runtime_active:
                raise OAuthProfileError(
                    "cannot release an OAuth profile while an App Server runtime is active"
                )
            self._released = True


def _profile_path(profile_dir: str | Path) -> Path:
    supplied = Path(profile_dir).expanduser()
    if not supplied.is_absolute():
        raise OAuthProfileError("OAuth profile directory must be an explicit absolute path")
    # Reject a symlink in any supplied component.  Resolving only the final
    # component would still allow an apparently dedicated path to alias the
    # user's ordinary Codex home through a parent link.
    cursor = Path(supplied.anchor)
    for component in supplied.parts[1:]:
        cursor /= component
        try:
            component_stat = cursor.lstat()
        except FileNotFoundError as exc:
            raise OAuthProfileError("OAuth profile directory does not exist") from exc
        if stat.S_ISLNK(component_stat.st_mode):
            raise OAuthProfileError("OAuth profile path must not contain symbolic links")
    try:
        supplied_lstat = supplied.lstat()
    except FileNotFoundError as exc:
        raise OAuthProfileError("OAuth profile directory does not exist") from exc
    if stat.S_ISLNK(supplied_lstat.st_mode):
        raise OAuthProfileError("OAuth profile directory must not be a symbolic link")
    if not stat.S_ISDIR(supplied_lstat.st_mode):
        raise OAuthProfileError("OAuth profile must be a directory")
    return supplied.resolve(strict=True)


def daily_codex_homes(base_env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """Return canonical ordinary Codex homes using path metadata only."""

    source = os.environ if base_env is None else base_env
    candidates: set[Path] = {Path.home() / ".codex"}
    if hasattr(os, "geteuid"):
        try:
            import pwd

            candidates.add(Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".codex")
        except (ImportError, KeyError):
            pass
    home = source.get("HOME")
    if home:
        candidates.add(Path(home).expanduser() / ".codex")
    codex_home = source.get("CODEX_HOME")
    if codex_home:
        candidates.add(Path(codex_home).expanduser())
    return tuple(sorted((path.absolute().resolve(strict=False) for path in candidates), key=str))


def _entry_kind(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "directory"
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISLNK(mode):
        return "symlink"
    return "special"


def _stat_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_uid,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _validate_packaged_entry_metadata(
    info: os.stat_result,
    *,
    kind: str,
    root_device: int,
) -> None:
    if info.st_dev != root_device:
        raise OAuthProfileError("packaged system skills must not cross filesystem aliases")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise OAuthProfileError("packaged system skills have the wrong owner")
    mode = stat.S_IMODE(info.st_mode)
    if kind == "directory":
        if mode not in {0o700, 0o750, 0o755, 0o770, 0o775}:
            raise OAuthProfileError("packaged system skill directory mode is unsafe")
    elif kind == "file":
        if info.st_nlink != 1:
            raise OAuthProfileError("packaged system skills must not contain hard-linked files")
        if mode not in {0o600, 0o640, 0o644, 0o660, 0o664}:
            raise OAuthProfileError("packaged system skill file mode is unsafe")


def _hash_open_file(descriptor: int) -> str:
    digest = hashlib.sha256()
    while chunk := os.read(descriptor, 1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def _inventory_packaged_directory(
    descriptor: int,
    *,
    relative: str,
    root_device: int,
    entries: list[list[str]],
    seen_directories: set[tuple[int, int]],
) -> None:
    before = os.fstat(descriptor)
    directory_identity = (before.st_dev, before.st_ino)
    if directory_identity in seen_directories:
        raise OAuthProfileError("packaged system skills contain a directory alias")
    seen_directories.add(directory_identity)
    try:
        with os.scandir(descriptor) as iterator:
            names = sorted(entry.name for entry in iterator)
        for name in names:
            child_relative = f"{relative}/{name}" if relative else name
            try:
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            except OSError as exc:
                raise OAuthProfileError("packaged system skills changed during validation") from exc
            kind = _entry_kind(info.st_mode)
            if kind not in {"directory", "file"}:
                raise OAuthProfileError("packaged system skills contain a link or special entry")
            _validate_packaged_entry_metadata(info, kind=kind, root_device=root_device)
            if len(entries) >= 256:
                raise OAuthProfileError("packaged system skill tree exceeds its bounded inventory")
            if kind == "directory":
                entries.append([child_relative, kind])
                flags = os.O_RDONLY
                if hasattr(os, "O_DIRECTORY"):
                    flags |= os.O_DIRECTORY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    child_fd = os.open(name, flags, dir_fd=descriptor)
                except OSError as exc:
                    raise OAuthProfileError(
                        "packaged system skills changed during validation"
                    ) from exc
                try:
                    opened = os.fstat(child_fd)
                    if _stat_identity(opened) != _stat_identity(info):
                        raise OAuthProfileError("packaged system skills changed during validation")
                    _inventory_packaged_directory(
                        child_fd,
                        relative=child_relative,
                        root_device=root_device,
                        entries=entries,
                        seen_directories=seen_directories,
                    )
                    if _stat_identity(os.fstat(child_fd)) != _stat_identity(opened):
                        raise OAuthProfileError("packaged system skills changed during validation")
                    current = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                    if _stat_identity(current) != _stat_identity(opened):
                        raise OAuthProfileError("packaged system skills changed during validation")
                finally:
                    os.close(child_fd)
            else:
                if info.st_size > 16 * 1024 * 1024:
                    raise OAuthProfileError("packaged system skill file exceeds its size bound")
                flags = os.O_RDONLY
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                try:
                    child_fd = os.open(name, flags, dir_fd=descriptor)
                except OSError as exc:
                    raise OAuthProfileError(
                        "packaged system skills changed during validation"
                    ) from exc
                try:
                    opened = os.fstat(child_fd)
                    if _stat_identity(opened) != _stat_identity(info):
                        raise OAuthProfileError("packaged system skills changed during validation")
                    content_sha256 = _hash_open_file(child_fd)
                    if _stat_identity(os.fstat(child_fd)) != _stat_identity(opened):
                        raise OAuthProfileError("packaged system skills changed during validation")
                    current = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                    if _stat_identity(current) != _stat_identity(opened):
                        raise OAuthProfileError("packaged system skills changed during validation")
                finally:
                    os.close(child_fd)
                entries.append([child_relative, kind, content_sha256])
        with os.scandir(descriptor) as iterator:
            if sorted(entry.name for entry in iterator) != names:
                raise OAuthProfileError("packaged system skills changed during validation")
        if _stat_identity(os.fstat(descriptor)) != _stat_identity(before):
            raise OAuthProfileError("packaged system skills changed during validation")
    finally:
        # Preserve every visited identity even when a descendant fails, so no
        # later path in the same snapshot can reuse it as a directory alias.
        seen_directories.add(directory_identity)


def _validate_packaged_system_skills(skills: Path, *, profile_device: int) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(skills, flags)
    except OSError as exc:
        raise OAuthProfileError("packaged system skills could not be opened safely") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISDIR(info.st_mode) or info.st_dev != profile_device:
            raise OAuthProfileError("packaged system skills root is unsafe")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise OAuthProfileError("packaged system skills have the wrong owner")
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise OAuthProfileError("packaged system skills root must have mode 0700")
        entries: list[list[str]] = []
        _inventory_packaged_directory(
            descriptor,
            relative="",
            root_device=profile_device,
            entries=entries,
            seen_directories=set(),
        )
    finally:
        os.close(descriptor)
    entries.sort()
    if (
        len(entries) != CODEX_0_149_SYSTEM_SKILLS_TREE_ENTRY_COUNT
        or _sha256_json(entries) != CODEX_0_149_SYSTEM_SKILLS_TREE_SHA256
    ):
        raise OAuthProfileError("packaged system skill tree does not match the Codex 0.149 pin")


def _inventory_profile(root: Path, *, allow_packaged_system_skills: bool) -> tuple[int, str, bool]:
    """Inventory only top-level names/types; never enter Codex state trees.

    Codex legitimately creates symlinks inside its private ``tmp`` tree.  They
    are not configuration surfaces and following them would both be unsafe and
    make the audit dependent on random temporary names.  User configuration is
    loaded from the CODEX_HOME root, so that is the fail-closed boundary.
    """

    inventory: list[tuple[str, str]] = []
    packaged_system_skills_present = False
    root_before = root.stat()
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        raise OAuthProfileError("OAuth profile state could not be inventoried") from exc
    for entry in entries:
        if entry.name in {_AUTH_NAME, _LOCK_NAME, _SEAL_NAME}:
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise OAuthProfileError("OAuth profile state changed during validation") from exc
        kind = _entry_kind(info.st_mode)
        inventory.append((entry.name, kind))
        if (
            entry.name in _FORBIDDEN_ENTRY_NAMES
            or (entry.name == "skills" and not allow_packaged_system_skills)
            or entry.name.endswith(".config.toml")
        ):
            raise OAuthProfileError("OAuth profile contains a configuration extension surface")
        if kind in {"symlink", "special"}:
            raise OAuthProfileError("OAuth profile contains an unsafe top-level entry")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise OAuthProfileError("OAuth profile contains state owned by another user")
        if entry.name in _PRIVATE_CODEX_STATE_FILE_MODES and (
            kind != "file" or info.st_dev != root_before.st_dev
        ):
            raise OAuthProfileError("OAuth profile contains an unsafe top-level entry")
        if kind == "file" and info.st_nlink != 1:
            raise OAuthProfileError("OAuth profile contains hard-linked top-level state")
        allowed_file_modes = _PRIVATE_CODEX_STATE_FILE_MODES.get(
            entry.name,
            frozenset({0o600}),
        )
        if kind == "file" and stat.S_IMODE(info.st_mode) not in allowed_file_modes:
            raise OAuthProfileError("OAuth profile top-level files must have mode 0600")
        if kind == "directory" and stat.S_IMODE(info.st_mode) != 0o700:
            raise OAuthProfileError("OAuth profile top-level directories must have mode 0700")
        if entry.name == "skills":
            if kind != "directory":
                raise OAuthProfileError("packaged system skills root must be a directory")
            _validate_packaged_system_skills(root / entry.name, profile_device=root_before.st_dev)
            current = (root / entry.name).lstat()
            if _stat_identity(current) != _stat_identity(info):
                raise OAuthProfileError("OAuth profile state changed during validation")
            packaged_system_skills_present = True
    try:
        current_names = sorted(entry.name for entry in os.scandir(root))
    except OSError as exc:
        raise OAuthProfileError("OAuth profile state changed during validation") from exc
    if current_names != sorted(entry.name for entry in entries):
        raise OAuthProfileError("OAuth profile state changed during validation")
    if _stat_identity(root.stat()) != _stat_identity(root_before):
        raise OAuthProfileError("OAuth profile state changed during validation")
    inventory.sort()
    return len(inventory), _sha256_json(inventory), packaged_system_skills_present


def _same_inode(first: Path, second: Path) -> bool:
    try:
        first_stat = first.stat()
        second_stat = second.stat()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise OAuthProfileError("credential identity could not be validated") from exc
    return (first_stat.st_dev, first_stat.st_ino) == (second_stat.st_dev, second_stat.st_ino)


def _read_profile_seal(root: Path, *, required: bool) -> dict[str, Any] | None:
    seal_file = root / _SEAL_NAME
    try:
        seal_stat = seal_file.lstat()
    except FileNotFoundError as exc:
        if not required:
            return None
        raise OAuthProfileError("OAuth profile is not provenance-sealed") from exc
    if not stat.S_ISREG(seal_stat.st_mode) or seal_stat.st_nlink != 1:
        raise OAuthProfileError("OAuth profile provenance seal is not a private regular file")
    if hasattr(os, "geteuid") and seal_stat.st_uid != os.geteuid():
        raise OAuthProfileError("OAuth profile provenance seal has the wrong owner")
    if stat.S_IMODE(seal_stat.st_mode) != 0o600:
        raise OAuthProfileError("OAuth profile provenance seal must have mode 0600")
    try:
        seal_bytes = seal_file.read_bytes()
    except OSError as exc:
        raise OAuthProfileError("OAuth profile provenance seal could not be read") from exc
    if len(seal_bytes) > 4096:
        raise OAuthProfileError("OAuth profile provenance seal is invalid")
    try:
        value = json.loads(seal_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OAuthProfileError("OAuth profile provenance seal is invalid") from exc
    if not isinstance(value, dict):
        raise OAuthProfileError("OAuth profile provenance seal is invalid")
    expected_keys = {
        *_SEAL_SCHEMA,
        "auth_identity",
        "codex_identity",
        "credential_epoch",
        "phase",
        "profile_uuid",
        "provenance_mode",
    }
    legacy_expected_keys = {
        *_LEGACY_SEAL_SCHEMA,
        "auth_identity",
        "codex_identity",
        "phase",
        "profile_uuid",
        "provenance_mode",
    }
    v2_expected_keys = {
        *_SEAL_SCHEMA_V2,
        "auth_identity",
        "codex_identity",
        "credential_epoch",
        "phase",
        "profile_uuid",
        "provenance_mode",
    }
    legacy_without_mode_keys = legacy_expected_keys - {"provenance_mode"}
    value_keys = set(value)
    modern = value_keys == expected_keys and all(
        value.get(key) == item for key, item in _SEAL_SCHEMA.items()
    )
    v2 = value_keys == v2_expected_keys and all(
        value.get(key) == item for key, item in _SEAL_SCHEMA_V2.items()
    )
    legacy = (value_keys == legacy_expected_keys or value_keys == legacy_without_mode_keys) and all(
        value.get(key) == item for key, item in _LEGACY_SEAL_SCHEMA.items()
    )
    if not modern and not v2 and not legacy:
        raise OAuthProfileError("OAuth profile provenance seal does not match policy")
    if legacy:
        # A v1 pre-login seal is only an unfulfilled login intent and may be
        # upgraded after a successful device flow.  A v1 finalized seal has no
        # independent credential-generation attestation, so its historical
        # mode can never make it formal eligible by itself.
        value["credential_epoch"] = None
        value["provenance_mode"] = (
            "device-login-wrapper" if value.get("phase") == "pre-login" else "acknowledged-existing"
        )
    if value.get("provenance_mode") not in {
        "device-login-wrapper",
        "acknowledged-existing",
    }:
        raise OAuthProfileError("OAuth profile provenance seal has an invalid mode")
    try:
        parsed_uuid = uuid.UUID(value["profile_uuid"])
    except (AttributeError, TypeError, ValueError) as exc:
        raise OAuthProfileError("OAuth profile provenance seal has an invalid identifier") from exc
    if str(parsed_uuid) != value["profile_uuid"]:
        raise OAuthProfileError("OAuth profile provenance seal has an invalid identifier")
    phase = value.get("phase")
    if phase == "pre-login":
        if (
            value.get("provenance_mode") != "device-login-wrapper"
            or value.get("credential_epoch") is not None
            or value.get("auth_identity") is not None
            or value.get("codex_identity") is not None
        ):
            raise OAuthProfileError("pre-login OAuth profile seal contains unexpected identity")
    elif phase == "finalized":
        auth_identity = value.get("auth_identity")
        codex_identity = value.get("codex_identity")
        if (
            not isinstance(auth_identity, dict)
            or set(auth_identity) != {"device", "inode"}
            or any(not isinstance(auth_identity.get(key), int) for key in ("device", "inode"))
            or not isinstance(codex_identity, dict)
            or set(codex_identity) != {"binary_basename", "sha256", "version"}
            or not isinstance(codex_identity.get("binary_basename"), str)
            or not isinstance(codex_identity.get("version"), str)
            or not isinstance(codex_identity.get("sha256"), str)
            or len(codex_identity["sha256"]) != 64
        ):
            raise OAuthProfileError("finalized OAuth profile seal has invalid identity metadata")
        credential_epoch = value.get("credential_epoch")
        if value["provenance_mode"] == "device-login-wrapper":
            try:
                parsed_epoch = uuid.UUID(credential_epoch)
            except (AttributeError, TypeError, ValueError) as exc:
                raise OAuthProfileError(
                    "finalized OAuth profile seal has an invalid credential epoch"
                ) from exc
            if str(parsed_epoch) != credential_epoch or parsed_epoch.version != 4:
                raise OAuthProfileError(
                    "finalized OAuth profile seal has an invalid credential epoch"
                )
        elif credential_epoch is not None:
            raise OAuthProfileError(
                "acknowledged-existing OAuth profile seal cannot attest a credential epoch"
            )
    else:
        raise OAuthProfileError("OAuth profile provenance seal has an invalid phase")
    return value


def _validate_oauth_profile(
    profile_dir: str | Path,
    *,
    require_auth: bool = True,
    base_env: Mapping[str, str] | None = None,
    require_seal: bool = True,
    require_formal: bool = False,
    allow_auth_identity_change: bool = False,
    _allow_canonical_schema2_device_login_migration: bool = False,
) -> OAuthProfileStatus:
    """Validate a dedicated profile without reading credential contents."""

    root = _profile_path(profile_dir)
    root_stat = root.stat()
    if hasattr(os, "geteuid") and root_stat.st_uid != os.geteuid():
        raise OAuthProfileError("OAuth profile must be owned by the current user")
    if stat.S_IMODE(root_stat.st_mode) != 0o700:
        raise OAuthProfileError("OAuth profile directory permissions must be exactly 0700")

    daily_homes = daily_codex_homes(base_env)
    for daily_home in daily_homes:
        if (
            root == daily_home
            or root.is_relative_to(daily_home)
            or daily_home.is_relative_to(root)
            or _same_inode(root, daily_home)
        ):
            raise OAuthProfileError(
                "experiment and normal-user Codex homes must not overlap or alias"
            )
    seal = _read_profile_seal(root, required=require_seal)

    auth_file = root / _AUTH_NAME
    auth_present = auth_file.exists() or auth_file.is_symlink()
    if require_auth and not auth_present:
        raise OAuthProfileError("dedicated OAuth profile is not signed in")
    if not auth_present and seal is not None and seal["phase"] == "finalized":
        raise OAuthProfileError("finalized OAuth profile is missing its credential file")
    if require_auth and require_seal and (seal is None or seal["phase"] != "finalized"):
        raise OAuthProfileError("dedicated OAuth profile provenance is not finalized")
    if auth_present:
        try:
            auth_stat = auth_file.lstat()
        except OSError as exc:
            raise OAuthProfileError("dedicated OAuth credential metadata is unavailable") from exc
        if not stat.S_ISREG(auth_stat.st_mode):
            raise OAuthProfileError("dedicated OAuth credential must be a regular non-link file")
        if auth_stat.st_nlink != 1:
            raise OAuthProfileError("dedicated OAuth credential must not be hard-linked")
        if hasattr(os, "geteuid") and auth_stat.st_uid != os.geteuid():
            raise OAuthProfileError("dedicated OAuth credential has the wrong owner")
        if stat.S_IMODE(auth_stat.st_mode) != 0o600:
            raise OAuthProfileError("dedicated OAuth credential permissions must be exactly 0600")
        for daily_home in daily_homes:
            if _same_inode(auth_file, daily_home / _AUTH_NAME):
                raise OAuthProfileError("experiment credentials must be independent of daily Codex")
        if seal is not None and seal["phase"] == "finalized" and not allow_auth_identity_change:
            identity = seal["auth_identity"]
            if (auth_stat.st_dev, auth_stat.st_ino) != (
                identity["device"],
                identity["inode"],
            ):
                raise OAuthProfileError("dedicated OAuth credential identity changed after sealing")

    seal_schema_version = None if seal is None else seal["schema_version"]
    allow_packaged_system_skills = seal_schema_version == 3 or (
        _allow_canonical_schema2_device_login_migration and seal_schema_version == 2
    )
    count, inventory_sha256, packaged_system_skills_present = _inventory_profile(
        root,
        allow_packaged_system_skills=allow_packaged_system_skills,
    )
    if packaged_system_skills_present:
        codex_identity = None if seal is None else seal.get("codex_identity")
        if (
            seal is None
            or seal.get("phase") != "finalized"
            or not isinstance(codex_identity, dict)
            or (
                codex_identity.get("binary_basename"),
                codex_identity.get("sha256"),
                codex_identity.get("version"),
            )
            != (CODEX_0_149_BINARY_BASENAME, CODEX_0_149_SHA256, CODEX_0_149_VERSION)
        ):
            raise OAuthProfileError(
                "packaged system skills do not match the sealed Codex 0.149 identity"
            )
    if seal_schema_version == 1:
        seal_schema_sha256 = _LEGACY_OAUTH_PROFILE_SEAL_SHA256
        policy_version = _LEGACY_OAUTH_PROFILE_POLICY
        policy_sha256 = _LEGACY_OAUTH_PROFILE_POLICY_SHA256
    elif seal_schema_version == 2:
        seal_schema_sha256 = _OAUTH_PROFILE_SEAL_V2_SHA256
        policy_version = _LEGACY_OAUTH_PROFILE_POLICY
        policy_sha256 = _LEGACY_OAUTH_PROFILE_POLICY_SHA256
    else:
        seal_schema_sha256 = OAUTH_PROFILE_SEAL_SHA256
        policy_version = OAUTH_PROFILE_POLICY
        policy_sha256 = OAUTH_PROFILE_POLICY_SHA256
    formal_eligible = bool(
        seal is not None
        and seal_schema_version == 3
        and seal.get("policy_version") == OAUTH_PROFILE_POLICY
        and seal.get("policy_sha256") == OAUTH_PROFILE_POLICY_SHA256
        and seal.get("phase") == "finalized"
        and seal.get("provenance_mode") == "device-login-wrapper"
        and seal.get("credential_epoch") is not None
    )
    migration_override_eligible = bool(
        _allow_canonical_schema2_device_login_migration
        and seal is not None
        and seal_schema_version == 2
        and seal.get("phase") == "finalized"
        and seal.get("provenance_mode") == "device-login-wrapper"
        and seal.get("credential_epoch") is not None
        and packaged_system_skills_present
    )
    if (
        require_formal
        and seal is not None
        and (seal["phase"] == "finalized" or seal_schema_version in {1, 2})
        and not formal_eligible
        and not migration_override_eligible
    ):
        if (
            seal_schema_version == 2
            and seal["provenance_mode"] == "device-login-wrapper"
            and seal["credential_epoch"] is not None
        ):
            raise OAuthProfileError(
                "schema-2 OAuth provenance requires explicit system-skills migration"
            )
        if seal["phase"] == "pre-login":
            raise OAuthProfileError("legacy pre-login OAuth provenance is not formal eligible")
        raise OAuthProfileError(
            "acknowledged-existing OAuth provenance is diagnostic-only, not formal eligible"
        )
    return OAuthProfileStatus(
        root=root,
        auth_file=auth_file,
        auth_present=auth_present,
        noncredential_entry_count=count,
        noncredential_inventory_sha256=inventory_sha256,
        profile_uuid="" if seal is None else seal["profile_uuid"],
        credential_epoch=None if seal is None else seal["credential_epoch"],
        seal_schema_sha256=seal_schema_sha256,
        seal_phase="unsealed" if seal is None else seal["phase"],
        provenance_mode="unsealed" if seal is None else seal["provenance_mode"],
        auth_device=None
        if seal is None or seal["phase"] != "finalized"
        else seal["auth_identity"]["device"],
        auth_inode=None
        if seal is None or seal["phase"] != "finalized"
        else seal["auth_identity"]["inode"],
        codex_binary_basename=(
            None
            if seal is None or seal["phase"] != "finalized"
            else seal["codex_identity"]["binary_basename"]
        ),
        codex_sha256=(
            None
            if seal is None or seal["phase"] != "finalized"
            else seal["codex_identity"]["sha256"]
        ),
        codex_version=(
            None
            if seal is None or seal["phase"] != "finalized"
            else seal["codex_identity"]["version"]
        ),
        policy_version=policy_version,
        policy_sha256=policy_sha256,
    )


def validate_oauth_profile(
    profile_dir: str | Path,
    *,
    require_auth: bool = True,
    base_env: Mapping[str, str] | None = None,
    require_formal: bool = True,
) -> OAuthProfileStatus:
    """Validate a provenance-sealed profile without reading credentials."""

    return _validate_oauth_profile(
        profile_dir,
        require_auth=require_auth,
        base_env=base_env,
        require_seal=True,
        require_formal=require_formal,
    )


def _profile_seal_payload(
    *,
    profile_uuid: str,
    credential_epoch: str | None,
    phase: str,
    provenance_mode: str,
    auth_identity: dict[str, int] | None = None,
    codex_identity: dict[str, str] | None = None,
) -> dict[str, Any]:
    return {
        **_SEAL_SCHEMA,
        "profile_uuid": profile_uuid,
        "credential_epoch": credential_epoch,
        "phase": phase,
        "provenance_mode": provenance_mode,
        "auth_identity": auth_identity,
        "codex_identity": codex_identity,
    }


def _new_credential_epoch(previous: str | None, *, profile_uuid: str) -> str:
    """Issue a UUID4 distinct from the profile and preceding generation."""

    for _ in range(8):
        candidate = str(uuid.uuid4())
        if candidate not in {previous, profile_uuid}:
            return candidate
    raise OAuthProfileError("could not issue a distinct OAuth credential epoch")


def _write_profile_seal(root: Path, payload: Mapping[str, Any], *, replace: bool) -> None:
    directory_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        directory_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    directory_fd = os.open(root, directory_flags)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    temporary_name = f"{_SEAL_NAME}.tmp-{uuid.uuid4()}" if replace else _SEAL_NAME
    encoded = (_canonical_json(dict(payload)) + "\n").encode()
    try:
        descriptor = os.open(temporary_name, flags, 0o600, dir_fd=directory_fd)
        try:
            os.fchmod(descriptor, 0o600)
            view = memoryview(encoded)
            while view:
                written = os.write(descriptor, view)
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if replace:
            os.replace(
                temporary_name,
                _SEAL_NAME,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
        os.fsync(directory_fd)
    except OSError as exc:
        if replace:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except OSError:
                pass
        raise OAuthProfileError("could not create the OAuth profile provenance seal") from exc
    finally:
        os.close(directory_fd)


def _create_prelogin_seal(
    root: Path, *, base_env: Mapping[str, str] | None = None
) -> OAuthProfileStatus:
    seal = root / _SEAL_NAME
    if seal.exists() or seal.is_symlink():
        return validate_oauth_profile(
            root,
            require_auth=False,
            base_env=base_env,
            require_formal=False,
        )
    status = _validate_oauth_profile(
        root,
        require_auth=False,
        base_env=base_env,
        require_seal=False,
    )
    if status.auth_present:
        raise OAuthProfileError(
            "an already authenticated profile requires the explicit seal-existing command"
        )
    payload = _profile_seal_payload(
        profile_uuid=str(uuid.uuid4()),
        credential_epoch=None,
        phase="pre-login",
        provenance_mode="device-login-wrapper",
    )
    _write_profile_seal(root, payload, replace=False)
    return validate_oauth_profile(
        root,
        require_auth=False,
        base_env=base_env,
        require_formal=False,
    )


def initialize_oauth_profile(profile_dir: str | Path) -> OAuthProfileStatus:
    """Create a private profile directory, without creating credentials."""

    supplied = Path(profile_dir).expanduser()
    if not supplied.is_absolute():
        raise OAuthProfileError("OAuth profile directory must be an explicit absolute path")
    profile = Path(os.path.abspath(supplied))
    if profile.exists() or profile.is_symlink():
        # Never chmod an existing path: a symlink or alias could otherwise turn
        # profile initialization into a mutation of the user's daily Codex home.
        return _create_prelogin_seal(profile)
    parent = _profile_path(profile.parent)
    parent_stat = parent.stat()
    if hasattr(os, "geteuid") and parent_stat.st_uid != os.geteuid():
        raise OAuthProfileError("OAuth profile parent must be owned by the current user")
    if stat.S_IMODE(parent_stat.st_mode) & 0o022:
        raise OAuthProfileError("OAuth profile parent must not be group/other writable")
    for daily_home in daily_codex_homes(None):
        candidate = parent / profile.name
        if (
            candidate == daily_home
            or candidate.is_relative_to(daily_home)
            or daily_home.is_relative_to(candidate)
        ):
            raise OAuthProfileError(
                "experiment and normal-user Codex homes must not overlap or alias"
            )
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    parent_fd = os.open(parent, flags)
    try:
        opened_parent_stat = os.fstat(parent_fd)
        if (opened_parent_stat.st_dev, opened_parent_stat.st_ino) != (
            parent_stat.st_dev,
            parent_stat.st_ino,
        ):
            raise OAuthProfileError("OAuth profile parent changed during initialization")
        os.mkdir(profile.name, mode=0o700, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    return _create_prelogin_seal(profile)


def _ensure_private_codex_state_dirs(root: Path) -> None:
    """Create known Codex state roots privately without mutating existing entries."""

    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    directory_fd = os.open(root, flags)
    try:
        for name in _PRIVATE_CODEX_STATE_DIRS:
            try:
                os.mkdir(name, mode=0o700, dir_fd=directory_fd)
            except FileExistsError:
                try:
                    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                except OSError as exc:
                    raise OAuthProfileError(
                        "Codex state directory changed during login preparation"
                    ) from exc
                if not stat.S_ISDIR(info.st_mode):
                    raise OAuthProfileError(
                        "Codex state root must be a private directory"
                    ) from None
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise OAuthProfileError(
                        "Codex state directory must be owned by the current user"
                    ) from None
                if stat.S_IMODE(info.st_mode) != 0o700:
                    raise OAuthProfileError(
                        "Codex state directory permissions must be exactly 0700"
                    ) from None
        os.fsync(directory_fd)
    except OSError as exc:
        raise OAuthProfileError("could not prepare private Codex state directories") from exc
    finally:
        os.close(directory_fd)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_codex_identity(
    codex: str,
    *,
    env: Mapping[str, str],
    cwd: Path,
    expected_codex_sha256: str,
    expected_codex_version: str,
) -> CodexIdentity:
    candidate = (
        codex
        if os.sep in codex or (os.altsep is not None and os.altsep in codex)
        else shutil.which(codex, path=env.get("PATH"))
    )
    if candidate is None:
        raise OAuthProfileError("Codex executable was not found")
    try:
        binary = Path(candidate).expanduser().resolve(strict=True)
    except OSError as exc:
        raise OAuthProfileError("Codex executable could not be resolved") from exc
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise OAuthProfileError("Codex executable is not an executable regular file")
    sha256 = _sha256_file(binary)
    if sha256 != expected_codex_sha256:
        raise OAuthProfileError("Codex executable does not match the expected SHA-256")
    try:
        completed = subprocess.run(
            (str(binary), "--version"),
            cwd=cwd,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise OAuthProfileError("Codex version could not be queried") from exc
    if completed.returncode != 0:
        raise OAuthProfileError("Codex executable rejected --version")
    version = " ".join(completed.stdout.decode(errors="replace").split())
    if version != expected_codex_version:
        raise OAuthProfileError("Codex executable does not match the expected version")
    return CodexIdentity(
        binary=binary,
        binary_basename=binary.name,
        sha256=sha256,
        version=version,
    )


def verify_oauth_profile_codex_binding(
    status: OAuthProfileStatus,
    *,
    binary_basename: str,
    sha256: str,
    version: str,
) -> None:
    """Fail if a runtime Codex identity differs from the private profile seal."""

    if status.seal_phase != "finalized" or (
        status.codex_binary_basename,
        status.codex_sha256,
        status.codex_version,
    ) != (binary_basename, sha256, version):
        raise OAuthProfileError("runtime Codex identity does not match the OAuth profile seal")


def _finalize_profile_seal(
    root: Path,
    *,
    identity: CodexIdentity,
    base_env: Mapping[str, str] | None,
    provenance_mode: str,
    issue_credential_epoch: bool = False,
    previous_credential_epoch: str | None = None,
    force_reseal: bool = False,
    allow_auth_identity_change: bool = False,
) -> OAuthProfileStatus:
    if issue_credential_epoch != (provenance_mode == "device-login-wrapper"):
        raise OAuthProfileError("OAuth profile finalization has invalid epoch provenance")
    status = _validate_oauth_profile(
        root,
        require_auth=True,
        base_env=base_env,
        require_seal=False,
        allow_auth_identity_change=allow_auth_identity_change,
    )
    existing = _read_profile_seal(root, required=False)
    if existing is not None and existing["phase"] == "finalized" and not force_reseal:
        finalized = validate_oauth_profile(
            root,
            require_auth=True,
            base_env=base_env,
            require_formal=False,
        )
        verify_oauth_profile_codex_binding(
            finalized,
            binary_basename=identity.binary_basename,
            sha256=identity.sha256,
            version=identity.version,
        )
        return finalized
    auth_stat = status.auth_file.lstat()
    previous_epoch = (
        previous_credential_epoch
        if previous_credential_epoch is not None
        else (None if existing is None else existing["credential_epoch"])
    )
    profile_uuid = existing["profile_uuid"] if existing is not None else str(uuid.uuid4())
    payload = _profile_seal_payload(
        profile_uuid=profile_uuid,
        credential_epoch=(
            _new_credential_epoch(previous_epoch, profile_uuid=profile_uuid)
            if issue_credential_epoch
            else None
        ),
        phase="finalized",
        provenance_mode=provenance_mode,
        auth_identity={"device": auth_stat.st_dev, "inode": auth_stat.st_ino},
        codex_identity={
            "binary_basename": identity.binary_basename,
            "sha256": identity.sha256,
            "version": identity.version,
        },
    )
    _write_profile_seal(root, payload, replace=existing is not None)
    return validate_oauth_profile(
        root,
        require_auth=True,
        base_env=base_env,
        require_formal=provenance_mode == "device-login-wrapper",
    )


def _invalidate_epoch_for_reauthentication(
    root: Path,
    *,
    base_env: Mapping[str, str] | None,
) -> OAuthProfileStatus:
    """Make an existing generation nonformal before Codex may mutate auth."""

    existing = _read_profile_seal(root, required=True)
    if existing is None:  # pragma: no cover - required=True is fail closed
        raise OAuthProfileError("OAuth profile is not provenance-sealed")
    if existing["phase"] != "finalized":
        return validate_oauth_profile(
            root,
            require_auth=True,
            base_env=base_env,
            require_formal=False,
        )
    auth_stat = (root / _AUTH_NAME).lstat()
    payload = _profile_seal_payload(
        profile_uuid=existing["profile_uuid"],
        credential_epoch=None,
        phase="finalized",
        provenance_mode="acknowledged-existing",
        auth_identity={"device": auth_stat.st_dev, "inode": auth_stat.st_ino},
        codex_identity=dict(existing["codex_identity"]),
    )
    _write_profile_seal(root, payload, replace=True)
    return validate_oauth_profile(
        root,
        require_auth=True,
        base_env=base_env,
        require_formal=False,
    )


def seal_existing_oauth_profile(
    profile_dir: str | Path,
    *,
    codex: str,
    expected_codex_sha256: str,
    expected_codex_version: str,
    acknowledge_existing_credentials: bool,
    base_env: Mapping[str, str] | None = None,
) -> OAuthProfileStatus:
    """Adopt and finalize an existing dedicated login using metadata only."""

    if not acknowledge_existing_credentials:
        raise OAuthProfileError(
            "seal-existing requires explicit acknowledgement of existing credentials"
        )
    status = _validate_oauth_profile(
        profile_dir,
        require_auth=True,
        base_env=base_env,
        require_seal=False,
    )
    lock_file = _open_lock_file(status.root)
    try:
        _take_flock(lock_file, blocking=False)
        status = _validate_oauth_profile(
            status.root,
            require_auth=True,
            base_env=base_env,
            require_seal=False,
        )
        source = os.environ if base_env is None else base_env
        with tempfile.TemporaryDirectory(prefix="keynespatch-oauth-identity-") as temporary:
            identity_env = _oauth_process_env(
                status.root,
                runtime_root=Path(temporary),
                source=source,
                require_transport_proxies=False,
            )
            identity = _resolve_codex_identity(
                codex,
                env=identity_env,
                cwd=Path(temporary),
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
            )
        return _finalize_profile_seal(
            status.root,
            identity=identity,
            base_env=base_env,
            provenance_mode="acknowledged-existing",
        )
    finally:
        # Close-only release is required: an inherited descriptor in an orphan
        # child must continue holding the same flock open-file description.
        lock_file.close()


def migrate_oauth_profile_system_skills(
    profile_dir: str | Path,
    *,
    base_env: Mapping[str, str] | None = None,
) -> OAuthProfileStatus:
    """Atomically migrate one canonical formal schema-2 seal to schema 3.

    The operation takes a nonblocking writer flock and touches only the private
    provenance seal.  In particular, it never opens or hashes ``auth.json`` and
    neither invokes Codex nor changes the credential epoch.
    """

    root = _profile_path(profile_dir)
    lock_file = _open_lock_file(root)
    try:
        _take_flock(lock_file, blocking=False)
        existing = _read_profile_seal(root, required=True)
        if existing is None:  # pragma: no cover - required=True is fail closed
            raise OAuthProfileError("OAuth profile is not provenance-sealed")
        if existing["schema_version"] == 3:
            status = validate_oauth_profile(
                root,
                require_auth=True,
                base_env=base_env,
                require_formal=True,
            )
            if not (root / "skills").is_dir():
                raise OAuthProfileError("schema-3 migration requires the pinned system skill tree")
            return status
        if existing["schema_version"] != 2:
            raise OAuthProfileError("only a canonical schema-2 OAuth profile can be migrated")
        if existing["phase"] != "finalized":
            raise OAuthProfileError("pre-login OAuth profiles cannot be metadata-migrated")
        if (
            existing["provenance_mode"] != "device-login-wrapper"
            or existing["credential_epoch"] is None
        ):
            raise OAuthProfileError(
                "acknowledged-existing OAuth profiles cannot be metadata-migrated"
            )

        seal_file = root / _SEAL_NAME
        seal_before = _stat_identity(seal_file.lstat())
        auth_before = _stat_identity((root / _AUTH_NAME).lstat())
        status = _validate_oauth_profile(
            root,
            require_auth=True,
            base_env=base_env,
            require_seal=True,
            require_formal=True,
            _allow_canonical_schema2_device_login_migration=True,
        )
        if not (root / "skills").is_dir():
            raise OAuthProfileError("schema-2 migration requires the pinned system skill tree")

        # Repeat the complete metadata/tree validation under the same lease and
        # compare the legacy seal and credential identity immediately before
        # its atomic replacement.  Cooperative Codex writers cannot race the
        # flock; non-cooperative same-user mutation fails these snapshots.
        confirmed = _validate_oauth_profile(
            root,
            require_auth=True,
            base_env=base_env,
            require_seal=True,
            require_formal=True,
            _allow_canonical_schema2_device_login_migration=True,
        )
        confirmed_seal = _read_profile_seal(root, required=True)
        if (
            confirmed_seal != existing
            or _stat_identity(seal_file.lstat()) != seal_before
            or _stat_identity((root / _AUTH_NAME).lstat()) != auth_before
            or confirmed.profile_uuid != status.profile_uuid
            or confirmed.credential_epoch != status.credential_epoch
            or (confirmed.auth_device, confirmed.auth_inode)
            != (status.auth_device, status.auth_inode)
            or (
                confirmed.codex_binary_basename,
                confirmed.codex_sha256,
                confirmed.codex_version,
            )
            != (
                status.codex_binary_basename,
                status.codex_sha256,
                status.codex_version,
            )
        ):
            raise OAuthProfileError("OAuth profile changed during schema migration")

        payload = _profile_seal_payload(
            profile_uuid=existing["profile_uuid"],
            credential_epoch=existing["credential_epoch"],
            phase="finalized",
            provenance_mode="device-login-wrapper",
            auth_identity=dict(existing["auth_identity"]),
            codex_identity=dict(existing["codex_identity"]),
        )
        _write_profile_seal(root, payload, replace=True)
        return validate_oauth_profile(
            root,
            require_auth=True,
            base_env=base_env,
            require_formal=True,
        )
    finally:
        lock_file.close()


def _open_lock_file(root: Path, *, inheritable: bool = False) -> Any:
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC") and not inheritable:
        flags |= os.O_CLOEXEC
    try:
        descriptor = os.open(root / _LOCK_NAME, flags, 0o600)
    except OSError as exc:
        raise OAuthProfileError("could not open the dedicated OAuth profile lock") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OAuthProfileError("dedicated OAuth profile lock is not a private regular file")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise OAuthProfileError("dedicated OAuth profile lock has the wrong owner")
        os.fchmod(descriptor, 0o600)
        os.set_inheritable(descriptor, inheritable)
        return os.fdopen(descriptor, "a+b", buffering=0)
    except BaseException:
        os.close(descriptor)
        raise


def _take_flock(lock_file: Any, *, blocking: bool) -> None:
    operation = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
    try:
        fcntl.flock(lock_file.fileno(), operation)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EAGAIN}:
            raise OAuthProfileBusyError(
                "dedicated OAuth profile is already in use by another process"
            ) from exc
        raise OAuthProfileError("could not lock the dedicated OAuth profile") from exc


@contextmanager
def locked_oauth_profile(
    profile_dir: str | Path,
    *,
    require_auth: bool = True,
    require_formal: bool = True,
    base_env: Mapping[str, str] | None = None,
    blocking: bool = False,
) -> Iterator[LockedOAuthProfile]:
    """Hold an exclusive profile lease across one or more App Server turns."""

    status = validate_oauth_profile(
        profile_dir,
        require_auth=require_auth,
        base_env=base_env,
        require_formal=require_formal,
    )
    lock_file = _open_lock_file(status.root)
    lease: LockedOAuthProfile | None = None
    try:
        _take_flock(lock_file, blocking=blocking)
        # Validate again after acquiring the lease to close the ordinary TOCTOU
        # window.  This remains metadata-only with respect to auth.json.
        status = validate_oauth_profile(
            status.root,
            require_auth=require_auth,
            base_env=base_env,
            require_formal=require_formal,
        )
        lease = LockedOAuthProfile(
            status=status,
            lock_file=lock_file,
            _issuer=_LEASE_ISSUER,
        )
        with _LEASE_REGISTRY_LOCK:
            _ISSUED_LEASES[id(lease)] = lease
        yield lease
        lease._release()
    finally:
        if lease is not None and not lease._released:
            # Exception unwinding still invalidates the lease.  The runtime
            # context is responsible for clearing its active flag first.
            with lease._state_lock:
                lease._released = True
                lease._runtime_active = False
        if lease is not None:
            with _LEASE_REGISTRY_LOCK:
                if _ISSUED_LEASES.get(id(lease)) is lease:
                    del _ISSUED_LEASES[id(lease)]
        # Never call LOCK_UN here.  An App Server child inherits this same
        # open-file description; closing only the parent's descriptor preserves
        # the flock until the orphan child also exits.
        lock_file.close()


def _oauth_process_env(
    profile: Path,
    *,
    runtime_root: Path,
    source: Mapping[str, str],
    require_transport_proxies: bool,
) -> dict[str, str]:
    inherited = {
        name: source[name] for name in ("LANG", "LC_ALL", "PATH", "TERM", "TZ") if name in source
    }
    proxy_keys = [name for name in ("http_proxy", "https_proxy") if name in source]
    if len(proxy_keys) == 1 or any(not source[name] for name in proxy_keys):
        raise OAuthProfileError("OAuth process requires both lowercase proxy variables or neither")
    if require_transport_proxies and len(proxy_keys) != 2:
        raise OAuthProfileError(
            "device login requires non-empty lowercase http_proxy and https_proxy"
        )
    inherited.update({name: source[name] for name in proxy_keys})
    login_home = runtime_root / "home"
    xdg = runtime_root / "xdg"
    for directory in (login_home, xdg / "cache", xdg / "config", xdg / "data", xdg / "state"):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    inherited.update(
        {
            "CODEX_HOME": str(profile),
            "HOME": str(login_home),
            "XDG_CACHE_HOME": str(xdg / "cache"),
            "XDG_CONFIG_HOME": str(xdg / "config"),
            "XDG_DATA_HOME": str(xdg / "data"),
            "XDG_STATE_HOME": str(xdg / "state"),
        }
    )
    return inherited


def run_device_login(
    profile_dir: str | Path,
    *,
    codex: str,
    expected_codex_sha256: str,
    expected_codex_version: str,
    reauthenticate_dedicated_profile: bool = False,
    base_env: Mapping[str, str] | None = None,
) -> OAuthProfileStatus:
    """Run Codex's device flow, then finalize provenance under one flock."""

    source = os.environ if base_env is None else base_env
    supplied = Path(profile_dir).expanduser()
    if supplied.exists() or supplied.is_symlink():
        status = validate_oauth_profile(
            supplied,
            require_auth=False,
            base_env=source,
            require_formal=False,
        )
    else:
        status = initialize_oauth_profile(supplied)
    if status.auth_present and not reauthenticate_dedicated_profile:
        raise OAuthProfileError(
            "OAuth profile is already signed in; pass the dedicated-profile reauthentication flag"
        )
    with tempfile.TemporaryDirectory(prefix="keynespatch-oauth-login-") as temporary:
        env = _oauth_process_env(
            status.root,
            runtime_root=Path(temporary),
            source=source,
            require_transport_proxies=True,
        )
        with locked_oauth_profile(
            status.root,
            require_auth=False,
            require_formal=False,
            base_env=source,
            blocking=False,
        ) as lease:
            # Codex may otherwise create these roots using the caller's umask.
            # Pre-creating them and forcing a private child umask keeps fresh
            # profiles valid without chmod-ing any pre-existing state.
            _ensure_private_codex_state_dirs(lease.root)
            prepared_status = validate_oauth_profile(
                lease.root,
                require_auth=False,
                base_env=source,
                require_formal=False,
            )
            # Querying `codex --version` itself may initialize CODEX_HOME/tmp,
            # so no Codex subprocess may run before the private state roots and
            # the exclusive profile lease are in place.
            identity = _resolve_codex_identity(
                codex,
                env=env,
                cwd=Path(temporary),
                expected_codex_sha256=expected_codex_sha256,
                expected_codex_version=expected_codex_version,
            )
            argv = (
                str(identity.binary),
                "login",
                "--config",
                'cli_auth_credentials_store="file"',
                "--config",
                'forced_login_method="chatgpt"',
                "--device-auth",
            )
            print(
                "Starting Codex's official device-code login for the dedicated experiment profile.",
                file=sys.stderr,
                flush=True,
            )
            before_login: tuple[int, int, int, int] | None = None
            previous_credential_epoch: str | None = None
            if prepared_status.auth_present:
                previous_credential_epoch = prepared_status.credential_epoch
                before_stat = prepared_status.auth_file.lstat()
                before_login = (
                    before_stat.st_dev,
                    before_stat.st_ino,
                    before_stat.st_ctime_ns,
                    before_stat.st_mtime_ns,
                )
                # Invalidate the preceding generation before the external
                # process can mutate auth.json.  A crash, non-zero exit, or
                # final seal-write failure therefore leaves a recoverable but
                # nonformal profile instead of a stale epoch attestation.
                prepared_status = _invalidate_epoch_for_reauthentication(
                    lease.root,
                    base_env=source,
                )
            try:
                completed = subprocess.run(
                    argv,
                    cwd=Path(temporary),
                    env=env,
                    stdin=None,
                    stdout=None,
                    stderr=None,
                    pass_fds=(lease.lock_fd,),
                    umask=0o077,
                    check=False,
                )
            except OSError as exc:
                raise OAuthProfileError("Codex device login could not be started") from exc
            if completed.returncode != 0:
                raise OAuthProfileError("Codex device login did not complete successfully")
            if before_login is not None:
                try:
                    after_stat = prepared_status.auth_file.lstat()
                except OSError as exc:
                    raise OAuthProfileError(
                        "dedicated OAuth credential disappeared during reauthentication"
                    ) from exc
                after_login = (
                    after_stat.st_dev,
                    after_stat.st_ino,
                    after_stat.st_ctime_ns,
                    after_stat.st_mtime_ns,
                )
                if after_login == before_login:
                    raise OAuthProfileError(
                        "Codex reported success without refreshing dedicated credential metadata"
                    )
            return _finalize_profile_seal(
                status.root,
                identity=identity,
                base_env=source,
                provenance_mode="device-login-wrapper",
                issue_credential_epoch=True,
                previous_credential_epoch=previous_credential_epoch,
                force_reseal=before_login is not None,
                allow_auth_identity_change=before_login is not None,
            )


def _status_json(status: OAuthProfileStatus) -> str:
    return json.dumps(status.manifest, ensure_ascii=False, sort_keys=True, indent=2)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage a dedicated KeynesPatch OAuth profile")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in (
        "init",
        "migrate-system-skills",
        "seal-existing",
        "status",
        "preflight",
        "login",
    ):
        child = subparsers.add_parser(command)
        child.add_argument("--profile", required=True, type=Path)
        if command in {"login", "seal-existing"}:
            child.add_argument("--codex", default="codex")
            child.add_argument("--expected-codex-sha256", required=True)
            child.add_argument("--expected-codex-version", required=True)
        if command == "login":
            child.add_argument(
                "--reauthenticate-dedicated-profile",
                action="store_true",
            )
        if command == "seal-existing":
            child.add_argument(
                "--acknowledge-existing-credentials",
                action="store_true",
            )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "login":
            status = run_device_login(
                args.profile,
                codex=args.codex,
                expected_codex_sha256=args.expected_codex_sha256,
                expected_codex_version=args.expected_codex_version,
                reauthenticate_dedicated_profile=args.reauthenticate_dedicated_profile,
            )
        elif args.command == "init":
            status = initialize_oauth_profile(args.profile)
        elif args.command == "seal-existing":
            status = seal_existing_oauth_profile(
                args.profile,
                codex=args.codex,
                expected_codex_sha256=args.expected_codex_sha256,
                expected_codex_version=args.expected_codex_version,
                acknowledge_existing_credentials=args.acknowledge_existing_credentials,
            )
        elif args.command == "migrate-system-skills":
            status = migrate_oauth_profile_system_skills(args.profile)
        elif args.command == "status":
            status = validate_oauth_profile(
                args.profile,
                require_auth=True,
                require_formal=False,
            )
        else:
            status = validate_oauth_profile(args.profile, require_auth=True)
        print(_status_json(status))
        return 0
    except OAuthProfileError as exc:
        print(f"oauth-profile: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised as a module entry point
    raise SystemExit(main())
